/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 Amazon.com, Inc. and affiliates.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Close exchange: release the AV entries (and with them the EFA address handles) that both
 * agents hold for each other when one side disconnects, and let either side reconnect at any
 * time without a provider abort or a hung transfer.
 *
 * Two EFA provider behaviors shape it:
 *  - On the efa fabric every two-sided message carries a per-peer msg_id kept in the AV entry,
 *    restarting at 0 when the address is inserted again. A message from a re-inserted entry to
 *    a peer that kept its old one aborts that peer ("packet already processed", 4104).
 *  - RMA to a re-inserted peer waits for that peer's provider handshake, which a peer that kept
 *    its old entry never sends again: the transfer hangs.
 *
 * So NIXL's control messages (handshake, notifications, CLOSE/CLOSE_ACK) travel on an
 * efa-direct endpoint (the control rail, see nixlLibfabricRail). efa-direct has no msg_id and
 * no provider handshake: a message always arrives, whatever either side did with its entry for
 * the other (from an unknown sender it arrives with FI_ADDR_NOTAVAIL; HANDSHAKE and close
 * messages name their sender in the payload). The data rails carry only RMA, so no msg_id ever
 * advances on them. What remains is the RMA hang, which one rule prevents:
 *
 *   No transfer in a new connection until both sides have finished removing the old one's
 *   entries.
 *
 *  A: disconnect(B)                                    B
 *  conn(B) closing: new posts to B refused
 *  wait until A's in-flight operations to B complete
 *  CLOSE {name, gen}  ------- control send ------>     conn(A) closing: new posts refused
 *                                                      wait for B's in-flight ops (bounded)
 *                     <------ control send -------     CLOSE_ACK {name, gen}
 *                                                      ACK send completed -> fi_av_remove(A)
 *  ACK received -> fi_av_remove(B)
 *
 *  Reconnect (either side), enforcing the rule:
 *   - Our own reload of a peer we are still removing waits for that removal (awaitLocalClose),
 *     so the new connection's inserts cannot land on entries about to be removed.
 *   - A HANDSHAKE that arrives while we are removing that peer is answered only once we are
 *     done (deferred_handshakes_). The peer posts nothing until our answer arrives.
 *   - A HANDSHAKE with a new gen while we still hold the peer's old connection (it removed us
 *     without our CLOSE_ACK: a close timeout, or we never saw its CLOSE) supersedes that
 *     connection: we remove our old entries first, then answer.
 *  So whenever a new connection's first transfer is posted, both sides hold fresh entries and
 *  the provider handshake runs normally.
 *
 * Removal rule: a side calls fi_av_remove only once all of its own operations to the peer have
 * completed (bounded by close_timeout_ms) and the last message it expects from the peer has
 * arrived. A control send that fails because the peer's endpoint is gone lets us remove at
 * once: a dead endpoint never sends again, and a restarted process has new addresses.
 */

#include <algorithm>
#include <random>
#include <thread>

#include "libfabric_backend.h"
#include "common/nixl_log.h"
#include "serdes/serdes.h"

using Clock = std::chrono::steady_clock;
using CloseState = nixlLibfabricConnection::CloseState;
using CloseRole = nixlLibfabricConnection::CloseRole;
using PeerGen = nixlLibfabricConnection::PeerGen;

namespace {

// Teardown waits at most this long for the exchanges it starts
constexpr auto kTeardownCloseWait = std::chrono::milliseconds(1000);

const char *
roleName(CloseRole role) {
    switch (role) {
    case CloseRole::NONE:
        return "none";
    case CloseRole::CLOSER:
        return "closer";
    case CloseRole::RESPONDER:
        return "responder";
    }
    return "unknown";
}

bool
parseBool(const std::string &value, bool dflt) {
    std::string v = value;
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return std::tolower(c); });
    if (v == "0" || v == "false" || v == "no" || v == "off") {
        return false;
    }
    if (v == "1" || v == "true" || v == "yes" || v == "on") {
        return true;
    }
    return dflt;
}

} // namespace

/****************************************
 * Setup and teardown
 *****************************************/

void
nixlLibfabricEngine::initCloseExchange() {
    size_t value = 0;
    if (LibfabricUtils::getCustomIntParam(getCustomParams(), "close_timeout_ms", value) ==
        NIXL_SUCCESS) {
        close_timeout_ = std::chrono::milliseconds(value);
    }

    // Test hook: delay our fi_av_remove, to open the window a fast reconnect must not race.
    // NIXL_LIBFABRIC_TEST_DELAY_REMOVE_AGENT limits it to one agent (tests run several per
    // process).
    if (LibfabricUtils::getCustomIntParam(nixl_b_params_t{}, "test_delay_remove_ms", value) ==
        NIXL_SUCCESS) {
        std::string only_agent;
        if (LibfabricUtils::getCustomStringParam(
                nixl_b_params_t{}, "test_delay_remove_agent", only_agent) != NIXL_SUCCESS ||
            only_agent == localAgent) {
            test_delay_remove_ = std::chrono::milliseconds(value);
            NIXL_WARN << "Test hook: delaying AV removal by " << value << " ms on " << localAgent;
        }
    }

    // Test hook: this agent ignores every CLOSE it receives, as if it never arrived, so its
    // peer times out and later reconnects to a connection we still hold (supersedeLocked).
    std::string drop_close_agent;
    if (LibfabricUtils::getCustomStringParam(
            nixl_b_params_t{}, "test_drop_close_agent", drop_close_agent) == NIXL_SUCCESS &&
        drop_close_agent == localAgent) {
        test_drop_close_ = true;
        NIXL_WARN << "Test hook: ignoring incoming CLOSE on " << localAgent;
    }

    std::string enabled_str;
    bool enabled = true;
    if (LibfabricUtils::getCustomStringParam(getCustomParams(), "av_cleanup", enabled_str) ==
        NIXL_SUCCESS) {
        enabled = parseBool(enabled_str, true);
    }
    if (!enabled) {
        NIXL_INFO << "AV cleanup on disconnect disabled by the av_cleanup parameter";
        return;
    }

    // Removing entries is only safe when control messages cannot trip the efa fabric's msg_ids
    if (!rail_manager_.hasControlRail()) {
        NIXL_INFO << "AV cleanup on disconnect disabled: no efa-direct control rail";
        return;
    }

    rail_manager_.getControlRail().setCloseCallback(
        [this](uint64_t msg_type, const std::string &payload) {
            handleCloseMessage(msg_type, payload);
        });

    // Gens start at a random point, so a restarted process cannot repeat its predecessor's
    std::random_device rd;
    next_gen_.store(static_cast<uint32_t>(rd()), std::memory_order_relaxed);

    av_cleanup_enabled_ = true;
    NIXL_INFO << "AV cleanup on disconnect enabled: close_timeout_ms=" << close_timeout_.count();
}

uint32_t
nixlLibfabricEngine::nextGen() {
    uint32_t gen;
    do {
        gen = next_gen_.fetch_add(1, std::memory_order_relaxed) + 1;
    } while (gen == 0);
    return gen;
}

void
nixlLibfabricEngine::finiCloseExchange() {
    if (!av_cleanup_enabled_) {
        return;
    }
    // Close every peer while the threads still run, so a departing agent frees its entries on
    // the peers too. Best effort: anything not done after a short wait is dropped with the rails.
    {
        std::lock_guard<std::mutex> lock(connection_state_mutex_);
        for (auto it = connections_.begin(); it != connections_.end();) {
            auto conn = it->second;
            if (it->first == localAgent || !conn) {
                ++it;
                continue;
            }
            bool can_close;
            {
                std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
                can_close = conn->my_gen_ != 0 && (!conn->peer_gen_.known || conn->peer_gen_.valid);
            }
            if (!can_close) {
                ++it;
                continue;
            }
            it = connections_.erase(it);
            conn->disconnect();
            startCloseLocked(conn, CloseRole::CLOSER);
        }
    }
    std::unique_lock<std::mutex> lock(close_mutex_);
    const auto wait = std::min<std::chrono::milliseconds>(close_timeout_, kTeardownCloseWait);
    if (!close_cv_.wait_for(lock, wait, [this]() { return closing_.empty(); })) {
        NIXL_INFO << closing_.size() << " close exchange(s) still open at engine teardown";
    }
}

/****************************************
 * Helpers
 *****************************************/

bool
nixlLibfabricEngine::beginPost(nixlLibfabricConnection &conn) {
    conn.inflight_.fetch_add(nixlLibfabricConnection::kPostToken, std::memory_order_seq_cst);
    if (conn.closing_.load(std::memory_order_seq_cst)) {
        conn.inflight_.fetch_sub(nixlLibfabricConnection::kPostToken, std::memory_order_seq_cst);
        return false;
    }
    return true;
}

void
nixlLibfabricEngine::endPost(nixlLibfabricConnection &conn) {
    conn.inflight_.fetch_sub(nixlLibfabricConnection::kPostToken, std::memory_order_seq_cst);
}

nixl_status_t
nixlLibfabricEngine::missingConnStatus(const std::string &agent_name) const {
    std::lock_guard<std::mutex> lock(close_mutex_);
    if (closing_.count(agent_name) || closed_by_peer_.count(agent_name)) {
        return NIXL_ERR_REMOTE_DISCONNECT;
    }
    return NIXL_ERR_NOT_FOUND;
}

void
nixlLibfabricEngine::applyPeerGen(const std::string &agent_name, const PeerGen &gen) {
    std::shared_ptr<nixlLibfabricConnection> conn;
    {
        std::lock_guard<std::mutex> lock(connection_state_mutex_);
        auto it = connections_.find(agent_name);
        if (it != connections_.end()) {
            conn = it->second;
        }
        if (!conn) {
            // createAgentConnection drains it
            std::lock_guard<std::mutex> plk(pending_handshake_mutex_);
            pending_peer_gen_[agent_name] = gen;
            return;
        }
    }
    std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
    conn->peer_gen_ = gen;
}

void
nixlLibfabricEngine::supersedeLocked(const std::shared_ptr<nixlLibfabricConnection> &conn,
                                     const std::string &raw_payload) {
    connections_.erase(conn->remoteAgent_);
    conn->disconnect();
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        conn->superseded_ = true;
        deferred_handshakes_[conn->remoteAgent_] = raw_payload;
    }
    NIXL_INFO << "Peer " << conn->remoteAgent_
              << " reconnected with a new connection; removing our old entries for it first";
    startCloseLocked(conn, CloseRole::RESPONDER);
}

/****************************************
 * Starting a close
 *****************************************/

void
nixlLibfabricEngine::startCloseLocked(const std::shared_ptr<nixlLibfabricConnection> &conn,
                                      CloseRole role) {
    conn->closing_.store(true, std::memory_order_seq_cst);
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        conn->close_role_ = role;
        conn->close_state_ = CloseState::DRAINING;
        conn->close_deadline_ = Clock::now() + close_timeout_;
        closing_[conn->remoteAgent_] = conn;
        if (role != CloseRole::CLOSER) {
            closed_by_peer_.insert(conn->remoteAgent_);
        }
    }
    NIXL_INFO << "Closing connection to " << conn->remoteAgent_ << " as " << roleName(role)
              << " (inflight=" << conn->inflight_.load() << ")";
    std::weak_ptr<nixlLibfabricConnection> weak = conn;
    queueCmTask([this, weak]() {
        if (auto c = weak.lock()) {
            driveClose(c);
        }
    });
}

/****************************************
 * Incoming close messages
 *****************************************/

void
nixlLibfabricEngine::handleCloseMessage(uint64_t msg_type, const std::string &payload) {
    nixlSerDes sd;
    if (sd.importStr(payload) != NIXL_SUCCESS) {
        NIXL_ERROR << "Failed to deserialize close message type " << msg_type;
        return;
    }
    std::string peer_name = sd.getStr(NIXL_CLOSE_TAG_NAME);
    PeerGen gen;
    if (peer_name.empty() ||
        sd.getBuf(NIXL_CLOSE_TAG_GEN, &gen.gen, sizeof(gen.gen)) != NIXL_SUCCESS) {
        NIXL_ERROR << "Malformed close message type " << msg_type;
        return;
    }
    gen.known = true;
    gen.valid = gen.gen != 0;
    if (test_drop_close_ && msg_type == NIXL_LIBFABRIC_MSG_CLOSE) {
        NIXL_WARN << "Test hook: dropping CLOSE from " << peer_name;
        return;
    }
    // Runs on the progress thread (inside a completion): hand off, never post from here.
    queueCmTask(
        [this, msg_type, peer_name, gen]() { processCloseMessage(msg_type, peer_name, gen); });
}

void
nixlLibfabricEngine::processCloseMessage(uint64_t msg_type,
                                         const std::string &peer_name,
                                         const PeerGen &peer_gen) {
    // A close message names the peer's connection by its gen. One for an older connection to the
    // same agent is stale; otherwise record the peer's gen (CLOSE_ACK may be the first time we
    // learn it, when we disconnected before the peer's handshake arrived).
    auto accept = [&peer_gen](nixlLibfabricConnection &c) {
        std::lock_guard<std::mutex> hlk(c.handshake_mutex_);
        if (c.peer_gen_.known && c.peer_gen_.valid && c.peer_gen_.gen != peer_gen.gen) {
            return false;
        }
        c.peer_gen_ = peer_gen;
        return true;
    };

    std::shared_ptr<nixlLibfabricConnection> conn;
    if (msg_type == NIXL_LIBFABRIC_MSG_CLOSE) {
        {
            std::lock_guard<std::mutex> lock(connection_state_mutex_);
            auto it = connections_.find(peer_name);
            if (it != connections_.end() && it->second) {
                conn = it->second;
                if (!accept(*conn)) {
                    NIXL_WARN << "Ignoring CLOSE from " << peer_name
                              << " for an older connection (gen " << peer_gen.gen << ")";
                    return;
                }
                connections_.erase(it);
                conn->disconnect();
                startCloseLocked(conn, CloseRole::RESPONDER);
                return; // the queued drive answers once our operations are done
            }
        }
        // Not live: maybe we are closing it ourselves and the CLOSEs crossed
        {
            std::lock_guard<std::mutex> lock(close_mutex_);
            auto it = closing_.find(peer_name);
            if (it == closing_.end()) {
                NIXL_DEBUG << "CLOSE from " << peer_name << " for no known connection; ignored";
                return;
            }
            conn = it->second;
            if (!accept(*conn)) {
                return;
            }
            if (conn->superseded_) {
                return; // the peer's new connection already told us all we need
            }
            if (conn->close_role_ == CloseRole::CLOSER) {
                // Answer it. If our CLOSE already went out, we still wait for the peer's ACK.
                NIXL_DEBUG << "CLOSE from " << peer_name << " crossed ours";
                conn->close_role_ = CloseRole::RESPONDER;
                if (conn->close_state_ == CloseState::AWAIT_ACK) {
                    conn->close_state_ = CloseState::DRAINING;
                }
            }
        }
        driveClose(conn);
        return;
    }

    if (msg_type == NIXL_LIBFABRIC_MSG_CLOSE_ACK) {
        {
            std::lock_guard<std::mutex> lock(close_mutex_);
            auto it = closing_.find(peer_name);
            if (it == closing_.end()) {
                NIXL_DEBUG << "CLOSE_ACK from " << peer_name << " for no open close; ignored";
                return;
            }
            conn = it->second;
            if (!conn->expect_ack_ || !accept(*conn)) {
                return;
            }
            conn->ack_received_ = true;
        }
        driveClose(conn);
    }
}

/****************************************
 * Driving a close (CM thread)
 *****************************************/

void
nixlLibfabricEngine::driveCloses() {
    std::vector<std::shared_ptr<nixlLibfabricConnection>> open;
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        open.reserve(closing_.size());
        for (auto &[name, conn] : closing_) {
            open.push_back(conn);
        }
    }
    for (auto &conn : open) {
        driveClose(conn);
    }
}

void
nixlLibfabricEngine::driveClose(const std::shared_ptr<nixlLibfabricConnection> &conn) {
    enum class Action { NONE, SEND_CLOSE, SEND_ACK, REMOVE } action = Action::NONE;
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        auto it = closing_.find(conn->remoteAgent_);
        if (it == closing_.end() || it->second != conn) {
            return;
        }
        const auto now = Clock::now();
        const bool expired = now >= conn->close_deadline_;
        switch (conn->close_state_) {
        case CloseState::DRAINING: {
            if (conn->remove_now_) {
                action = Action::REMOVE;
                break;
            }
            const int64_t inflight = conn->inflight_.load(std::memory_order_seq_cst);
            if (inflight > 0 && !expired) {
                break;
            }
            if (inflight > 0) {
                NIXL_WARN << "Close of " << conn->remoteAgent_ << ": " << inflight
                          << " operation(s) still outstanding after " << close_timeout_.count()
                          << " ms; closing anyway";
            }
            conn->close_deadline_ = now + close_timeout_;
            if (conn->superseded_) {
                action = Action::REMOVE; // the peer removed us already and expects no ACK
            } else if (conn->close_role_ == CloseRole::CLOSER) {
                conn->expect_ack_ = true;
                conn->close_state_ = CloseState::AWAIT_ACK;
                action = Action::SEND_CLOSE;
            } else {
                conn->close_state_ = CloseState::ACKING;
                action = Action::SEND_ACK;
            }
            break;
        }
        case CloseState::AWAIT_ACK:
            if (conn->ack_received_ || conn->remove_now_) {
                action = Action::REMOVE;
            } else if (expired) {
                NIXL_WARN << "No CLOSE_ACK from " << conn->remoteAgent_ << " within "
                          << close_timeout_.count() << " ms; removing our entries anyway";
                action = Action::REMOVE;
            }
            break;
        case CloseState::ACKING:
            if (conn->remove_now_ ||
                (conn->ack_sent_done_ && (!conn->expect_ack_ || conn->ack_received_))) {
                action = Action::REMOVE;
            } else if (expired) {
                NIXL_WARN << "Close exchange with " << conn->remoteAgent_
                          << " did not finish within " << close_timeout_.count()
                          << " ms; removing our entries anyway";
                action = Action::REMOVE;
            }
            break;
        case CloseState::OPEN:
        case CloseState::REMOVED:
            break;
        }
        if (action == Action::REMOVE) {
            conn->close_state_ = CloseState::REMOVED; // nobody drives it again
        }
    }

    switch (action) {
    case Action::SEND_CLOSE:
    case Action::SEND_ACK: {
        const bool ack = (action == Action::SEND_ACK);
        if (sendCloseMessage(conn, ack) != NIXL_SUCCESS) {
            // Could not even post: stop waiting. If the peer is in fact alive and still holds
            // its entries, our next handshake supersedes them (supersedeLocked).
            {
                std::lock_guard<std::mutex> lock(close_mutex_);
                conn->remove_now_ = true;
            }
            driveClose(conn);
        }
        break;
    }
    case Action::REMOVE:
        removeClosed(conn);
        break;
    case Action::NONE:
        break;
    }
}

nixl_status_t
nixlLibfabricEngine::sendCloseMessage(const std::shared_ptr<nixlLibfabricConnection> &conn,
                                      bool ack) {
    const auto path = controlPath(*conn);
    if (!path || path->rail != &rail_manager_.getControlRail()) {
        return NIXL_ERR_BACKEND; // close messages only ever travel on the control rail
    }
    nixlSerDes sd;
    sd.addStr(NIXL_CLOSE_TAG_NAME, localAgent);
    // Our gen too: a peer that has not seen our handshake yet learns it here
    const uint32_t gen = conn->my_gen_;
    sd.addBuf(NIXL_CLOSE_TAG_GEN, &gen, sizeof(gen));
    const std::string payload = sd.exportStr();

    nixlLibfabricReq *req =
        path->rail->allocateControlRequest(payload.size(), LibfabricUtils::getNextXferId());
    if (!req) {
        return NIXL_ERR_BACKEND;
    }
    std::memcpy(req->buffer, payload.data(), payload.size());
    req->buffer_size = payload.size();

    std::weak_ptr<nixlLibfabricConnection> weak = conn;
    auto on_complete = [this, weak, ack](nixl_status_t status) {
        if (status == NIXL_SUCCESS && !ack) {
            return; // the closer waits for the ACK, not for its own CLOSE
        }
        queueCmTask([this, weak, ack, status]() {
            auto c = weak.lock();
            if (!c) {
                return;
            }
            {
                std::lock_guard<std::mutex> lock(close_mutex_);
                if (status != NIXL_SUCCESS) {
                    NIXL_INFO << (ack ? "CLOSE_ACK" : "CLOSE") << " to " << c->remoteAgent_
                              << " failed (status " << status << "); the peer is unreachable";
                    c->remove_now_ = true;
                    c->peer_gone_ = (status == NIXL_ERR_REMOTE_DISCONNECT);
                } else {
                    c->ack_sent_done_ = true;
                }
            }
            driveClose(c);
        });
    };

    NIXL_DEBUG << "Sending " << (ack ? "CLOSE_ACK" : "CLOSE") << " to " << conn->remoteAgent_;
    return rail_manager_.postControlMessage(
        ack ? nixlLibfabricRailManager::ControlMessageType::CLOSE_ACK :
              nixlLibfabricRailManager::ControlMessageType::CLOSE,
        req,
        path->dest,
        std::move(on_complete));
}

void
nixlLibfabricEngine::removeClosed(const std::shared_ptr<nixlLibfabricConnection> &conn) {
    PeerGen peer;
    bool peer_gone;
    {
        std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
        peer = conn->peer_gen_;
    }
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        peer_gone = conn->peer_gone_;
    }

    // Remove if the peer releases its side too, or is gone. Otherwise (no answer and no
    // handshake ever seen, or a peer without AV cleanup) keep the entries, as NIXL did before:
    // removing one side alone would hang the next connection's first transfer.
    const int64_t outstanding = conn->inflight_.load(std::memory_order_seq_cst);
    const bool remove = peer.valid || peer_gone;
    if (remove) {
        if (test_delay_remove_.count() > 0) {
            std::this_thread::sleep_for(test_delay_remove_);
        }
        if (outstanding > 0) {
            // fi_av_remove frees them without a completion; let their handles fail instead
            conn->force_removed_.store(true, std::memory_order_release);
        }
        nixl_status_t status = rail_manager_.removeAllAddresses(conn->rail_remote_addr_list_);
        if (conn->ctrl_addr_ != FI_ADDR_UNSPEC && rail_manager_.hasControlRail()) {
            if (rail_manager_.getControlRail().removeAddress(conn->ctrl_addr_) != NIXL_SUCCESS) {
                status = NIXL_ERR_BACKEND;
            }
        }
        if (status != NIXL_SUCCESS) {
            NIXL_WARN << "Some AV entries for " << conn->remoteAgent_ << " could not be removed";
        }
    } else {
        NIXL_WARN << "Keeping AV entries for " << conn->remoteAgent_
                  << ": it never told us it can release its side";
    }

    std::optional<std::string> deferred;
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        auto it = closing_.find(conn->remoteAgent_);
        if (it != closing_.end() && it->second == conn) {
            closing_.erase(it);
            // Same critical section as handleHandshake's check: no handshake is lost in between
            auto d = deferred_handshakes_.find(conn->remoteAgent_);
            if (d != deferred_handshakes_.end()) {
                deferred = std::move(d->second);
                deferred_handshakes_.erase(d);
            }
        }
    }
    close_cv_.notify_all();
    if (remove) {
        NIXL_INFO << "Removed AV entries for " << conn->remoteAgent_ << " ("
                  << roleName(conn->close_role_) << (conn->superseded_ ? ", superseded" : "") << ")"
                  << (outstanding > 0 ? ", with operations still outstanding" : "")
                  << (peer_gone ? ", peer gone" : "");
    }
    if (deferred) {
        NIXL_DEBUG << "Answering the handshake " << conn->remoteAgent_
                   << " sent while we were removing";
        queueCmTask([this, payload = std::move(*deferred)]() { handleHandshake(payload); });
    }
}

/****************************************
 * Reconnect side
 *****************************************/

nixl_status_t
nixlLibfabricEngine::awaitLocalClose(const std::string &agent_name) {
    std::unique_lock<std::mutex> lock(close_mutex_);
    if (!closing_.count(agent_name)) {
        return NIXL_SUCCESS;
    }
    NIXL_DEBUG << "Waiting for our close of " << agent_name << " before re-adding it";
    const auto wait = close_timeout_ * 2 + std::chrono::seconds(1);
    if (!close_cv_.wait_for(lock, wait, [&]() { return !closing_.count(agent_name); })) {
        NIXL_ERROR << "Close of " << agent_name << " did not finish in " << wait.count()
                   << " ms; cannot re-add it yet";
        return NIXL_ERR_BACKEND;
    }
    return NIXL_SUCCESS;
}
