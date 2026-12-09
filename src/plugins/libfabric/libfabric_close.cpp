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
 * agents hold for each other when one side disconnects, without ever letting a reconnect hit
 * the EFA provider's "packet already processed" abort.
 *
 * Why the care: the EFA provider numbers two-sided messages per peer (msg_id). The numbering
 * lives in the AV entry and restarts at 0 when an address is inserted again. If one side
 * removes and re-inserts while the other still holds its old entry, the first two-sided
 * message (the NIXL handshake) arrives with an id below what the old entry expects, and the
 * provider aborts the receiving process. RDMA reads and writes carry no msg_id, so they are
 * safe in exactly that window; the protocol uses them to find out when the peer has removed.
 *
 *  A: disconnect(B)                                    B
 *  conn(B) closing: new posts to B refused
 *  wait until A's in-flight operations to B complete
 *  CLOSE {name, gen}  ------- rail-0 send ------->     conn(A) closing: new posts refused
 *                                                      wait for B's in-flight ops (bounded)
 *                     <------ rail-0 send --------     CLOSE_ACK {name, gen}
 *                                                      ACK send completed -> fi_av_remove(A),
 *                                                      rail 0 last
 *  ACK received -> fi_av_remove(B), rail 0 last; keep a tombstone for B (its mailbox)
 *
 *  A reloads B later (loadRemoteConnInfo), with a tombstone for B: the probe.
 *  Insert B's rail-0 address afresh and fi_inject_write 8 bytes into B's mailbox. The EFA
 *  provider holds RMA to a new peer until that peer's provider handshake arrives, and asks for
 *  it once with a trigger packet that carries no msg_id. What B's provider does with the
 *  trigger tells us what we need:
 *    B still holds its old entry for A -> that entry already sent its handshake and never
 *                                          sends another: the write stays at -FI_EAGAIN
 *    B has removed A (or never knew A)  -> A is an unknown peer to B, which answers with a
 *                                          fresh handshake: the write goes through
 *  While it stays at -FI_EAGAIN, A replaces its probe entry with a fresh one now and then, so
 *  a new trigger goes out once B has removed. Success -> insert the other rails and send the
 *  NIXL handshake. Removing rail 0 last makes a fresh answer there mean every rail is clear.
 *
 * Removal rule: a side calls fi_av_remove only once all of its own sends to the peer have
 * completed and the last message it expects from the peer has arrived (CLOSE_ACK for the closer,
 * CLOSE for the responder, the peer's CLOSE_ACK too when CLOSEs cross). So no two-sided message
 * arrives at an entry that is already gone (it would create an implicit AV entry and pin an AH).
 *
 * The probe relies on FI_OPT_EFA_HOMOGENEOUS_PEERS being off (the default; NIXL never sets
 * it): with it on, RMA would not wait for the handshake and the write would always succeed.
 */

#include <algorithm>
#include <thread>

#include "libfabric_backend.h"
#include "common/nixl_log.h"
#include "serdes/serdes.h"

using Clock = std::chrono::steady_clock;
using CloseState = nixlLibfabricConnection::CloseState;
using CloseRole = nixlLibfabricConnection::CloseRole;
using PeerMailbox = nixlLibfabricConnection::PeerMailbox;

namespace {

// Peers we remember having closed; a tombstone is ~32 bytes plus the agent name
constexpr size_t kMaxTombstones = 65536;
// Teardown waits at most this long for the exchanges it starts
constexpr auto kTeardownCloseWait = std::chrono::milliseconds(1000);
// Probe: time between write attempts, and how long one probe entry waits for the peer's
// handshake before it is replaced by a fresh one (a new trigger)
constexpr auto kProbePoll = std::chrono::microseconds(200);
constexpr auto kProbeRetrigger = std::chrono::milliseconds(20);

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
    if (LibfabricUtils::getCustomIntParam(getCustomParams(), "close_probe_timeout_ms", value) ==
        NIXL_SUCCESS) {
        close_probe_timeout_ = std::chrono::milliseconds(value);
    }

    // Test hook: delay our fi_av_remove, to open the window the reconnect probe guards.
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

    std::string skip_probe;
    if (LibfabricUtils::getCustomStringParam(nixl_b_params_t{}, "test_skip_probe", skip_probe) ==
            NIXL_SUCCESS &&
        parseBool(skip_probe, false)) {
        test_skip_probe_ = true;
        NIXL_WARN << "Test hook: reconnect probe disabled on " << localAgent;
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

    auto &rail0 = rail_manager_.getRail(0);
    mr_virt_addr_ = (rail0.getRailInfo()->domain_attr->mr_mode & FI_MR_VIRT_ADDR) != 0;
    if (mailbox_.registerOn(rail0) != NIXL_SUCCESS) {
        NIXL_WARN << "Could not set up the close mailbox; AV cleanup on disconnect disabled";
        return;
    }

    rail0.setCloseCallback([this](uint64_t msg_type, const std::string &payload) {
        handleCloseMessage(msg_type, payload);
    });

    av_cleanup_enabled_ = true;
    NIXL_INFO << "AV cleanup on disconnect enabled: close_timeout_ms=" << close_timeout_.count()
              << ", close_probe_timeout_ms=" << close_probe_timeout_.count();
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
                can_close = !conn->peer_mbx_.known || conn->peer_mbx_.valid;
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
nixlLibfabricEngine::applyPeerMailbox(const std::string &agent_name, const PeerMailbox &mbx) {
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
            pending_peer_mbx_[agent_name] = mbx;
            return;
        }
    }
    std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
    conn->peer_mbx_ = mbx;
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
    PeerMailbox mbx;
    if (peer_name.empty() || sd.getBuf(NIXL_CLOSE_TAG_GEN, &mbx.gen, sizeof(mbx.gen)) != NIXL_SUCCESS ||
        sd.getBuf(NIXL_HANDSHAKE_TAG_MBX_ADDR, &mbx.addr, sizeof(mbx.addr)) != NIXL_SUCCESS ||
        sd.getBuf(NIXL_HANDSHAKE_TAG_MBX_KEY, &mbx.key, sizeof(mbx.key)) != NIXL_SUCCESS) {
        NIXL_ERROR << "Malformed close message type " << msg_type;
        return;
    }
    mbx.known = true;
    mbx.valid = mbx.gen != 0;
    // Runs on the progress thread (inside a completion): hand off, never post from here.
    queueCmTask(
        [this, msg_type, peer_name, mbx]() { processCloseMessage(msg_type, peer_name, mbx); });
}

void
nixlLibfabricEngine::processCloseMessage(uint64_t msg_type,
                                         const std::string &peer_name,
                                         const PeerMailbox &peer_mbx) {
    // A close message names the peer's connection by its gen. One for an older connection to the
    // same agent is stale; otherwise record the peer's mailbox (CLOSE_ACK may be the first time we
    // learn it, when we disconnected before the peer's handshake arrived).
    auto accept = [&peer_mbx](nixlLibfabricConnection &c) {
        std::lock_guard<std::mutex> hlk(c.handshake_mutex_);
        if (c.peer_mbx_.known && c.peer_mbx_.valid && c.peer_mbx_.gen != peer_mbx.gen) {
            return false;
        }
        c.peer_mbx_ = peer_mbx;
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
                              << " for an older connection (gen " << peer_mbx.gen << ")";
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
                          << " operation(s) still outstanding after "
                          << close_timeout_.count() << " ms; closing anyway";
            }
            conn->close_deadline_ = now + close_timeout_;
            if (conn->close_role_ == CloseRole::CLOSER) {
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
                NIXL_WARN << "Close exchange with " << conn->remoteAgent_ << " did not finish within "
                          << close_timeout_.count() << " ms; removing our entries anyway";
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
            // Could not even post: treat the peer as gone. If it is in fact alive, our
            // reconnect probe waits for it to remove its side.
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
    auto rail_it = conn->rail_remote_addr_list_.find(0);
    if (rail_it == conn->rail_remote_addr_list_.end() || rail_it->second.empty()) {
        return NIXL_ERR_BACKEND;
    }
    nixlSerDes sd;
    sd.addStr(NIXL_CLOSE_TAG_NAME, localAgent);
    // Our mailbox too: a peer that has not seen our handshake yet learns it here
    const uint32_t gen = conn->my_gen_;
    const uint64_t mbx_addr = mailbox_.baseAddr();
    const uint64_t mbx_key = mailbox_.key();
    sd.addBuf(NIXL_CLOSE_TAG_GEN, &gen, sizeof(gen));
    sd.addBuf(NIXL_HANDSHAKE_TAG_MBX_ADDR, &mbx_addr, sizeof(mbx_addr));
    sd.addBuf(NIXL_HANDSHAKE_TAG_MBX_KEY, &mbx_key, sizeof(mbx_key));
    const std::string payload = sd.exportStr();

    auto &rail0 = rail_manager_.getRail(0);
    nixlLibfabricReq *req =
        rail0.allocateControlRequest(payload.size(), LibfabricUtils::getNextXferId());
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
        rail_it->second[0],
        std::move(on_complete));
}

void
nixlLibfabricEngine::removeClosed(const std::shared_ptr<nixlLibfabricConnection> &conn) {
    PeerMailbox peer;
    {
        std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
        peer = conn->peer_mbx_;
    }

    // Remove only if the peer can release its side and can be probed before a reconnect.
    // Otherwise (no answer and no handshake ever seen, or a peer without AV cleanup) keep the
    // entries, as NIXL did before: removing one side alone breaks the next reconnect.
    const int64_t outstanding = conn->inflight_.load(std::memory_order_seq_cst);
    const bool remove = peer.valid;
    if (remove) {
        if (test_delay_remove_.count() > 0) {
            std::this_thread::sleep_for(test_delay_remove_);
        }
        if (outstanding > 0) {
            // fi_av_remove frees them without a completion; let their handles fail instead
            conn->force_removed_.store(true, std::memory_order_release);
        }
        nixl_status_t status = rail_manager_.removeAllAddresses(conn->rail_remote_addr_list_);
        if (status != NIXL_SUCCESS) {
            NIXL_WARN << "Some AV entries for " << conn->remoteAgent_ << " could not be removed";
        }
    } else {
        NIXL_WARN << "Keeping AV entries for " << conn->remoteAgent_
                  << ": it never told us it can release its side";
    }
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        auto it = closing_.find(conn->remoteAgent_);
        if (it != closing_.end() && it->second == conn) {
            closing_.erase(it);
        }
        if (peer.valid) {
            if (!tombstones_.count(conn->remoteAgent_)) {
                tombstone_order_.push_back(conn->remoteAgent_);
            }
            tombstones_[conn->remoteAgent_] = peer;
            while (tombstone_order_.size() > kMaxTombstones) {
                tombstones_.erase(tombstone_order_.front());
                tombstone_order_.pop_front();
            }
        }
    }
    close_cv_.notify_all();
    if (remove) {
        NIXL_INFO << "Removed AV entries for " << conn->remoteAgent_ << " ("
                  << roleName(conn->close_role_) << ")"
                  << (outstanding > 0 ? ", with operations still outstanding" : "");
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

nixl_status_t
nixlLibfabricEngine::probePeerRemoved(const std::string &agent_name,
                                      const std::array<char, LF_EP_NAME_MAX_LEN> &ctrl_endpoint,
                                      const PeerMailbox &tomb) {
    auto &rail0 = rail_manager_.getRail(0);
    fi_addr_t dest = FI_ADDR_UNSPEC;
    // No source mapping: the connection maps the address once it exists, and a concurrent
    // handshake from the peer may already have mapped this same (deduplicated) entry.
    nixl_status_t status = rail0.insertAddress(
        ctrl_endpoint.data(), nixlLibfabricRail::kUnknownAgentIdx, &dest, /*map_source=*/false);
    if (status != NIXL_SUCCESS) {
        return status;
    }
    // A message from the peer on this entry means its provider state for it matters: the entry
    // must then not be replaced (see reinsertQuietAddress()).
    rail0.watchReceives(dest);

    // Drop the probe entry, unless a connection to the peer has taken it over meanwhile
    auto give_up = [&](nixl_status_t result) {
        rail0.unwatchReceives(dest);
        std::lock_guard<std::mutex> lock(connection_state_mutex_);
        if (dest != FI_ADDR_UNSPEC && !connections_.count(agent_name)) {
            rail0.removeAddress(dest);
        }
        return result;
    };
    // The provider reports a failed handshake trigger (the peer has exited) as an unnamed
    // event. One arriving while we probe is most likely ours; failing on it is safe either way.
    const uint64_t gone_before = rail0.peerGoneEvents();

    const uint64_t probe_addr = nixlLibfabricMailbox::remoteProbeAddr(tomb.addr, mr_virt_addr_);
    const uint64_t zero = 0;
    const auto start = Clock::now();
    const auto deadline = start + close_probe_timeout_;
    auto attempt_start = start;
    int triggers = 1;

    while (true) {
        const int ret = rail0.injectWrite(&zero, sizeof(zero), dest, probe_addr, tomb.key);
        if (ret == 0) {
            rail0.unwatchReceives(dest);
            NIXL_DEBUG << "Close probe of " << agent_name << ": the peer holds no old entry for us ("
                       << triggers << " trigger(s), "
                       << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                                                start)
                              .count()
                       << " ms)";
            return NIXL_SUCCESS;
        }
        if (ret != -FI_EAGAIN) {
            NIXL_ERROR << "Close probe of " << agent_name << " failed: " << fi_strerror(-ret);
            return give_up(NIXL_ERR_BACKEND);
        }
        if (!progress_thread_enabled_) {
            rail0.progressCompletionQueue();
        }
        if (rail0.peerGoneEvents() != gone_before) {
            NIXL_ERROR << "Close probe of " << agent_name
                       << ": the provider could not reach the peer; it appears to have exited";
            return give_up(NIXL_ERR_REMOTE_DISCONNECT);
        }
        const auto now = Clock::now();
        if (now >= deadline) {
            NIXL_ERROR << "Peer " << agent_name << " still holds our old connection after "
                       << close_probe_timeout_.count()
                       << " ms; not re-adding it, to avoid a provider abort on the peer";
            return give_up(NIXL_ERR_BACKEND);
        }
        if (now - attempt_start >= kProbeRetrigger) {
            // This entry's trigger reached a peer that still held its old entry for us. Swap in a
            // fresh entry, whose trigger the peer answers once it has removed us.
            std::lock_guard<std::mutex> lock(connection_state_mutex_);
            if (connections_.count(agent_name)) {
                // The peer connected to us meanwhile, which it does only from a fresh entry
                rail0.unwatchReceives(dest);
                return NIXL_SUCCESS;
            }
            bool reinserted = false;
            status = rail0.reinsertQuietAddress(ctrl_endpoint.data(), dest, reinserted);
            if (status != NIXL_SUCCESS) {
                rail0.unwatchReceives(dest);
                return NIXL_ERR_BACKEND;
            }
            triggers += reinserted ? 1 : 0;
            attempt_start = now;
        }
        std::this_thread::sleep_for(kProbePoll);
    }
}
