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
 * Every efa (RDM) AV entry carries two-sided session state: per-peer message ids and the
 * provider handshake. Both sides must hold the same state, both old or both fresh after a
 * remove and re-insert. Otherwise the next send from the fresh side aborts the old side
 * ("packet already processed", 4104), and RMA from the fresh side waits forever for a provider
 * handshake. So the efa entries must be removed on both sides before either side sends on efa
 * again, and the two sides have to coordinate that over something that is not efa.
 *
 * They coordinate over an efa-direct endpoint on rail 0's device (the control rail, see
 * nixlLibfabricRail). efa-direct has no message ids and no provider handshake, so its messages
 * arrive whatever either side did with its entries, and removing an efa-direct entry on one
 * side only is harmless. Handshake, notifications and XFER_ERROR stay on rail 0 (efa); the
 * control rail carries only DISCONNECT, DISCONNECT_ACK and DISCONNECT_DONE, which name their
 * sender and its connection gen in the payload.
 *
 *  I: disconnect(T)                                     T
 *  1. new posts to T refused; drain everything posted to T
 *     DISCONNECT {name, gen}  ---- efa-direct ---->
 *                                                       2. new posts to I refused; drain
 *                                                          everything posted to I
 *                                                       3. fi_av_remove: every efa entry for I
 *                          <---- efa-direct ----   4. DISCONNECT_ACK {name, gen}
 *  5. fi_av_remove: every efa entry for T
 *  6. DISCONNECT_DONE {name, gen} ---- efa-direct ---->
 *  7. DONE send completed: remove efa-direct entry for T
 *                                                       8. DONE received: remove efa-direct
 *                                                          entry for I
 *
 * Reconnect rule: neither side inserts efa entries for the peer, or answers or sends a
 * handshake, until its close of that peer is over (step 7 for I, step 8 for T). By then both
 * sides have removed all their efa entries for each other, so the new connection starts on
 * fresh state on both sides and every rail:
 *  - Our own reload of a peer we are closing waits for the close (awaitLocalClose).
 *  - A handshake that arrives while we are closing that peer is answered once the close is over
 *    (deferred_handshakes_). The peer posts nothing until our answer arrives.
 *
 * Liveness:
 *  - A close message whose send fails because the peer's endpoint is gone ends the close at
 *    once: a dead endpoint never sends again, and a restarted process has new addresses.
 *  - A peer that has not answered gets the last message again (DISCONNECT from I, DISCONNECT_ACK
 *    from T) with backoff. Entries are never removed on a timeout alone: the peer may be alive,
 *    and removing one side only is exactly what breaks the next connection. Duplicates are
 *    harmless, a message for a connection we no longer hold, or with another gen, is ignored.
 *  - Crossing closes: if both sides send DISCONNECT, the side with the lower agent name acts
 *    as T.
 *  - Draining is bounded by close_timeout_ms; operations still outstanding after that fail
 *    with NIXL_ERR_REMOTE_DISCONNECT instead of completing.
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
// Resends of an unanswered close message back off up to this
constexpr auto kMaxResendInterval = std::chrono::milliseconds(30000);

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

const char *
msgName(uint64_t msg_type) {
    switch (msg_type) {
    case NIXL_LIBFABRIC_MSG_DISCONNECT:
        return "DISCONNECT";
    case NIXL_LIBFABRIC_MSG_DISCONNECT_ACK:
        return "DISCONNECT_ACK";
    case NIXL_LIBFABRIC_MSG_DISCONNECT_DONE:
        return "DISCONNECT_DONE";
    }
    return "unknown close message";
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

// True if agent is named by list, a comma-separated list of agent names ("" or "*": all)
bool
agentListed(const std::string &list, const std::string &agent) {
    if (list.empty() || list == "*") {
        return true;
    }
    size_t start = 0;
    while (start <= list.size()) {
        size_t end = list.find(',', start);
        if (end == std::string::npos) {
            end = list.size();
        }
        if (list.compare(start, end - start, agent) == 0) {
            return true;
        }
        start = end + 1;
    }
    return false;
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

    // Test hooks: lags in the close exchange, to widen the windows a fast reconnect or a
    // crossing close must not race. Environment only (NIXL_LIBFABRIC_TEST_DELAY_*).
    // NIXL_LIBFABRIC_TEST_DELAY_AGENT limits them to the agents it lists (tests run several
    // per process); NIXL_LIBFABRIC_TEST_DELAY_RANDOM=1 makes each delay uniform in [0, ms].
    std::string delay_agents;
    LibfabricUtils::getCustomStringParam(nixl_b_params_t{}, "test_delay_agent", delay_agents);
    if (agentListed(delay_agents, localAgent)) {
        auto read = [](const char *key, std::chrono::milliseconds &out) {
            size_t ms = 0;
            if (LibfabricUtils::getCustomIntParam(nixl_b_params_t{}, key, ms) == NIXL_SUCCESS) {
                out = std::chrono::milliseconds(ms);
            }
        };
        read("test_delay_efa_remove_ms", test_delays_.efa_remove);
        read("test_delay_efa_remove_per_rail_ms", test_delays_.efa_remove_per_rail);
        read("test_delay_ctrl_remove_ms", test_delays_.ctrl_remove);
        read("test_delay_close_msg_ms", test_delays_.close_msg);
        std::string random_str;
        if (LibfabricUtils::getCustomStringParam(
                nixl_b_params_t{}, "test_delay_random", random_str) == NIXL_SUCCESS) {
            test_delays_.random = parseBool(random_str, false);
        }
        if (test_delays_.efa_remove.count() || test_delays_.efa_remove_per_rail.count() ||
            test_delays_.ctrl_remove.count() || test_delays_.close_msg.count()) {
            NIXL_WARN << "Test hook on " << localAgent
                      << ": close delays efa_remove=" << test_delays_.efa_remove.count()
                      << " ms, efa_remove_per_rail=" << test_delays_.efa_remove_per_rail.count()
                      << " ms, ctrl_remove=" << test_delays_.ctrl_remove.count()
                      << " ms, close_msg=" << test_delays_.close_msg.count() << " ms"
                      << (test_delays_.random ? " (random up to)" : "");
        }
    }

    std::string unsafe_str;
    if (agentListed(delay_agents, localAgent) &&
        LibfabricUtils::getCustomStringParam(
            nixl_b_params_t{}, "test_unsafe_ack_first", unsafe_str) == NIXL_SUCCESS &&
        parseBool(unsafe_str, false)) {
        test_unsafe_ack_first_ = true;
        NIXL_WARN << "Test hook on " << localAgent
                  << ": DISCONNECT_ACK goes out before the efa removal (UNSAFE)";
    }

    // Test hook: this agent ignores every DISCONNECT it receives, as if it never arrived, so
    // its peer keeps resending until the hook is off (it is not, so the peer stays closing).
    std::string drop_close_agent;
    if (LibfabricUtils::getCustomStringParam(
            nixl_b_params_t{}, "test_drop_close_agent", drop_close_agent) == NIXL_SUCCESS &&
        drop_close_agent == localAgent) {
        test_drop_close_ = true;
        NIXL_WARN << "Test hook: ignoring incoming DISCONNECT on " << localAgent;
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

    // The exchange needs a channel that removing efa entries cannot break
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
              << " came back with a new connection; removing our entries for its old one first";
    startCloseLocked(conn, CloseRole::RESPONDER);
}

void
nixlLibfabricEngine::testDelay(std::chrono::milliseconds ms) const {
    if (ms.count() <= 0) {
        return;
    }
    if (test_delays_.random) {
        thread_local std::mt19937 rng{std::random_device{}()};
        ms = std::chrono::milliseconds(
            std::uniform_int_distribution<int64_t>(0, ms.count())(rng));
    }
    std::this_thread::sleep_for(ms);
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
        NIXL_ERROR << "Malformed " << msgName(msg_type);
        return;
    }
    gen.known = true;
    gen.valid = gen.gen != 0;
    if (test_drop_close_ && msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT) {
        NIXL_WARN << "Test hook: dropping DISCONNECT from " << peer_name;
        return;
    }
    // Runs on the progress thread (inside a completion): hand off, never post from here.
    queueCmTask([this, msg_type, peer_name, gen]() {
        testDelay(test_delays_.close_msg);
        processCloseMessage(msg_type, peer_name, gen);
    });
}

void
nixlLibfabricEngine::processCloseMessage(uint64_t msg_type,
                                         const std::string &peer_name,
                                         const PeerGen &peer_gen) {
    NIXL_DEBUG << "Received " << msgName(msg_type) << " from " << peer_name << " (gen "
               << peer_gen.gen << ")";
    // A close message names the peer's connection by its gen. One for an older connection to the
    // same agent is stale; otherwise record the peer's gen (DISCONNECT_ACK may be the first time
    // we learn it, when we disconnected before the peer's handshake arrived).
    auto accept = [&peer_gen](nixlLibfabricConnection &c) {
        std::lock_guard<std::mutex> hlk(c.handshake_mutex_);
        if (c.peer_gen_.known && c.peer_gen_.valid && c.peer_gen_.gen != peer_gen.gen) {
            return false;
        }
        c.peer_gen_ = peer_gen;
        return true;
    };

    std::shared_ptr<nixlLibfabricConnection> conn;
    if (msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT) {
        {
            std::lock_guard<std::mutex> lock(connection_state_mutex_);
            auto it = connections_.find(peer_name);
            if (it != connections_.end() && it->second) {
                conn = it->second;
                if (!accept(*conn)) {
                    NIXL_WARN << "Ignoring DISCONNECT from " << peer_name
                              << " for an older connection (gen " << peer_gen.gen << ")";
                    return;
                }
                connections_.erase(it);
                conn->disconnect();
                startCloseLocked(conn, CloseRole::RESPONDER); // step 2
                return;
            }
        }
        // Not live: maybe we are closing it ourselves and the DISCONNECTs crossed
        {
            std::lock_guard<std::mutex> lock(close_mutex_);
            auto it = closing_.find(peer_name);
            if (it == closing_.end()) {
                // Our close is over (a resend that crossed our DONE), or the peer's handshake
                // has not reached us yet (the peer resends)
                NIXL_DEBUG << "DISCONNECT from " << peer_name << " for no open connection; ignored";
                return;
            }
            conn = it->second;
            if (!accept(*conn) || conn->superseded_ || conn->close_role_ != CloseRole::CLOSER) {
                return; // stale, or a resend of the DISCONNECT we are already answering
            }
            if (conn->ack_received_ || !(localAgent < peer_name)) {
                // We act as I: the peer, with the lower name, answers ours
                NIXL_DEBUG << "DISCONNECT from " << peer_name << " crossed ours; we stay closer";
                return;
            }
            NIXL_DEBUG << "DISCONNECT from " << peer_name << " crossed ours; we answer it";
            conn->close_role_ = CloseRole::RESPONDER;
            conn->close_state_ = CloseState::DRAINING;
            conn->close_deadline_ = Clock::now() + close_timeout_;
            conn->retries_ = 0;
        }
        driveClose(conn);
        return;
    }

    if (msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT_ACK ||
        msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT_DONE) {
        const bool ack = msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT_ACK;
        {
            std::lock_guard<std::mutex> lock(close_mutex_);
            auto it = closing_.find(peer_name);
            if (it == closing_.end()) {
                NIXL_DEBUG << msgName(msg_type) << " from " << peer_name
                           << " for no open close; ignored";
                return;
            }
            conn = it->second;
            const CloseRole want = ack ? CloseRole::CLOSER : CloseRole::RESPONDER;
            if (conn->close_role_ != want || conn->superseded_ || !accept(*conn)) {
                return;
            }
            if (ack) {
                conn->ack_received_ = true; // step 5 next
            } else {
                conn->done_received_ = true; // step 8 next
            }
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
    enum class Action {
        NONE,
        SEND_DISCONNECT, // step 1 (I), or a resend
        REMOVE_EFA_SEND_ACK, // steps 3-4 (T)
        RESEND_ACK, // T, peer silent
        RESEND_DONE, // I, DONE not delivered yet
        REMOVE_EFA_SEND_DONE, // steps 5-6 (I)
        FINISH, // step 7 (I) / 8 (T): remove the efa-direct entry
        REMOVE_ALL, // the peer is gone or came back as a new process
    } action = Action::NONE;
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        auto it = closing_.find(conn->remoteAgent_);
        if (it == closing_.end() || it->second != conn) {
            return;
        }
        const auto now = Clock::now();
        const bool expired = now >= conn->close_deadline_;
        auto backoff = [&]() {
            conn->retries_++;
            auto interval = close_timeout_ * (1u << std::min(conn->retries_, 5u));
            conn->close_deadline_ =
                now + std::min<std::chrono::milliseconds>(interval, kMaxResendInterval);
        };

        if (conn->remove_now_) {
            action = conn->efa_removed_ ? Action::FINISH : Action::REMOVE_ALL;
        } else {
            switch (conn->close_state_) {
            case CloseState::DRAINING: {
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
                    action = Action::REMOVE_ALL;
                } else if (conn->close_role_ == CloseRole::CLOSER) {
                    conn->close_state_ = CloseState::AWAIT_ACK;
                    action = Action::SEND_DISCONNECT;
                } else {
                    conn->close_state_ = CloseState::AWAIT_DONE;
                    action = Action::REMOVE_EFA_SEND_ACK;
                }
                break;
            }
            case CloseState::AWAIT_ACK:
                if (conn->ack_received_) {
                    conn->close_state_ = CloseState::AWAIT_DONE_SENT;
                    action = Action::REMOVE_EFA_SEND_DONE;
                } else if (expired) {
                    NIXL_WARN << "No DISCONNECT_ACK from " << conn->remoteAgent_
                              << " yet; sending DISCONNECT again";
                    backoff();
                    action = Action::SEND_DISCONNECT;
                }
                break;
            case CloseState::AWAIT_DONE_SENT:
                if (conn->done_sent_) {
                    action = Action::FINISH;
                } else if (expired) {
                    // The DONE could not be posted or did not go through: T is waiting for it
                    backoff();
                    action = Action::RESEND_DONE;
                }
                break;
            case CloseState::AWAIT_DONE:
                if (conn->done_received_) {
                    action = Action::FINISH;
                } else if (expired && conn->efa_removed_) {
                    NIXL_WARN << "No DISCONNECT_DONE from " << conn->remoteAgent_
                              << " yet; sending DISCONNECT_ACK again";
                    backoff();
                    action = Action::RESEND_ACK;
                }
                break;
            case CloseState::OPEN:
            case CloseState::REMOVED:
                break;
            }
        }
        if (action == Action::FINISH || action == Action::REMOVE_ALL) {
            conn->close_state_ = CloseState::REMOVED; // nobody drives it again
        }
    }

    auto send = [&](uint64_t msg_type) {
        if (sendCloseMessage(conn, msg_type) != NIXL_SUCCESS) {
            // Could not even post: try again at the next deadline
            NIXL_WARN << "Posting " << msgName(msg_type) << " to " << conn->remoteAgent_
                      << " failed; retrying later";
        }
    };

    switch (action) {
    case Action::SEND_DISCONNECT:
        send(NIXL_LIBFABRIC_MSG_DISCONNECT);
        break;
    case Action::REMOVE_EFA_SEND_ACK:
        if (test_unsafe_ack_first_) {
            send(NIXL_LIBFABRIC_MSG_DISCONNECT_ACK);
            removeEfaEntries(conn);
            break;
        }
        removeEfaEntries(conn); // step 3 before step 4: I's reconnect needs ours gone
        send(NIXL_LIBFABRIC_MSG_DISCONNECT_ACK);
        break;
    case Action::RESEND_ACK:
        send(NIXL_LIBFABRIC_MSG_DISCONNECT_ACK);
        break;
    case Action::RESEND_DONE:
        send(NIXL_LIBFABRIC_MSG_DISCONNECT_DONE);
        break;
    case Action::REMOVE_EFA_SEND_DONE:
        removeEfaEntries(conn);
        send(NIXL_LIBFABRIC_MSG_DISCONNECT_DONE);
        break;
    case Action::FINISH:
        finishClose(conn);
        break;
    case Action::REMOVE_ALL:
        removeEfaEntries(conn);
        finishClose(conn);
        break;
    case Action::NONE:
        break;
    }
}

nixl_status_t
nixlLibfabricEngine::sendCloseMessage(const std::shared_ptr<nixlLibfabricConnection> &conn,
                                      uint64_t msg_type) {
    if (conn->ctrl_addr_ == FI_ADDR_UNSPEC || !rail_manager_.hasControlRail()) {
        return NIXL_ERR_BACKEND; // close messages only ever travel on the control rail
    }
    nixlLibfabricRail &rail = rail_manager_.getControlRail();
    nixlSerDes sd;
    sd.addStr(NIXL_CLOSE_TAG_NAME, localAgent);
    // Our gen too: a peer that has not seen our handshake yet learns it here
    const uint32_t gen = conn->my_gen_;
    sd.addBuf(NIXL_CLOSE_TAG_GEN, &gen, sizeof(gen));
    const std::string payload = sd.exportStr();

    nixlLibfabricReq *req =
        rail.allocateControlRequest(payload.size(), LibfabricUtils::getNextXferId());
    if (!req) {
        return NIXL_ERR_BACKEND;
    }
    std::memcpy(req->buffer, payload.data(), payload.size());
    req->buffer_size = payload.size();

    std::weak_ptr<nixlLibfabricConnection> weak = conn;
    auto on_complete = [this, weak, msg_type](nixl_status_t status) {
        const bool done = msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT_DONE;
        if (status == NIXL_SUCCESS && !done) {
            return; // DISCONNECT and DISCONNECT_ACK wait for the peer's answer instead
        }
        queueCmTask([this, weak, msg_type, status]() {
            auto c = weak.lock();
            if (!c) {
                return;
            }
            {
                std::lock_guard<std::mutex> lock(close_mutex_);
                if (status == NIXL_ERR_REMOTE_DISCONNECT) {
                    NIXL_INFO << msgName(msg_type) << " to " << c->remoteAgent_
                              << " found its endpoint gone";
                    c->remove_now_ = true;
                    c->peer_gone_ = true;
                } else if (status != NIXL_SUCCESS) {
                    // Not known to be gone: the resend at the next deadline tries again
                    NIXL_WARN << msgName(msg_type) << " to " << c->remoteAgent_
                              << " failed (status " << status << "); resending later";
                } else {
                    c->done_sent_ = true; // step 7 next
                }
            }
            driveClose(c);
        });
    };

    NIXL_DEBUG << "Sending " << msgName(msg_type) << " to " << conn->remoteAgent_;
    const auto type = msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT ?
        nixlLibfabricRailManager::ControlMessageType::DISCONNECT :
        msg_type == NIXL_LIBFABRIC_MSG_DISCONNECT_ACK ?
        nixlLibfabricRailManager::ControlMessageType::DISCONNECT_ACK :
        nixlLibfabricRailManager::ControlMessageType::DISCONNECT_DONE;
    return rail_manager_.postControlMessage(type, req, conn->ctrl_addr_, std::move(on_complete));
}

void
nixlLibfabricEngine::removeEfaEntries(const std::shared_ptr<nixlLibfabricConnection> &conn) {
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        if (conn->efa_removed_) {
            return;
        }
    }
    testDelay(test_delays_.efa_remove);
    const int64_t outstanding = conn->inflight_.load(std::memory_order_seq_cst);
    if (outstanding > 0) {
        // fi_av_remove frees them without a completion; let their handles fail instead
        conn->force_removed_.store(true, std::memory_order_release);
    }
    nixl_status_t status = NIXL_SUCCESS;
    if (test_delays_.efa_remove_per_rail.count() > 0) {
        bool first = true;
        for (const auto &[rail_id, addrs] : conn->rail_remote_addr_list_) {
            if (!first) {
                testDelay(test_delays_.efa_remove_per_rail);
            }
            first = false;
            if (rail_manager_.removeAllAddresses({{rail_id, addrs}}) != NIXL_SUCCESS) {
                status = NIXL_ERR_BACKEND;
            }
        }
    } else {
        status = rail_manager_.removeAllAddresses(conn->rail_remote_addr_list_);
    }
    if (status != NIXL_SUCCESS) {
        NIXL_WARN << "Some efa AV entries for " << conn->remoteAgent_ << " could not be removed";
    }
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        conn->efa_removed_ = true;
    }
    NIXL_INFO << "Removed efa AV entries for " << conn->remoteAgent_ << " ("
              << roleName(conn->close_role_) << (conn->superseded_ ? ", superseded" : "") << ")"
              << (outstanding > 0 ? ", with operations still outstanding" : "");
}

void
nixlLibfabricEngine::finishClose(const std::shared_ptr<nixlLibfabricConnection> &conn) {
    testDelay(test_delays_.ctrl_remove);
    if (conn->ctrl_addr_ != FI_ADDR_UNSPEC && rail_manager_.hasControlRail()) {
        if (rail_manager_.getControlRail().removeAddress(conn->ctrl_addr_) != NIXL_SUCCESS) {
            NIXL_WARN << "The efa-direct AV entry for " << conn->remoteAgent_
                      << " could not be removed";
        }
    }

    bool peer_gone;
    std::optional<std::string> deferred;
    {
        std::lock_guard<std::mutex> lock(close_mutex_);
        peer_gone = conn->peer_gone_;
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
    NIXL_INFO << "Close of " << conn->remoteAgent_ << " done: removed its efa-direct AV entry ("
              << roleName(conn->close_role_) << (peer_gone ? ", peer gone" : "") << ")";
    if (deferred) {
        NIXL_DEBUG << "Answering the handshake " << conn->remoteAgent_
                   << " sent while we were closing it";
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
