/*
 * SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-FileCopyrightText: Copyright (c) 2025-2026 Amazon.com, Inc. and affiliates.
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
#include "libfabric_backend.h"
#include "serdes/serdes.h"
#include "common/nixl_log.h"

#include <cstring>
#include <limits>

/****************************************
 * Peer-id handshake protocol
 *****************************************/

// Wire format for a handshake message body (serialized via nixlSerDes):
//   "ver"      : uint16 = NIXL_LIBFABRIC_PROTO_VERSION of the sender
//   "name"     : string = agent_name of the SENDER (us). The receiver uses it to find its
//                 connection record for us, so a handshake needs no source-address lookup.
//   "has_conn" : uint8  = 1 if connection info is included, 0 otherwise
//   "conn"     : string = serialized connection info (only if has_conn == 1).
//                 Included when the peer hasn't sent us a handshake yet,
//                 meaning they likely don't have our endpoint addresses.
//   "gen"      : uint32 = generation of this connection; 0 when we do not release our AV
//                 entries for this peer (AV cleanup disabled). See libfabric_close.cpp.
//
// Protocol version 1 sent "idx" (the agent index for imm_data) instead of "ver". It is not
// interoperable with version 2, so the version check rejects it at connection setup.
//
// Sized to fit inside one libfabric control buffer
// (NIXL_LIBFABRIC_SEND_RECV_BUFFER_SIZE = 8 KiB).
nixl_status_t
nixlLibfabricEngine::sendHandshakeTo(
    const std::shared_ptr<nixlLibfabricConnection> &conn_ptr) const {
    const nixlLibfabricConnection &conn = *conn_ptr;
    const uint16_t proto_ver = static_cast<uint16_t>(NIXL_LIBFABRIC_PROTO_VERSION);
    const std::string &my_name = localAgent;

    // Include connection info if peer hasn't sent us a handshake yet (meaning
    // they likely don't have our connection info to create a connection).
    std::string piggybacked_conn_info;
    if (!conn.handshake_received_.load(std::memory_order_acquire)) {
        nixl_status_t ci_status = getConnInfo(piggybacked_conn_info);
        if (ci_status != NIXL_SUCCESS) {
            NIXL_ERROR << "getConnInfo failed in sendHandshakeTo for '" << conn.remoteAgent_
                       << "': status=" << ci_status;
            return ci_status;
        }
    }

    nixlSerDes sd;
    sd.addBuf(NIXL_HANDSHAKE_TAG_VER, &proto_ver, sizeof(proto_ver));
    sd.addStr(NIXL_HANDSHAKE_TAG_NAME, my_name);
    uint8_t has_conn = piggybacked_conn_info.empty() ? 0 : 1;
    sd.addBuf(NIXL_HANDSHAKE_TAG_HAS_CONN, &has_conn, sizeof(has_conn));
    if (has_conn) {
        sd.addStr(NIXL_HANDSHAKE_TAG_CONN, piggybacked_conn_info);
    }
    const uint32_t gen = av_cleanup_enabled_ ? conn.my_gen_ : 0;
    sd.addBuf(NIXL_HANDSHAKE_TAG_GEN, &gen, sizeof(gen));
    std::string payload = sd.exportStr();

    if (payload.size() > NIXL_LIBFABRIC_SEND_RECV_BUFFER_SIZE) {
        NIXL_ERROR << "Handshake payload too large (" << payload.size() << " bytes) — agent_name='"
                   << my_name << "'";
        return NIXL_ERR_BACKEND;
    }

    const auto path = controlPath(conn);
    if (!path) {
        NIXL_WARN << "No remote rail addresses on record for '" << conn.remoteAgent_
                  << "'; cannot send handshake";
        return NIXL_ERR_BACKEND;
    }
    nixlLibfabricReq *req =
        path->rail->allocateControlRequest(payload.size(), LibfabricUtils::getNextXferId());
    if (!req) {
        NIXL_ERROR << "Failed to allocate control request for handshake to '" << conn.remoteAgent_
                   << "'";
        return NIXL_ERR_BACKEND;
    }

    std::memcpy(req->buffer, payload.data(), payload.size());
    req->buffer_size = payload.size();

    NIXL_DEBUG << "Sending handshake to '" << conn.remoteAgent_ << "' proto_ver=" << proto_ver
               << " (my agent_name='" << my_name
               << "', piggybacked_conn_info_len=" << piggybacked_conn_info.size() << ")";
    // A peer whose endpoint is gone fails the send (efa-direct reports the device status), so
    // establishConnection() can fail fast instead of waiting out its timeout.
    std::weak_ptr<nixlLibfabricConnection> weak = conn_ptr;
    auto on_complete = [weak](nixl_status_t status) {
        if (status != NIXL_ERR_REMOTE_DISCONNECT) {
            return;
        }
        if (auto c = weak.lock()) {
            {
                std::lock_guard<std::mutex> hlk(c->handshake_mutex_);
                c->handshake_unreachable_.store(true, std::memory_order_release);
            }
            c->handshake_cv_.notify_all();
        }
    };
    return rail_manager_.postControlMessage(nixlLibfabricRailManager::ControlMessageType::HANDSHAKE,
                                            req,
                                            path->dest,
                                            std::move(on_complete));
}

void
nixlLibfabricEngine::rejectHandshake(const std::string &peer_agent_name, uint16_t peer_proto_ver) {
    std::shared_ptr<nixlLibfabricConnection> conn;
    {
        std::lock_guard<std::mutex> lock(connection_state_mutex_);
        auto it = connections_.find(peer_agent_name);
        if (it != connections_.end() && it->second) {
            conn = it->second;
        }
    }

    if (!conn) {
        // Not registered yet: createAgentConnection applies it, like a buffered handshake.
        // The piggybacked connection info of an incompatible peer is deliberately not loaded.
        std::lock_guard<std::mutex> plk(pending_handshake_mutex_);
        pending_rejected_handshakes_[peer_agent_name] = peer_proto_ver;
        return;
    }

    {
        std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
        conn->rejected_peer_proto_ver_ = peer_proto_ver;
        conn->handshake_rejected_.store(true, std::memory_order_release);
    }
    conn->handshake_cv_.notify_all();
}

void
nixlLibfabricEngine::handleHandshake(const std::string &raw_payload) {
    // Decode and validate the handshake wire format.
    nixlSerDes sd;
    if (sd.importStr(raw_payload) != NIXL_SUCCESS) {
        NIXL_ERROR << "Failed to deserialize handshake payload";
        return;
    }

    // nixlSerDes reads fields in order. A version-1 peer sends "idx" where we send "ver", so
    // consume either one, then "name", to identify the peer before rejecting it.
    uint16_t peer_proto_ver = 0;
    if (sd.getBuf(NIXL_HANDSHAKE_TAG_VER, &peer_proto_ver, sizeof(peer_proto_ver)) !=
        NIXL_SUCCESS) {
        uint16_t v1_idx = 0;
        if (sd.getBuf(NIXL_HANDSHAKE_TAG_V1_IDX, &v1_idx, sizeof(v1_idx)) != NIXL_SUCCESS) {
            NIXL_ERROR << "Handshake has neither a '" << NIXL_HANDSHAKE_TAG_VER << "' nor an '"
                       << NIXL_HANDSHAKE_TAG_V1_IDX << "' field; dropping it";
            return;
        }
        peer_proto_ver = 1;
    }
    std::string peer_agent_name = sd.getStr(NIXL_HANDSHAKE_TAG_NAME);
    if (peer_agent_name.empty()) {
        NIXL_ERROR << "Handshake missing or empty 'name' field";
        return;
    }
    if (peer_proto_ver != NIXL_LIBFABRIC_PROTO_VERSION) {
        NIXL_ERROR << "Handshake from '" << peer_agent_name << "' speaks libfabric-plugin protocol "
                   << "version " << peer_proto_ver << ", which is not interoperable with version "
                   << NIXL_LIBFABRIC_PROTO_VERSION
                   << ". Upgrade both ends of the cluster to the same NIXL version.";
        rejectHandshake(peer_agent_name, peer_proto_ver);
        return;
    }
    uint8_t has_conn = 0;
    if (sd.getBuf(NIXL_HANDSHAKE_TAG_HAS_CONN, &has_conn, sizeof(has_conn)) != NIXL_SUCCESS) {
        NIXL_ERROR << "Handshake missing 'has_conn' field";
        return;
    }
    // The handshake may optionally carry the sender's connection info, for peers that
    // haven't had their connection info loaded via loadRemoteConnInfo() yet.
    std::string piggybacked_conn_info;
    if (has_conn) {
        piggybacked_conn_info = sd.getStr(NIXL_HANDSHAKE_TAG_CONN);
        if (piggybacked_conn_info.empty()) {
            NIXL_ERROR << "Handshake has_conn=1 but 'conn' field is empty";
            return;
        }
    }

    nixlLibfabricConnection::PeerGen peer_gen;
    if (sd.getBuf(NIXL_HANDSHAKE_TAG_GEN, &peer_gen.gen, sizeof(peer_gen.gen)) != NIXL_SUCCESS) {
        NIXL_ERROR << "Handshake from '" << peer_agent_name << "' is missing its gen";
        return;
    }
    // Both sides must be able to release their entries, or neither does.
    peer_gen.known = true;
    peer_gen.valid = av_cleanup_enabled_ && peer_gen.gen != 0;

    NIXL_DEBUG << "Received handshake from peer '" << peer_agent_name
               << "' proto_ver=" << peer_proto_ver
               << " piggybacked_conn_info_len=" << piggybacked_conn_info.size()
               << " gen=" << peer_gen.gen;

    // Process the decoded handshake.
    std::shared_ptr<nixlLibfabricConnection> conn;
    {
        std::lock_guard<std::mutex> lock(connection_state_mutex_);
        auto it = connections_.find(peer_agent_name);
        if (it != connections_.end() && it->second) {
            conn = it->second;
            // A new gen from a peer we hold an older connection to: it removed its entries for
            // us without our CLOSE_ACK. Ours are stale (RMA on them would wait forever for a
            // provider handshake), so remove them before answering (libfabric_close.cpp).
            bool superseded = false;
            if (has_conn && peer_gen.valid) {
                std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
                superseded = conn->peer_gen_.known && conn->peer_gen_.valid &&
                    conn->peer_gen_.gen != peer_gen.gen;
            }
            if (superseded) {
                supersedeLocked(conn, raw_payload);
                return;
            }
        }
    }

    if (!conn) {
        if (piggybacked_conn_info.empty()) {
            // A reply (has_conn=0) answers a handshake we sent, and we send one only from a
            // live connection. With none left it answers one we have since closed: applying it
            // to our next connection would let us post before the peer has our new entries.
            NIXL_INFO << "Dropping handshake reply from '" << peer_agent_name
                      << "': it answers a connection we have closed";
            return;
        }
        {
            // Check and buffer under connection_state_mutex_: createAgentConnection drains the
            // buffer under it, so a handshake buffered after our own load created the
            // connection would stay behind and be applied to the next one.
            std::lock_guard<std::mutex> lock(connection_state_mutex_);
            auto cit = connections_.find(peer_agent_name);
            if (cit != connections_.end() && cit->second) {
                conn = cit->second; // our own load created it meanwhile
            } else {
                // We are still removing our old entries for this peer: answer once that is
                // done, so the new connection cannot get entries that are about to be removed.
                // The peer posts nothing until our answer arrives. finishClose() replays it.
                {
                    std::lock_guard<std::mutex> clk(close_mutex_);
                    auto it = closing_.find(peer_agent_name);
                    if (it != closing_.end()) {
                        bool stale = false;
                        {
                            std::lock_guard<std::mutex> hlk(it->second->handshake_mutex_);
                            const auto &old_gen = it->second->peer_gen_;
                            stale = peer_gen.valid && old_gen.known && old_gen.valid &&
                                old_gen.gen == peer_gen.gen;
                        }
                        if (stale) {
                            NIXL_INFO << "Dropping handshake from '" << peer_agent_name
                                      << "' for the connection we are closing";
                            return;
                        }
                        NIXL_INFO << "Handshake from '" << peer_agent_name
                                  << "' while our close of it is still open; answering once it "
                                     "is done";
                        deferred_handshakes_[peer_agent_name] = raw_payload;
                        return;
                    }
                }
                std::lock_guard<std::mutex> plk(pending_handshake_mutex_);
                pending_peer_gen_[peer_agent_name] = peer_gen;
                pending_inbound_handshakes_.insert(peer_agent_name);
                NIXL_DEBUG << "Buffered handshake from not-yet-known peer '" << peer_agent_name
                           << "'; will apply on createAgentConnection";
            }
        }

        if (!conn) {
            nixl_status_t load_status = loadRemoteConnInfoImpl(
                peer_agent_name, piggybacked_conn_info, /*from_handshake=*/true);
            if (load_status != NIXL_SUCCESS) {
                NIXL_ERROR << "Failed to loadRemoteConnInfo() received with handshake. "
                           << "peer agent: " << peer_agent_name
                           << ", piggybacked_conn_info size: " << piggybacked_conn_info.size();
            }
            return; // loadRemoteConnInfo will take care of draining the
                    // buffered handshake as part of connection creation.
        }
    }
    {
        {
            std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
            conn->peer_gen_ = peer_gen;
            conn->handshake_received_.store(true, std::memory_order_release);
        }
        conn->handshake_cv_.notify_all();
        NIXL_INFO << "Handshake stored: peer='" << peer_agent_name
                  << "' — it has our endpoints in its address vectors, so it can attribute "
                     "our transfers and we may start sending";

        if (has_conn) {
            // The sender has not received our handshake yet (see sendHandshakeTo), so it
            // is establishing fresh: rebuilt its side, or both sides race first-time
            // setup. The has_conn=0 reply cannot loop and goes to the addresses on record.
            if (peer_agent_name == localAgent) {
                return; // we never handshake ourselves (mirrors loadRemoteConnInfo)
            }
            if (!controlPath(*conn)) {
                NIXL_WARN << "Cannot reply to re-establishment handshake from '" << peer_agent_name
                          << "': no remote rail addresses on record";
                return;
            }
            NIXL_INFO << "Peer '" << peer_agent_name
                      << "' re-established its side; replying so its handshake wait completes";
            if (progress_thread_enabled_) {
                // handleHandshake runs on the progress thread here, and postSend()
                // retries FI_EAGAIN without draining its own completions when the
                // progress thread owns them — an inline reply could wedge the only
                // thread that can make progress. Hand the reply to the CM thread.
                queueHandshakeReply(conn);
            } else {
                nixl_status_t status = sendHandshakeTo(conn);
                if (status != NIXL_SUCCESS) {
                    NIXL_WARN << "Replying to re-establishment handshake from '" << peer_agent_name
                              << "' failed (non-fatal; re-triggers on the peer's next re-add): "
                                 "status="
                              << status;
                }
            }
        }
    }
}

void
nixlLibfabricEngine::queueHandshakeReply(std::shared_ptr<nixlLibfabricConnection> conn) {
    queueCmTask([this, conn]() {
        // DISCONNECTED is also the pre-connect state of a live registration, so the
        // state cannot decide this: only a registration that is gone (disconnect()
        // removes it) means no reply. An unconnected holder still owes one — nothing
        // else completes the re-establishing peer's wait.
        {
            std::lock_guard<std::mutex> lock(connection_state_mutex_);
            auto it = connections_.find(conn->remoteAgent_);
            if (it == connections_.end() || it->second != conn) {
                NIXL_DEBUG << "Skipping re-establishment reply to '" << conn->remoteAgent_
                           << "': connection no longer registered";
                return;
            }
        }
        nixl_status_t status = sendHandshakeTo(conn);
        if (status != NIXL_SUCCESS) {
            NIXL_WARN << "Replying to re-establishment handshake from '" << conn->remoteAgent_
                      << "' failed (non-fatal; re-triggers on the peer's next re-add): status="
                      << status;
        }
    });
}

bool
nixlLibfabricEngine::queueCmTask(std::function<void()> task) {
    {
        const std::lock_guard<std::mutex> lock(cm_mutex_);
        if (cm_thread_stop_) {
            return false; // engine teardown
        }
        cm_tasks_.push_back(std::move(task));
        if (!cm_thread_.joinable()) {
            cm_thread_ = std::thread(&nixlLibfabricEngine::cmThread, this);
        }
    }
    cm_cv_.notify_one();
    return true;
}

void
nixlLibfabricEngine::cmThread() {
    // While closes are open the thread wakes every tick to check drains and deadlines and,
    // without a progress thread, to progress the rails so that close messages and the
    // operations being drained complete.
    constexpr auto kTick = std::chrono::milliseconds(1);
    while (true) {
        std::function<void()> task;
        bool closes_open;
        {
            std::lock_guard<std::mutex> lock(close_mutex_);
            closes_open = !closing_.empty();
        }
        {
            std::unique_lock<std::mutex> lock(cm_mutex_);
            auto ready = [this]() { return cm_thread_stop_ || !cm_tasks_.empty(); };
            if (closes_open) {
                cm_cv_.wait_for(lock, kTick, ready);
            } else {
                cm_cv_.wait(lock, ready);
            }
            if (cm_thread_stop_) {
                return; // queued tasks are dropped: teardown makes them moot
            }
            if (!cm_tasks_.empty()) {
                task = std::move(cm_tasks_.front());
                cm_tasks_.pop_front();
            }
        }
        if (task) {
            task();
        }
        if (closes_open) {
            if (!progress_thread_enabled_) {
                rail_manager_.progressActiveRails();
            }
            driveCloses();
        }
    }
}
