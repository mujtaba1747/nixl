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
//   "mbx_addr", "mbx_key" : uint64 = our close mailbox (version 3, see libfabric_close.cpp)
//   "mbx_slot", "mbx_gen" : uint32 = our mailbox slot for this connection and its gen;
//                 slot is nixlLibfabricMailbox::kNoSlot when we cannot release our AV entries
//                 for this peer (AV cleanup disabled or no free slot).
//
// Protocol version 1 sent "idx" (the agent index for imm_data) instead of "ver". It is not
// interoperable with version 2, so the version check rejects it at connection setup.
//
// Sized to fit inside one libfabric control buffer
// (NIXL_LIBFABRIC_SEND_RECV_BUFFER_SIZE = 8 KiB).
nixl_status_t
nixlLibfabricEngine::sendHandshakeTo(const nixlLibfabricConnection &conn) const {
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
    const bool has_mbx = av_cleanup_enabled_ && conn.my_slot_ != nixlLibfabricMailbox::kNoSlot;
    const uint64_t mbx_addr = has_mbx ? mailbox_.baseAddr() : 0;
    const uint64_t mbx_key = has_mbx ? mailbox_.key() : 0;
    const uint32_t mbx_slot = has_mbx ? conn.my_slot_ : nixlLibfabricMailbox::kNoSlot;
    const uint32_t mbx_gen = has_mbx ? conn.my_gen_ : 0;
    sd.addBuf(NIXL_HANDSHAKE_TAG_MBX_ADDR, &mbx_addr, sizeof(mbx_addr));
    sd.addBuf(NIXL_HANDSHAKE_TAG_MBX_KEY, &mbx_key, sizeof(mbx_key));
    sd.addBuf(NIXL_HANDSHAKE_TAG_MBX_SLOT, &mbx_slot, sizeof(mbx_slot));
    sd.addBuf(NIXL_HANDSHAKE_TAG_MBX_GEN, &mbx_gen, sizeof(mbx_gen));
    std::string payload = sd.exportStr();

    if (payload.size() > NIXL_LIBFABRIC_SEND_RECV_BUFFER_SIZE) {
        NIXL_ERROR << "Handshake payload too large (" << payload.size() << " bytes) — agent_name='"
                   << my_name << "'";
        return NIXL_ERR_BACKEND;
    }

    constexpr size_t kRailId = 0;
    auto rail_it = conn.rail_remote_addr_list_.find(kRailId);
    if (rail_it == conn.rail_remote_addr_list_.end() || rail_it->second.empty()) {
        NIXL_WARN << "No remote rail addresses on record for '" << conn.remoteAgent_
                  << "'; cannot send handshake";
        return NIXL_ERR_BACKEND;
    }
    nixlLibfabricReq *req = rail_manager_.getRail(kRailId).allocateControlRequest(
        payload.size(), LibfabricUtils::getNextXferId());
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
    return rail_manager_.postControlMessage(
        nixlLibfabricRailManager::ControlMessageType::HANDSHAKE, req, rail_it->second[0]);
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

    nixlLibfabricConnection::PeerMailbox peer_mbx;
    if (sd.getBuf(NIXL_HANDSHAKE_TAG_MBX_ADDR, &peer_mbx.addr, sizeof(peer_mbx.addr)) !=
            NIXL_SUCCESS ||
        sd.getBuf(NIXL_HANDSHAKE_TAG_MBX_KEY, &peer_mbx.key, sizeof(peer_mbx.key)) !=
            NIXL_SUCCESS ||
        sd.getBuf(NIXL_HANDSHAKE_TAG_MBX_SLOT, &peer_mbx.slot, sizeof(peer_mbx.slot)) !=
            NIXL_SUCCESS ||
        sd.getBuf(NIXL_HANDSHAKE_TAG_MBX_GEN, &peer_mbx.gen, sizeof(peer_mbx.gen)) !=
            NIXL_SUCCESS) {
        NIXL_ERROR << "Handshake from '" << peer_agent_name << "' is missing its mailbox fields";
        return;
    }
    // Both sides must be able to release their entries, or neither does.
    peer_mbx.known = true;
    peer_mbx.valid = av_cleanup_enabled_ && peer_mbx.slot != nixlLibfabricMailbox::kNoSlot;

    NIXL_DEBUG << "Received handshake from peer '" << peer_agent_name
               << "' proto_ver=" << peer_proto_ver
               << " piggybacked_conn_info_len=" << piggybacked_conn_info.size()
               << " mbx_slot=" << peer_mbx.slot;

    // Process the decoded handshake.
    std::shared_ptr<nixlLibfabricConnection> conn;
    {
        std::lock_guard<std::mutex> lock(connection_state_mutex_);
        auto it = connections_.find(peer_agent_name);
        if (it != connections_.end() && it->second) {
            conn = it->second;
        }
    }

    if (!conn) {
        {
            // A peer only sends a fresh handshake after its close probe saw that we removed
            // our old entries for it. If we are still closing, inserting now would give the
            // new connection entries that are about to be removed.
            std::lock_guard<std::mutex> clk(close_mutex_);
            if (closing_.count(peer_agent_name)) {
                NIXL_ERROR << "Fresh handshake from '" << peer_agent_name
                           << "' while our close of it is still open; dropping it";
                return;
            }
        }
        applyPeerMailbox(peer_agent_name, peer_mbx);
        {
            std::lock_guard<std::mutex> plk(pending_handshake_mutex_);
            pending_inbound_handshakes_.insert(peer_agent_name);
            NIXL_DEBUG << "Buffered handshake from not-yet-known peer '" << peer_agent_name
                       << "'; will apply on createAgentConnection";
        }

        if (piggybacked_conn_info.empty()) {
            // Code should not reach here. When piggybacked_conn_info is empty, the handshake
            // source should have received a handshake message from this side, which means
            // a connection ('conn' above) should have been created.
            NIXL_ERROR << "Connection not found for peer agent: " << peer_agent_name
                       << ", and no piggybacked_conn_info provided in handshake";
            return;
        } else {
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
    } else {
        {
            std::lock_guard<std::mutex> hlk(conn->handshake_mutex_);
            conn->peer_mbx_ = peer_mbx;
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
            auto rail_it = conn->rail_remote_addr_list_.find(0);
            if (rail_it == conn->rail_remote_addr_list_.end() || rail_it->second.empty()) {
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
                nixl_status_t status = sendHandshakeTo(*conn);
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
        nixl_status_t status = sendHandshakeTo(*conn);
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
