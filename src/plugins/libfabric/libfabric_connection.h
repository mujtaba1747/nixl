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
#ifndef NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_CONNECTION_H
#define NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_CONNECTION_H

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "libfabric/libfabric_rail.h"

/** Multi-rail connection metadata for remote agents */
struct nixlLibfabricConnection : public nixlBackendConnMD {
    nixlLibfabricConnection(const std::string &remote_agent, size_t agent_index);

    /** Transition to CONNECTED state. */
    nixl_status_t
    establish();

    /** Transition to DISCONNECTED state. Returns success if already disconnected. */
    nixl_status_t
    disconnect();

    size_t agent_index_; // Unique agent identifier in agent_names vector
    std::string remoteAgent_; // Remote agent name
    std::unordered_map<size_t, std::vector<fi_addr_t>>
        rail_remote_addr_list_; // Rail libfabric addresses. key=rail id.
    std::vector<char *> src_ep_names_; // Rail endpoint names
    // The peer's control-rail address in our control rail's AV, or FI_ADDR_UNSPEC if either
    // side has no control rail (control messages then use rail 0, and AV cleanup is off).
    fi_addr_t ctrl_addr_ = FI_ADDR_UNSPEC;
    std::atomic<ConnectionState> overall_state_; // Current connection state

    // Set once the peer holds our endpoints in its AV, so it can attribute our traffic.
    // establishConnection() blocks on handshake_cv_ until this or handshake_rejected_ is set.
    std::atomic<bool> handshake_received_{false};
    // Set when the peer's protocol version is incompatible, so establishConnection() fails with
    // NIXL_ERR_MISMATCH. rejected_peer_proto_ver_ is written under handshake_mutex_ first.
    std::atomic<bool> handshake_rejected_{false};
    uint16_t rejected_peer_proto_ver_ = 0;
    // Set when our handshake send failed because the peer's endpoint is gone, so
    // establishConnection() fails fast instead of waiting out the handshake timeout.
    std::atomic<bool> handshake_unreachable_{false};
    std::mutex handshake_mutex_;
    std::condition_variable handshake_cv_;

    /*
     * Close exchange state (libfabric_close.cpp). Written under the engine's close_mutex_
     * unless noted.
     */
    enum class CloseState { OPEN, DRAINING, AWAIT_ACK, ACKING, REMOVED };
    enum class CloseRole { NONE, CLOSER, RESPONDER };

    // Generation of this connection, sent in our handshake and close messages; 0 if we do not
    // release our AV entries for this peer.
    uint32_t my_gen_ = 0;

    // The peer's gen for this connection, from its handshake or close message (under
    // handshake_mutex_). known: the peer told us; valid: it releases its side too (gen is
    // nonzero, and both sides have a control rail), so we may remove ours.
    struct PeerGen {
        bool known = false;
        bool valid = false;
        uint32_t gen = 0;
    };

    PeerGen peer_gen_;

    // Our operations to this peer that have been posted and not completed: RDMA requests and
    // control sends. A post first takes a posting token and checks closing_, adds one per
    // request it submitted, then drops the token. Completions subtract one each, and may land
    // before the post has added its count; the token is large enough to keep the total above
    // zero until then, so the close cannot see zero while a post is under way.
    static constexpr int64_t kPostToken = int64_t(1) << 40;
    std::atomic<int64_t> inflight_{0};
    // Set once a close has started: new posts to this peer are refused from then on.
    std::atomic<bool> closing_{false};
    // Set if we removed the entries while some of our operations were still outstanding, so
    // their handles report NIXL_ERR_REMOTE_DISCONNECT instead of staying in progress.
    std::atomic<bool> force_removed_{false};

    CloseState close_state_ = CloseState::OPEN;
    CloseRole close_role_ = CloseRole::NONE;
    bool expect_ack_ = false; // we sent CLOSE, so the peer's CLOSE_ACK is the last message
    bool ack_received_ = false;
    bool ack_sent_done_ = false; // our CLOSE_ACK send has completed (or failed)
    bool remove_now_ = false; // a send failed or the peer is gone: remove without waiting
    bool peer_gone_ = false; // a control send to the peer found its endpoint gone
    // The peer reconnected with a new gen: it has removed its old entries for us. Ours are
    // removed without a CLOSE_ACK (the peer expects none), then its handshake is answered.
    bool superseded_ = false;
    std::chrono::steady_clock::time_point close_deadline_{};
};

#endif // NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_CONNECTION_H
