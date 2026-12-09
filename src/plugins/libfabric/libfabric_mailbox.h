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
#ifndef NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_MAILBOX_H
#define NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_MAILBOX_H

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "nixl.h"

class nixlLibfabricRail;
struct fid_mr;

/**
 * Close mailbox: a small host buffer registered on rail 0 for remote write. A peer
 * reconnecting to us writes 8 bytes into it as its probe (libfabric_close.cpp): the EFA
 * provider holds that write until our provider handshake reaches the peer, which happens only
 * once we hold no old entry for it. The contents are never read.
 *
 * Also hands out connection generations: a nonzero number per connection, sent in the
 * handshake and in close messages so a late message for an older connection is recognised.
 * Generation 0 means "this side does not release its AV entries".
 */
class nixlLibfabricMailbox {
public:
    static constexpr size_t kSize = 4096;
    static constexpr size_t kProbeSize = sizeof(uint64_t);

    nixlLibfabricMailbox();
    ~nixlLibfabricMailbox();
    nixlLibfabricMailbox(const nixlLibfabricMailbox &) = delete;
    nixlLibfabricMailbox &
    operator=(const nixlLibfabricMailbox &) = delete;

    /** Allocate the buffer and register it on rail for remote write. */
    nixl_status_t
    registerOn(nixlLibfabricRail &rail);

    /** Deregister (if registered) and free. Safe to call twice. */
    void
    release(nixlLibfabricRail *rail);

    bool
    isRegistered() const {
        return mr_ != nullptr;
    }

    /** A fresh, nonzero connection generation. */
    uint32_t
    nextGen();

    /** Address published to peers: base of the buffer (virtual address). */
    uint64_t
    baseAddr() const {
        return reinterpret_cast<uint64_t>(base_);
    }

    uint64_t
    key() const {
        return key_;
    }

    /** Remote address to probe in a peer's mailbox, given the base the peer published. */
    static uint64_t
    remoteProbeAddr(uint64_t peer_base, bool virt_addr) {
        return virt_addr ? peer_base : 0;
    }

private:
    void *base_ = nullptr;
    fid_mr *mr_ = nullptr;
    uint64_t key_ = 0;
    // Seeded per process, so a restarted agent does not repeat the gens a peer remembers
    std::atomic<uint32_t> next_gen_;
};

#endif // NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_MAILBOX_H
