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
#include <deque>
#include <limits>
#include <mutex>

#include "nixl.h"

class nixlLibfabricRail;
struct fid_mr;

/**
 * Close mailbox: one 64-bit state word per connection, in host memory registered on rail 0 for
 * remote read, so a peer can check with an RDMA read whether we have removed our AV entries for
 * it. RDMA reads carry no EFA message id, so the read is safe even while the peer's view of our
 * connection is stale. See libfabric_close.cpp for the protocol.
 *
 * Layout of the registered buffer (all offsets from the published base address):
 *   [0, 64)                             doorbell: target of CLOSE_REQ writes (contents ignored)
 *   [64, 64 + num_slots * 8)            state words, one per slot
 *   [probe_offset, + num_probes * 8)    local sources/destinations of our own probes
 *
 * Word: | gen:32 | state:8 | reserved:24 |, stored with release semantics so a remote read
 * always sees one consistent value.
 */
class nixlLibfabricMailbox {
public:
    enum class State : uint8_t { FREE = 0, OPEN = 1, CLOSING = 2, REMOVED = 3 };

    static constexpr uint32_t kNoSlot = std::numeric_limits<uint32_t>::max();
    static constexpr size_t kWordSize = sizeof(uint64_t);
    static constexpr size_t kDoorbellSize = 64;

    static uint64_t
    encode(uint32_t gen, State state) {
        return (static_cast<uint64_t>(gen) << 32) | (static_cast<uint64_t>(state) << 24);
    }

    static void
    decode(uint64_t word, uint32_t &gen, State &state) {
        gen = static_cast<uint32_t>(word >> 32);
        state = static_cast<State>((word >> 24) & 0xFF);
    }

    static const char *
    stateName(State state);

    nixlLibfabricMailbox() = default;
    ~nixlLibfabricMailbox();
    nixlLibfabricMailbox(const nixlLibfabricMailbox &) = delete;
    nixlLibfabricMailbox &
    operator=(const nixlLibfabricMailbox &) = delete;

    /** Allocate host memory for num_slots words and num_probes probe buffers (no libfabric). */
    nixl_status_t
    allocate(size_t num_slots, size_t num_probes);

    /** Register the whole buffer on rail for local and remote access. */
    nixl_status_t
    registerOn(nixlLibfabricRail &rail);

    /** Deregister (if registered) and free. Safe to call twice. */
    void
    release(nixlLibfabricRail *rail);

    bool
    isRegistered() const {
        return mr_ != nullptr;
    }

    /** Take a free slot and set it OPEN under a fresh gen. False if none is free. */
    bool
    allocSlot(uint32_t &slot, uint32_t &gen);

    /** Return a slot to the free list. Its word keeps its last value (normally REMOVED). */
    void
    freeSlot(uint32_t slot);

    void
    set(uint32_t slot, uint32_t gen, State state);

    uint64_t
    get(uint32_t slot) const;

    /** Probe buffers: 8 bytes each, inside the registered region. */
    bool
    allocProbe(uint32_t &probe_idx);

    void
    freeProbe(uint32_t probe_idx);

    void *
    probeBuffer(uint32_t probe_idx) const;

    size_t
    numSlots() const {
        return num_slots_;
    }

    size_t
    freeSlots() const;

    /** Address published to peers: base of the buffer (virtual address). */
    uint64_t
    baseAddr() const {
        return reinterpret_cast<uint64_t>(base_);
    }

    uint64_t
    key() const {
        return key_;
    }

    void *
    desc() const;

    /** Remote address of slot in a peer's mailbox, given the base the peer published. */
    static uint64_t
    remoteSlotAddr(uint64_t peer_base, uint32_t slot, bool virt_addr) {
        const uint64_t off = kDoorbellSize + static_cast<uint64_t>(slot) * kWordSize;
        return virt_addr ? peer_base + off : off;
    }

    /** Remote address of a peer's doorbell, given the base the peer published. */
    static uint64_t
    remoteDoorbellAddr(uint64_t peer_base, bool virt_addr) {
        return virt_addr ? peer_base : 0;
    }

private:
    std::atomic<uint64_t> *
    word(uint32_t slot) const;

    void *base_ = nullptr;
    size_t bytes_ = 0;
    size_t num_slots_ = 0;
    size_t num_probes_ = 0;
    size_t probe_offset_ = 0;
    fid_mr *mr_ = nullptr;
    uint64_t key_ = 0;
    void *desc_ = nullptr;

    mutable std::mutex mutex_;
    std::deque<uint32_t> free_slots_; // FIFO: a released slot is reused as late as possible
    std::deque<uint32_t> free_probes_;
    // Seeded per process, so a restarted agent whose MR key happens to be reused does not
    // reproduce the gens an old peer's tombstone remembers.
    uint32_t next_gen_ = 1;
};

#endif // NIXL_SRC_PLUGINS_LIBFABRIC_LIBFABRIC_MAILBOX_H
