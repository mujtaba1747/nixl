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
#include "libfabric_mailbox.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <new>
#include <unistd.h>

#include "common/nixl_log.h"
#include "libfabric/libfabric_rail.h"

namespace {
constexpr size_t kAlign = 4096;
} // namespace

const char *
nixlLibfabricMailbox::stateName(State state) {
    switch (state) {
    case State::FREE:
        return "FREE";
    case State::OPEN:
        return "OPEN";
    case State::CLOSING:
        return "CLOSING";
    case State::REMOVED:
        return "REMOVED";
    }
    return "UNKNOWN";
}

nixlLibfabricMailbox::~nixlLibfabricMailbox() {
    if (mr_) {
        // The owner must deregister through release(rail) before the rail is destroyed.
        NIXL_WARN << "Close mailbox destroyed while still registered; leaking its MR";
        mr_ = nullptr;
        return; // memory stays mapped: the NIC may still reference it
    }
    std::free(base_);
}

nixl_status_t
nixlLibfabricMailbox::allocate(size_t num_slots, size_t num_probes) {
    if (base_) {
        return NIXL_ERR_NOT_ALLOWED;
    }
    if (num_slots == 0 || num_probes == 0) {
        return NIXL_ERR_INVALID_PARAM;
    }
    num_slots_ = num_slots;
    num_probes_ = num_probes;
    probe_offset_ = kDoorbellSize + num_slots_ * kWordSize;
    const size_t raw = probe_offset_ + num_probes_ * kWordSize;
    bytes_ = (raw + kAlign - 1) / kAlign * kAlign;
    base_ = std::aligned_alloc(kAlign, bytes_);
    if (!base_) {
        return NIXL_ERR_BACKEND;
    }
    std::memset(base_, 0, bytes_); // every word starts FREE
    for (uint32_t i = 0; i < num_slots_; ++i) {
        free_slots_.push_back(i);
    }
    for (uint32_t i = 0; i < num_probes_; ++i) {
        free_probes_.push_back(i);
    }
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    next_gen_ = static_cast<uint32_t>(now ^ (static_cast<uint64_t>(getpid()) << 16));
    if (next_gen_ == 0) {
        next_gen_ = 1;
    }
    return NIXL_SUCCESS;
}

nixl_status_t
nixlLibfabricMailbox::registerOn(nixlLibfabricRail &rail) {
    if (!base_) {
        return NIXL_ERR_NOT_ALLOWED;
    }
    nixl_status_t status =
        rail.registerMemory(base_, bytes_, DRAM_SEG, -1, FI_HMEM_SYSTEM, &mr_, &key_);
    if (status != NIXL_SUCCESS) {
        mr_ = nullptr;
        return status;
    }
    desc_ = rail.getMemoryDescriptor(mr_);
    return NIXL_SUCCESS;
}

void
nixlLibfabricMailbox::release(nixlLibfabricRail *rail) {
    if (mr_ && rail) {
        if (rail->deregisterMemory(mr_) != NIXL_SUCCESS) {
            NIXL_WARN << "Failed to deregister the close mailbox; leaking it";
            mr_ = nullptr;
            base_ = nullptr;
            return;
        }
        mr_ = nullptr;
    }
    if (!mr_) {
        std::free(base_);
        base_ = nullptr;
    }
}

void *
nixlLibfabricMailbox::desc() const {
    return desc_;
}

std::atomic<uint64_t> *
nixlLibfabricMailbox::word(uint32_t slot) const {
    auto *bytes = static_cast<char *>(base_) + kDoorbellSize + slot * kWordSize;
    return reinterpret_cast<std::atomic<uint64_t> *>(bytes);
}

bool
nixlLibfabricMailbox::allocSlot(uint32_t &slot, uint32_t &gen) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (free_slots_.empty()) {
        return false;
    }
    slot = free_slots_.front();
    free_slots_.pop_front();
    gen = next_gen_++;
    if (next_gen_ == 0) {
        next_gen_ = 1;
    }
    word(slot)->store(encode(gen, State::OPEN), std::memory_order_release);
    return true;
}

void
nixlLibfabricMailbox::freeSlot(uint32_t slot) {
    if (slot >= num_slots_) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    free_slots_.push_back(slot);
}

size_t
nixlLibfabricMailbox::freeSlots() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return free_slots_.size();
}

void
nixlLibfabricMailbox::set(uint32_t slot, uint32_t gen, State state) {
    if (slot >= num_slots_) {
        return;
    }
    word(slot)->store(encode(gen, state), std::memory_order_release);
}

uint64_t
nixlLibfabricMailbox::get(uint32_t slot) const {
    if (slot >= num_slots_) {
        return 0;
    }
    return word(slot)->load(std::memory_order_acquire);
}

bool
nixlLibfabricMailbox::allocProbe(uint32_t &probe_idx) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (free_probes_.empty()) {
        return false;
    }
    probe_idx = free_probes_.front();
    free_probes_.pop_front();
    return true;
}

void
nixlLibfabricMailbox::freeProbe(uint32_t probe_idx) {
    if (probe_idx >= num_probes_) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    free_probes_.push_back(probe_idx);
}

void *
nixlLibfabricMailbox::probeBuffer(uint32_t probe_idx) const {
    return static_cast<char *>(base_) + probe_offset_ + probe_idx * kWordSize;
}
