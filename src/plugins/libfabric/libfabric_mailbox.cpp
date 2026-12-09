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
#include <unistd.h>

#include "common/nixl_log.h"
#include "libfabric/libfabric_rail.h"

nixlLibfabricMailbox::nixlLibfabricMailbox() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    next_gen_.store(static_cast<uint32_t>(now ^ (static_cast<uint64_t>(getpid()) << 16)));
}

nixlLibfabricMailbox::~nixlLibfabricMailbox() {
    if (mr_) {
        // The owner must deregister through release(rail) before the rail is destroyed.
        NIXL_WARN << "Close mailbox destroyed while still registered; leaking its MR";
        return; // memory stays mapped: the NIC may still reference it
    }
    std::free(base_);
}

nixl_status_t
nixlLibfabricMailbox::registerOn(nixlLibfabricRail &rail) {
    if (base_) {
        return NIXL_ERR_NOT_ALLOWED;
    }
    base_ = std::aligned_alloc(kSize, kSize);
    if (!base_) {
        return NIXL_ERR_BACKEND;
    }
    std::memset(base_, 0, kSize);
    nixl_status_t status =
        rail.registerMemory(base_, kSize, DRAM_SEG, -1, FI_HMEM_SYSTEM, &mr_, &key_);
    if (status != NIXL_SUCCESS) {
        mr_ = nullptr;
        std::free(base_);
        base_ = nullptr;
    }
    return status;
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

uint32_t
nixlLibfabricMailbox::nextGen() {
    uint32_t gen;
    do {
        gen = next_gen_.fetch_add(1, std::memory_order_relaxed);
    } while (gen == 0);
    return gen;
}
