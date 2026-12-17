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

// Two-process disconnect/reconnect stress (one rank per node, e.g. srun -N2 -n2).
//   libfabric_disconnect_stress_test <shared dir> <tag> <mode> <cycles> [seed]
//
// Every cycle ends with RDMA WRITEs on every rail and a notification, in both directions where
// the mode allows, with the written data checked. A one-sided AV reset shows up as an abort
// ("packet already processed", 4104), a notification that never arrives, or a WRITE that never
// completes; each step fails the test after kStepWait.
//
// Modes (rank 0 = A, rank 1 = B):
//   init   A disconnects and reconnects every cycle. B never loads A's metadata: it knows A only
//          from A's handshake (the prefill side of disaggregated serving). A writes, B
//          notifies back.
//   both   Both load each other. The cycle's closer (A or B, from the seed) disconnects and
//          reconnects; the other side sees the close, lets go of the peer and reloads it right
//          away, so the two reloads race. Both write.
//   cross  Both load each other, and both disconnect at once every cycle (crossing
//          DISCONNECTs), then both reload. Both write.
//   steady Both load each other and write every cycle, with no disconnect (baseline).
//
// Lags go in through the engine's test hooks (NIXL_LIBFABRIC_TEST_DELAY_*, set per rank by
// the harness). The rank comes from SLURM_PROCID. Connection info and memory keys go through
// <shared dir>.

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>

#include "libfabric_backend.h"
#include "test_utils.h"

using namespace std;
using namespace std::chrono;

namespace {

const milliseconds kStepWait(60000);
// Before the first exchange: the peer may see our files late (NFS lookup caching)
const milliseconds kStartWait(180000);
constexpr size_t kDescs = 32; // spread over every rail
constexpr size_t kDescSize = 256 * 1024;
constexpr size_t kBufSize = kDescs * kDescSize;
// One registration: we WRITE from the first half, and the peer WRITEs into the second half
constexpr size_t kRegSize = 2 * kBufSize;

string self, peer;
int rank_id = 0;

[[noreturn]] void
fail(const string &what) {
    cerr << self << ": FAIL: " << what << endl;
    cout << self << ": FAIL: " << what << endl;
    _exit(1);
}

void
check(bool ok, const string &what) {
    if (!ok) {
        fail(what);
    }
}

nixlLibfabricEngine *
createEngine(const string &name) {
    nixlBackendInitParams init;
    nixl_b_params_t custom_params;
    const char *timeout = getenv("STRESS_CLOSE_TIMEOUT_MS");
    custom_params["close_timeout_ms"] = timeout ? timeout : "5000";
    init.enableProgTh = true;
    init.pthrDelay = 100;
    init.localAgent = name;
    init.customParams = &custom_params;
    init.type = "LIBFABRIC";
    auto *engine = new nixlLibfabricEngine(&init);
    check(!engine->getInitErr(), "Failed to initialize engine " + name);
    return engine;
}

void
publish(const string &path, const string &data) {
    string tmp = path + ".tmp";
    ofstream(tmp, ios::binary) << data;
    check(rename(tmp.c_str(), path.c_str()) == 0, "rename " + path);
}

string
fetch(const string &path) {
    auto deadline = steady_clock::now() + kStartWait;
    while (steady_clock::now() < deadline) {
        ifstream in(path, ios::binary);
        if (in) {
            stringstream ss;
            ss << in.rdbuf();
            return ss.str();
        }
        this_thread::sleep_for(milliseconds(20));
    }
    fail("timed out waiting for " + path);
}

struct Engine {
    nixlLibfabricEngine *e = nullptr;
    void *buf = nullptr; // kRegSize: [send half][receive half]
    nixlBackendMD *local_md = nullptr;
    nixlBackendMD *remote_md = nullptr;
    string conn_info, peer_conn_info, peer_md_blob;
    uintptr_t peer_addr = 0;
    notif_list_t backlog; // notifications seen while waiting for another

    void
    waitNotif(const string &msg, milliseconds wait = kStepWait) {
        auto deadline = steady_clock::now() + wait;
        while (true) {
            for (auto it = backlog.begin(); it != backlog.end(); ++it) {
                if (it->first == peer && it->second == msg) {
                    backlog.erase(it);
                    return;
                }
            }
            check(steady_clock::now() < deadline,
                  "notification '" + msg + "' from " + peer + " never arrived");
            notif_list_t list;
            e->getNotifs(list);
            for (auto &n : list) {
                if (n.second != "probe") {
                    backlog.push_back(n);
                }
            }
            if (list.empty()) {
                this_thread::sleep_for(microseconds(200));
            }
        }
    }

    void
    sendNotif(const string &msg) {
        // Right after a reconnect the peer may still be finishing its close: retry until the
        // new connection is there.
        auto deadline = steady_clock::now() + kStepWait;
        nixl_status_t st;
        while ((st = e->genNotif(peer, msg)) != NIXL_SUCCESS) {
            check(steady_clock::now() < deadline, "genNotif '" + msg + "': " + to_string(st));
            this_thread::sleep_for(microseconds(200));
        }
    }

    void
    load() {
        nixl_status_t st = e->loadRemoteConnInfo(peer, peer_conn_info);
        check(st == NIXL_SUCCESS, "loadRemoteConnInfo: " + to_string(st));
    }

    void
    connect() {
        nixl_status_t st = e->connect(peer);
        check(st == NIXL_SUCCESS, "connect: " + to_string(st));
    }

    void
    loadMD() {
        nixlBlobDesc info;
        info.addr = peer_addr;
        info.len = kRegSize;
        info.devId = 0;
        info.metaInfo = peer_md_blob;
        nixl_status_t st = e->loadRemoteMD(info, DRAM_SEG, peer, remote_md);
        check(st == NIXL_SUCCESS, "loadRemoteMD: " + to_string(st));
    }

    void
    disconnect() {
        if (remote_md) {
            e->unloadMD(remote_md);
            remote_md = nullptr;
        }
        nixl_status_t st = e->disconnect(peer);
        check(st == NIXL_SUCCESS, "disconnect: " + to_string(st));
    }

    // Wait until the peer has closed on us: our posts to it are refused.
    void
    waitClosedByPeer() {
        if (const char *ms = getenv("STRESS_NO_PROBE_MS")) {
            this_thread::sleep_for(milliseconds(atoi(ms))); // diagnostic: no probe sends
            return;
        }
        auto deadline = steady_clock::now() + kStepWait;
        while (e->genNotif(peer, "probe") != NIXL_ERR_REMOTE_DISCONNECT) {
            check(steady_clock::now() < deadline, "the peer never closed on us");
            this_thread::sleep_for(milliseconds(1));
        }
    }

    // WRITE the whole buffer (one descriptor per kDescSize, so every rail) with a notification
    // carrying the cycle tag; the peer checks the data when the notification arrives.
    void
    write(int cycle) {
        memset(buf, 'a' + (cycle + rank_id) % 26, kBufSize);
        nixl_meta_dlist_t local(DRAM_SEG), remote(DRAM_SEG);
        for (size_t i = 0; i < kDescs; ++i) {
            local.addDesc(nixlMetaDesc(
                reinterpret_cast<uintptr_t>(buf) + i * kDescSize, kDescSize, 0, local_md));
            remote.addDesc(
                nixlMetaDesc(peer_addr + kBufSize + i * kDescSize, kDescSize, 0, remote_md));
        }
        nixl_opt_b_args_t args;
        args.hasNotif = true;
        args.notifMsg = "w" + to_string(cycle);
        nixlBackendReqH *h = nullptr;
        auto deadline = steady_clock::now() + kStepWait;
        nixl_status_t st;
        while ((st = e->prepXfer(NIXL_WRITE, local, remote, peer, h, &args)) != NIXL_SUCCESS) {
            check(steady_clock::now() < deadline, "prepXfer: " + to_string(st));
            this_thread::sleep_for(microseconds(200));
        }
        st = e->postXfer(NIXL_WRITE, local, remote, peer, h, &args);
        check(st >= NIXL_SUCCESS, "postXfer: " + to_string(st));
        while (st == NIXL_IN_PROG) {
            check(steady_clock::now() < deadline,
                  "WRITE of cycle " + to_string(cycle) + " never completed (hung RMA)");
            st = e->checkXfer(h);
        }
        check(st == NIXL_SUCCESS, "WRITE of cycle " + to_string(cycle) + ": " + to_string(st));
        e->releaseReqH(h);
    }

    // The peer's WRITE of this cycle arrived, with the right data.
    void
    expectWrite(int cycle) {
        waitNotif("w" + to_string(cycle));
        const int peer_rank = 1 - rank_id;
        const char want = 'a' + (cycle + peer_rank) % 26;
        const char *p = static_cast<const char *>(buf) + kBufSize;
        for (size_t i = 0; i < kBufSize; i += 4093) {
            check(p[i] == want,
                  "cycle " + to_string(cycle) + ": wrong data at offset " + to_string(i));
        }
        check(p[kBufSize - 1] == want, "cycle " + to_string(cycle) + ": wrong data at the end");
    }
};

} // namespace

int
main(int argc, char **argv) {
    check(argc >= 5, "usage: <shared dir> <tag> <init|both|cross> <cycles> [seed]");
    const string dir = argv[1];
    const string tag = argv[2];
    const string mode = argv[3];
    const int cycles = atoi(argv[4]);
    const unsigned seed = argc > 5 ? static_cast<unsigned>(atoi(argv[5])) : 1;
    const char *procid = getenv("SLURM_PROCID");
    rank_id = procid ? atoi(procid) : 0;
    check(mode == "init" || mode == "both" || mode == "cross" || mode == "steady",
          "unknown mode " + mode);

    const string na = "A-" + tag, nb = "B-" + tag;
    self = rank_id == 0 ? na : nb;
    peer = rank_id == 0 ? nb : na;
    const bool is_a = rank_id == 0;
    const bool b_loads = mode != "init";

    Engine s;
    s.e = createEngine(self);
    check(posix_memalign(&s.buf, 4096, kRegSize) == 0, "posix_memalign");
    memset(s.buf, 0, kRegSize);
    nixlBlobDesc mem;
    mem.addr = reinterpret_cast<uintptr_t>(s.buf);
    mem.len = kRegSize;
    mem.devId = 0;
    check(s.e->registerMem(mem, DRAM_SEG, s.local_md) == NIXL_SUCCESS, "registerMem");
    string md_blob;
    check(s.e->getPublicData(s.local_md, md_blob) == NIXL_SUCCESS, "getPublicData");
    check(s.e->getConnInfo(s.conn_info) == NIXL_SUCCESS, "getConnInfo");

    publish(dir + "/" + self + ".conn", s.conn_info);
    publish(dir + "/" + self + ".md", md_blob);
    publish(dir + "/" + self + ".addr", to_string(mem.addr));
    s.peer_conn_info = fetch(dir + "/" + peer + ".conn");
    s.peer_md_blob = fetch(dir + "/" + peer + ".md");
    s.peer_addr = stoull(fetch(dir + "/" + peer + ".addr"));

    // Who loads whom: A always; B only outside init mode (in init, A's handshake teaches B).
    auto loads = [&]() { return is_a || b_loads; };

    if (loads()) {
        s.load();
        s.connect();
        s.loadMD();
    }
    if (is_a) {
        s.sendNotif("hello");
        s.waitNotif("hello-back", kStartWait);
    } else {
        s.waitNotif("hello", kStartWait);
        s.sendNotif("hello-back");
    }

    if (getenv("STRESS_WARMUP") && b_loads) {
        // Traffic before any close, to tell close bugs from first-transfer ones
        s.write(9999);
        s.expectWrite(9999);
        cout << self << ": warm-up WRITEs done" << endl;
    }

    mt19937 rng(seed);
    long max_reload_ms = 0, total_reload_ms = 0;
    auto t0 = steady_clock::now();
    for (int i = 0; i < cycles; ++i) {
        // The same sequence on both ranks: who closes this cycle
        const bool a_closes = rng() % 2 == 0;
        const bool i_close = mode == "init" ? is_a : mode == "cross" ? true : (a_closes == is_a);

        auto r0 = steady_clock::now();
        if (mode == "steady") {
            // no close: traffic only
        } else if (mode == "init") {
            if (is_a) {
                s.disconnect();
                s.load();
                s.connect();
            }
        } else if (mode == "cross") {
            s.disconnect();
            s.load();
            s.connect();
            s.loadMD();
        } else if (i_close) {
            s.disconnect();
            s.load();
            s.connect();
            s.loadMD();
        } else {
            // The peer closes: notice, let go, and reload at once (racing the peer's reload)
            s.waitClosedByPeer();
            s.disconnect();
            s.load();
            s.connect();
            s.loadMD();
        }
        if (i_close || mode != "init") {
            long ms = duration_cast<milliseconds>(steady_clock::now() - r0).count();
            max_reload_ms = max(max_reload_ms, ms);
            total_reload_ms += ms;
        }

        if (mode == "init" && is_a) {
            s.loadMD();
        }
        if (const char *pause = getenv("STRESS_PAUSE_MS")) {
            this_thread::sleep_for(milliseconds(atoi(pause)));
        }
        // Traffic on the new connection, both ways
        if (mode == "init") {
            if (is_a) {
                s.write(i);
                s.waitNotif("r" + to_string(i)); // B's answer, on the new connection
            } else {
                s.expectWrite(i); // arrives on the new connection only
                s.sendNotif("r" + to_string(i));
            }
        } else if (getenv("STRESS_B_NOWRITE")) {
            // diagnostic: only A writes; B answers with a notification
            if (is_a) {
                s.write(i);
                s.waitNotif("r" + to_string(i));
            } else {
                s.expectWrite(i);
                s.sendNotif("r" + to_string(i));
            }
        } else {
            s.write(i);
            s.expectWrite(i);
        }
        if ((i + 1) % 50 == 0) {
            cout << self << ": " << (i + 1) << " cycles" << endl;
        }
    }
    const long total_ms = duration_cast<milliseconds>(steady_clock::now() - t0).count();
    cout << self << ": mode " << mode << ", " << cycles << " cycles in " << total_ms
         << " ms, reload avg " << (cycles ? total_reload_ms / cycles : 0) << " ms max "
         << max_reload_ms << " ms" << endl;

    if (is_a) {
        s.sendNotif("done");
        s.waitNotif("done-back");
    } else {
        s.waitNotif("done");
        s.sendNotif("done-back");
    }
    this_thread::sleep_for(milliseconds(500)); // the peer's last receive lands
    if (s.remote_md) {
        s.e->unloadMD(s.remote_md);
        s.remote_md = nullptr;
    }
    s.e->disconnect(peer);
    s.e->deregisterMem(s.local_md);
    delete s.e;
    free(s.buf);
    cout << self << " OK" << endl;
    return 0;
}
