/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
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

// Two-process close/reconnect churn (run one rank per node, e.g. under srun -N2 -n2).
//   libfabric_close_2node_test <shared dir> <tag> <cycles> [rank]
// Rank 0 (A) disconnects and reconnects to rank 1 (B) right away each cycle, then the two
// exchange a notification each way. Send/recv after a reconnect is what aborts with
// "packet already processed" (4104) if A's fresh AV entry reaches a B that kept its old one.
// The rank comes from SLURM_PROCID unless given. Connection info goes through <shared dir>.

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>

#include "libfabric_backend.h"
#include "test_utils.h"

using namespace std;
using namespace std::chrono;

static const milliseconds kWait(30000);
// Before the first exchange: the peer may see our connection file late (NFS lookup caching
// on the shared directory), so it may start well after us.
static const milliseconds kStartWait(180000);

static nixlLibfabricEngine *
createEngine(const string &name) {
    nixlBackendInitParams init;
    nixl_b_params_t custom_params;
    init.enableProgTh = true;
    init.pthrDelay = 100;
    init.localAgent = name;
    const char *cleanup = getenv("CLOSE_TEST_AV_CLEANUP");
    if (cleanup) {
        custom_params["av_cleanup"] = cleanup;
    }
    init.customParams = &custom_params;
    init.type = "LIBFABRIC";
    auto *engine = new nixlLibfabricEngine(&init);
    nixl_exit_on_failure(!engine->getInitErr(), "Failed to initialize engine " + name);
    return engine;
}

static void
publish(const string &path, const string &data) {
    string tmp = path + ".tmp";
    ofstream(tmp, ios::binary) << data;
    nixl_exit_on_failure(rename(tmp.c_str(), path.c_str()) == 0, "rename " + path);
}

static string
fetch(const string &path) {
    auto deadline = steady_clock::now() + seconds(120);
    while (steady_clock::now() < deadline) {
        ifstream in(path, ios::binary);
        if (in) {
            stringstream ss;
            ss << in.rdbuf();
            return ss.str();
        }
        this_thread::sleep_for(milliseconds(20));
    }
    nixl_exit_on_failure(false, "timed out waiting for " + path);
    return {};
}

static void
waitNotif(nixlLibfabricEngine *e,
          const string &from,
          const string &msg,
          milliseconds wait = kWait) {
    auto deadline = steady_clock::now() + wait;
    while (steady_clock::now() < deadline) {
        notif_list_t list;
        e->getNotifs(list);
        for (auto &n : list) {
            if (n.first == from && n.second == msg) {
                return;
            }
        }
        this_thread::sleep_for(microseconds(200));
    }
    nixl_exit_on_failure(false, "notification '" + msg + "' from " + from + " never arrived");
}

static void
sendNotif(nixlLibfabricEngine *e, const string &to, const string &msg) {
    // Right after A reconnects, B may still be finishing its close: retry until the
    // new connection (created by A's handshake) is there.
    auto deadline = steady_clock::now() + kWait;
    nixl_status_t st;
    while ((st = e->genNotif(to, msg)) != NIXL_SUCCESS && steady_clock::now() < deadline) {
        this_thread::sleep_for(microseconds(200));
    }
    nixl_exit_on_failure(st == NIXL_SUCCESS, "genNotif to " + to + ": " + to_string(st));
}

// With CLOSE_TEST_HOLD set, each process stops at <phase> (writes <dir>/<self>.<phase>) until
// <dir>/release.<phase> appears, so device AH counts can be read with both processes alive.
static void
holdPoint(const string &dir, const string &self, const string &phase) {
    if (!getenv("CLOSE_TEST_HOLD")) {
        return;
    }
    publish(dir + "/" + self + "." + phase, "x");
    cout << self << ": holding at " << phase << endl;
    const string release = dir + "/release." + phase;
    while (access(release.c_str(), F_OK) != 0) {
        this_thread::sleep_for(milliseconds(200));
    }
}

int
main(int argc, char **argv) {
    nixl_exit_on_failure(argc >= 4, "usage: <shared dir> <tag> <cycles> [rank]");
    const string dir = argv[1];
    const string tag = argv[2];
    const int cycles = atoi(argv[3]);
    const char *procid = getenv("SLURM_PROCID");
    const int rank = argc > 4 ? atoi(argv[4]) : (procid ? atoi(procid) : 0);

    const string na = "A-" + tag, nb = "B-" + tag;
    const string self = rank == 0 ? na : nb, peer = rank == 0 ? nb : na;
    auto *e = createEngine(self);
    string mine;
    nixl_exit_on_failure(e->getConnInfo(mine) == NIXL_SUCCESS, "getConnInfo");
    publish(dir + "/" + self + ".conn", mine);
    const string theirs = fetch(dir + "/" + peer + ".conn");
    holdPoint(dir, self, "started"); // engine up, peer not loaded yet

    nixl_exit_on_failure(e->loadRemoteConnInfo(peer, theirs) == NIXL_SUCCESS, "load");
    nixl_exit_on_failure(e->connect(peer) == NIXL_SUCCESS, "connect");

    if (tag.rfind("dead", 0) == 0) {
        // A closes B, B dies without any teardown, then A reloads B's stale connection info.
        // A's handshake goes to a QP that no longer exists: connect must fail fast with an
        // error, not wait out the handshake timeout or have the EFA provider abort A.
        const string dead_marker = dir + "/" + nb + ".dead";
        if (rank == 0) {
            sendNotif(e, peer, "hello");
            waitNotif(e, peer, "hello-back", kStartWait);
            nixl_exit_on_failure(e->disconnect(peer) == NIXL_SUCCESS, "disconnect");
            fetch(dead_marker);
            this_thread::sleep_for(seconds(2)); // let the process and its QPs go
            auto t0 = steady_clock::now();
            nixl_status_t st = e->loadRemoteConnInfo(peer, theirs);
            if (st == NIXL_SUCCESS) {
                st = e->connect(peer);
            }
            long ms = duration_cast<milliseconds>(steady_clock::now() - t0).count();
            nixl_exit_on_failure(st != NIXL_SUCCESS, "reconnect to a dead peer succeeded");
            nixl_exit_on_failure(ms < 10000,
                                 "reconnect to a dead peer took " + to_string(ms) + " ms");
            nixl_exit_on_failure(e->disconnect(peer) == NIXL_SUCCESS, "disconnect dead peer");
            cout << self << ": reload of the dead peer failed cleanly with status " << st
                 << " after " << ms << " ms" << endl;
            delete e;
            cout << self << " OK" << endl;
            return 0;
        }
        waitNotif(e, peer, "hello", kStartWait);
        sendNotif(e, peer, "hello-back");
        auto deadline = steady_clock::now() + kWait;
        while (e->genNotif(peer, "probe") != NIXL_ERR_REMOTE_DISCONNECT) {
            nixl_exit_on_failure(steady_clock::now() < deadline, "A never closed us");
            this_thread::sleep_for(milliseconds(1));
        }
        this_thread::sleep_for(milliseconds(500)); // our side of the close finishes
        publish(dead_marker, "x");
        cout << self << ": exiting without teardown" << endl;
        _exit(0);
    }

    if (rank == 0) {
        sendNotif(e, peer, "hello");
        waitNotif(e, peer, "hello-back", kStartWait);
        long max_reload_ms = 0, total_reload_ms = 0;
        auto t0 = steady_clock::now();
        for (int i = 0; i < cycles; ++i) {
            nixl_exit_on_failure(e->disconnect(peer) == NIXL_SUCCESS, "disconnect");
            auto r0 = steady_clock::now();
            nixl_status_t st = e->loadRemoteConnInfo(peer, theirs);
            nixl_exit_on_failure(st == NIXL_SUCCESS, "reload: " + to_string(st));
            long ms = duration_cast<milliseconds>(steady_clock::now() - r0).count();
            max_reload_ms = max(max_reload_ms, ms);
            total_reload_ms += ms;
            nixl_exit_on_failure(e->connect(peer) == NIXL_SUCCESS, "reconnect");
            sendNotif(e, peer, "c" + to_string(i));
            waitNotif(e, peer, "r" + to_string(i));
        }
        cout << self << ": " << cycles << " cycles in "
             << duration_cast<milliseconds>(steady_clock::now() - t0).count() << " ms, reload avg "
             << (cycles ? total_reload_ms / cycles : 0) << " ms max " << max_reload_ms << " ms"
             << endl;
        sendNotif(e, peer, "done");
        waitNotif(e, peer, "done-back");
    } else {
        waitNotif(e, peer, "hello", kStartWait);
        sendNotif(e, peer, "hello-back");
        for (int i = 0; i < cycles; ++i) {
            waitNotif(e, peer, "c" + to_string(i));
            sendNotif(e, peer, "r" + to_string(i));
        }
        waitNotif(e, peer, "done");
        sendNotif(e, peer, "done-back");
        cout << self << ": answered " << cycles << " cycles" << endl;
    }
    // Let the peer's last receive land before tearing down.
    this_thread::sleep_for(milliseconds(500));
    holdPoint(dir, self, "connected");
    const char *cleanup = getenv("CLOSE_TEST_AV_CLEANUP");
    if (rank == 0 || (cleanup && string(cleanup) == "false")) {
        // With cleanup off A sends no DISCONNECT: B just lets go of A as well
        e->disconnect(peer);
    } else {
        // B learns of the close from A; the app letting go of A afterwards is a no-op
        auto deadline = steady_clock::now() + kWait;
        while (e->genNotif(peer, "probe") != NIXL_ERR_REMOTE_DISCONNECT) {
            nixl_exit_on_failure(steady_clock::now() < deadline, "A never closed us");
            this_thread::sleep_for(milliseconds(1));
        }
        e->disconnect(peer);
    }
    // Both sides' closes finish (DONE and its send completion) well within this
    this_thread::sleep_for(seconds(2));
    holdPoint(dir, self, "closed");
    delete e;
    cout << self << " OK" << endl;
    return 0;
}
