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

// Disconnect releases the peer's AV entries on both sides (libfabric_close.cpp), and a peer
// that reconnects afterwards still exchanges messages. The close exchange travels on the
// efa-direct control rail, and neither side sends on efa to the peer again until both have
// removed their efa entries, so a reconnect can never trip the efa fabric's "packet already
// processed" abort.

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

#include "libfabric_backend.h"
#include "test_utils.h"

using namespace std;
using namespace std::chrono;

static const milliseconds kWait(20000);

static nixlLibfabricEngine *
createEngine(const string &name, bool av_cleanup = true) {
    nixlBackendInitParams init;
    nixl_b_params_t custom_params;
    if (!av_cleanup) {
        custom_params["av_cleanup"] = "false";
    }
    custom_params["close_timeout_ms"] = "3000";

    init.enableProgTh = true;
    init.pthrDelay = 100;
    init.localAgent = name;
    init.customParams = &custom_params;
    init.type = "LIBFABRIC";

    auto *engine = new nixlLibfabricEngine(&init);
    nixl_exit_on_failure(!engine->getInitErr(), "Failed to initialize engine " + name);
    return engine;
}

struct Pair {
    string na, nb;
    nixlLibfabricEngine *a, *b;
    string ca, cb;

    Pair(const string &x, const string &y, bool av_cleanup = true)
        : na(x),
          nb(y),
          a(createEngine(x, av_cleanup)),
          b(createEngine(y, av_cleanup)) {
        nixl_exit_on_failure(a->getConnInfo(ca) == NIXL_SUCCESS, "getConnInfo");
        nixl_exit_on_failure(b->getConnInfo(cb) == NIXL_SUCCESS, "getConnInfo");
    }

    ~Pair() {
        a->disconnect(nb);
        b->disconnect(na);
        delete b;
        delete a;
    }
};

// Sends one notification from src to dst and waits for it.
static void
pingNotif(nixlLibfabricEngine *src,
          const string &src_name,
          nixlLibfabricEngine *dst,
          const string &dst_name,
          const string &msg) {
    nixl_status_t st = src->genNotif(dst_name, msg);
    nixl_exit_on_failure(st == NIXL_SUCCESS,
                         "genNotif " + src_name + "->" + dst_name + " failed: " + to_string(st));
    auto deadline = steady_clock::now() + kWait;
    while (steady_clock::now() < deadline) {
        notif_list_t list;
        dst->getNotifs(list);
        for (auto &n : list) {
            if (n.first == src_name && n.second == msg) {
                return;
            }
        }
        this_thread::sleep_for(milliseconds(1));
    }
    nixl_exit_on_failure(false, "notification " + msg + " never arrived at " + dst_name);
}

// The peer has dropped its connection to `agent` once its sends to it are refused.
static milliseconds
waitPeerClosed(nixlLibfabricEngine *peer, const string &agent) {
    auto t0 = steady_clock::now();
    while (steady_clock::now() - t0 < kWait) {
        if (peer->genNotif(agent, "probe") == NIXL_ERR_REMOTE_DISCONNECT) {
            return duration_cast<milliseconds>(steady_clock::now() - t0);
        }
        this_thread::sleep_for(milliseconds(1));
    }
    nixl_exit_on_failure(false, "peer never released its connection to " + agent);
    return {};
}

static void
connectBoth(Pair &p) {
    nixl_exit_on_failure(p.a->loadRemoteConnInfo(p.nb, p.cb) == NIXL_SUCCESS, "load a<-b");
    nixl_exit_on_failure(p.b->loadRemoteConnInfo(p.na, p.ca) == NIXL_SUCCESS, "load b<-a");
    nixl_exit_on_failure(p.a->connect(p.nb) == NIXL_SUCCESS, "connect a->b");
    nixl_exit_on_failure(p.b->connect(p.na) == NIXL_SUCCESS, "connect b->a");
}

// A closes, B follows; A reconnects (B learns of it from A's handshake) and both directions
// keep working, many times over.
static void
testCycles(int cycles) {
    Pair p("CycA", "CycB");
    connectBoth(p);
    pingNotif(p.a, p.na, p.b, p.nb, "first");
    pingNotif(p.b, p.nb, p.a, p.na, "first-back");

    auto t0 = steady_clock::now();
    for (int i = 0; i < cycles; ++i) {
        nixl_exit_on_failure(p.a->disconnect(p.nb) == NIXL_SUCCESS, "disconnect a->b");
        waitPeerClosed(p.b, p.na);
        // The app on B lets go of A as well; the connection is already gone.
        nixl_exit_on_failure(p.b->disconnect(p.na) == NIXL_SUCCESS, "disconnect b->a after close");

        nixl_exit_on_failure(p.a->loadRemoteConnInfo(p.nb, p.cb) == NIXL_SUCCESS, "reload a<-b");
        nixl_exit_on_failure(p.a->connect(p.nb) == NIXL_SUCCESS, "reconnect a->b");
        pingNotif(p.a, p.na, p.b, p.nb, "c" + to_string(i));
        pingNotif(p.b, p.nb, p.a, p.na, "r" + to_string(i));
    }
    cout << "cycles OK: " << cycles << " close/reconnect cycles in "
         << duration_cast<milliseconds>(steady_clock::now() - t0).count() << " ms" << endl;
}

// Both sides disconnect at once: the DISCONNECTs cross, and each must still finish.
static void
testCrossing() {
    Pair p("CrossA", "CrossB");
    connectBoth(p);
    pingNotif(p.a, p.na, p.b, p.nb, "x");
    thread t([&]() { p.b->disconnect(p.na); });
    nixl_exit_on_failure(p.a->disconnect(p.nb) == NIXL_SUCCESS, "disconnect a");
    t.join();
    connectBoth(p);
    pingNotif(p.a, p.na, p.b, p.nb, "after-cross");
    pingNotif(p.b, p.nb, p.a, p.na, "after-cross-back");
    cout << "crossing OK" << endl;
}

// B is slow to remove: A's reconnect must wait for B (B answers A's handshake only once its
// removal is done), not race it.
static void
testSlowPeer() {
    Pair p("SlowA", "SlowB");
    connectBoth(p);
    pingNotif(p.a, p.na, p.b, p.nb, "s");
    nixl_exit_on_failure(p.a->disconnect(p.nb) == NIXL_SUCCESS, "disconnect a");
    auto t0 = steady_clock::now();
    nixl_exit_on_failure(p.a->loadRemoteConnInfo(p.nb, p.cb) == NIXL_SUCCESS,
                         "reload a<-b while b is removing");
    nixl_exit_on_failure(p.a->connect(p.nb) == NIXL_SUCCESS, "reconnect a->b");
    auto waited = duration_cast<milliseconds>(steady_clock::now() - t0);
    pingNotif(p.a, p.na, p.b, p.nb, "after-slow");
    pingNotif(p.b, p.nb, p.a, p.na, "after-slow-back");
    nixl_exit_on_failure(waited >= milliseconds(1000),
                         "reconnect did not wait for the slow peer (" + to_string(waited.count()) +
                             " ms)");
    cout << "slow peer OK: reconnect waited " << waited.count() << " ms" << endl;
}

// B never sees A's DISCONNECT (test hook). A must not remove its entries on its own (that is
// what breaks the next connection): its reload fails with an error, and B, which still holds
// the old connection, can still reach A.
static void
testDroppedDisconnect() {
    Pair p("DropA", "DropB");
    connectBoth(p);
    pingNotif(p.a, p.na, p.b, p.nb, "before");
    nixl_exit_on_failure(p.a->disconnect(p.nb) == NIXL_SUCCESS, "disconnect a");
    auto t0 = steady_clock::now();
    nixl_status_t st = p.a->loadRemoteConnInfo(p.nb, p.cb);
    auto waited = duration_cast<milliseconds>(steady_clock::now() - t0);
    nixl_exit_on_failure(st != NIXL_SUCCESS, "reload succeeded while our close was unanswered");
    pingNotif(p.b, p.nb, p.a, p.na, "still-there");
    cout << "dropped disconnect OK: reload failed after " << waited.count() << " ms" << endl;
}

// With the exchange off, entries are kept as before and reconnect still works.
static void
testDisabled() {
    Pair p("OffA", "OffB", /*av_cleanup=*/false);
    connectBoth(p);
    nixl_exit_on_failure(p.a->disconnect(p.nb) == NIXL_SUCCESS, "disconnect a");
    nixl_exit_on_failure(p.a->loadRemoteConnInfo(p.nb, p.cb) == NIXL_SUCCESS, "reload a<-b");
    nixl_exit_on_failure(p.a->connect(p.nb) == NIXL_SUCCESS, "reconnect a->b");
    cout << "disabled OK" << endl;
}

int
main(int argc, char **argv) {
    // Engines read the hooks at creation; only SlowB and DropB are affected.
    setenv("NIXL_LIBFABRIC_TEST_DELAY_EFA_REMOVE_MS", "2000", 1);
    setenv("NIXL_LIBFABRIC_TEST_DELAY_AGENT", "SlowB", 1);
    setenv("NIXL_LIBFABRIC_TEST_DROP_CLOSE_AGENT", "DropB", 1);

    int cycles = argc > 1 ? atoi(argv[1]) : 20;
    testCycles(cycles);
    testCrossing();
    testSlowPeer();
    testDroppedDisconnect();
    testDisabled();
    cout << "libfabric_close_test OK" << endl;
    return 0;
}
