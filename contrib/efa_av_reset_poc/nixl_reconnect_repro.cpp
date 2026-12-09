// SPDX-License-Identifier: Apache-2.0
//
// NIXL-agent repro: decoder-style initiator reconnects to a target that only knows it through
// the handshake (a common production pattern).
//
//   rank 0 = T ("prefill"): registers a buffer, publishes its metadata, never loads I's metadata,
//            and keeps calling getNotifs() (which progresses its rails).
//   rank 1 = I ("decoder"): for each round: loadRemoteMD(T) -> a few WRITEs with notifications
//            + a genNotif -> invalidateRemoteMD(T).
//
// With a plugin that removes AV entries on the initiator only (patch 33cc4d6f), round 2's
// handshake reaches T with msg_id 0 while T still expects N, so T's provider aborts (4104).
// The base commit removes nothing (no abort, entries leak); the close exchange (5ceb561a)
// removes on both sides before the reconnect.
//
// Metadata is exchanged through files in --dir; the agent runs without its listener thread,
// so no sockets are opened.

#include "nixl.h"

#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_rank;
double g_t0;
std::string g_dir;

double
now() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

#define LOG(...)                                                                       \
    do {                                                                               \
        fprintf(stdout, "[%7.3f] %s: ", now() - g_t0, g_rank == 0 ? "T" : "I");        \
        fprintf(stdout, __VA_ARGS__);                                                  \
        fputc('\n', stdout);                                                           \
        fflush(stdout);                                                                \
    } while (0)

void
check(nixl_status_t s, const char *what) {
    if (s != NIXL_SUCCESS) {
        LOG("FATAL %s: %s", what, nixlEnumStrings::statusStr(s).c_str());
        _exit(2);
    }
}

void
writeFile(const std::string &name, const std::string &data) {
    std::string path = g_dir + "/" + name, tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary);
        f << data;
    }
    rename(tmp.c_str(), path.c_str());
}

bool
readFile(const std::string &name, std::string &out, double timeout_s) {
    std::string path = g_dir + "/" + name;
    double end = now() + timeout_s;
    while (now() < end) {
        std::ifstream f(path, std::ios::binary);
        if (f) {
            std::stringstream ss;
            ss << f.rdbuf();
            out = ss.str();
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

constexpr size_t kBufSize = 1 << 20;
constexpr size_t kXferSize = 64 << 10;

} // namespace

int
main(int argc, char **argv) {
    g_t0 = now();
    int rounds = 3, xfers = 4;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dir" && i + 1 < argc) g_dir = argv[++i];
        else if (a == "--rounds" && i + 1 < argc) rounds = atoi(argv[++i]);
    }
    const char *rank = getenv("SLURM_PROCID");
    if (!rank || g_dir.empty()) {
        fprintf(stderr, "usage: srun -N2 -n2 %s --dir <shared dir> [--rounds N]\n", argv[0]);
        return 2;
    }
    g_rank = atoi(rank);
    const std::string me = g_rank == 0 ? "T" : "I";

    nixlAgentConfig cfg(true /* progress thread */, false /* no listener thread */);
    nixlAgent agent(me, cfg);

    nixl_mem_list_t mems;
    nixl_b_params_t params;
    check(agent.getPluginParams("LIBFABRIC", mems, params), "getPluginParams");
    nixlBackendH *backend = nullptr;
    check(agent.createBackend("LIBFABRIC", params, backend), "createBackend");

    std::vector<char> buf(kBufSize, g_rank == 0 ? 't' : 'i');
    nixl_reg_dlist_t reg(DRAM_SEG);
    reg.addDesc(nixlBlobDesc((uintptr_t)buf.data(), kBufSize, 0));
    check(agent.registerMem(reg), "registerMem");

    if (g_rank == 0) {
        nixl_blob_t md;
        check(agent.getLocalMD(md), "getLocalMD");
        writeFile("T.md", md);
        writeFile("T.addr", std::to_string((uintptr_t)buf.data()));
        LOG("published metadata (%zu bytes); waiting for notifications", md.size());
        double end = now() + 60.0 * rounds;
        size_t total = 0;
        while (now() < end && access((g_dir + "/I.done").c_str(), F_OK) != 0) {
            nixl_notifs_t notifs;
            check(agent.getNotifs(notifs), "getNotifs");
            for (auto &[from, list] : notifs)
                for (auto &n : list) {
                    ++total;
                    LOG("notif from %s: \"%s\"", from.c_str(), n.c_str());
                }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        LOG("RESULT: T alive at the end, %zu notifications received", total);
        writeFile("T.done", "1");
        return 0;
    }

    std::string md, addr_s;
    if (!readFile("T.md", md, 120) || !readFile("T.addr", addr_s, 10)) {
        LOG("FATAL: T metadata never appeared");
        return 2;
    }
    const uintptr_t t_addr = std::stoull(addr_s);

    int rc = 0;
    for (int r = 1; r <= rounds && rc == 0; ++r) {
        std::string name;
        LOG("round %d: loadRemoteMD(T)", r);
        nixl_status_t s = agent.loadRemoteMD(md, name);
        if (s != NIXL_SUCCESS) {
            LOG("round %d: loadRemoteMD failed: %s", r, nixlEnumStrings::statusStr(s).c_str());
            rc = 1;
            break;
        }
        for (int k = 0; k < xfers; ++k) {
            nixl_xfer_dlist_t local(DRAM_SEG), remote(DRAM_SEG);
            local.addDesc(nixlBasicDesc((uintptr_t)buf.data() + k * kXferSize, kXferSize, 0));
            remote.addDesc(nixlBasicDesc(t_addr + k * kXferSize, kXferSize, 0));
            nixl_opt_args_t extra;
            extra.notifMsg = "round " + std::to_string(r) + " write " + std::to_string(k);
            extra.hasNotif = true;
            nixlXferReqH *h = nullptr;
            s = agent.createXferReq(NIXL_WRITE, local, remote, "T", h, &extra);
            if (s != NIXL_SUCCESS) {
                LOG("round %d: createXferReq failed: %s", r, nixlEnumStrings::statusStr(s).c_str());
                rc = 1;
                break;
            }
            s = agent.postXferReq(h);
            double end = now() + 20;
            while (s == NIXL_IN_PROG && now() < end)
                s = agent.getXferStatus(h);
            LOG("round %d: write %d -> %s", r, k, nixlEnumStrings::statusStr(s).c_str());
            if (s == NIXL_IN_PROG) {
                LOG("round %d: write %d did not complete in 20s (T gone?)", r, k);
                rc = 1;
                break; // leave the handle: releasing an in-progress request is not allowed
            }
            agent.releaseXferReq(h);
            if (s != NIXL_SUCCESS) {
                rc = 1;
                break;
            }
        }
        if (rc) break;
        check(agent.genNotif("T", "round " + std::to_string(r) + " genNotif"), "genNotif");
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        LOG("round %d: invalidateRemoteMD(T)", r);
        check(agent.invalidateRemoteMD("T"), "invalidateRemoteMD");
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    writeFile("I.done", "1");
    std::string dummy;
    // T polls for I.done on the shared filesystem, which can be slow to show a new file.
    bool t_ok = readFile("T.done", dummy, 90);
    LOG("RESULT: I finished rc=%d; T %s", rc, t_ok ? "reported back (alive)" : "did NOT report back");
    _exit(rc);
}
