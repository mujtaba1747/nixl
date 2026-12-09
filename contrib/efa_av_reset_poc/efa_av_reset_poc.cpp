// SPDX-License-Identifier: Apache-2.0
//
// POC: what happens on EFA when one side of a NIXL-style connection resets its AV entry
// for the peer (fi_av_remove + fi_av_insert) while the other side keeps its old entry.
//
// Two ranks (one per node, launched by srun). Rank 0 is the target T (keeps its state),
// rank 1 is the initiator I (resets). Each rank opens two "rails" (two EFA devices) set up the
// way NIXL's LIBFABRIC backend sets up its rails (src/utils/libfabric/libfabric_rail.cpp):
// same fi_getinfo hints, FI_AV_TABLE, FI_CQ_FORMAT_DATA, no EQ bound, unsolicited write recv
// off, infinite RNR retry. Like NIXL, two-sided messages only travel rail 0 <-> rail 0 and
// RDMA uses fi_writemsg with FI_REMOTE_CQ_DATA.
//
// Scenarios (--scenario):
//   send        I resets its rail-0 entry for T, then sends a message (a "reconnect handshake").
//               Expected: T's provider sees an old msg_id -> 4104 -> abort() (no EQ bound).
//   rdma-signal I removes its rail-0 entry for T (the control entry), then RDMA-WRITEs a test
//               word over the untouched rail-1 pair. T does the same towards I. Each waits for
//               the other's word, then I re-inserts T on rail 0 and sends a message; T replies.
//               Expected: no 4104, and the post-signal reconnect messages are delivered.
//   rdma-reset  I resets its rail-0 entry for T, then RDMA-WRITEs over that same reset pair.
//               Expected: no 4104; the write may wait forever for the provider handshake,
//               because T already sent its handshake once for this peer.
//
// --homogeneous sets FI_OPT_EFA_HOMOGENEOUS_PEERS on every endpoint (skips the provider
// handshake requirement before RMA).
//
// Bootstrap is through files in --dir (a shared filesystem); no sockets are opened.

#include <rdma/fabric.h>
#include <rdma/fi_cm.h>
#include <rdma/fi_domain.h>
#include <rdma/fi_endpoint.h>
#include <rdma/fi_errno.h>
#include <rdma/fi_ext.h>
#include <rdma/fi_rma.h>

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cinttypes>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int kRails = 2;
constexpr size_t kMsgSize = 64;
constexpr int kRecvsPerRail = 32;
constexpr int kWarmupMsgs = 5;
constexpr int kSignalWrites = 100;
constexpr uint64_t kImmTest = 9ULL << 28; // NIXL puts the msg type in the top 4 bits

int g_rank = -1;
double g_t0 = 0;

double
now() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void
logf(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stdout, "[%7.3f] rank%d(%s): %s\n", now() - g_t0, g_rank, g_rank == 0 ? "T" : "I",
            buf);
    fflush(stdout);
}

[[noreturn]] void
die(const char *what, int ret) {
    logf("FATAL %s: %d (%s)", what, ret, fi_strerror(-ret));
    _exit(2);
}

#define CHK(call)                       \
    do {                                \
        int _r = (call);                \
        if (_r) die(#call, _r);         \
    } while (0)

struct Op {
    fi_context2 ctx; // FI_CONTEXT requires the context to start with a struct fi_context
    enum Kind { SEND, RECV, WRITE } kind;
    int rail;
    char *buf;
    std::atomic<int> done{0};
    int err = 0;
    int prov_errno = 0;
};

// Host buffer layout, registered on every rail.
struct Region {
    volatile uint64_t flag;         // RDMA-written signal word (peer writes here)
    uint64_t pad[7];
    uint64_t src;                   // source word for our own writes
    uint64_t pad2[7];
    char send_bufs[16][kMsgSize];
    char recv_bufs[kRails][kRecvsPerRail][kMsgSize];
    char sink[4096];                // target of warm-up writes
};

struct Rail {
    std::string domain_name;
    fi_info *info = nullptr;
    fid_fabric *fabric = nullptr;
    fid_domain *domain = nullptr;
    fid_cq *cq = nullptr;
    fid_av *av = nullptr;
    fid_ep *ep = nullptr;
    fid_mr *mr = nullptr;
    char name[64] = {};
    size_t name_len = sizeof(name);
    Op recv_ops[kRecvsPerRail];
};

struct PeerRail {
    char name[64];
    size_t name_len;
    uint64_t key;
    uint64_t region_addr;
};

Region *g_region;
Rail g_rails[kRails];
PeerRail g_peer[kRails];
fi_addr_t g_addr[kRails][kRails]; // g_addr[local_rail][remote_rail]

// Received-message and remote-write bookkeeping.
std::vector<std::string> g_msgs;
int g_remote_writes = 0;

std::vector<std::string>
efaDomains(bool with_hmem) {
    fi_info *hints = fi_allocinfo();
    hints->caps = FI_MSG | FI_RMA | (with_hmem ? FI_HMEM : 0) | FI_LOCAL_COMM | FI_REMOTE_COMM |
        FI_SOURCE;
    hints->mode = FI_CONTEXT;
    hints->ep_attr->type = FI_EP_RDM;
    hints->fabric_attr->prov_name = strdup("efa");
    hints->domain_attr->mr_mode =
        FI_MR_LOCAL | FI_MR_HMEM | FI_MR_VIRT_ADDR | FI_MR_ALLOCATED | FI_MR_PROV_KEY;
    hints->domain_attr->mr_key_size = 2;
    hints->domain_attr->threading = FI_THREAD_COMPLETION;
    fi_info *list = nullptr;
    std::vector<std::string> out;
    std::set<std::string> seen;
    if (fi_getinfo(FI_VERSION(1, 18), nullptr, nullptr, 0, hints, &list) == 0) {
        for (fi_info *i = list; i; i = i->next) {
            if (strcmp(i->fabric_attr->prov_name, "efa") != 0) continue;
            if (seen.insert(i->domain_attr->name).second) out.push_back(i->domain_attr->name);
        }
        fi_freeinfo(list);
    }
    fi_freeinfo(hints);
    return out;
}

// Mirrors nixlLibfabricRail's constructor (hints, CQ/AV attributes, setopts).
void
openRail(Rail &r, const std::string &domain, bool with_hmem, bool homogeneous) {
    r.domain_name = domain;
    fi_info *hints = fi_allocinfo();
    hints->caps = FI_MSG | FI_RMA | (with_hmem ? FI_HMEM : 0) | FI_LOCAL_COMM | FI_REMOTE_COMM |
        FI_SOURCE;
    hints->mode = FI_CONTEXT;
    hints->ep_attr->type = FI_EP_RDM;
    hints->fabric_attr->prov_name = strdup("efa");
    hints->domain_attr->mr_mode =
        FI_MR_LOCAL | FI_MR_HMEM | FI_MR_VIRT_ADDR | FI_MR_ALLOCATED | FI_MR_PROV_KEY;
    hints->domain_attr->mr_key_size = 2;
    hints->domain_attr->name = strdup(domain.c_str());
    hints->domain_attr->threading = FI_THREAD_COMPLETION;
    CHK(fi_getinfo(FI_VERSION(1, 18), nullptr, nullptr, 0, hints, &r.info));
    fi_freeinfo(hints);

    CHK(fi_fabric(r.info->fabric_attr, &r.fabric, nullptr));
    CHK(fi_domain(r.fabric, r.info, &r.domain, nullptr));

    fi_cq_attr cq_attr = {};
    cq_attr.format = FI_CQ_FORMAT_DATA;
    cq_attr.wait_obj = FI_WAIT_NONE;
    cq_attr.size = 12288;
    CHK(fi_cq_open(r.domain, &cq_attr, &r.cq, nullptr));

    fi_av_attr av_attr = {};
    av_attr.type = FI_AV_TABLE;
    CHK(fi_av_open(r.domain, &av_attr, &r.av, nullptr));

    CHK(fi_endpoint(r.domain, r.info, &r.ep, nullptr));
    CHK(fi_ep_bind(r.ep, &r.cq->fid, FI_TRANSMIT | FI_RECV));
    CHK(fi_ep_bind(r.ep, &r.av->fid, 0)); // NIXL binds no EQ

    // FI_OPT_EFA_* are enum values in fi_ext.h (not macros), so they can't be #ifdef'd.
    bool unsolicited = false;
    int ret = fi_setopt(&r.ep->fid, FI_OPT_ENDPOINT, FI_OPT_EFA_USE_UNSOLICITED_WRITE_RECV,
                        &unsolicited, sizeof(unsolicited));
    if (ret) logf("note: FI_OPT_EFA_USE_UNSOLICITED_WRITE_RECV setopt returned %d", ret);
    size_t rnr_retry = 7;
    ret = fi_setopt(&r.ep->fid, FI_OPT_ENDPOINT, FI_OPT_EFA_RNR_RETRY, &rnr_retry,
                    sizeof(rnr_retry));
    if (ret) logf("note: FI_OPT_EFA_RNR_RETRY setopt returned %d", ret);
    if (homogeneous) {
        bool h = true;
        CHK(fi_setopt(&r.ep->fid, FI_OPT_ENDPOINT, FI_OPT_EFA_HOMOGENEOUS_PEERS, &h, sizeof(h)));
        logf("FI_OPT_EFA_HOMOGENEOUS_PEERS=true on %s", domain.c_str());
    }

    CHK(fi_enable(r.ep));
    CHK(fi_getname(&r.ep->fid, r.name, &r.name_len));

    CHK(fi_mr_reg(r.domain, g_region, sizeof(Region),
                  FI_SEND | FI_RECV | FI_READ | FI_WRITE | FI_REMOTE_READ | FI_REMOTE_WRITE, 0, 0,
                  0, &r.mr, nullptr));
}

// ---------------------------------------------------------------- file bootstrap / barriers

std::string g_dir;

bool
waitFile(const std::string &path, double timeout_s) {
    double end = now() + timeout_s;
    while (now() < end) {
        if (access(path.c_str(), F_OK) == 0) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
}

void
touch(const std::string &path) {
    std::string tmp = path + ".tmp";
    { std::ofstream f(tmp); f << "1"; }
    rename(tmp.c_str(), path.c_str());
}

void progressAll();

// Barrier that keeps progressing the CQs while it waits (the peer may need us to progress).
bool
barrier(const std::string &tag, double timeout_s = 60) {
    touch(g_dir + "/r" + std::to_string(g_rank) + "." + tag);
    std::string peer = g_dir + "/r" + std::to_string(1 - g_rank) + "." + tag;
    double end = now() + timeout_s;
    while (now() < end) {
        if (access(peer.c_str(), F_OK) == 0) return true;
        progressAll();
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
    logf("barrier %s timed out after %.0fs", tag.c_str(), timeout_s);
    return false;
}

void
publishInfo() {
    std::string path = g_dir + "/rank" + std::to_string(g_rank) + ".info";
    std::string tmp = path + ".tmp";
    FILE *f = fopen(tmp.c_str(), "wb");
    for (int i = 0; i < kRails; ++i) {
        PeerRail p = {};
        memcpy(p.name, g_rails[i].name, g_rails[i].name_len);
        p.name_len = g_rails[i].name_len;
        p.key = fi_mr_key(g_rails[i].mr);
        p.region_addr = reinterpret_cast<uint64_t>(g_region);
        fwrite(&p, sizeof(p), 1, f);
    }
    fclose(f);
    rename(tmp.c_str(), path.c_str());
}

void
readPeerInfo() {
    std::string path = g_dir + "/rank" + std::to_string(1 - g_rank) + ".info";
    if (!waitFile(path, 120)) die("peer info file never appeared", -FI_ETIMEDOUT);
    FILE *f = fopen(path.c_str(), "rb");
    for (int i = 0; i < kRails; ++i)
        if (fread(&g_peer[i], sizeof(PeerRail), 1, f) != 1) die("short peer info", -FI_EIO);
    fclose(f);
}

// ---------------------------------------------------------------- AV helpers

fi_addr_t
avInsert(int local, int remote) {
    fi_addr_t a = FI_ADDR_NOTAVAIL;
    int n = fi_av_insert(g_rails[local].av, g_peer[remote].name, 1, &a, 0, nullptr);
    if (n != 1) die("fi_av_insert", n < 0 ? n : -FI_EOTHER);
    return a;
}

void
avRemove(int local, int remote) {
    fi_addr_t a = g_addr[local][remote];
    CHK(fi_av_remove(g_rails[local].av, &a, 1, 0));
    logf("fi_av_remove(rail%d AV, peer rail%d) fi_addr=%" PRIu64 " done", local, remote, a);
    g_addr[local][remote] = FI_ADDR_NOTAVAIL;
}

// ---------------------------------------------------------------- data path

void
postRecv(Rail &r, int rail, int idx) {
    Op &op = r.recv_ops[idx];
    op.kind = Op::RECV;
    op.rail = rail;
    op.buf = g_region->recv_bufs[rail][idx];
    int ret;
    while ((ret = fi_recv(r.ep, op.buf, kMsgSize, fi_mr_desc(r.mr), FI_ADDR_UNSPEC, &op.ctx)) ==
           -FI_EAGAIN)
        fi_cq_read(r.cq, nullptr, 0);
    if (ret) die("fi_recv", ret);
}

void
progressRail(int rail) {
    Rail &r = g_rails[rail];
    fi_cq_data_entry ent[16];
    fi_addr_t src[16];
    ssize_t n = fi_cq_readfrom(r.cq, ent, 16, src);
    if (n == -FI_EAGAIN) return;
    if (n == -FI_EAVAIL) {
        fi_cq_err_entry err = {};
        fi_cq_readerr(r.cq, &err, 0);
        char buf[256];
        logf("rail%d CQ ERROR: err=%d (%s) prov_errno=%d (%s)", rail, err.err,
             fi_strerror(err.err), err.prov_errno,
             fi_cq_strerror(r.cq, err.prov_errno, err.err_data, buf, sizeof(buf)));
        if (err.op_context) {
            Op *op = reinterpret_cast<Op *>(err.op_context);
            op->err = err.err;
            op->prov_errno = err.prov_errno;
            op->done = 1;
        }
        return;
    }
    if (n < 0) die("fi_cq_readfrom", (int)n);
    for (ssize_t i = 0; i < n; ++i) {
        if ((ent[i].flags & FI_REMOTE_WRITE) || (!ent[i].op_context && (ent[i].flags & FI_REMOTE_CQ_DATA))) {
            ++g_remote_writes;
            continue;
        }
        Op *op = reinterpret_cast<Op *>(ent[i].op_context);
        if (!op) continue;
        if (op->kind == Op::RECV) {
            std::string m(op->buf, strnlen(op->buf, kMsgSize));
            logf("rail%d RECV \"%s\" imm=0x%" PRIx64 " src_fi_addr=%s", rail, m.c_str(),
                 (uint64_t)ent[i].data,
                 src[i] == FI_ADDR_NOTAVAIL ? "NOTAVAIL" : std::to_string(src[i]).c_str());
            g_msgs.push_back(m);
            postRecv(r, rail, (int)(op - r.recv_ops));
        } else {
            op->done = 1;
        }
    }
}

void
progressAll() {
    for (int i = 0; i < kRails; ++i)
        progressRail(i);
}

// Wait for a local op; returns false on timeout.
bool
waitOp(Op &op, double timeout_s) {
    double end = now() + timeout_s;
    while (!op.done) {
        if (now() > end) return false;
        progressAll();
    }
    return true;
}

void
sendMsg(Op &op, int rail, fi_addr_t dest, const char *text) {
    static int slot = 0;
    op.kind = Op::SEND;
    op.rail = rail;
    op.done = 0;
    op.err = 0;
    op.buf = g_region->send_bufs[slot++ % 16];
    snprintf(op.buf, kMsgSize, "%s", text);
    int ret;
    while ((ret = fi_senddata(g_rails[rail].ep, op.buf, kMsgSize, fi_mr_desc(g_rails[rail].mr),
                              kImmTest, dest, &op.ctx)) == -FI_EAGAIN)
        progressAll();
    if (ret) die("fi_senddata", ret);
}

// RDMA WRITE of one 8-byte word into the peer's region, the way NIXL posts writes
// (fi_writemsg + FI_REMOTE_CQ_DATA).
void
writeWord(Op &op, int local, int remote, uint64_t value, uint64_t remote_offset) {
    op.kind = Op::WRITE;
    op.rail = local;
    op.done = 0;
    op.err = 0;
    g_region->src = value;
    iovec iov = {(void *)&g_region->src, sizeof(uint64_t)};
    void *desc = fi_mr_desc(g_rails[local].mr);
    fi_rma_iov rma = {g_peer[remote].region_addr + remote_offset, sizeof(uint64_t),
                      g_peer[remote].key};
    fi_msg_rma msg = {};
    msg.msg_iov = &iov;
    msg.desc = &desc;
    msg.iov_count = 1;
    msg.addr = g_addr[local][remote];
    msg.rma_iov = &rma;
    msg.rma_iov_count = 1;
    msg.context = &op.ctx;
    msg.data = kImmTest | (value & 0xffff);
    int ret;
    while ((ret = (int)fi_writemsg(g_rails[local].ep, &msg, FI_REMOTE_CQ_DATA)) == -FI_EAGAIN)
        progressAll();
    if (ret) die("fi_writemsg", ret);
}

bool
waitMsgs(size_t count, double timeout_s) {
    double end = now() + timeout_s;
    while (g_msgs.size() < count) {
        if (now() > end) return false;
        progressAll();
    }
    return true;
}

bool
waitFlag(uint64_t value, double timeout_s) {
    double end = now() + timeout_s;
    while (g_region->flag != value) {
        if (now() > end) return false;
        progressAll();
    }
    return true;
}

const uint64_t kFlagOff = offsetof(Region, flag);
const uint64_t kSinkOff = offsetof(Region, sink);

// ---------------------------------------------------------------- scenarios

// Gets both directions of every pair used below into a "warm" state:
// rail0<->rail0 has exchanged kWarmupMsgs messages each way (msg_id state advanced, provider
// handshake done), and rail0->rail0 and rail1->rail1 have each carried an RDMA WRITE.
void
warmup() {
    for (int l = 0; l < kRails; ++l)
        for (int r = 0; r < kRails; ++r)
            g_addr[l][r] = avInsert(l, r); // full mesh, like insertAllAddresses
    for (int l = 0; l < kRails; ++l)
        for (int i = 0; i < kRecvsPerRail; ++i)
            postRecv(g_rails[l], l, i);
    barrier("inserted");

    Op ops[kWarmupMsgs];
    for (int i = 0; i < kWarmupMsgs; ++i) {
        char t[32];
        snprintf(t, sizeof(t), "warmup-%d", i);
        sendMsg(ops[i], 0, g_addr[0][0], t);
    }
    for (auto &op : ops)
        if (!waitOp(op, 30) || op.err) die("warm-up send", op.err ? -op.err : -FI_ETIMEDOUT);
    if (!waitMsgs(kWarmupMsgs, 30)) die("warm-up recv", -FI_ETIMEDOUT);

    for (int rail = 0; rail < kRails; ++rail) {
        Op w;
        writeWord(w, rail, rail, 0xabcd, kSinkOff);
        if (!waitOp(w, 30) || w.err) die("warm-up write", w.err ? -w.err : -FI_ETIMEDOUT);
    }
    barrier("warm");
    logf("warm-up done: %d msgs each way on rail0<->rail0, 1 RDMA WRITE on rail0<->rail0 and "
         "rail1<->rail1, remote writes seen=%d",
         kWarmupMsgs, g_remote_writes);
    g_msgs.clear();
}

int
scenarioSend() {
    if (g_rank == 1) {
        logf("STEP reset: fi_av_remove + fi_av_insert of T's rail-0 address in my rail-0 AV");
        avRemove(0, 0);
        g_addr[0][0] = avInsert(0, 0);
        logf("re-inserted, new fi_addr=%" PRIu64 "; sending a 'reconnect handshake' on rail 0",
             g_addr[0][0]);
        Op op;
        sendMsg(op, 0, g_addr[0][0], "reconnect-handshake");
        bool ok = waitOp(op, 15);
        logf("send completion: %s err=%d prov_errno=%d", ok ? "yes" : "TIMEOUT", op.err,
             op.prov_errno);
        bool peer_ok = waitFile(g_dir + "/r0.send_result", 15);
        logf("RESULT send: T %s", peer_ok ? "survived (no abort)" : "did not report back (aborted?)");
        return 0;
    }
    logf("waiting up to 15s for messages from I (keeps progressing CQs)");
    bool got = waitMsgs(1, 15);
    logf("RESULT send: T is alive, received=%s", got ? g_msgs[0].c_str() : "nothing");
    touch(g_dir + "/r0.send_result");
    return 0;
}

int
scenarioRdmaSignal() {
    const uint64_t gen = 0x6e000000ULL;
    // Both sides: remove the control entry (rail0 AV -> peer rail0) and nothing else.
    logf("STEP 1: remove only the control entry (my rail-0 AV -> peer rail 0)");
    avRemove(0, 0);

    // Both sides: signal "my control entry is gone" by RDMA over rail1 -> peer rail1.
    logf("STEP 2: RDMA WRITE %d signal words over rail1 -> peer rail1", kSignalWrites);
    int failed = 0;
    for (int i = 1; i <= kSignalWrites; ++i) {
        Op w;
        writeWord(w, 1, 1, gen + i, kFlagOff);
        if (!waitOp(w, 15)) {
            logf("signal write %d TIMEOUT", i);
            ++failed;
            break;
        }
        if (w.err) {
            logf("signal write %d error %d prov_errno %d", i, w.err, w.prov_errno);
            ++failed;
        }
    }
    logf("signal writes posted=%d failed=%d", kSignalWrites, failed);

    logf("STEP 3: wait for the peer's final signal word");
    bool seen = waitFlag(gen + kSignalWrites, 20);
    logf("peer signal %s (flag=0x%" PRIx64 ", remote-write CQ events=%d)",
         seen ? "SEEN" : "NOT SEEN", (uint64_t)g_region->flag, g_remote_writes);
    if (!seen) return 1;

    // Both control entries are gone now; reconnect on rail 0 with fresh state on both sides.
    if (g_rank == 1) {
        logf("STEP 4: re-insert T's rail-0 address and send the reconnect handshake");
        g_addr[0][0] = avInsert(0, 0);
        Op op;
        sendMsg(op, 0, g_addr[0][0], "reconnect-handshake");
        bool ok = waitOp(op, 15);
        logf("handshake send completion: %s err=%d", ok ? "yes" : "TIMEOUT", op.err);
        bool reply = waitMsgs(1, 15);
        logf("RESULT rdma-signal: reply from T %s", reply ? g_msgs[0].c_str() : "NOT RECEIVED");
        Op more[3];
        for (int i = 0; i < 3; ++i)
            sendMsg(more[i], 0, g_addr[0][0], "post-reconnect");
        for (auto &m : more)
            waitOp(m, 15);
        barrier("done", 30);
        return reply ? 0 : 1;
    }
    logf("STEP 4: wait for I's reconnect handshake (arrives from an address no longer in my AV)");
    bool got = waitMsgs(1, 15);
    logf("handshake %s", got ? "RECEIVED" : "NOT RECEIVED");
    if (!got) return 1;
    g_addr[0][0] = avInsert(0, 0);
    Op op;
    sendMsg(op, 0, g_addr[0][0], "reconnect-reply");
    bool ok = waitOp(op, 15);
    logf("reply send completion: %s err=%d", ok ? "yes" : "TIMEOUT", op.err);
    bool more = waitMsgs(4, 15);
    logf("RESULT rdma-signal: T alive, %zu msgs after reconnect (%s)", g_msgs.size(),
         more ? "all" : "MISSING SOME");
    barrier("done", 30);
    return more ? 0 : 1;
}

int
scenarioRdmaReset() {
    if (g_rank == 1) {
        logf("STEP reset: fi_av_remove + fi_av_insert of T's rail-0 address in my rail-0 AV");
        avRemove(0, 0);
        g_addr[0][0] = avInsert(0, 0);
        logf("RDMA WRITE over the reset rail0 -> T rail0 pair");
        Op w;
        writeWord(w, 0, 0, 0x5eed, kFlagOff);
        bool ok = waitOp(w, 15);
        logf("RESULT rdma-reset: write completion %s err=%d prov_errno=%d",
             ok ? "yes" : "TIMEOUT (op still queued)", w.err, w.prov_errno);
        touch(g_dir + "/r1.reset_result");
        waitFile(g_dir + "/r0.reset_result", 20);
        return 0;
    }
    bool seen = waitFlag(0x5eed, 20);
    logf("RESULT rdma-reset: T alive, write data %s", seen ? "LANDED" : "did not land");
    touch(g_dir + "/r0.reset_result");
    waitFile(g_dir + "/r1.reset_result", 20);
    return 0;
}

} // namespace

int
main(int argc, char **argv) {
    g_t0 = now();
    std::string scenario;
    bool homogeneous = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--scenario" && i + 1 < argc) scenario = argv[++i];
        else if (a == "--dir" && i + 1 < argc) g_dir = argv[++i];
        else if (a == "--homogeneous") homogeneous = true;
    }
    const char *rank = getenv("SLURM_PROCID");
    if (!rank || scenario.empty() || g_dir.empty()) {
        fprintf(stderr,
                "usage: srun -N2 -n2 %s --scenario send|rdma-signal|rdma-reset --dir <shared dir>"
                " [--homogeneous]\n",
                argv[0]);
        return 2;
    }
    g_rank = atoi(rank);
    logf("host=%s scenario=%s homogeneous=%d libfabric=%u.%u", getenv("HOSTNAME") ?: "?",
         scenario.c_str(), homogeneous, FI_MAJOR(fi_version()), FI_MINOR(fi_version()));

    bool with_hmem = true;
    std::vector<std::string> doms = efaDomains(true);
    if (doms.size() < kRails) {
        with_hmem = false;
        doms = efaDomains(false);
    }
    if (doms.size() < kRails) die("need at least 2 EFA devices", -FI_ENODEV);

    g_region = static_cast<Region *>(aligned_alloc(4096, (sizeof(Region) + 4095) & ~4095UL));
    memset((void *)g_region, 0, sizeof(Region));
    for (int i = 0; i < kRails; ++i)
        openRail(g_rails[i], doms[i], with_hmem, homogeneous);
    logf("rails: %s, %s (FI_HMEM=%d)", doms[0].c_str(), doms[1].c_str(), with_hmem);

    publishInfo();
    readPeerInfo();
    warmup();

    int rc;
    if (scenario == "send") rc = scenarioSend();
    else if (scenario == "rdma-signal") rc = scenarioRdmaSignal();
    else if (scenario == "rdma-reset") rc = scenarioRdmaReset();
    else die("unknown scenario", -FI_EINVAL);

    logf("exit rc=%d", rc);
    fflush(stdout);
    _exit(rc); // skip teardown; some scenarios leave ops queued on purpose
}
