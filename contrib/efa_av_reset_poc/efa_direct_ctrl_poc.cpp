// SPDX-License-Identifier: Apache-2.0
//
// POC: NIXL-style control messages on an efa-direct endpoint survive one-sided AV resets.
//
// Two ranks (one per node, srun). Rank 0 is the target T, rank 1 the initiator I. Each rank opens
// one efa-direct FI_EP_RDM endpoint ("control") on its first EFA device, set up the way NIXL would
// (FI_MSG | FI_SOURCE, FI_MR_LOCAL, FI_AV_TABLE, FI_CQ_FORMAT_DATA, fi_senddata with imm data).
// With --with-rdm it also opens an efa (RDM) endpoint on the same device and RDMA-WRITEs over it,
// as NIXL's data rail 0 would.
//
// Scenarios (--scenario):
//   reset       Warm up 5 msgs each way. I removes and re-inserts T, sends: T must receive it from
//               its existing fi_addr. T removes I, I sends: T must receive it with src=NOTAVAIL.
//               T re-inserts I, I sends: T resolves I again. No abort anywhere.
//   dead        T closes its endpoint and exits. I sends: expect an error completion, not a hang.
//   rnr         T posts no receives for 3 s. I sends with --rnr-retry N (default 7 = infinite).
//               N < 7: expect REMOTE_ERROR_RNR. N = 7: the send completes once T posts receives.
//   rdm-reset   (--with-rdm implied) Both sides remove and re-insert the RDM data entry, then
//               RDMA-WRITE over it: must complete (normal provider handshake on fresh state).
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
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr size_t kMsgSize = 8192; // NIXL_LIBFABRIC_SEND_RECV_BUFFER_SIZE
constexpr int kRecvs = 32;
constexpr int kSends = 16;
constexpr uint64_t kImmCtrl = 2; // NIXL puts the msg type in the low 4 bits

int g_rank = -1;
double g_t0 = 0;
std::string g_dir;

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

#define CHK(call)               \
    do {                        \
        int _r = (call);        \
        if (_r) die(#call, _r); \
    } while (0)

struct Op {
    fi_context2 ctx;
    enum Kind { SEND, RECV, WRITE } kind;
    char *buf;
    int idx;
    std::atomic<int> done{0};
    int err = 0;
    int prov_errno = 0;
};

struct Ep {
    const char *label;
    fi_info *info = nullptr;
    fid_fabric *fabric = nullptr;
    fid_domain *domain = nullptr;
    fid_cq *cq = nullptr;
    fid_av *av = nullptr;
    fid_ep *ep = nullptr;
    fid_mr *mr = nullptr;
    char name[64] = {};
    size_t name_len = sizeof(name);
    char *region = nullptr;
    size_t region_size = 0;
    Op recv_ops[kRecvs];
    Op send_ops[kSends];
    int next_send = 0;
};

struct PeerInfo {
    char ctrl_name[64];
    size_t ctrl_len;
    char rdm_name[64];
    size_t rdm_len;
    uint64_t rdm_key;
    uint64_t rdm_addr;
};

Ep g_ctrl{"ctrl"};
Ep g_rdm{"rdm"};
bool g_with_rdm = false;
PeerInfo g_peer;
fi_addr_t g_ctrl_addr = FI_ADDR_NOTAVAIL;
fi_addr_t g_rdm_addr = FI_ADDR_NOTAVAIL;

struct Msg {
    std::string text;
    fi_addr_t src;
};
std::vector<Msg> g_msgs;
int g_remote_writes = 0;

std::string
firstEfaDomain() {
    fi_info *hints = fi_allocinfo();
    hints->caps = FI_MSG;
    hints->ep_attr->type = FI_EP_RDM;
    hints->fabric_attr->prov_name = strdup("efa");
    hints->fabric_attr->name = strdup("efa-direct");
    hints->mode = FI_CONTEXT | FI_CONTEXT2;
    hints->domain_attr->mr_mode = FI_MR_LOCAL | FI_MR_VIRT_ADDR | FI_MR_ALLOCATED | FI_MR_PROV_KEY;
    fi_info *list = nullptr;
    CHK(fi_getinfo(FI_VERSION(1, 18), nullptr, nullptr, 0, hints, &list));
    std::string d = list->domain_attr->name;
    fi_freeinfo(list);
    fi_freeinfo(hints);
    return d;
}

void
openEp(Ep &e, const std::string &domain, bool direct, size_t rnr_retry) {
    fi_info *hints = fi_allocinfo();
    hints->ep_attr->type = FI_EP_RDM;
    hints->fabric_attr->prov_name = strdup("efa");
    hints->domain_attr->name = strdup(domain.c_str());
    hints->domain_attr->threading = FI_THREAD_COMPLETION;
    if (direct) {
        // The NIXL control endpoint: messages only, host buffers.
        hints->caps = FI_MSG | FI_SOURCE | FI_LOCAL_COMM | FI_REMOTE_COMM;
        hints->fabric_attr->name = strdup("efa-direct");
        hints->mode = FI_CONTEXT | FI_CONTEXT2;
        hints->domain_attr->mr_mode =
            FI_MR_LOCAL | FI_MR_VIRT_ADDR | FI_MR_ALLOCATED | FI_MR_PROV_KEY;
    } else {
        // A NIXL data rail.
        hints->caps = FI_MSG | FI_RMA | FI_LOCAL_COMM | FI_REMOTE_COMM | FI_SOURCE;
        hints->fabric_attr->name = strdup("efa");
        hints->mode = FI_CONTEXT;
        hints->domain_attr->mr_mode =
            FI_MR_LOCAL | FI_MR_HMEM | FI_MR_VIRT_ADDR | FI_MR_ALLOCATED | FI_MR_PROV_KEY;
        hints->domain_attr->mr_key_size = 2;
    }
    CHK(fi_getinfo(FI_VERSION(1, 18), nullptr, nullptr, 0, hints, &e.info));
    fi_freeinfo(hints);
    logf("%s: fabric=%s domain=%s mode=0x%" PRIx64 " max_msg_size=%zu tx_size=%zu rx_size=%zu "
         "inject=%zu",
         e.label, e.info->fabric_attr->name, e.info->domain_attr->name, e.info->mode,
         e.info->ep_attr->max_msg_size, e.info->tx_attr->size, e.info->rx_attr->size,
         e.info->tx_attr->inject_size);

    CHK(fi_fabric(e.info->fabric_attr, &e.fabric, nullptr));
    CHK(fi_domain(e.fabric, e.info, &e.domain, nullptr));
    fi_cq_attr cq_attr = {};
    cq_attr.format = FI_CQ_FORMAT_DATA;
    cq_attr.wait_obj = FI_WAIT_NONE;
    cq_attr.size = 4096;
    CHK(fi_cq_open(e.domain, &cq_attr, &e.cq, nullptr));
    fi_av_attr av_attr = {};
    av_attr.type = FI_AV_TABLE;
    CHK(fi_av_open(e.domain, &av_attr, &e.av, nullptr));
    CHK(fi_endpoint(e.domain, e.info, &e.ep, nullptr));
    CHK(fi_ep_bind(e.ep, &e.cq->fid, FI_TRANSMIT | FI_RECV));
    CHK(fi_ep_bind(e.ep, &e.av->fid, 0));
    int ret = fi_setopt(&e.ep->fid, FI_OPT_ENDPOINT, FI_OPT_EFA_RNR_RETRY, &rnr_retry,
                        sizeof(rnr_retry));
    logf("%s: FI_OPT_EFA_RNR_RETRY=%zu -> %d", e.label, rnr_retry, ret);
    if (!direct) {
        bool unsolicited = false;
        fi_setopt(&e.ep->fid, FI_OPT_ENDPOINT, FI_OPT_EFA_USE_UNSOLICITED_WRITE_RECV,
                  &unsolicited, sizeof(unsolicited));
    }
    CHK(fi_enable(e.ep));
    CHK(fi_getname(&e.ep->fid, e.name, &e.name_len));
    size_t opt = 0, optlen = sizeof(opt);
    if (fi_getopt(&e.ep->fid, FI_OPT_ENDPOINT, FI_OPT_MAX_MSG_SIZE, &opt, &optlen) == 0)
        logf("%s: FI_OPT_MAX_MSG_SIZE=%zu", e.label, opt);

    e.region_size = kMsgSize * (kRecvs + kSends) + 4096;
    e.region = static_cast<char *>(aligned_alloc(4096, (e.region_size + 4095) & ~4095UL));
    memset(e.region, 0, e.region_size);
    uint64_t access = FI_SEND | FI_RECV;
    if (!direct) access |= FI_READ | FI_WRITE | FI_REMOTE_READ | FI_REMOTE_WRITE;
    CHK(fi_mr_reg(e.domain, e.region, e.region_size, access, 0, 0, 0, &e.mr, nullptr));
    for (int i = 0; i < kRecvs; ++i) {
        e.recv_ops[i].kind = Op::RECV;
        e.recv_ops[i].idx = i;
        e.recv_ops[i].buf = e.region + i * kMsgSize;
    }
    for (int i = 0; i < kSends; ++i) {
        e.send_ops[i].kind = Op::SEND;
        e.send_ops[i].buf = e.region + (kRecvs + i) * kMsgSize;
    }
}

void
postRecv(Ep &e, int idx) {
    Op &op = e.recv_ops[idx];
    int ret;
    while ((ret = fi_recv(e.ep, op.buf, kMsgSize, fi_mr_desc(e.mr), FI_ADDR_UNSPEC, &op.ctx)) ==
           -FI_EAGAIN)
        fi_cq_read(e.cq, nullptr, 0);
    if (ret) die("fi_recv", ret);
}

void
postAllRecvs(Ep &e) {
    for (int i = 0; i < kRecvs; ++i)
        postRecv(e, i);
}

void
progressEp(Ep &e) {
    if (!e.cq) return;
    fi_cq_data_entry ent[16];
    fi_addr_t src[16];
    ssize_t n = fi_cq_readfrom(e.cq, ent, 16, src);
    if (n == -FI_EAGAIN) return;
    if (n == -FI_EAVAIL) {
        fi_cq_err_entry err = {};
        fi_cq_readerr(e.cq, &err, 0);
        char buf[256];
        logf("%s CQ ERROR: err=%d (%s) prov_errno=%d (%s)", e.label, err.err,
             fi_strerror(err.err), err.prov_errno,
             fi_cq_strerror(e.cq, err.prov_errno, err.err_data, buf, sizeof(buf)));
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
        Op *op = reinterpret_cast<Op *>(ent[i].op_context);
        if (!op) {
            if (ent[i].flags & FI_REMOTE_CQ_DATA) ++g_remote_writes;
            continue;
        }
        if (op->kind == Op::RECV) {
            std::string m(op->buf, strnlen(op->buf, 64));
            logf("%s RECV \"%s\" len=%zu imm=0x%" PRIx64 " src_fi_addr=%s", e.label, m.c_str(),
                 ent[i].len, (uint64_t)ent[i].data,
                 src[i] == FI_ADDR_NOTAVAIL ? "NOTAVAIL" : std::to_string(src[i]).c_str());
            g_msgs.push_back({m, src[i]});
            postRecv(e, op->idx);
        } else {
            op->done = 1;
        }
    }
}

void
progressAll() {
    progressEp(g_ctrl);
    progressEp(g_rdm);
}

bool
waitFile(const std::string &path, double timeout_s) {
    double end = now() + timeout_s;
    while (now() < end) {
        if (access(path.c_str(), F_OK) == 0) return true;
        progressAll();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return false;
}

void
touch(const std::string &path) {
    std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp);
        f << "1";
    }
    rename(tmp.c_str(), path.c_str());
}

bool
barrier(const std::string &tag, double timeout_s = 90) {
    touch(g_dir + "/r" + std::to_string(g_rank) + "." + tag);
    bool ok = waitFile(g_dir + "/r" + std::to_string(1 - g_rank) + "." + tag, timeout_s);
    if (!ok) logf("barrier %s timed out", tag.c_str());
    return ok;
}

void
publishInfo() {
    PeerInfo p = {};
    memcpy(p.ctrl_name, g_ctrl.name, g_ctrl.name_len);
    p.ctrl_len = g_ctrl.name_len;
    if (g_with_rdm) {
        memcpy(p.rdm_name, g_rdm.name, g_rdm.name_len);
        p.rdm_len = g_rdm.name_len;
        p.rdm_key = fi_mr_key(g_rdm.mr);
        p.rdm_addr = reinterpret_cast<uint64_t>(g_rdm.region);
    }
    std::string path = g_dir + "/rank" + std::to_string(g_rank) + ".info";
    FILE *f = fopen((path + ".tmp").c_str(), "wb");
    fwrite(&p, sizeof(p), 1, f);
    fclose(f);
    rename((path + ".tmp").c_str(), path.c_str());
}

void
readPeerInfo() {
    std::string path = g_dir + "/rank" + std::to_string(1 - g_rank) + ".info";
    if (!waitFile(path, 120)) die("peer info file never appeared", -FI_ETIMEDOUT);
    FILE *f = fopen(path.c_str(), "rb");
    if (fread(&g_peer, sizeof(g_peer), 1, f) != 1) die("short peer info", -FI_EIO);
    fclose(f);
}

fi_addr_t
avInsert(Ep &e, const char *name) {
    fi_addr_t a = FI_ADDR_NOTAVAIL;
    int n = fi_av_insert(e.av, name, 1, &a, 0, nullptr);
    if (n != 1) die("fi_av_insert", n < 0 ? n : -FI_EOTHER);
    logf("%s: fi_av_insert -> fi_addr=%" PRIu64, e.label, a);
    return a;
}

void
avRemove(Ep &e, fi_addr_t &a) {
    CHK(fi_av_remove(e.av, &a, 1, 0));
    logf("%s: fi_av_remove fi_addr=%" PRIu64 " done", e.label, a);
    a = FI_ADDR_NOTAVAIL;
}

Op &
sendCtrl(const std::string &text) {
    Op &op = g_ctrl.send_ops[g_ctrl.next_send++ % kSends];
    op.done = 0;
    op.err = 0;
    op.prov_errno = 0;
    snprintf(op.buf, kMsgSize, "%s", text.c_str());
    int ret;
    while ((ret = fi_senddata(g_ctrl.ep, op.buf, 256, fi_mr_desc(g_ctrl.mr), kImmCtrl, g_ctrl_addr,
                              &op.ctx)) == -FI_EAGAIN)
        progressAll();
    if (ret) die("fi_senddata", ret);
    return op;
}

bool
waitOp(Op &op, double timeout_s) {
    double end = now() + timeout_s;
    while (!op.done) {
        if (now() > end) return false;
        progressAll();
    }
    return true;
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

Op &
writeRdm(uint64_t value) {
    Op &op = g_rdm.send_ops[g_rdm.next_send++ % kSends];
    op.kind = Op::WRITE;
    op.done = 0;
    op.err = 0;
    memcpy(op.buf, &value, sizeof(value));
    iovec iov = {op.buf, sizeof(uint64_t)};
    void *desc = fi_mr_desc(g_rdm.mr);
    fi_rma_iov rma = {g_peer.rdm_addr + g_rdm.region_size - 4096, sizeof(uint64_t),
                      g_peer.rdm_key};
    fi_msg_rma msg = {};
    msg.msg_iov = &iov;
    msg.desc = &desc;
    msg.iov_count = 1;
    msg.addr = g_rdm_addr;
    msg.rma_iov = &rma;
    msg.rma_iov_count = 1;
    msg.context = &op.ctx;
    msg.data = 4 | (value << 16);
    int ret;
    while ((ret = (int)fi_writemsg(g_rdm.ep, &msg, FI_REMOTE_CQ_DATA)) == -FI_EAGAIN)
        progressAll();
    if (ret) die("fi_writemsg", ret);
    return op;
}

// Both directions: kWarm messages each way on the control pair.
int
warmup() {
    constexpr int kWarm = 5;
    for (int i = 0; i < kWarm; ++i) {
        Op &op = sendCtrl("warm-" + std::to_string(i));
        if (!waitOp(op, 10) || op.err) {
            logf("warm-up send %d failed", i);
            return 1;
        }
    }
    if (!waitMsgs(kWarm, 20)) {
        logf("warm-up: only %zu msgs received", g_msgs.size());
        return 1;
    }
    logf("warm-up done: %d msgs each way", kWarm);
    return 0;
}

int
scenarioReset() {
    if (warmup()) return 1;
    barrier("warm");
    size_t base = g_msgs.size();
    if (g_rank == 1) {
        // One-sided reset by I: T keeps its entry for I.
        avRemove(g_ctrl, g_ctrl_addr);
        g_ctrl_addr = avInsert(g_ctrl, g_peer.ctrl_name);
        Op &op = sendCtrl("after-I-reset");
        bool ok = waitOp(op, 10);
        logf("send after I's reset: %s err=%d", ok ? "completed" : "TIMEOUT", op.err);
        if (!ok || op.err) return 1;
    } else {
        if (!waitMsgs(base + 1, 20)) return 1;
        if (g_msgs.back().src != g_ctrl_addr) {
            logf("FAIL: expected src=%" PRIu64, g_ctrl_addr);
            return 1;
        }
        logf("OK: message after I's one-sided reset arrived from I's existing fi_addr");
    }
    barrier("step1");
    base = g_msgs.size();
    if (g_rank == 0) avRemove(g_ctrl, g_ctrl_addr); // T forgets I entirely
    barrier("step2");
    if (g_rank == 1) {
        Op &op = sendCtrl("to-T-without-entry");
        bool ok = waitOp(op, 10);
        logf("send to T that removed us: %s err=%d", ok ? "completed" : "TIMEOUT", op.err);
        if (!ok || op.err) return 1;
    } else {
        if (!waitMsgs(base + 1, 20)) return 1;
        if (g_msgs.back().src != FI_ADDR_NOTAVAIL) {
            logf("FAIL: expected NOTAVAIL");
            return 1;
        }
        logf("OK: message from an unknown sender delivered with src=NOTAVAIL");
        g_ctrl_addr = avInsert(g_ctrl, g_peer.ctrl_name);
    }
    barrier("step3");
    base = g_msgs.size();
    if (g_rank == 1) {
        Op &op = sendCtrl("after-T-reinsert");
        if (!waitOp(op, 10) || op.err) return 1;
    } else {
        if (!waitMsgs(base + 1, 20)) return 1;
        if (g_msgs.back().src != g_ctrl_addr) {
            logf("FAIL: expected src=%" PRIu64 " after re-insert", g_ctrl_addr);
            return 1;
        }
        logf("OK: re-inserted sender resolved again");
        Op &op = sendCtrl("reply-from-T");
        if (!waitOp(op, 10) || op.err) return 1;
    }
    if (g_rank == 1 && !waitMsgs(base + 1, 20)) return 1;
    barrier("done");
    logf("PASS reset");
    return 0;
}

int
scenarioDead() {
    if (warmup()) return 1;
    barrier("warm");
    if (g_rank == 0) {
        fi_close(&g_ctrl.ep->fid);
        logf("closed control endpoint");
        touch(g_dir + "/r0.closed");
        _exit(0);
    }
    if (!waitFile(g_dir + "/r0.closed", 60)) return 1;
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    double t = now();
    Op &op = sendCtrl("to-dead-peer");
    bool ok = waitOp(op, 60);
    logf("send to closed endpoint: %s after %.3fs err=%d (%s) prov_errno=%d",
         ok ? "completed" : "TIMEOUT", now() - t, op.err, fi_strerror(op.err), op.prov_errno);
    if (!ok) return 1;
    if (!op.err) {
        logf("FAIL: send to a closed endpoint completed without error");
        return 1;
    }
    logf("PASS dead");
    return 0;
}

int
scenarioRnr(size_t rnr_retry) {
    // Receives are not pre-posted in this scenario; T posts them after 3 s.
    barrier("ready");
    if (g_rank == 0) {
        // Post receives only well after I's send is on the wire.
        if (!waitFile(g_dir + "/r1.sent", 120)) return 1;
        std::this_thread::sleep_for(std::chrono::seconds(3));
        postAllRecvs(g_ctrl);
        logf("posted receives");
        if (rnr_retry >= 7 && !waitMsgs(1, 30)) return 1;
        barrier("done", 60);
        logf("PASS rnr (T)");
        return 0;
    }
    postAllRecvs(g_ctrl);
    double t = now();
    Op &op = sendCtrl("rnr-probe");
    touch(g_dir + "/r1.sent");
    bool ok = waitOp(op, 120);
    logf("send with no receives posted at T: %s after %.3fs err=%d (%s) prov_errno=%d",
         ok ? "completed" : "TIMEOUT", now() - t, op.err, fi_strerror(op.err), op.prov_errno);
    barrier("done", 60);
    if (!ok) return 1;
    if (rnr_retry >= 7 ? op.err != 0 : op.err == 0) return 1;
    logf("PASS rnr");
    return 0;
}

int
scenarioRdmReset() {
    if (warmup()) return 1;
    {
        Op &op = writeRdm(0x1111);
        if (!waitOp(op, 15) || op.err) {
            logf("warm-up RDMA write failed");
            return 1;
        }
    }
    barrier("warm");
    // Both sides drop and re-add the data entry (what a full close + reconnect does).
    avRemove(g_rdm, g_rdm_addr);
    barrier("removed");
    g_rdm_addr = avInsert(g_rdm, g_peer.rdm_name);
    barrier("reinserted");
    double t = now();
    Op &op = writeRdm(0x2222);
    bool ok = waitOp(op, 15);
    logf("RDMA write after both sides reset: %s after %.3fs err=%d", ok ? "completed" : "TIMEOUT",
         now() - t, op.err);
    barrier("done");
    if (!ok || op.err) return 1;
    logf("PASS rdm-reset");
    return 0;
}

} // namespace

int
main(int argc, char **argv) {
    g_t0 = now();
    std::string scenario;
    size_t rnr_retry = 7;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--scenario" && i + 1 < argc)
            scenario = argv[++i];
        else if (a == "--dir" && i + 1 < argc)
            g_dir = argv[++i];
        else if (a == "--rnr-retry" && i + 1 < argc)
            rnr_retry = strtoul(argv[++i], nullptr, 0);
        else if (a == "--with-rdm")
            g_with_rdm = true;
    }
    const char *r = getenv("SLURM_PROCID");
    g_rank = r ? atoi(r) : -1;
    if (g_rank < 0 || scenario.empty() || g_dir.empty()) {
        fprintf(stderr,
                "usage: srun -N2 -n2 %s --scenario reset|dead|rnr|rdm-reset --dir <shared dir> "
                "[--rnr-retry N] [--with-rdm]\n",
                argv[0]);
        return 2;
    }
    if (scenario == "rdm-reset") g_with_rdm = true;
    char host[256] = {};
    gethostname(host, sizeof(host) - 1);
    logf("host=%s scenario=%s libfabric=%u.%u", host, scenario.c_str(), FI_MAJOR(fi_version()),
         FI_MINOR(fi_version()));

    std::string domain = firstEfaDomain();
    openEp(g_ctrl, domain, true, rnr_retry);
    if (g_with_rdm) openEp(g_rdm, domain, false, 7);
    if (scenario != "rnr") postAllRecvs(g_ctrl);
    if (g_with_rdm) postAllRecvs(g_rdm);

    publishInfo();
    readPeerInfo();
    g_ctrl_addr = avInsert(g_ctrl, g_peer.ctrl_name);
    if (g_with_rdm) g_rdm_addr = avInsert(g_rdm, g_peer.rdm_name);
    barrier("inserted");

    int rc = 1;
    if (scenario == "reset")
        rc = scenarioReset();
    else if (scenario == "dead")
        rc = scenarioDead();
    else if (scenario == "rnr")
        rc = scenarioRnr(rnr_retry);
    else if (scenario == "rdm-reset")
        rc = scenarioRdmReset();
    else
        die("unknown scenario", -FI_EINVAL);
    logf("exit %d", rc);
    fflush(stdout);
    _exit(rc);
}
