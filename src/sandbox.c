// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"
#include <time.h>
#include <dirent.h>
#include <elf.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <termios.h>

// --- Out-of-Process Security Supervisor (--sandbox / --sandbox-strict) ---
// Runs in a SEPARATE OS process (memory untouchable by guest) with ZERO IP-range bypass!
// Primary backend (Linux 5.9+): SECCOMP_RET_USER_NOTIF + ADDFD + pidfd_getfd.
// Fallback backend (v4.2.0, Linux < 5.9 / VROOT_SANDBOX_BACKEND=ptrace): SECCOMP_RET_TRACE +
// PTRACE_SEIZE + PTRACE_O_TRACESECCOMP + AArch64 NT_ARM_SYSTEM_CALL=-1.
// Both backends share the exact same BPF policy builder, path/network policy core, and
// supervisor-emulated Category A/B syscall dispatcher.

#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE 0x7ff00000U
#endif
#define VROOT_TRACE_EVENT_SYSCALL 0x0001U
#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#ifndef PTRACE_LISTEN
#define PTRACE_LISTEN 0x4208
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#endif
#ifndef PTRACE_SETREGSET
#define PTRACE_SETREGSET 0x4205
#endif
#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif
#ifndef PTRACE_O_TRACEFORK
#define PTRACE_O_TRACEFORK 0x00000002
#endif
#ifndef PTRACE_O_TRACEVFORK
#define PTRACE_O_TRACEVFORK 0x00000004
#endif
#ifndef PTRACE_O_TRACECLONE
#define PTRACE_O_TRACECLONE 0x00000008
#endif
#ifndef PTRACE_O_TRACEEXEC
#define PTRACE_O_TRACEEXEC 0x00000010
#endif
#ifndef PTRACE_O_TRACESECCOMP
#define PTRACE_O_TRACESECCOMP 0x00000080
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL 0x00100000
#endif
#ifndef PTRACE_EVENT_FORK
#define PTRACE_EVENT_FORK 1
#endif
#ifndef PTRACE_EVENT_VFORK
#define PTRACE_EVENT_VFORK 2
#endif
#ifndef PTRACE_EVENT_CLONE
#define PTRACE_EVENT_CLONE 3
#endif
#ifndef PTRACE_EVENT_EXEC
#define PTRACE_EVENT_EXEC 4
#endif
#ifndef PTRACE_EVENT_SECCOMP
#define PTRACE_EVENT_SECCOMP 7
#endif
#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif
#ifndef MREMAP_FIXED
#define MREMAP_FIXED 2
#endif
#ifndef MAP_FIXED
#define MAP_FIXED 0x10
#endif

// Pre-faulted 64 KiB (16 x 4 KiB) PROT_READ multi-slot scratch region for SECCOMP_RET_TRACE
#define PT_SCRATCH_SLOTS   16
#define PT_SCRATCH_SLOT_SZ 4096U
#define PT_SCRATCH_TOTAL   (PT_SCRATCH_SLOTS * PT_SCRATCH_SLOT_SZ)

uintptr_t g_pt_scratch_lo = 0;
uintptr_t g_pt_scratch_hi = 0;

// Portable Linux AArch64 user_pt_regs layout (matches kernel struct user_pt_regs across Bionic/musl/glibc)
struct vroot_pt_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

enum sup_backend_kind {
    SUP_BACKEND_NONE   = 0,
    SUP_BACKEND_UNOTIF = 1,
    SUP_BACKEND_PTRACE = 2,
};

struct sup_ctx {
    enum sup_backend_kind kind;
    int nfd;       /* >= 0 for USER_NOTIF, -1 for PTRACE */
    uint64_t id;   /* notif req.id for USER_NOTIF, 0 for PTRACE */
    pid_t tid;     /* requesting guest task TID */
};

struct sup_backend_ops {
    enum sup_backend_kind kind;
    const char *name;
    int (*check_valid)(const struct sup_ctx *ctx);
    int (*read_mem)(const struct sup_ctx *ctx, uint64_t addr, void *out, size_t sz);
    int (*write_mem)(const struct sup_ctx *ctx, uint64_t addr, const void *buf, size_t sz);
    int (*read_str)(const struct sup_ctx *ctx, uint64_t addr, char *out, size_t maxsz);
};

enum sup_verdict_kind {
    SUP_VERDICT_UNHANDLED = 0,
    SUP_VERDICT_REPLY     = 1,
    SUP_VERDICT_CONTINUE  = 2,
    SUP_VERDICT_PIN_EMPTY = 3,
};

struct sup_verdict {
    enum sup_verdict_kind kind;
    int64_t val;
    int32_t err; /* negative errno or 0 */
};
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND (1UL << 1)
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_inotify_add_watch
#define __NR_inotify_add_watch 27
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#ifndef PR_SET_DUMPABLE
#define PR_SET_DUMPABLE 4
#endif
#ifndef PR_SET_PDEATHSIG
#define PR_SET_PDEATHSIG 1
#endif
#ifndef SO_DOMAIN
#define SO_DOMAIN 39
#endif

static volatile pid_t g_sup_child_pgid = 0;
static volatile sig_atomic_t g_sup_ckpt_requested = 0;

static void sup_forward_term(int sig) {
    pid_t pg = g_sup_child_pgid;
    if (pg > 0) {
        (void)kill(-pg, sig);
        if (sig == SIGTERM || sig == SIGINT || sig == SIGHUP) (void)kill(-pg, SIGCONT);
    }
}

static void sup_on_ckpt_sig(int sig) {
    (void)sig;
    g_sup_ckpt_requested = 1;
}

static void sup_sigchld_noop(int sig) { (void)sig; }

static uint64_t sup_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int sup_canon_parent_leaf(const char *in, char *out, size_t osz) {
    if (!in || in[0] != '/' || !out || osz < 4) return -1;
    const char *sl = strrchr(in, '/');
    if (!sl || !sl[1]) return -1;
    const char *leaf = sl + 1;
    if (strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) return -1;
    char pdir[MAX_PATH];
    if (sl == in) {
        pdir[0] = '/'; pdir[1] = '\0';
    } else {
        size_t plen = (size_t)(sl - in);
        if (plen >= sizeof(pdir)) return -1;
        memcpy(pdir, in, plen);
        pdir[plen] = '\0';
    }
    char rp[MAX_PATH];
    if (!realpath(pdir, rp)) {
        snprintf(rp, sizeof(rp), "%s", pdir);
    }
    size_t rlen = strlen(rp);
    int n;
    if (rlen == 1 && rp[0] == '/') {
        n = snprintf(out, osz, "/%s", leaf);
    } else {
        n = snprintf(out, osz, "%s/%s", rp, leaf);
    }
    return (n > 0 && (size_t)n < osz) ? 0 : -1;
}

// Fixed Linux AArch64 kernel ABI struct sizes (raw syscalls bypass libc struct padding!)
#define K_STAT_SZ   128
#define K_STATX_SZ  256
#define K_STATFS_SZ 120

#define SUP_RO_CACHE_SZ 64
struct sup_ro_cache_entry {
    uint64_t gen;
    uint64_t hash;
    int follow;
    int is_symlink;
    int is_upper;
    char raw[MAX_PATH];
    char rel[MAX_PATH];
    char canon[MAX_PATH];
};

#define SUP_MAX_OWN_PTS 32
struct sup_bound_endpoint {
    uint16_t port;
    uint16_t family;    /* AF_INET or AF_INET6 */
    int socktype;       /* SOCK_STREAM, SOCK_DGRAM, etc. */
    uint32_t v4_ip;     /* host-order IPv4 (0 = INADDR_ANY) */
    int is_v6_any;      /* 1 if :: */
    int is_v6_loop;     /* 1 if ::1 */
};

struct sandbox_policy {
    char rootfs[MAX_PATH];
    size_t rootfs_len;
    int rootfs_fd;
    char upper[MAX_PATH];
    size_t upper_len;
    int upper_fd;
    char meta_dir[MAX_PATH];
    size_t meta_dir_len;
    char dedup_dir[MAX_PATH];
    size_t dedup_dir_len;
    int dedup_fd;
    char sock_dir[128];
    size_t sock_dir_len;
    int sock_dir_fd;
    struct bind_mount binds[MAX_BIND_MOUNTS];
    int bind_fds[MAX_BIND_MOUNTS];
    int bind_count;
    pid_t root_child_pid;
    pid_t sup_pid;
    int debug;
    int log_blocks;
    int gpu;
    int no_net;
    int read_only;
    int pids_limit;
    int sandbox_mode;
    int backend; /* enum sup_backend_kind */
    uint64_t pt_scratch_lo;
    uint64_t pt_scratch_hi;
    int has_openat2;
    uint64_t audit_seen[10];
    // Supervisor-private cache generation (never shared with guest memory / g_ovl_shm!)
    uint64_t ro_cache_gen;
    struct sup_ro_cache_entry ro_cache[SUP_RO_CACHE_SZ];
    uint16_t allow_ports[MAX_LOOPBACK_PORTS];
    int allow_port_count;
    struct sup_bound_endpoint bound_eps[MAX_LOOPBACK_PORTS];
    int bound_ep_count;
    uint16_t published_ports[MAX_LOOPBACK_PORTS];
    int published_port_count;
    int own_pts_nums[SUP_MAX_OWN_PTS];
    int own_pts_count;
    // Supervisor-mediated one-shot live checkpoint authorization (Mini-CRIU v6)
    int ckpt_active;
    int ckpt_ctl_used;
    int ckpt_out_used;
    uint64_t ckpt_armed_ms;
    char ckpt_ctl_path[MAX_PATH];
    char ckpt_done_path[MAX_PATH];
    char ckpt_out_path[MAX_PATH];
};

static void sup_add_port_unique(uint16_t *arr, int *cnt, uint16_t port) {
    if (port == 0) return;
    for (int i = 0; i < *cnt; i++) {
        if (arr[i] == port) return;
    }
    if (*cnt < MAX_LOOPBACK_PORTS) {
        arr[(*cnt)++] = port;
    }
}

static void sup_add_own_pts(struct sandbox_policy *pol, int ptn) {
    if (!pol || ptn < 0) return;
    for (int i = 0; i < pol->own_pts_count; i++) {
        if (pol->own_pts_nums[i] == ptn) return;
    }
    if (pol->own_pts_count < SUP_MAX_OWN_PTS) {
        pol->own_pts_nums[pol->own_pts_count++] = ptn;
    }
}

static int sup_pts_allowed(const struct sandbox_policy *pol, const char *canon) {
    if (!pol || !canon || strncmp(canon, "/dev/pts/", 9) != 0) return 0;
    const char *p = canon + 9;
    if (*p < '0' || *p > '9') return 0;
    unsigned long v = 0;
    while (*p >= '0' && *p <= '9') {
        if (v > 1000000UL) return 0;
        v = v * 10UL + (unsigned long)(*p - '0');
        p++;
    }
    if (*p != '\0') return 0;
    for (int i = 0; i < pol->own_pts_count; i++) {
        if (pol->own_pts_nums[i] == (int)v) return 1;
    }
    return 0;
}

static int sup_is_upper_sidecar(const struct sandbox_policy *pol, const char *canon) {
    if (!pol || pol->upper_len == 0 || !canon) return 0;
    if (strncmp(canon, pol->upper, pol->upper_len) != 0) return 0;
    const char *tail = canon + pol->upper_len;
    return (strcmp(tail, "/.vroot_meta") == 0 || strcmp(tail, "/.wh..wh..shm") == 0);
}

static int sup_is_vroot_hl_dir(const struct sandbox_policy *pol, const char *canon) {
    if (!pol || pol->upper_len == 0 || !canon) return 0;
    if (strncmp(canon, pol->upper, pol->upper_len) != 0) return 0;
    return strcmp(canon + pol->upper_len, "/.vroot_hl") == 0;
}

static int sup_is_vroot_hl_any(const struct sandbox_policy *pol, const char *canon) {
    if (!pol || pol->upper_len == 0 || !canon) return 0;
    if (strncmp(canon, pol->upper, pol->upper_len) != 0) return 0;
    const char *tail = canon + pol->upper_len;
    return (strcmp(tail, "/.vroot_hl") == 0 || strncmp(tail, "/.vroot_hl/", 11) == 0);
}

static int sup_path_is_reg_nofollow(int pdir, const char *leaf) {
    uint8_t kbuf[K_STAT_SZ];
    if (syscall(__NR_newfstatat, pdir, leaf, kbuf, AT_SYMLINK_NOFOLLOW) != 0) return 0;
    uint32_t st_mode = 0;
    memcpy(&st_mode, kbuf + 16, sizeof(st_mode));
    return S_ISREG(st_mode) ? 1 : 0;
}

static int sup_is_vmeta_grow_open(const struct sandbox_policy *pol, const char *canon,
                                  uint64_t ip, uint64_t lr, int flags) {
    // Allow ONLY in-process vmeta_open_backing_svc(O_RDWR|O_RDONLY) on <meta_dir>/.vroot_meta (or <upper>/.vroot_meta
    // when --meta-dir is unset) for >2048 auto-grow: never O_CREAT/O_TRUNC/O_EXCL, always O_NOFOLLOW|O_CLOEXEC,
    // and caller PC/LR must belong to vroot's internal syscall gate (never raw guest svc #0!).
    if (!pol || !canon) return 0;
    if (pol->read_only && (flags & O_ACCMODE) != O_RDONLY) return 0;
    if ((flags & (O_CREAT | O_TRUNC | O_EXCL)) != 0) return 0;
    if ((flags & (O_NOFOLLOW | O_CLOEXEC)) != (O_NOFOLLOW | O_CLOEXEC)) return 0;
    uint64_t lo = (uint64_t)(uintptr_t)real_svc_start;
    uint64_t hi = (uint64_t)(uintptr_t)real_svc_end;
    if (ip < lo || ip > hi) return 0;
    if (pol->backend == SUP_BACKEND_PTRACE) {
        if (!lr || !g_self_lo || !g_self_hi || lr < g_self_lo || lr >= g_self_hi) return 0;
    } else if (lr != 0) {
        if (!g_self_lo || !g_self_hi || lr < g_self_lo || lr >= g_self_hi) return 0;
    }
    if (pol->meta_dir_len > 0) {
        if (strncmp(canon, pol->meta_dir, pol->meta_dir_len) != 0) return 0;
        return strcmp(canon + pol->meta_dir_len, "/.vroot_meta") == 0;
    }
    if (pol->upper_len > 0) {
        if (strncmp(canon, pol->upper, pol->upper_len) != 0) return 0;
        return strcmp(canon + pol->upper_len, "/.vroot_meta") == 0;
    }
    return 0;
}

static int sup_tid_in_root_tgid(const struct sandbox_policy *pol, pid_t tid) {
    if (!pol || pol->root_child_pid <= 0 || tid <= 0) return 0;
    if (tid == pol->root_child_pid) return 1;
    char spath[64];
    snprintf(spath, sizeof(spath), "/proc/%d/status", (int)tid);
    int fd = open(spath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char *p = strstr(buf, "Tgid:");
    if (!p) return 0;
    p += 5;
    while (*p == ' ' || *p == '\t') p++;
    return (pid_t)atoi(p) == pol->root_child_pid;
}

static void sup_arm_and_forward_ckpt(struct sandbox_policy *pol) {
    g_sup_ckpt_requested = 0;
    if (!pol || !pol->ckpt_ctl_path[0] || pol->root_child_pid <= 0) return;
    pol->ckpt_out_path[0] = '\0';
    int is_gpu_resume = 0;
    int cfd = open(pol->ckpt_ctl_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd >= 0) {
        char raw_out[MAX_PATH];
        ssize_t n = read(cfd, raw_out, sizeof(raw_out) - 1);
        close(cfd);
        if (n > 0) {
            raw_out[n] = '\0';
            if (strncmp(raw_out, "GPU_RESUME", 10) == 0 &&
                (raw_out[10] == '\0' || raw_out[10] == '\n' || raw_out[10] == '\r')) {
                is_gpu_resume = 1;
            } else {
                // Line 1 is ckpt_out_path; trailing lines may carry host VW_HOLD/STAY_FROZEN/HOLD/GPU_HOLD hints for checkpoint.c.
                for (ssize_t i = 0; i < n; i++) {
                    if (raw_out[i] == '\n' || raw_out[i] == '\r') {
                        raw_out[i] = '\0';
                        n = i;
                        break;
                    }
                }
                while (n > 0 && raw_out[n - 1] == ' ') {
                    raw_out[--n] = '\0';
                }
                if (n > 0) {
                    (void)sup_canon_parent_leaf(raw_out, pol->ckpt_out_path, sizeof(pol->ckpt_out_path));
                }
            }
        }
    }
    if (!is_gpu_resume) {
        pol->ckpt_active = 1;
        pol->ckpt_ctl_used = 0;
        pol->ckpt_out_used = 0;
        pol->ckpt_armed_ms = sup_now_ms();
    } else {
        pol->ckpt_active = 0;
    }
    (void)kill(pol->root_child_pid, VROOT_CKPT_SIG);
}

static int sup_is_ckpt_allowed_open(struct sandbox_policy *pol, pid_t rpid,
                                    const char *canon, uint64_t ip, uint64_t lr,
                                    int flags, int *ckpt_kind_out) {
    if (ckpt_kind_out) *ckpt_kind_out = 0;
    if (!pol || !pol->ckpt_active || !canon) return 0;
    if (sup_now_ms() - pol->ckpt_armed_ms > 30000ULL) {
        pol->ckpt_active = 0;
        pol->ckpt_ctl_used = 1;
        pol->ckpt_out_used = 1;
        pol->ckpt_out_path[0] = '\0';
        return 0;
    }
    uint64_t lo = (uint64_t)(uintptr_t)real_svc_ckpt_start;
    uint64_t hi = (uint64_t)(uintptr_t)real_svc_ckpt_end;
    if (ip < lo || ip > hi) return 0;
    if (pol->backend == SUP_BACKEND_PTRACE) {
        if (!lr || !g_self_lo || !g_self_hi || lr < g_self_lo || lr >= g_self_hi) return 0;
    } else if (lr != 0) {
        if (!g_self_lo || !g_self_hi || lr < g_self_lo || lr >= g_self_hi) return 0;
    }
    if ((flags & O_NOFOLLOW) == 0) return 0;
    if (!sup_tid_in_root_tgid(pol, rpid)) return 0;

    if (!pol->ckpt_ctl_used && pol->ckpt_ctl_path[0] && strcmp(canon, pol->ckpt_ctl_path) == 0) {
        if ((flags & O_ACCMODE) != O_RDONLY) return 0;
        if ((flags & (O_NOFOLLOW | O_CLOEXEC)) != (O_NOFOLLOW | O_CLOEXEC)) return 0;
        if ((flags & ~(O_ACCMODE | O_NOFOLLOW | O_CLOEXEC)) != 0) return 0;
        pol->ckpt_ctl_used = 1;
        if (ckpt_kind_out) *ckpt_kind_out = 1;
        return 1;
    }
    if (!pol->ckpt_out_used && pol->ckpt_out_path[0] && strcmp(canon, pol->ckpt_out_path) == 0) {
        if ((flags & O_ACCMODE) != O_RDWR) return 0;
        if ((flags & (O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)) !=
            (O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)) return 0;
        if ((flags & ~(O_ACCMODE | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)) != 0) return 0;
        pol->ckpt_out_used = 1;
        if (ckpt_kind_out) *ckpt_kind_out = 2;
        return 1;
    }
    if (pol->ckpt_done_path[0] && strcmp(canon, pol->ckpt_done_path) == 0) {
        if ((flags & O_ACCMODE) != O_WRONLY) return 0;
        if ((flags & (O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)) !=
            (O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)) return 0;
        if ((flags & ~(O_ACCMODE | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)) != 0) return 0;
        if (ckpt_kind_out) *ckpt_kind_out = 3;
        pol->ckpt_active = 0;
        pol->ckpt_ctl_used = 1;
        pol->ckpt_out_used = 1;
        pol->ckpt_out_path[0] = '\0';
        return 1;
    }
    return 0;
}

static void sup_add_bound_endpoint(struct sandbox_policy *pol, const struct sup_bound_endpoint *ep) {
    if (!pol || !ep || ep->port == 0) return;
    for (int i = 0; i < pol->bound_ep_count; i++) {
        const struct sup_bound_endpoint *e = &pol->bound_eps[i];
        if (e->port == ep->port && e->family == ep->family && e->socktype == ep->socktype &&
            e->v4_ip == ep->v4_ip && e->is_v6_any == ep->is_v6_any && e->is_v6_loop == ep->is_v6_loop) {
            return;
        }
    }
    if (pol->bound_ep_count < MAX_LOOPBACK_PORTS) {
        pol->bound_eps[pol->bound_ep_count++] = *ep;
    }
}

static int sup_parse_bound_endpoint(const struct sockaddr_storage *bss, size_t blen,
                                    int socktype, struct sup_bound_endpoint *out) {
    memset(out, 0, sizeof(*out));
    out->socktype = socktype;
    if (bss->ss_family == AF_INET && blen >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)bss;
        out->family = AF_INET;
        out->port = ntohs(s4->sin_port);
        out->v4_ip = ntohl(s4->sin_addr.s_addr);
        return out->port != 0;
    }
    if (bss->ss_family == AF_INET6 && blen >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)bss;
        const uint8_t *b = s6->sin6_addr.s6_addr;
        out->family = AF_INET6;
        out->port = ntohs(s6->sin6_port);
        int z15 = 1;
        for (int i = 0; i < 15; i++) {
            if (b[i] != 0) { z15 = 0; break; }
        }
        if (z15 && b[15] == 0) out->is_v6_any = 1;
        else if (z15 && b[15] == 1) out->is_v6_loop = 1;
        else {
            int v4m = 1;
            for (int i = 0; i < 10; i++) {
                if (b[i] != 0) { v4m = 0; break; }
            }
            if (v4m && b[10] == 0xff && b[11] == 0xff) {
                out->v4_ip = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                             ((uint32_t)b[14] << 8) | (uint32_t)b[15];
            }
        }
        return out->port != 0;
    }
    return 0;
}

static void sup_record_bound_socket(struct sandbox_policy *pol, int sfd, int dom) {
    if (dom != AF_INET && dom != AF_INET6) return;
    struct sockaddr_storage bss;
    socklen_t blen = sizeof(bss);
    memset(&bss, 0, sizeof(bss));
    if (getsockname(sfd, (struct sockaddr *)&bss, &blen) != 0) return;
    int stype = 0;
    socklen_t stl = sizeof(stype);
    (void)getsockopt(sfd, SOL_SOCKET, SO_TYPE, &stype, &stl);
    struct sup_bound_endpoint ep;
    if (sup_parse_bound_endpoint(&bss, (size_t)blen, stype, &ep)) {
        sup_add_bound_endpoint(pol, &ep);
    }
}

static int sup_is_loopback_sockaddr(const struct sockaddr_storage *ss, size_t alen,
                                    uint16_t *port_out, uint32_t *v4_out, int *is_v6_out) {
    *port_out = 0;
    *v4_out = 0;
    *is_v6_out = 0;
    if (ss->ss_family == AF_INET && alen >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        uint32_t ip_h = ntohl(s4->sin_addr.s_addr);
        *port_out = ntohs(s4->sin_port);
        *v4_out = ip_h;
        // 127.0.0.0/8 or 0.0.0.0 (Linux routes connect(0.0.0.0) to loopback!)
        return ((ip_h >> 24) == 127U || ip_h == 0U);
    }
    if (ss->ss_family == AF_INET6 && alen >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        const uint8_t *b = s6->sin6_addr.s6_addr;
        *port_out = ntohs(s6->sin6_port);
        *is_v6_out = 1;
        int z15 = 1;
        for (int i = 0; i < 15; i++) {
            if (b[i] != 0) { z15 = 0; break; }
        }
        // ::1 or :: (Linux routes connect(::) to ::1!)
        if (z15 && (b[15] == 1 || b[15] == 0)) return 1;
        // IPv4-mapped ::ffff:127.x.x.x or ::ffff:0.0.0.0
        int v4m = 1;
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) { v4m = 0; break; }
        }
        if (v4m && b[10] == 0xff && b[11] == 0xff) {
            uint32_t ip_h = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                            ((uint32_t)b[14] << 8) | (uint32_t)b[15];
            *v4_out = ip_h;
            return ((ip_h >> 24) == 127U || ip_h == 0U);
        }
    }
    return 0;
}

static int sup_loopback_connect_allowed_ex(const struct sandbox_policy *pol, int socktype,
                                           const struct sockaddr_storage *ss, size_t alen,
                                           char *desc_out, size_t desc_sz) {
    uint16_t port = 0;
    uint32_t v4_h = 0;
    int is_v6 = 0;
    if (!sup_is_loopback_sockaddr(ss, alen, &port, &v4_h, &is_v6)) {
        return 1;
    }
    if (port == 0) return 1;
    // Allow Ubuntu/systemd-resolved local DNS stub (127.0.0.53:53)
    if (v4_h == 0x7f000035U && port == 53) return 1;
    // C-03: Match exact (protocol, bound IP/family, port) tuple — UDP bind never unlocks TCP,
    // and binding 127.0.0.2:P never unlocks 127.0.0.1:P or [::1]:P!
    uint32_t eff_v4 = (v4_h == 0 && (!is_v6 || ss->ss_family == AF_INET)) ? 0x7f000001U : v4_h;
    int dst_is_v6_native = (is_v6 && v4_h == 0);
    for (int i = 0; i < pol->bound_ep_count; i++) {
        const struct sup_bound_endpoint *ep = &pol->bound_eps[i];
        if (ep->port != port) continue;
        if (socktype != 0 && ep->socktype != 0 && ep->socktype != socktype) continue;
        if (dst_is_v6_native) {
            if (ep->family == AF_INET6 && (ep->is_v6_loop || ep->is_v6_any)) return 1;
        } else {
            if (ep->family == AF_INET) {
                if (ep->v4_ip == 0 || ep->v4_ip == eff_v4) return 1;
            } else if (ep->family == AF_INET6) {
                if (ep->is_v6_any || (ep->v4_ip != 0 && ep->v4_ip == eff_v4)) return 1;
            }
        }
    }
    for (int i = 0; i < pol->allow_port_count; i++) {
        if (pol->allow_ports[i] == port) return 1;
    }
    if (desc_out && desc_sz > 0) {
        if (is_v6 && v4_h == 0) {
            snprintf(desc_out, desc_sz, "[::1]:%u", (unsigned)port);
        } else {
            snprintf(desc_out, desc_sz, "%u.%u.%u.%u:%u",
                     (unsigned)((v4_h >> 24) & 0xff), (unsigned)((v4_h >> 16) & 0xff),
                     (unsigned)((v4_h >> 8) & 0xff), (unsigned)(v4_h & 0xff), (unsigned)port);
        }
    }
    return 0;
}

static __attribute__((unused)) int sup_loopback_connect_allowed(const struct sandbox_policy *pol,
                                        const struct sockaddr_storage *ss, size_t alen,
                                        char *desc_out, size_t desc_sz) {
    return sup_loopback_connect_allowed_ex(pol, 0, ss, alen, desc_out, desc_sz);
}

static int sup_is_published_udp_reply(const struct sandbox_policy *pol, int sfd,
                                      const struct sockaddr_storage *dst_ss, size_t dst_len) {
    if (!pol || pol->published_port_count <= 0 || sfd < 0) return 0;
    uint16_t dport = 0;
    uint32_t dv4 = 0;
    int dis_v6 = 0;
    if (!sup_is_loopback_sockaddr(dst_ss, dst_len, &dport, &dv4, &dis_v6)) return 0;
    // Only permit replying to client ephemeral ports (never host service ports < 32768).
    if (dport < 32768U) return 0;
    int stype = 0;
    socklen_t stl = sizeof(stype);
    if (getsockopt(sfd, SOL_SOCKET, SO_TYPE, &stype, &stl) != 0 || stype != SOCK_DGRAM) return 0;
    struct sockaddr_storage lss;
    socklen_t llen = sizeof(lss);
    memset(&lss, 0, sizeof(lss));
    if (getsockname(sfd, (struct sockaddr *)&lss, &llen) != 0) return 0;
    uint16_t lport = 0;
    if (lss.ss_family == AF_INET && llen >= sizeof(struct sockaddr_in)) {
        lport = ntohs(((const struct sockaddr_in *)&lss)->sin_port);
    } else if (lss.ss_family == AF_INET6 && llen >= sizeof(struct sockaddr_in6)) {
        lport = ntohs(((const struct sockaddr_in6 *)&lss)->sin6_port);
    }
    if (lport == 0) return 0;
    for (int i = 0; i < pol->published_port_count; i++) {
        if (pol->published_ports[i] == lport) return 1;
    }
    return 0;
}

// Walk a validated canonical path component-by-component from its pre-opened anchor root_fd
// using O_DIRECTORY | O_NOFOLLOW at every ancestor directory. Closes symlink-swap TOCTOU races
// inside guest-writable trees (upper/, binds/, sock_dir/) without relying on __NR_openat2
// (which Android app seccomp kills with SIGSYS).
static int safe_resolve_confined(const struct sandbox_policy *pol, const char *canon,
                                 int *dir_fd_out, int *need_close_out,
                                 char *leaf_out, size_t leaf_sz) {
    int root_fd = -1;
    const char *rel = NULL;

    if (pol->upper_len > 0 && pol->upper_fd >= 0 &&
        strncmp(canon, pol->upper, pol->upper_len) == 0 &&
        (canon[pol->upper_len] == '\0' || canon[pol->upper_len] == '/')) {
        root_fd = pol->upper_fd;
        rel = canon + pol->upper_len;
    } else {
        size_t best_hl = 0;
        for (int i = 0; i < pol->bind_count; i++) {
            size_t hl = strlen(pol->binds[i].host_prefix);
            if (pol->bind_fds[i] >= 0 && hl > best_hl &&
                strncmp(canon, pol->binds[i].host_prefix, hl) == 0 &&
                (canon[hl] == '\0' || canon[hl] == '/')) {
                best_hl = hl;
                root_fd = pol->bind_fds[i];
                rel = canon + hl;
            }
        }
    }
    if (root_fd < 0 && pol->rootfs_len > 0 && pol->rootfs_fd >= 0 &&
        strncmp(canon, pol->rootfs, pol->rootfs_len) == 0 &&
        (canon[pol->rootfs_len] == '\0' || canon[pol->rootfs_len] == '/')) {
        root_fd = pol->rootfs_fd;
        rel = canon + pol->rootfs_len;
    }
    if (root_fd < 0 && pol->dedup_dir_len > 0 && pol->dedup_fd >= 0 &&
        strncmp(canon, pol->dedup_dir, pol->dedup_dir_len) == 0 &&
        (canon[pol->dedup_dir_len] == '\0' || canon[pol->dedup_dir_len] == '/')) {
        root_fd = pol->dedup_fd;
        rel = canon + pol->dedup_dir_len;
    }
    if (root_fd < 0 && pol->sock_dir_len > 0 && pol->sock_dir_fd >= 0 &&
        strncmp(canon, pol->sock_dir, pol->sock_dir_len) == 0 &&
        (canon[pol->sock_dir_len] == '\0' || canon[pol->sock_dir_len] == '/')) {
        root_fd = pol->sock_dir_fd;
        rel = canon + pol->sock_dir_len;
    }

    if (root_fd < 0) {
        // Non-directory anchor (/dev/*, /proc/*, or single-file bind mount)
        *dir_fd_out = AT_FDCWD;
        *need_close_out = 0;
        snprintf(leaf_out, leaf_sz, "%s", canon);
        return 0;
    }

    while (*rel == '/') rel++;
    if (*rel == '\0') {
        *dir_fd_out = root_fd;
        *need_close_out = 0;
        snprintf(leaf_out, leaf_sz, ".");
        return 0;
    }

    int cur_fd = root_fd;
    int cur_owned = 0;
    const char *p = rel;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash) {
            if (*p == '\0' || strcmp(p, "..") == 0) {
                if (cur_owned) close(cur_fd);
                return -EACCES;
            }
            if (strlen(p) >= leaf_sz) {
                if (cur_owned) close(cur_fd);
                return -ENAMETOOLONG;
            }
            snprintf(leaf_out, leaf_sz, "%s", p);
            *dir_fd_out = cur_fd;
            *need_close_out = cur_owned;
            return 0;
        }
        size_t clen = (size_t)(slash - p);
        if (clen == 0) {
            p = slash + 1;
            continue;
        }
        if (clen >= 256 || (clen == 2 && p[0] == '.' && p[1] == '.')) {
            if (cur_owned) close(cur_fd);
            return -EACCES;
        }
        char comp[256];
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        const char *next_p = slash + 1;
        while (*next_p == '/') next_p++;
        if (*next_p == '\0') {
            // Trailing slash on final component
            snprintf(leaf_out, leaf_sz, "%s", comp);
            *dir_fd_out = cur_fd;
            *need_close_out = cur_owned;
            return 0;
        }
        int nfd = openat(cur_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nfd < 0) {
            int e = errno;
            if (cur_owned) close(cur_fd);
            return -e;
        }
        if (cur_owned) close(cur_fd);
        cur_fd = nfd;
        cur_owned = 1;
        p = next_p;
    }
}

#define MAX_CONNECT_WORKERS 64
static volatile int g_connect_workers = 0;

struct connect_task {
    int nfd;
    uint64_t id;
    int sfd;
    struct sockaddr_storage ss;
    socklen_t alen;
};

static void *connect_worker_thread(void *arg) {
    struct connect_task *t = (struct connect_task *)arg;
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = t->id;
    if (connect(t->sfd, (struct sockaddr *)&t->ss, t->alen) != 0) {
        resp.error = -errno;
    }
    close(t->sfd);
    (void)ioctl(t->nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    free(t);
    __atomic_sub_fetch(&g_connect_workers, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int send_fd_scm(int sock, int fd) {
    char b = 'S';
    struct iovec iov = { &b, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) >= 0 ? 0 : -1;
}

static int recv_fd_scm(int sock) {
    char b = 0;
    struct iovec iov = { &b, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

_Static_assert(sizeof(off_t) == 8, "64-bit off_t required for /proc/pid/mem");

static int check_notif_valid(int nfd, uint64_t id) {
    if (nfd < 0) return 0; // PTRACE backend: tracee is stopped in PTRACE_EVENT_SECCOMP
    return (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0) ? 0 : -ENOENT;
}

#define PT_MEM_CACHE_SZ 64
#define PT_MEM_MAX_RW   (1ULL << 20)
#define PT_MEM_MAX_ADDR (1ULL << 56)

enum pt_mem_mode {
    PT_MEM_AUTO     = 0,
    PT_MEM_PROCMEM  = 1,
    PT_MEM_PEEKPOKE = 2,
};

struct pt_mem_cache_ent {
    pid_t tgid;
    int fd;
    int writable;
    int failed;
    uint64_t lru;
};

struct pt_task_table;
static struct pt_task_table *g_pt_active_tbl = NULL;
static pid_t pt_mem_resolve_tgid(struct pt_task_table *tbl, pid_t tid);

static struct pt_mem_cache_ent g_pt_mem_cache[PT_MEM_CACHE_SZ];
static uint64_t g_pt_mem_lru_seq = 0;
static int g_pt_vm_readv_blocked = 0;
static int g_pt_vm_writev_blocked = 0;
static enum pt_mem_mode g_pt_mem_mode = PT_MEM_AUTO;

static void pt_mem_cache_close_slot(struct pt_mem_cache_ent *ent) {
    if (ent->fd >= 0) {
        close(ent->fd);
    }
    ent->tgid = 0;
    ent->fd = -1;
    ent->writable = 0;
    ent->failed = 0;
    ent->lru = 0;
}

static void pt_mem_cache_close_all(void) {
    for (int i = 0; i < PT_MEM_CACHE_SZ; i++) {
        if (g_pt_mem_cache[i].fd >= 0 || g_pt_mem_cache[i].tgid != 0) {
            pt_mem_cache_close_slot(&g_pt_mem_cache[i]);
        } else {
            g_pt_mem_cache[i].fd = -1;
        }
    }
    g_pt_mem_lru_seq = 0;
    g_pt_vm_readv_blocked = 0;
    g_pt_vm_writev_blocked = 0;
}

static void pt_mem_cache_evict(pid_t key) {
    if (key <= 0) return;
    for (int i = 0; i < PT_MEM_CACHE_SZ; i++) {
        if (g_pt_mem_cache[i].tgid == key) {
            pt_mem_cache_close_slot(&g_pt_mem_cache[i]);
        }
    }
}

static int pt_addr_ok_for_procmem(uint64_t addr, size_t sz) {
    // Reject NULL, ARM64 TBI tagged pointers (>= 1<<56), oversized lengths, and wraparound.
    if (addr == 0 || addr >= PT_MEM_MAX_ADDR) return 0;
    if (sz > PT_MEM_MAX_RW) return 0;
    if (addr + sz < addr || addr + sz >= PT_MEM_MAX_ADDR) return 0;
    return 1;
}

static struct pt_mem_cache_ent *pt_mem_get_entry(pid_t tid) {
    if (tid <= 0) return NULL;
    pid_t key = pt_mem_resolve_tgid(g_pt_active_tbl, tid);
    if (key <= 0) key = tid;

    int free_idx = -1;
    int lru_idx = 0;
    for (int i = 0; i < PT_MEM_CACHE_SZ; i++) {
        if (g_pt_mem_cache[i].tgid == key) {
            if (g_pt_mem_cache[i].failed || g_pt_mem_cache[i].fd < 0) {
                return NULL;
            }
            g_pt_mem_cache[i].lru = ++g_pt_mem_lru_seq;
            return &g_pt_mem_cache[i];
        }
        if (free_idx < 0 && g_pt_mem_cache[i].tgid == 0) {
            free_idx = i;
        }
        if (g_pt_mem_cache[i].lru < g_pt_mem_cache[lru_idx].lru) {
            lru_idx = i;
        }
    }

    int slot = (free_idx >= 0) ? free_idx : lru_idx;
    if (g_pt_mem_cache[slot].tgid != 0) {
        pt_mem_cache_close_slot(&g_pt_mem_cache[slot]);
    }

    char mpath[64];
    snprintf(mpath, sizeof(mpath), "/proc/%d/mem", (int)key);
    int writable = 1;
    int fd;
    do {
        fd = openat(AT_FDCWD, mpath, O_RDWR | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0 && (errno == EACCES || errno == EPERM)) {
        writable = 0;
        do {
            fd = openat(AT_FDCWD, mpath, O_RDONLY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
    }
    if (fd < 0) {
        int e = errno;
        if (e == EACCES || e == EPERM) {
            // Sticky denial: do not spin calling openat() on subsequent syscalls for this tgid.
            g_pt_mem_cache[slot].tgid = key;
            g_pt_mem_cache[slot].fd = -1;
            g_pt_mem_cache[slot].writable = 0;
            g_pt_mem_cache[slot].failed = 1;
            g_pt_mem_cache[slot].lru = ++g_pt_mem_lru_seq;
        }
        return NULL;
    }

    g_pt_mem_cache[slot].tgid = key;
    g_pt_mem_cache[slot].fd = fd;
    g_pt_mem_cache[slot].writable = writable;
    g_pt_mem_cache[slot].failed = 0;
    g_pt_mem_cache[slot].lru = ++g_pt_mem_lru_seq;
    return &g_pt_mem_cache[slot];
}

static ssize_t pt_procmem_read(pid_t tid, uint64_t addr, void *out, size_t sz) {
    if (!pt_addr_ok_for_procmem(addr, sz) || sz == 0) return -1;
    struct pt_mem_cache_ent *ent = pt_mem_get_entry(tid);
    if (!ent) return -1;
    ssize_t n;
    do {
        n = pread(ent->fd, out, sz, (off_t)addr);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
        int e = errno;
        if (n == 0 || e == ESRCH || e == EBADF) {
            pt_mem_cache_close_slot(ent);
        }
        return -1;
    }
    return n;
}

static int pt_procmem_write(pid_t tid, uint64_t addr, const void *buf, size_t sz) {
    if (!pt_addr_ok_for_procmem(addr, sz)) return -1;
    if (sz == 0) return 0;
    struct pt_mem_cache_ent *ent = pt_mem_get_entry(tid);
    if (!ent || !ent->writable) return -1;
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;
    while (done < sz) {
        ssize_t n = pwrite(ent->fd, src + done, sz - done, (off_t)(addr + done));
        if (n < 0) {
            int e = errno;
            if (e == EINTR) continue;
            if (e == ESRCH || e == EBADF) {
                pt_mem_cache_close_slot(ent);
            }
            return -1;
        }
        if (n == 0) {
            pt_mem_cache_close_slot(ent);
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static int pt_peek_mem_word(pid_t tid, uint64_t addr, void *out, size_t sz) {
    uint8_t *dst = (uint8_t *)out;
    size_t done = 0;
    while (done < sz) {
        uint64_t cur = addr + done;
        uint64_t aligned = cur & ~(uint64_t)(sizeof(long) - 1);
        size_t off = (size_t)(cur - aligned);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, tid, (void *)(uintptr_t)aligned, NULL);
        if (word == -1 && errno != 0) return -EFAULT;
        size_t take = sizeof(long) - off;
        if (take > sz - done) take = sz - done;
        memcpy(dst + done, ((const uint8_t *)&word) + off, take);
        done += take;
    }
    return 0;
}

static int pt_poke_mem_word(pid_t tid, uint64_t addr, const void *buf, size_t sz) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;
    while (done < sz) {
        uint64_t cur = addr + done;
        uint64_t aligned = cur & ~(uint64_t)(sizeof(long) - 1);
        size_t off = (size_t)(cur - aligned);
        size_t take = sizeof(long) - off;
        if (take > sz - done) take = sz - done;
        long word = 0;
        if (off != 0 || take != sizeof(long)) {
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, tid, (void *)(uintptr_t)aligned, NULL);
            if (word == -1 && errno != 0) return -EFAULT;
        }
        memcpy(((uint8_t *)&word) + off, src + done, take);
        if (ptrace(PTRACE_POKEDATA, tid, (void *)(uintptr_t)aligned, (void *)(uintptr_t)word) != 0) {
            return -EFAULT;
        }
        done += take;
    }
    return 0;
}

static int pt_peek_mem(pid_t tid, uint64_t addr, void *out, size_t sz) {
    if (sz == 0) return 0;
    if (!addr) return -EFAULT;
    if (g_pt_mem_mode != PT_MEM_PEEKPOKE) {
        if (pt_procmem_read(tid, addr, out, sz) == (ssize_t)sz) return 0;
    }
    return pt_peek_mem_word(tid, addr, out, sz);
}

static int pt_poke_mem(pid_t tid, uint64_t addr, const void *buf, size_t sz) {
    if (sz == 0) return 0;
    if (!addr) return -EFAULT;
    if (g_pt_mem_mode != PT_MEM_PEEKPOKE) {
        if (pt_procmem_write(tid, addr, buf, sz) == 0) return 0;
    }
    return pt_poke_mem_word(tid, addr, buf, sz);
}

static int read_guest_mem(int nfd, uint64_t id, pid_t pid, uint64_t addr, void *out, size_t sz) {
    if (sz == 0) return check_notif_valid(nfd, id);
    if (!addr) return -EFAULT;
    if (nfd < 0) {
        if (g_pt_mem_mode == PT_MEM_AUTO && !g_pt_vm_readv_blocked) {
            struct iovec loc = { out, sz };
            struct iovec rem = { (void *)(uintptr_t)addr, sz };
            ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
            if (n == (ssize_t)sz) return 0;
            if (n < 0 && (errno == ENOSYS || errno == EPERM)) g_pt_vm_readv_blocked = 1;
        }
        return pt_peek_mem(pid, addr, out, sz);
    }
    struct iovec loc = { out, sz };
    struct iovec rem = { (void *)(uintptr_t)addr, sz };
    ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
    if (n != (ssize_t)sz) return -EFAULT;
    return check_notif_valid(nfd, id);
}

static int write_guest_mem(int nfd, uint64_t id, pid_t pid, uint64_t addr, const void *buf, size_t sz) {
    if (sz == 0) return check_notif_valid(nfd, id);
    if (!addr) return -EFAULT;
    if (check_notif_valid(nfd, id) != 0) return -ENOENT;
    if (nfd < 0) {
        if (g_pt_mem_mode == PT_MEM_AUTO && !g_pt_vm_writev_blocked) {
            struct iovec loc = { (void *)buf, sz };
            struct iovec rem = { (void *)(uintptr_t)addr, sz };
            ssize_t n = process_vm_writev(pid, &loc, 1, &rem, 1, 0);
            if (n == (ssize_t)sz) return 0;
            if (n < 0 && (errno == ENOSYS || errno == EPERM)) g_pt_vm_writev_blocked = 1;
        }
        return pt_poke_mem(pid, addr, buf, sz);
    }
    struct iovec loc = { (void *)buf, sz };
    struct iovec rem = { (void *)(uintptr_t)addr, sz };
    ssize_t n = process_vm_writev(pid, &loc, 1, &rem, 1, 0);
    if (n != (ssize_t)sz) return -EFAULT;
    return check_notif_valid(nfd, id);
}

static int read_guest_str(int nfd, uint64_t id, pid_t pid, uint64_t addr, char *out, size_t maxsz) {
    if (!addr || maxsz < 2) return -EFAULT;
    out[0] = '\0';
    size_t done = 0;
    while (done + 1 < maxsz) {
        // Read up to page boundary so we never fault past an unmapped adjacent page!
        size_t page_rem = g_page_size - ((addr + done) & (g_page_size - 1));
        size_t want = maxsz - 1 - done;
        if (want > page_rem) want = page_rem;
        if (want > 256) want = 256;
        ssize_t n = -1;
        if (nfd >= 0 || (g_pt_mem_mode == PT_MEM_AUTO && !g_pt_vm_readv_blocked)) {
            struct iovec loc = { out + done, want };
            struct iovec rem = { (void *)(uintptr_t)(addr + done), want };
            n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
            if (n <= 0 && nfd < 0 && (errno == ENOSYS || errno == EPERM)) {
                g_pt_vm_readv_blocked = 1;
            }
        }
        if (n <= 0 && nfd < 0) {
            if (g_pt_mem_mode != PT_MEM_PEEKPOKE) {
                n = pt_procmem_read(pid, addr + done, out + done, want);
            }
            if (n <= 0) {
                size_t step = want < sizeof(long) ? want : sizeof(long);
                if (pt_peek_mem_word(pid, addr + done, out + done, step) == 0) n = (ssize_t)step;
            }
        }
        if (n <= 0) {
            out[done] = '\0';
            return -EFAULT;
        }
        for (ssize_t i = 0; i < n; i++) {
            if (out[done + (size_t)i] == '\0') {
                // Verify notification ID is still valid (prevents PID reuse race)
                return check_notif_valid(nfd, id);
            }
        }
        done += (size_t)n;
    }
    out[done] = '\0';
    return -ENAMETOOLONG;
}

static int sup_ops_check_valid(const struct sup_ctx *ctx) {
    return check_notif_valid(ctx->nfd, ctx->id);
}
static int sup_ops_read_mem(const struct sup_ctx *ctx, uint64_t addr, void *out, size_t sz) {
    return read_guest_mem(ctx->nfd, ctx->id, ctx->tid, addr, out, sz);
}
static int sup_ops_write_mem(const struct sup_ctx *ctx, uint64_t addr, const void *buf, size_t sz) {
    return write_guest_mem(ctx->nfd, ctx->id, ctx->tid, addr, buf, sz);
}
static int sup_ops_read_str(const struct sup_ctx *ctx, uint64_t addr, char *out, size_t maxsz) {
    return read_guest_str(ctx->nfd, ctx->id, ctx->tid, addr, out, maxsz);
}

static const struct sup_backend_ops g_unotif_ops = {
    .kind        = SUP_BACKEND_UNOTIF,
    .name        = "unotif",
    .check_valid = sup_ops_check_valid,
    .read_mem    = sup_ops_read_mem,
    .write_mem   = sup_ops_write_mem,
    .read_str    = sup_ops_read_str,
};

static const struct sup_backend_ops g_ptrace_ops = {
    .kind        = SUP_BACKEND_PTRACE,
    .name        = "ptrace",
    .check_valid = sup_ops_check_valid,
    .read_mem    = sup_ops_read_mem,
    .write_mem   = sup_ops_write_mem,
    .read_str    = sup_ops_read_str,
};

static const struct sup_backend_ops *sup_backend_for_kind(enum sup_backend_kind kind) {
    return (kind == SUP_BACKEND_PTRACE) ? &g_ptrace_ops : &g_unotif_ops;
}

static mode_t lookup_guest_umask(int nfd, uint64_t id, pid_t tid) {
    // Read actual guest process Umask from /proc/<tid>/status (Linux 4.7+) so --sandbox
    // applies the guest's exact umask (default 0022, or 0077 if guest called umask(0077))
    // instead of inheriting the host Termux umask 0077!
    char sp[64], buf[512];
    snprintf(sp, sizeof(sp), "/proc/%d/status", (int)tid);
    int fd = open(sp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0022;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0 || check_notif_valid(nfd, id) != 0) return 0022;
    buf[n] = '\0';
    char *up = strstr(buf, "\nUmask:");
    if (!up && strncmp(buf, "Umask:", 6) == 0) up = buf;
    if (up) {
        unsigned int um = 0022;
        if (sscanf(up + (up[0] == '\n' ? 7 : 6), "%o", &um) == 1) {
            return (mode_t)(um & 0777U);
        }
    }
    return 0022;
}

static int lookup_tgid(int nfd, uint64_t id, pid_t tid, pid_t *tgid_out) {
    *tgid_out = tid;
    char sp[64], buf[512];
    snprintf(sp, sizeof(sp), "/proc/%d/status", (int)tid);
    int fd = open(sp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return check_notif_valid(nfd, id);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (check_notif_valid(nfd, id) != 0) return -ENOENT;
    if (n > 0) {
        buf[n] = '\0';
        char *tp = strstr(buf, "\nTgid:");
        if (!tp && strncmp(buf, "Tgid:", 5) == 0) tp = buf;
        if (tp) {
            long tgid = 0;
            if (sscanf(tp + (tp[0] == '\n' ? 6 : 5), "%ld", &tgid) == 1 && tgid > 0) {
                *tgid_out = (pid_t)tgid;
            }
        }
    }
    return 0;
}

// Borrow an open guest FD (or AT_FDCWD) via TGID pidfd_open + NOTIF_ID_VALID + pidfd_getfd!
// NOTE: Linux 5.15 pidfd_open() requires a thread-group leader (tgid), not a worker TID.
static int dup_guest_fd(int nfd, uint64_t id, pid_t rpid, int gfd, int allow_at_fdcwd) {
    if (gfd == AT_FDCWD) {
        if (!allow_at_fdcwd) return -EBADF;
        if (check_notif_valid(nfd, id) != 0) return -ENOENT;
        char cwdp[64];
        snprintf(cwdp, sizeof(cwdp), "/proc/%d/cwd", (int)rpid);
        int cfd = open(cwdp, O_PATH | O_DIRECTORY | O_CLOEXEC);
        int saved = errno;
        if (check_notif_valid(nfd, id) != 0) {
            if (cfd >= 0) close(cfd);
            return -ENOENT;
        }
        return (cfd >= 0) ? cfd : -saved;
    }
    if (gfd < 0) return -EBADF;
    pid_t tgid = rpid;
    if (lookup_tgid(nfd, id, rpid, &tgid) != 0) return -ENOENT;
    int pfd = (int)syscall(__NR_pidfd_open, tgid, 0);
    if (pfd < 0) return -errno;
    if (check_notif_valid(nfd, id) != 0) {
        close(pfd);
        return -ENOENT;
    }
    int sfd = (int)syscall(__NR_pidfd_getfd, pfd, gfd, 0);
    int saved = errno;
    close(pfd);
    if (sfd < 0) return -saved;
    return sfd;
}

static int g_has_addfd_send = 1;

static void inject_open_fd(int nfd, uint64_t id, int sfd, int flags,
                           struct seccomp_notif_resp *resp, int *already_sent) {
    struct seccomp_notif_addfd af;
    memset(&af, 0, sizeof(af));
    af.id = id;
    af.srcfd = (uint32_t)sfd;
    af.newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;

    if (__atomic_load_n(&g_has_addfd_send, __ATOMIC_RELAXED)) {
        af.flags = SECCOMP_ADDFD_FLAG_SEND;
        int added;
        do {
            added = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &af);
        } while (added < 0 && errno == EINTR);
        if (added >= 0) {
            close(sfd);
            *already_sent = 1;
            return;
        }
        int e = errno;
        if (e != EINVAL) {
            close(sfd);
            resp->error = -e;
            return;
        }
        // Kernel 5.9–5.13 supports ADDFD without SECCOMP_ADDFD_FLAG_SEND: cache once and use 2-step!
        __atomic_store_n(&g_has_addfd_send, 0, __ATOMIC_RELAXED);
    }

    af.flags = 0;
    int added;
    do {
        added = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &af);
    } while (added < 0 && errno == EINTR);
    int e = errno;
    close(sfd);
    if (added >= 0) {
        resp->val = added;
        resp->error = 0;
    } else {
        resp->error = -e;
    }
}

static int is_under_prefix(const char *path, const char *pfx, size_t plen) {
    if (!pfx || plen == 0) return 0;
    return strncmp(path, pfx, plen) == 0 && (path[plen] == '\0' || path[plen] == '/');
}

static int sup_pid_in_sandbox(const struct sandbox_policy *pol, pid_t pid) {
    if (pid <= 1) return 0;
    if (pid == pol->root_child_pid) return 1;
    if (pol->sup_pid > 0 && pid == pol->sup_pid) return 0;
    pid_t cur = pid;
    for (int hop = 0; hop < 4096; hop++) {
        char sp[64], buf[512];
        snprintf(sp, sizeof(sp), "/proc/%d/stat", (int)cur);
        int fd = open(sp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 0;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) return 0;
        buf[n] = '\0';
        char *rp = strrchr(buf, ')');
        if (!rp || rp[1] == '\0' || rp[2] == '\0') return 0;
        long ppid = 0, pgrp = 0, sess = 0;
        if (sscanf(rp + 4, "%ld %ld %ld", &ppid, &pgrp, &sess) < 1) return 0;
        if (ppid == pol->root_child_pid || pgrp == pol->root_child_pid || sess == pol->root_child_pid ||
            (pol->sup_pid > 0 && ppid == pol->sup_pid)) return 1;
        if (ppid <= 1 || ppid == cur) return 0;
        cur = (pid_t)ppid;
    }
    return 0;
}

static void sup_kill_all_descendants(const struct sandbox_policy *pol) {
    // Kill every descendant process (including setsid()/setpgid() orphans reparented to
    // this subreaper supervisor) and reap any zombie children before exiting!
    for (int pass = 0; pass < 3; pass++) {
        int killed_any = 0;
        DIR *dp = opendir("/proc");
        if (dp) {
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
                pid_t tpid = (pid_t)atoi(de->d_name);
                if (tpid <= 1 || tpid == pol->sup_pid) continue;
                if (sup_pid_in_sandbox(pol, tpid)) {
                    if (kill(tpid, SIGKILL) == 0) killed_any = 1;
                }
            }
            closedir(dp);
        }
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
        if (!killed_any) break;
        usleep(5000);
    }
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
}

static void sup_cleanup_ephemeral_sock_dir(const struct sandbox_policy *pol) {
    if (!g_sock_dir_ephemeral || pol->sock_dir_len == 0) return;
    DIR *dp = opendir(pol->sock_dir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strncmp(de->d_name, "vr-", 3) == 0) {
                char p[256];
                snprintf(p, sizeof(p), "%s/%s", pol->sock_dir, de->d_name);
                (void)unlink(p);
            }
        }
        closedir(dp);
    }
    (void)rmdir(pol->sock_dir);
}

static int sup_count_sandbox_tasks(const struct sandbox_policy *pol) {
    DIR *dp = opendir("/proc");
    if (!dp) return 1;
    int total = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        pid_t tpid = (pid_t)atoi(de->d_name);
        if (tpid <= 1) continue;
        if (tpid != pol->root_child_pid && !sup_pid_in_sandbox(pol, tpid)) continue;
        char tdir[64];
        snprintf(tdir, sizeof(tdir), "/proc/%d/task", (int)tpid);
        DIR *tdp = opendir(tdir);
        if (!tdp) {
            total += 1;
            continue;
        }
        int ntasks = 0;
        struct dirent *te;
        while ((te = readdir(tdp)) != NULL) {
            if (te->d_name[0] >= '0' && te->d_name[0] <= '9') ntasks++;
        }
        closedir(tdp);
        total += (ntasks > 0) ? ntasks : 1;
    }
    closedir(dp);
    return (total > 0) ? total : 1;
}

static int sandbox_path_allowed(const struct sandbox_policy *pol, pid_t req_pid,
                                const char *canon, int want_write);

// Canonicalize a host path (resolving ALL existing ancestor symlinks via realpath() so symlink escapes fail!)
static int canonicalize_host_path(const struct sandbox_policy *pol, int nfd, uint64_t id,
                                  pid_t pid, int dirfd, const char *raw, int follow_last,
                                  char *canon_out, size_t csz) {
    char abs_p[MAX_PATH * 2];
    if (raw[0] == '/') {
        snprintf(abs_p, sizeof(abs_p), "%s", raw);
    } else {
        char base[MAX_PATH];
        char linkp[64];
        if (dirfd == AT_FDCWD) snprintf(linkp, sizeof(linkp), "/proc/%d/cwd", (int)pid);
        else snprintf(linkp, sizeof(linkp), "/proc/%d/fd/%d", (int)pid, dirfd);
        ssize_t n = readlink(linkp, base, sizeof(base) - 1);
        if (n <= 0) return -ENOENT;
        if (check_notif_valid(nfd, id) != 0) return -ENOENT;
        base[n] = '\0';
        if (base[0] != '/') return -ENOTDIR;
        int aw = snprintf(abs_p, sizeof(abs_p), "%s/%s", base, raw);
        if (aw < 0 || (size_t)aw >= sizeof(abs_p)) return -ENAMETOOLONG;
    }

    // Special handling for /proc/...: resolve self/thread-self and ALWAYS resolve magic proc symlinks
    // (/root, /cwd, /exe, /fd/<N>) via realpath() so /proc/self/root/... cannot bypass sandbox!
    if (strncmp(abs_p, "/proc/", 6) == 0 || strcmp(abs_p, "/proc") == 0) {
        char *parts[128];
        int np = 0;
        char copy[MAX_PATH * 2];
        snprintf(copy, sizeof(copy), "%s", abs_p);
        char *save = NULL;
        for (char *tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
            if (strcmp(tok, ".") == 0) continue;
            if (strcmp(tok, "..") == 0) { if (np > 0) np--; continue; }
            if (np >= 128) return -ENAMETOOLONG;
            parts[np++] = tok;
        }
        if (np == 0) {
            snprintf(abs_p, sizeof(abs_p), "/");
        } else if (strcmp(parts[0], "proc") != 0) {
            size_t pos = 0;
            abs_p[0] = '\0';
            for (int i = 0; i < np; i++) {
                int w = snprintf(abs_p + pos, sizeof(abs_p) - pos, "/%s", parts[i]);
                if (w < 0 || (size_t)w >= sizeof(abs_p) - pos) return -ENAMETOOLONG;
                pos += (size_t)w;
            }
        } else if (np == 1) {
            snprintf(canon_out, csz, "/proc");
            return 0;
        } else {
            int is_self = (strcmp(parts[1], "self") == 0);
            int is_thrd = (strcmp(parts[1], "thread-self") == 0);
            if (np == 2 && !follow_last && (is_self || is_thrd)) {
                snprintf(canon_out, csz, "/proc/%s", parts[1]);
                return 0;
            }
            char proc_host[MAX_PATH * 2];
            size_t pos = 0;
            if (is_self || is_thrd) {
                pid_t tgid = pid;
                if (lookup_tgid(nfd, id, pid, &tgid) != 0) return -ENOENT;
                if (is_self) pos = (size_t)snprintf(proc_host, sizeof(proc_host), "/proc/%d", (int)tgid);
                else pos = (size_t)snprintf(proc_host, sizeof(proc_host), "/proc/%d/task/%d", (int)tgid, (int)pid);
            } else {
                pos = (size_t)snprintf(proc_host, sizeof(proc_host), "/proc/%s", parts[1]);
            }
            for (int i = 2; i < np; i++) {
                int w = snprintf(proc_host + pos, sizeof(proc_host) - pos, "/%s", parts[i]);
                if (w < 0 || (size_t)w >= sizeof(proc_host) - pos) return -ENAMETOOLONG;
                pos += (size_t)w;
            }

            int base_idx = 2;
            if (!is_thrd && np >= 4 && strcmp(parts[2], "task") == 0) base_idx = 4;

            if (base_idx < np) {
                const char *comp = parts[base_idx];
                if (strcmp(comp, "root") == 0) {
                    // Always dereference /proc/*/root (blocks host root traversal and /proc/*/root reads!)
                    snprintf(abs_p, sizeof(abs_p), "%s", proc_host);
                    follow_last = 1;
                    goto realpath_resolve;
                }
                if (strcmp(comp, "cwd") == 0) {
                    if (np == base_idx + 1 && !follow_last) {
                        char cwd_tgt[MAX_PATH];
                        ssize_t cn = readlink(proc_host, cwd_tgt, sizeof(cwd_tgt) - 1);
                        if (cn <= 0) return -ENOENT;
                        if (check_notif_valid(nfd, id) != 0) return -ENOENT;
                        cwd_tgt[cn] = '\0';
                        if (sandbox_path_allowed(pol, pid, cwd_tgt, 0) != 1) return -EACCES;
                        int cw = snprintf(canon_out, csz, "%s", proc_host);
                        if (cw < 0 || (size_t)cw >= csz) return -ENAMETOOLONG;
                        return 0;
                    }
                    snprintf(abs_p, sizeof(abs_p), "%s", proc_host);
                    follow_last = 1;
                    goto realpath_resolve;
                }
                if (strcmp(comp, "exe") == 0 && (np > base_idx + 1 || follow_last)) {
                    snprintf(abs_p, sizeof(abs_p), "%s", proc_host);
                    goto realpath_resolve;
                }
                if (strcmp(comp, "fd") == 0 && base_idx + 1 < np) {
                    if (np > base_idx + 2) {
                        snprintf(abs_p, sizeof(abs_p), "%s", proc_host);
                        goto realpath_resolve;
                    }
                    if (follow_last) {
                        char tgt[MAX_PATH * 2];
                        ssize_t tn = readlink(proc_host, tgt, sizeof(tgt) - 1);
                        if (tn <= 0) return -ENOENT;
                        tgt[tn] = '\0';
                        if (tgt[0] == '/') {
                            char rp[MAX_PATH];
                            if (realpath(proc_host, rp)) {
                                snprintf(canon_out, csz, "%s", rp);
                                return 0;
                            }
                            size_t tl = (size_t)tn;
                            if (tl > 10 && strcmp(tgt + tl - 10, " (deleted)") == 0) {
                                tgt[tl - 10] = '\0';
                                if (!sandbox_path_allowed(pol, pid, tgt, 0)) return -EACCES;
                                snprintf(canon_out, csz, "%s", proc_host);
                                return 0;
                            }
                            snprintf(abs_p, sizeof(abs_p), "%s", proc_host);
                            goto realpath_resolve;
                        }
                        // Anonymous kernel FD (pipe:[...], socket:[...], memfd:...): safe
                        snprintf(canon_out, csz, "%s", proc_host);
                        return 0;
                    }
                }
            }
            int cw = snprintf(canon_out, csz, "%s", proc_host);
            if (cw < 0 || (size_t)cw >= csz) return -ENAMETOOLONG;
            return 0;
        }
    }

realpath_resolve: {
    // AUD-01: When follow_last is set and realpath() fails (e.g. a dangling symlink whose target
    // does not yet exist), iteratively follow dangling symlinks (capped at 40) so a dangling
    // symlink inside upper/ or --bind pointing outside the sandbox is canonicalized to its real
    // target and rejected by sandbox_path_allowed().
    char orig[MAX_PATH * 2];
    snprintf(orig, sizeof(orig), "%s", abs_p);
    int sym_hops = 0;

    for (;;) {
        if (follow_last) {
            char rp_full[MAX_PATH];
            if (realpath(orig, rp_full)) {
                snprintf(canon_out, csz, "%s", rp_full);
                return 0;
            }
        }
        // Strip trailing slashes (except "/")
        size_t wl = strlen(orig);
        while (wl > 1 && orig[wl - 1] == '/') orig[--wl] = '\0';

        char work[MAX_PATH * 2];
        memcpy(work, orig, wl + 1);

        int resolved_hop = 0;
        int found_par = 0;
        char *slash = strrchr(work, '/');
        while (slash) {
            char par[MAX_PATH * 2];
            if (slash == work) {
                snprintf(par, sizeof(par), "/");
            } else {
                size_t pl = (size_t)(slash - work);
                if (pl >= sizeof(par)) pl = sizeof(par) - 1;
                memcpy(par, work, pl);
                par[pl] = '\0';
            }
            char rp[MAX_PATH];
            if (realpath(par, rp)) {
                found_par = 1;
                const char *tail = orig + (size_t)(slash - work) + 1;
                while (*tail == '/') tail++;
                // Reject any path component equal to ".." in remaining non-existent tail (allows "foo..bar.txt"!)
                for (const char *tp = tail; *tp; ) {
                    while (*tp == '/') tp++;
                    const char *te = tp;
                    while (*te && *te != '/') te++;
                    if ((te - tp) == 2 && tp[0] == '.' && tp[1] == '.') return -EACCES;
                    tp = te;
                }
                if (follow_last && tail[0] != '\0') {
                    const char *comp_end = tail;
                    while (*comp_end && *comp_end != '/') comp_end++;
                    size_t comp_len = (size_t)(comp_end - tail);
                    char cand[MAX_PATH * 2];
                    int ccw = (strcmp(rp, "/") == 0)
                                  ? snprintf(cand, sizeof(cand), "/%.*s", (int)comp_len, tail)
                                  : snprintf(cand, sizeof(cand), "%s/%.*s", rp, (int)comp_len, tail);
                    if (ccw < 0 || (size_t)ccw >= sizeof(cand)) return -ENAMETOOLONG;
                    struct stat cst;
                    if (lstat(cand, &cst) == 0 && S_ISLNK(cst.st_mode)) {
                        if (++sym_hops > 40) return -ELOOP;
                        char tgt[MAX_PATH * 2];
                        ssize_t tn = readlink(cand, tgt, sizeof(tgt) - 1);
                        if (tn <= 0) return -ENOENT;
                        tgt[tn] = '\0';
                        char next_p[MAX_PATH * 2];
                        int nw;
                        if (tgt[0] == '/') {
                            nw = snprintf(next_p, sizeof(next_p), "%s%s", tgt, comp_end);
                        } else if (strcmp(rp, "/") == 0) {
                            nw = snprintf(next_p, sizeof(next_p), "/%s%s", tgt, comp_end);
                        } else {
                            nw = snprintf(next_p, sizeof(next_p), "%s/%s%s", rp, tgt, comp_end);
                        }
                        if (nw < 0 || (size_t)nw >= sizeof(next_p)) return -ENAMETOOLONG;
                        if (strncmp(next_p, "/proc/", 6) == 0 || strcmp(next_p, "/proc") == 0) {
                            return -EACCES;
                        }
                        snprintf(orig, sizeof(orig), "%s", next_p);
                        resolved_hop = 1;
                        break;
                    }
                }
                int cw = (strcmp(rp, "/") == 0)
                             ? snprintf(canon_out, csz, "/%s", tail)
                             : snprintf(canon_out, csz, "%s/%s", rp, tail);
                if (cw < 0 || (size_t)cw >= csz) return -ENAMETOOLONG;
                return 0;
            }
            if (slash == work) break;
            *slash = '\0';
            slash = strrchr(work, '/');
        }
        if (resolved_hop) continue;
        if (!found_par) return -ENOENT;
        return -ENOENT;
    }
}
}

static int sup_is_magiclink_host(const char *p) {
    if (!p) return 0;
    if (strcmp(p, "/dev/stdin") == 0 || strcmp(p, "/dev/stdout") == 0 ||
        strcmp(p, "/dev/stderr") == 0 || strncmp(p, "/dev/fd/", 8) == 0) {
        return 1;
    }
    if (strncmp(p, "/proc/", 6) != 0) return 0;
    const char *q = strchr(p + 6, '/');
    if (!q) return 0;
    q++;
    if (strncmp(q, "task/", 5) == 0) {
        q = strchr(q + 5, '/');
        if (!q) return 0;
        q++;
    }
    return (strcmp(q, "root") == 0 || strcmp(q, "cwd") == 0 || strcmp(q, "exe") == 0 ||
            strncmp(q, "fd/", 3) == 0 || strncmp(q, "fdinfo/", 7) == 0 ||
            strncmp(q, "ns/", 3) == 0 || strncmp(q, "map_files/", 10) == 0);
}

static int sup_read_validate_open_how(int nfd, uint64_t id, pid_t pid,
                                        uint64_t uaddr, uint64_t usize,
                                        struct vroot_open_how *out) {
    if (!out) return -EINVAL;
    if (!uaddr) return -EFAULT;
    if (usize < VROOT_OPEN_HOW_VER0_SIZE) return -EINVAL;
    size_t max_sz = (g_page_size > 0) ? g_page_size : 4096UL;
    if (usize > max_sz) return -E2BIG;

    int rc = read_guest_mem(nfd, id, pid, uaddr, out, sizeof(*out));
    if (rc < 0) return rc;

    if (usize > VROOT_OPEN_HOW_VER0_SIZE) {
        uint8_t zb[256];
        size_t off = VROOT_OPEN_HOW_VER0_SIZE;
        while (off < (size_t)usize) {
            size_t chunk = (size_t)usize - off;
            if (chunk > sizeof(zb)) chunk = sizeof(zb);
            rc = read_guest_mem(nfd, id, pid, uaddr + off, zb, chunk);
            if (rc < 0) return rc;
            for (size_t i = 0; i < chunk; i++) {
                if (zb[i] != 0) return -E2BIG;
            }
            off += chunk;
        }
    }

    if ((out->flags & ~VROOT_VALID_OPEN_FLAGS_AARCH64) != 0ULL) return -EINVAL;
    if ((out->resolve & ~VROOT_RESOLVE_ALL) != 0ULL) return -EINVAL;
    if ((out->resolve & (VROOT_RESOLVE_BENEATH | VROOT_RESOLVE_IN_ROOT)) ==
        (VROOT_RESOLVE_BENEATH | VROOT_RESOLVE_IN_ROOT)) {
        return -EINVAL;
    }
    if (out->flags & (uint64_t)O_PATH) {
        uint64_t opath_ok = (uint64_t)O_PATH | (uint64_t)O_DIRECTORY |
                            (uint64_t)O_NOFOLLOW | (uint64_t)O_CLOEXEC;
        if ((out->flags & ~opath_ok) != 0ULL) return -EINVAL;
    }
    if (out->flags & 0x400000ULL /* __O_TMPFILE */) {
        if ((out->flags & 0x404000ULL) != 0x404000ULL) return -EINVAL;
        if (out->flags & (uint64_t)O_CREAT) return -EINVAL;
        uint64_t acc = out->flags & 3ULL;
        if (acc != (uint64_t)O_WRONLY && acc != (uint64_t)O_RDWR) return -EINVAL;
    }
    int need_mode = ((out->flags & ((uint64_t)O_CREAT | 0x400000ULL)) != 0ULL);
    if (!need_mode) {
        if (out->mode != 0ULL) return -EINVAL;
    } else {
        if ((out->mode & ~07777ULL) != 0ULL) return -EINVAL;
    }
    if (out->resolve & VROOT_RESOLVE_CACHED) {
        if (out->flags & ((uint64_t)O_CREAT | (uint64_t)O_TRUNC | 0x400000ULL)) {
            return -EINVAL;
        }
        return -EAGAIN;
    }
    return 0;
}

static int sup_canonicalize_openat2(const struct sandbox_policy *pol, int nfd, uint64_t id,
                                    pid_t pid, int dirfd, const char *raw, uint64_t resolve,
                                    int follow_last, char *canon_out, size_t csz) {
    if (resolve == 0ULL) {
        return canonicalize_host_path(pol, nfd, id, pid, dirfd, raw, follow_last, canon_out, csz);
    }
    if (!raw) return -EFAULT;
    if (raw[0] == '\0') return -ENOENT;
    size_t rlen = strlen(raw);
    if (rlen >= MAX_PATH) return -ENAMETOOLONG;

    int is_beneath = (resolve & VROOT_RESOLVE_BENEATH) != 0ULL;
    int is_in_root = (resolve & VROOT_RESOLVE_IN_ROOT) != 0ULL;
    int trailing_slash = (rlen > 1 && raw[rlen - 1] == '/');
    if (is_beneath && raw[0] == '/') return -EXDEV;

    char base_rp[MAX_PATH];
    base_rp[0] = '/';
    base_rp[1] = '\0';
    uint64_t base_dev = 0;
    int have_base_dev = 0;
    if (raw[0] != '/' || is_beneath || is_in_root) {
        char base[MAX_PATH];
        char linkp[64];
        if (dirfd == AT_FDCWD) snprintf(linkp, sizeof(linkp), "/proc/%d/cwd", (int)pid);
        else snprintf(linkp, sizeof(linkp), "/proc/%d/fd/%d", (int)pid, dirfd);
        ssize_t n = readlink(linkp, base, sizeof(base) - 1);
        if (n <= 0) return (dirfd == AT_FDCWD) ? -ENOENT : -EBADF;
        if (check_notif_valid(nfd, id) != 0) return -ENOENT;
        base[n] = '\0';
        if (base[0] != '/') return -ENOTDIR;
        struct stat bst;
        if (stat(base, &bst) != 0) return -ENOENT;
        if (!S_ISDIR(bst.st_mode)) return -ENOTDIR;
        if (!realpath(base, base_rp)) snprintf(base_rp, sizeof(base_rp), "%s", base);
        base_dev = (uint64_t)bst.st_dev;
        have_base_dev = 1;
    }

    char cur[MAX_PATH * 2];
    char rem[MAX_PATH * 2];
    if (is_in_root) {
        snprintf(cur, sizeof(cur), "%s", base_rp);
        const char *p = raw;
        while (*p == '/') p++;
        snprintf(rem, sizeof(rem), "%s", p);
    } else if (raw[0] == '/') {
        snprintf(cur, sizeof(cur), "/");
        snprintf(rem, sizeof(rem), "%s", raw + 1);
    } else {
        snprintf(cur, sizeof(cur), "%s", base_rp);
        snprintf(rem, sizeof(rem), "%s", raw);
    }
    if ((resolve & VROOT_RESOLVE_NO_XDEV) && !have_base_dev) {
        struct stat bst;
        if (stat(cur, &bst) == 0) {
            base_dev = (uint64_t)bst.st_dev;
            have_base_dev = 1;
        }
    }

    int depth = 0;
    int symlinks = 0;
    size_t rem_pos = 0;
    char linkbuf[MAX_PATH];
    while (rem[rem_pos] != '\0') {
        size_t s = rem_pos;
        while (rem[s] == '/') s++;
        if (rem[s] == '\0') break;

        size_t e = s;
        while (rem[e] && rem[e] != '/') e++;
        size_t clen = e - s;
        if (clen >= 256) return -ENAMETOOLONG;
        char comp[256];
        memcpy(comp, rem + s, clen);
        comp[clen] = '\0';

        size_t next_pos = e;
        while (rem[next_pos] == '/') next_pos++;
        int has_more = (rem[next_pos] != '\0');

        if (clen == 1 && comp[0] == '.') {
            rem_pos = next_pos;
            continue;
        }
        if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
            if (depth == 0) {
                if (is_beneath) return -EXDEV;
                if (is_in_root) {
                    rem_pos = next_pos;
                    continue;
                }
            }
            if (depth > 0) depth--;
            size_t cl = strlen(cur);
            if (cl > 1) {
                while (cl > 1 && cur[cl - 1] != '/') cl--;
                if (cl > 1) cl--;
                cur[cl] = '\0';
            }
            rem_pos = next_pos;
            continue;
        }

        size_t old_cl = strlen(cur);
        size_t sep = (old_cl > 1) ? 1 : 0;
        if (old_cl + sep + clen >= sizeof(cur)) return -ENAMETOOLONG;
        if (sep) cur[old_cl] = '/';
        memcpy(cur + old_cl + sep, comp, clen + 1);
        depth++;

        int should_follow = has_more || follow_last || trailing_slash;
        if (should_follow &&
            (resolve & (VROOT_RESOLVE_NO_SYMLINKS | VROOT_RESOLVE_NO_MAGICLINKS)) &&
            sup_is_magiclink_host(cur)) {
            return -ELOOP;
        }
        if (should_follow && (is_beneath || is_in_root) && sup_is_magiclink_host(cur)) {
            return -EXDEV;
        }

        struct stat cst;
        if (lstat(cur, &cst) == 0) {
            if ((resolve & VROOT_RESOLVE_NO_XDEV) && have_base_dev && (uint64_t)cst.st_dev != base_dev) {
                return -EXDEV;
            }
            if (should_follow && S_ISLNK(cst.st_mode)) {
                if (resolve & VROOT_RESOLVE_NO_SYMLINKS) return -ELOOP;
                ssize_t n = readlink(cur, linkbuf, sizeof(linkbuf) - 1);
                if (n <= 0) return -errno;
                linkbuf[n] = '\0';
                symlinks++;
                if (symlinks > 40) return -ELOOP;
                const char *lsrc;
                size_t llen;
                if (linkbuf[0] == '/') {
                    if (is_beneath) return -EXDEV;
                    if (is_in_root) snprintf(cur, sizeof(cur), "%s", base_rp);
                    else snprintf(cur, sizeof(cur), "/");
                    depth = 0;
                    lsrc = linkbuf + 1;
                    llen = (size_t)(n - 1);
                } else {
                    cur[old_cl] = '\0';
                    if (depth > 0) depth--;
                    lsrc = linkbuf;
                    llen = (size_t)n;
                }
                size_t nrem_len = has_more ? strlen(rem + next_pos) : 0;
                size_t total = llen + (has_more ? (1 + nrem_len) : 0);
                if (total >= sizeof(rem)) return -ENAMETOOLONG;
                if (has_more) {
                    memmove(rem + llen + 1, rem + next_pos, nrem_len);
                    rem[llen] = '/';
                }
                memcpy(rem, lsrc, llen);
                rem[total] = '\0';
                rem_pos = 0;
                continue;
            }
        }
        rem_pos = next_pos;
    }

    if ((is_beneath || is_in_root) && !is_under_prefix(cur, base_rp, strlen(base_rp))) {
        return -EXDEV;
    }
    if (trailing_slash && strcmp(cur, "/") != 0) {
        struct stat tst;
        if (lstat(cur, &tst) == 0 && !S_ISDIR(tst.st_mode)) return -ENOTDIR;
    }
    if (strlen(cur) >= csz) return -ENAMETOOLONG;
    snprintf(canon_out, csz, "%s", cur);
    return 0;
}

// Check whether canonical host path is permitted under the immutable sandbox policy!
// Returns: 1 = allow, 0 = DENY (-EACCES), -EROFS = read-only rootfs/upper violation!
static int sandbox_path_allowed(const struct sandbox_policy *pol, pid_t req_pid,
                                const char *canon, int want_write) {
    if (!canon || canon[0] != '/') return 0;

    // 1. Container upperdir (RW allowed unless --read-only is active!)
    if (pol->upper_len > 0 && is_under_prefix(canon, pol->upper, pol->upper_len)) {
        if (want_write && pol->read_only) return -EROFS;
        return 1;
    }
    // 2. Container bind mounts (longest-prefix match so nested :ro submounts override parent :rw!)
    {
        size_t best_hl = 0;
        int best_ro = 0;
        for (int i = 0; i < pol->bind_count; i++) {
            size_t hl = strlen(pol->binds[i].host_prefix);
            if (hl > best_hl && is_under_prefix(canon, pol->binds[i].host_prefix, hl)) {
                best_hl = hl;
                best_ro = pol->binds[i].read_only;
            }
        }
        if (best_hl > 0) {
            if (want_write && best_ro) return -EROFS;
            return 1;
        }
    }
    // 3. Base image rootfs: READ-ONLY when upperdir or --read-only is active
    if (is_under_prefix(canon, pol->rootfs, pol->rootfs_len)) {
        if (want_write) {
            if (pol->read_only) return -EROFS;
            if (pol->upper_len > 0) return 0;
        }
        return 1;
    }
    // 3b. Read-only cross-image dedup pool (--dedup-dir): never writable by guest
    if (pol->dedup_dir_len > 0 && is_under_prefix(canon, pol->dedup_dir, pol->dedup_dir_len)) {
        if (want_write) return pol->read_only ? -EROFS : 0;
        return 1;
    }
    // 4. AF_UNIX short-path sockets & isolated vshm ONLY matching <isolated_sock_dir>/vr-* (no nested subdirs!)
    if (pol->sock_dir_len > 0 && strncmp(canon, pol->sock_dir, pol->sock_dir_len) == 0 &&
        strncmp(canon + pol->sock_dir_len, "/vr-", 4) == 0 &&
        strchr(canon + pol->sock_dir_len + 1, '/') == NULL) {
        return 1;
    }
    // 5. Safe pseudo-devices (+ /dev/kgsl-3d0 ONLY when --gpu is explicitly enabled!)
    // C-04: Never allow wildcard /dev/pts/* — permit ONLY own container PTYs!
    if ((!want_write && strcmp(canon, "/dev") == 0) ||
        strcmp(canon, "/dev/null") == 0 || strcmp(canon, "/dev/zero") == 0 ||
        strcmp(canon, "/dev/full") == 0 ||
        strcmp(canon, "/dev/random") == 0 || strcmp(canon, "/dev/urandom") == 0 ||
        strcmp(canon, "/dev/tty") == 0 || strcmp(canon, "/dev/ptmx") == 0 ||
        sup_pts_allowed(pol, canon)) {
        return 1;
    }
    if (pol->gpu && strcmp(canon, "/dev/kgsl-3d0") == 0) {
        return 1;
    }
    // 6. Safe read-only /proc & /sys
    if (!want_write) {
        if (strcmp(canon, "/proc") == 0 ||
            strcmp(canon, "/proc/self") == 0 ||
            strcmp(canon, "/proc/thread-self") == 0) {
            return 1;
        }
        if (strcmp(canon, "/proc/meminfo") == 0 || strcmp(canon, "/proc/cpuinfo") == 0 ||
            strcmp(canon, "/proc/stat") == 0 || strcmp(canon, "/proc/uptime") == 0 ||
            strcmp(canon, "/proc/loadavg") == 0 || strcmp(canon, "/proc/filesystems") == 0 ||
            strcmp(canon, "/proc/mounts") == 0 ||
            (!pol->no_net && strncmp(canon, "/proc/net/", 10) == 0) ||
            (strncmp(canon, "/proc/sys/", 10) == 0 &&
             !(pol->no_net && strncmp(canon, "/proc/sys/net/", 14) == 0)) ||
            strncmp(canon, "/sys/devices/system/cpu", 23) == 0) {
            return 1;
        }
        // /proc/<pid>/... allowed ONLY if <pid> belongs to this sandbox (never /root, /mem, /map_files
        // at either /proc/<pid>/... OR /proc/<pid>/task/<tid>/...!)
        if (strncmp(canon, "/proc/", 6) == 0 && canon[6] >= '0' && canon[6] <= '9') {
            pid_t tpid = (pid_t)atoi(canon + 6);
            if (tpid == req_pid || sup_pid_in_sandbox(pol, tpid)) {
                const char *sl = strchr(canon + 6, '/');
                if (sl) {
                    const char *sub = sl;
                    if (strncmp(sl, "/task/", 6) == 0) {
                        const char *tsl = strchr(sl + 6, '/');
                        sub = tsl ? tsl : "";
                    }
                    if (strcmp(sub, "/root") == 0 || strncmp(sub, "/root/", 6) == 0 ||
                        strcmp(sub, "/mem") == 0 || strncmp(sub, "/mem/", 5) == 0 ||
                        strcmp(sub, "/map_files") == 0 || strncmp(sub, "/map_files/", 11) == 0 ||
                        strcmp(sub, "/maps") == 0 ||
                        strcmp(sub, "/pagemap") == 0 || strcmp(sub, "/smaps") == 0 ||
                        strcmp(sub, "/smaps_rollup") == 0 || strcmp(sub, "/numa_maps") == 0 ||
                        (pol->no_net && (strcmp(sub, "/net") == 0 || strncmp(sub, "/net/", 5) == 0))) {
                        return 0;
                    }
                }
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static int sup_open_denied(const char *canon) {
    // Defense-in-depth:
    // 1. Never allow opening host "/dev" directory (prevents enumerating Android hardware devices;
    //    stat("/dev") metadata checks remain allowed via sandbox_path_allowed).
    // 2. Block raw host reads of /proc/mounts and /proc/<pid>/{mounts,mountinfo,mountstats,cgroup}
    //    (normal container reads are served from virtual memfds by vproc.c; raw svc #0 bypasses get -EACCES).
    if (!canon) return 0;
    if (strcmp(canon, "/dev") == 0) return 1;
    if (strcmp(canon, "/proc/mounts") == 0) return 1;
    if (strncmp(canon, "/proc/", 6) != 0) return 0;
    const char *sl = strchr(canon + 6, '/');
    if (!sl) return 0;
    const char *sub = sl;
    if (strncmp(sl, "/task/", 6) == 0) {
        const char *tsl = strchr(sl + 6, '/');
        sub = tsl ? tsl : "";
    }
    return (strcmp(sub, "/mounts") == 0 ||
            strcmp(sub, "/mountinfo") == 0 ||
            strcmp(sub, "/mountstats") == 0 ||
            strcmp(sub, "/maps") == 0 ||
            strcmp(sub, "/cgroup") == 0);
}

static int sup_is_internal_maps_open(const struct sandbox_policy *pol, pid_t req_pid,
                                     const char *canon, uint64_t ip, uint64_t lr,
                                     int want_write, int flags) {
    if (want_write || (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | O_PATH)))
        return 0;
    uint64_t lo = (uint64_t)(uintptr_t)real_svc_maps_start;
    uint64_t hi = (uint64_t)(uintptr_t)real_svc_maps_end;
    if (ip < lo || ip > hi) return 0;
    if (lr != 0 && g_self_lo && g_self_hi && (lr < g_self_lo || lr >= g_self_hi))
        return 0;
    if (strncmp(canon, "/proc/", 6) != 0 || canon[6] < '0' || canon[6] > '9')
        return 0;
    pid_t tpid = (pid_t)atoi(canon + 6);
    if (tpid != req_pid && !sup_pid_in_sandbox(pol, tpid))
        return 0;
    const char *sl = strchr(canon + 6, '/');
    if (!sl) return 0;
    const char *sub = sl;
    if (strncmp(sl, "/task/", 6) == 0) {
        const char *t = sl + 6;
        if (*t < '0' || *t > '9') return 0;
        while (*t >= '0' && *t <= '9') t++;
        sub = t;
    }
    return (strcmp(sub, "/maps") == 0);
}

// Escape guest-controlled bytes before they reach the host terminal/log: control characters
// (\n, ESC, ...), DEL, non-ASCII bytes and backslash are rendered as \xNN so a container can
// neither inject terminal escape sequences nor forge "[vroot-sandbox BLOCKED]" lines.
static void log_escape_arg(char *dst, size_t cap, const char *src) {
    static const char hex[] = "0123456789abcdef";
    size_t o = 0;
    if (cap == 0) return;
    for (; src && *src && o + 5 < cap; src++) {
        unsigned char c = (unsigned char)*src;
        if (c < 0x20 || c == 0x7f || c >= 0x80 || c == '\\') {
            dst[o++] = '\\'; dst[o++] = 'x';
            dst[o++] = hex[c >> 4]; dst[o++] = hex[c & 15];
        } else {
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
}

// VROOT_SANDBOX_LOG is on only for an explicit truthy value (1/y/t); unset, empty, "0" and
// "false" keep block logging off.
static int env_flag_on(const char *name) {
    const char *v = getenv(name);
    return v && (v[0] == '1' || v[0] == 'y' || v[0] == 'Y' || v[0] == 't' || v[0] == 'T');
}

static void supervisor_log_block(const struct sandbox_policy *pol, pid_t pid, const char *op, const char *arg) {
    // Keep normal stdout/stderr/PTY streams clean from noisy filesystem probes (/sys, /dev, /proc)
    // for AI agents and structured CLI tools; always log explicit network/loopback policy blocks,
    // and log all blocked accesses when --debug or VROOT_SANDBOX_LOG=1 is enabled.
    int is_net_block = (op && (strncmp(op, "connect", 7) == 0 ||
                               strncmp(op, "bind", 4) == 0 ||
                               strncmp(op, "send", 4) == 0));
    if (!is_net_block && (!pol || (!pol->debug && !pol->log_blocks))) return;

    // Rate-limit (50 lines/sec) so a guest looping on a blocked call cannot flood host stderr.
    static time_t win_start;
    static int win_count, win_dropped;
    time_t now = time(NULL);
    if (now != win_start) {
        if (win_dropped > 0)
            fprintf(stderr, "[vroot-sandbox] %d further block message(s) suppressed\n", win_dropped);
        win_start = now; win_count = 0; win_dropped = 0;
    }
    if (win_count >= 50) { win_dropped++; return; }
    win_count++;

    char safe_op[128], safe_arg[MAX_PATH * 4 + 8];
    log_escape_arg(safe_op, sizeof(safe_op), op ? op : "");
    log_escape_arg(safe_arg, sizeof(safe_arg), arg ? arg : "");
    fprintf(stderr, "[vroot-sandbox BLOCKED] pid=%d %s(\"%s\") -> -EACCES\n", (int)pid, safe_op, safe_arg);
}

// Pin an AF_UNIX canonical path through its pre-opened anchor FD using O_DIRECTORY | O_NOFOLLOW
// (and O_PATH | O_NOFOLLOW on the leaf for connect/sendto/sendmsg) to close symlink-swap TOCTOU races.
// When build_procfd is 1 (USER_NOTIF supervisor executes the syscall itself), su_out->sun_path is
// rewritten to /proc/self/fd/<tfd> (connect/sendto/sendmsg) or /proc/self/fd/<pdir>/<leaf> (bind),
// and *pin_fd_out holds the pinned FD open until the caller finishes the syscall.
// When build_procfd is 0 (ptrace tracee executes the syscall itself), the anchor/leaf check still
// runs and su_out->sun_path holds canon (paired with the ptrace serialization barrier!).
static int sup_pin_unix_path(const struct sandbox_policy *pol, const char *canon,
                             int is_bind, int build_procfd, int *pin_fd_out,
                             struct sockaddr_un *su_out, socklen_t *slen_out) {
    if (pin_fd_out) *pin_fd_out = -1;
    int pdir = AT_FDCWD, pdir_owned = 0;
    char leaf[MAX_PATH];
    int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
    if (rsc < 0) return rsc;

    if (!is_bind) {
        int tfd = (pdir != AT_FDCWD)
                      ? openat(pdir, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC)
                      : open(canon, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        int oe = errno;
        if (pdir_owned) { close(pdir); pdir_owned = 0; }
        if (tfd < 0) return -oe;
        struct stat ust;
        if (fstat(tfd, &ust) != 0) {
            int fe = errno;
            close(tfd);
            return -fe;
        }
        if (S_ISLNK(ust.st_mode)) {
            close(tfd);
            return -EACCES;
        }
        if (build_procfd && su_out && slen_out) {
            memset(su_out, 0, sizeof(*su_out));
            su_out->sun_family = AF_UNIX;
            int n = snprintf(su_out->sun_path, sizeof(su_out->sun_path), "/proc/self/fd/%d", tfd);
            if (n <= 0 || (size_t)n >= sizeof(su_out->sun_path)) {
                close(tfd);
                return -ENAMETOOLONG;
            }
            *slen_out = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)n + 1);
            if (pin_fd_out) *pin_fd_out = tfd;
            else close(tfd);
            return 0;
        }
        close(tfd);
    } else {
        if (pdir != AT_FDCWD) {
            struct stat ust;
            if (fstatat(pdir, leaf, &ust, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(ust.st_mode)) {
                if (pdir_owned) close(pdir);
                return -EACCES;
            }
            char fd_link[64], real_dir[MAX_PATH];
            snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", pdir);
            ssize_t rdl = readlink(fd_link, real_dir, sizeof(real_dir) - 1);
            if (pdir_owned) { close(pdir); pdir_owned = 0; }
            if (rdl <= 0) return -EACCES;
            real_dir[rdl] = '\0';
            const char *slash = strrchr(canon, '/');
            size_t dlen = slash ? (size_t)(slash - canon) : 0;
            if (dlen == 0 && slash) dlen = 1;
            if ((size_t)rdl != dlen || strncmp(real_dir, canon, dlen) != 0) return -EACCES;
        } else {
            struct stat ust;
            if (lstat(canon, &ust) == 0 && S_ISLNK(ust.st_mode)) return -EACCES;
        }
    }

    if (su_out && slen_out) {
        size_t cl = strlen(canon);
        if (cl >= sizeof(su_out->sun_path)) return -ENAMETOOLONG;
        memset(su_out, 0, sizeof(*su_out));
        su_out->sun_family = AF_UNIX;
        memcpy(su_out->sun_path, canon, cl + 1);
        *slen_out = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + cl + 1);
    }
    return 0;
}

static int sup_validate_dest_sockaddr(const struct sandbox_policy *pol, int nfd, uint64_t id,
                                      pid_t rpid, int sfd, int dom, uint64_t uaddr, size_t alen,
                                      struct sockaddr_storage *out_ss, socklen_t *out_len,
                                      const char *op_name, int *pin_fd_out) {
    if (pin_fd_out) *pin_fd_out = -1;
    if (!uaddr || alen < sizeof(sa_family_t) || alen > sizeof(struct sockaddr_storage)) {
        return uaddr ? -EINVAL : -EFAULT;
    }
    memset(out_ss, 0, sizeof(*out_ss));
    int mrc = read_guest_mem(nfd, id, rpid, uaddr, out_ss, alen);
    if (mrc < 0) return mrc;
    if (pol->no_net && (dom == AF_INET || dom == AF_INET6)) {
        supervisor_log_block(pol, rpid, op_name, "AF_INET/6 (--no-net)");
        return -EACCES;
    }
    if (dom == AF_INET || dom == AF_INET6) {
        int stype = 0;
        socklen_t stl = sizeof(stype);
        if (sfd >= 0) (void)getsockopt(sfd, SOL_SOCKET, SO_TYPE, &stype, &stl);
        char lb_desc[64];
        if (!sup_loopback_connect_allowed_ex(pol, stype, out_ss, alen, lb_desc, sizeof(lb_desc)) &&
            !sup_is_published_udp_reply(pol, sfd, out_ss, alen)) {
            supervisor_log_block(pol, rpid, op_name, lb_desc);
            return -EACCES;
        }
        *out_len = (socklen_t)alen;
        return 0;
    }
    if (dom == AF_UNIX) {
        if (alen > sizeof(struct sockaddr_un)) return -EINVAL;
        struct sockaddr_un *su = (struct sockaddr_un *)out_ss;
        if (su->sun_family != AF_UNIX) return -EINVAL;
        if (alen <= offsetof(struct sockaddr_un, sun_path) || su->sun_path[0] == '\0') {
            supervisor_log_block(pol, rpid, op_name, "@abstract");
            return -EACCES;
        }
        size_t plen = alen - offsetof(struct sockaddr_un, sun_path);
        char raw_u[sizeof(su->sun_path) + 1];
        memcpy(raw_u, su->sun_path, plen);
        raw_u[plen] = '\0';
        char canon[MAX_PATH];
        // C-01: Linux follows the final symlink component on AF_UNIX connect/sendto/sendmsg!
        int crc = canonicalize_host_path(pol, nfd, id, rpid, AT_FDCWD, raw_u, 1, canon, sizeof(canon));
        if (crc < 0 || sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
            supervisor_log_block(pol, rpid, op_name, crc == 0 ? canon : raw_u);
            return -EACCES;
        }
        int prc = sup_pin_unix_path(pol, canon, 0, 1, pin_fd_out, su, out_len);
        if (prc < 0) {
            if (prc == -EACCES) supervisor_log_block(pol, rpid, op_name, canon);
            return prc;
        }
        return 0;
    }
    *out_len = (socklen_t)alen;
    return 0;
}

static ssize_t sup_read_iov_flat(int nfd, uint64_t id, pid_t rpid,
                                 uint64_t iov_addr, size_t iovlen,
                                 uint8_t **buf_out, size_t max_bytes) {
    *buf_out = NULL;
    if (iovlen == 0) return 0;
    if (iovlen > 64) return -EINVAL;
    struct iovec iovs[64];
    int rc = read_guest_mem(nfd, id, rpid, iov_addr, iovs, iovlen * sizeof(struct iovec));
    if (rc < 0) return rc;
    size_t total = 0;
    for (size_t i = 0; i < iovlen; i++) {
        if (iovs[i].iov_len > max_bytes || total + iovs[i].iov_len > max_bytes) return -EMSGSIZE;
        total += iovs[i].iov_len;
    }
    if (total == 0) return 0;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -ENOMEM;
    size_t off = 0;
    for (size_t i = 0; i < iovlen; i++) {
        if (iovs[i].iov_len == 0) continue;
        rc = read_guest_mem(nfd, id, rpid, (uint64_t)(uintptr_t)iovs[i].iov_base, buf + off, iovs[i].iov_len);
        if (rc < 0) { free(buf); return rc; }
        off += iovs[i].iov_len;
    }
    *buf_out = buf;
    return (ssize_t)total;
}

static int sup_sock_is_connected_stream(int sfd) {
    int stype = 0;
    socklen_t stl = sizeof(stype);
    if (getsockopt(sfd, SOL_SOCKET, SO_TYPE, &stype, &stl) != 0) return 0;
    if (stype != SOCK_STREAM && stype != SOCK_SEQPACKET) return 0;
    struct sockaddr_storage peer;
    socklen_t plen = sizeof(peer);
    return (getpeername(sfd, (struct sockaddr *)&peer, &plen) == 0);
}

static int sup_check_owned_fd_writable(const struct sandbox_policy *pol, pid_t rpid,
                                       int sfd, const char *op_name) {
    if (sfd < 0) return -EBADF;
    char linkp[64], tgt[MAX_PATH * 2];
    snprintf(linkp, sizeof(linkp), "/proc/self/fd/%d", sfd);
    ssize_t n = readlink(linkp, tgt, sizeof(tgt) - 1);
    if (n <= 0) return -EBADF;
    tgt[n] = '\0';
    if (tgt[0] == '/') {
        size_t tl = (size_t)n;
        if (tl >= 17 && strncmp(tgt, "/memfd:", 7) == 0 &&
            strcmp(tgt + tl - 10, " (deleted)") == 0) {
            struct stat mst;
            if (fstat(sfd, &mst) == 0 && S_ISREG(mst.st_mode) && mst.st_nlink == 0) {
                return 0;
            }
        }
        if (tl > 10 && strcmp(tgt + tl - 10, " (deleted)") == 0) {
            tgt[tl - 10] = '\0';
        }
        int al = sandbox_path_allowed(pol, rpid, tgt, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, tgt) || sup_is_vroot_hl_dir(pol, tgt))) al = 0;
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, op_name, tgt);
            return (al < 0) ? al : -EACCES;
        }
    }
    return 0;
}

static int sup_guest_fd_is_opath(pid_t rpid, int gfd) {
    char ipath[64], ibuf[512];
    snprintf(ipath, sizeof(ipath), "/proc/%d/fdinfo/%d", (int)rpid, gfd);
    int fd;
    do {
        fd = openat(AT_FDCWD, ipath, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        int e = errno;
        return (e == ENOENT) ? -EBADF : -e;
    }
    ssize_t n;
    do {
        n = read(fd, ibuf, sizeof(ibuf) - 1);
    } while (n < 0 && errno == EINTR);
    int re = errno;
    close(fd);
    if (n < 0) return (re == ENOENT) ? -EBADF : -re;
    if (n == 0) return -EBADF;
    ibuf[n] = '\0';
    const char *p = ibuf;
    while (*p) {
        if (strncmp(p, "flags:", 6) == 0) {
            p += 6;
            while (*p == ' ' || *p == '\t') p++;
            unsigned long fl = 0;
            int has_digit = 0;
            while (*p >= '0' && *p <= '7') {
                fl = (fl << 3) | (unsigned long)(*p - '0');
                has_digit = 1;
                p++;
            }
            if (!has_digit || (*p != '\n' && *p != '\0' && *p != ' ' && *p != '\t')) {
                return -EBADF;
            }
            return ((fl & (unsigned long)O_PATH) != 0) ? 1 : 0;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return -EBADF;
}

static int sup_pin_guest_fd_opath(pid_t rpid, int gfd) {
    if (gfd < 0) return -EBADF;
    int op = sup_guest_fd_is_opath(rpid, gfd);
    if (op != 0) return (op > 0) ? -EBADF : op;
    char ppath[64];
    snprintf(ppath, sizeof(ppath), "/proc/%d/fd/%d", (int)rpid, gfd);
    int pfd = openat(AT_FDCWD, ppath, O_PATH | O_CLOEXEC);
    if (pfd < 0) {
        int e = errno;
        return (e == ENOENT) ? -EBADF : -e;
    }
    struct stat pst;
    if (fstat(pfd, &pst) != 0) {
        int e = errno;
        close(pfd);
        return -e;
    }
    // Reject O_PATH | O_NOFOLLOW symlink FDs so /proc/self/fd/<pfd> never traverses or mutates symlinks.
    if (S_ISLNK(pst.st_mode)) {
        close(pfd);
        return -EBADF;
    }
    return pfd;
}

static int sup_exec_fd_fchmod(const struct sandbox_policy *pol, int nfd, uint64_t id,
                              pid_t rpid, int gfd, mode_t mode, const char *op_name) {
    if (gfd < 0) return -EBADF;
    if (nfd < 0) {
        int pfd = sup_pin_guest_fd_opath(rpid, gfd);
        if (pfd < 0) return pfd;
        int wrc = sup_check_owned_fd_writable(pol, rpid, pfd, op_name);
        if (wrc < 0) {
            close(pfd);
            return wrc;
        }
        char spath[64];
        snprintf(spath, sizeof(spath), "/proc/self/fd/%d", pfd);
        int rc = 0;
        if (syscall(__NR_fchmodat, AT_FDCWD, spath, mode) != 0) rc = -errno;
        close(pfd);
        return rc;
    }
    int sfd = dup_guest_fd(nfd, id, rpid, gfd, 0);
    if (sfd < 0) return sfd;
    int wrc = sup_check_owned_fd_writable(pol, rpid, sfd, op_name);
    if (wrc < 0) {
        close(sfd);
        return wrc;
    }
    if (check_notif_valid(nfd, id) != 0) {
        close(sfd);
        return -ENOENT;
    }
    int rc = 0;
    if (fchmod(sfd, mode) != 0) rc = -errno;
    close(sfd);
    return rc;
}

static int sup_signal_deny(const struct sandbox_policy *pol, pid_t rpid,
                           const char *op, pid_t id, pid_t chk_id, int sig) {
    // Distinguish reaped/non-existent PIDs or PGIDs (-ESRCH) from live foreign processes (-EPERM);
    // init (<= 1), kill(-1), and existing foreign PIDs always log BLOCKED and return -EPERM.
    if ((chk_id > 1 || chk_id < -1) && kill(chk_id, 0) < 0 && errno == ESRCH) {
        return -ESRCH;
    }
    char nb[32];
    snprintf(nb, sizeof(nb), "%s=%d sig=%d", strcmp(op, "tgkill") == 0 ? "tgid" : "pid", (int)id, sig);
    supervisor_log_block(pol, rpid, op, nb);
    return -EPERM;
}

static const char *sandbox_syscall_name(long nr) {
    switch (nr) {
    case 0: return "io_setup";
    case 1: return "io_destroy";
    case 2: return "io_submit";
    case 3: return "io_cancel";
    case 4: return "io_getevents";
    case 7: return "fsetxattr";
    case 10: return "fgetxattr";
    case 13: return "flistxattr";
    case 16: return "fremovexattr";
    case 28: return "inotify_rm_watch";
    case 30: return "ioprio_set";
    case 31: return "ioprio_get";
    case 42: return "nfsservctl";
    case 45: return "truncate";
    case 47: return "fallocate";
    case 51: return "chroot";
    case 58: return "vhangup";
    case 60: return "quotactl";
    case 75: return "vmsplice";
    case 76: return "tee";
    case 84: return "sync_file_range";
    case 92: return "personality";
    case 95: return "waitid";
    case 97: return "unshare";
    case 116: return "syslog";
    case 125: return "sched_get_priority_max";
    case 126: return "sched_get_priority_min";
    case 130: return "tkill";
    case 131: return "tgkill";
    case 143: return "setregid";
    case 144: return "setgid";
    case 145: return "setreuid";
    case 146: return "setuid";
    case 147: return "setresuid";
    case 149: return "setresgid";
    case 151: return "setfsuid";
    case 152: return "setfsgid";
    case 153: return "times";
    case 159: return "setgroups";
    case 161: return "sethostname";
    case 162: return "setdomainname";
    case 164: return "setrlimit";
    case 168: return "getcpu";
    case 170: return "settimeofday";
    case 171: return "adjtimex";
    case 186: return "msgget";
    case 187: return "msgctl";
    case 188: return "msgrcv";
    case 189: return "msgsnd";
    case 190: return "semget";
    case 191: return "semctl";
    case 192: return "semtimedop";
    case 193: return "semop";
    case 228: return "mlock";
    case 229: return "munlock";
    case 230: return "mlockall";
    case 231: return "munlockall";
    case 232: return "mincore";
    case 234: return "remap_file_pages";
    case 235: return "mbind";
    case 236: return "get_mempolicy";
    case 237: return "set_mempolicy";
    case 238: return "migrate_pages";
    case 239: return "move_pages";
    case 241: return "perf_event_open";
    case 267: return "syncfs";
    case 274: return "sched_setattr";
    case 275: return "sched_getattr";
    case 280: return "bpf";
    case 284: return "mlock2";
    case 288: return "pkey_mprotect";
    case 289: return "pkey_alloc";
    case 290: return "pkey_free";
    case 292: return "io_pgetevents";
    case 293: return "rseq";
    case 294: return "kexec_file_load";
    case 434: return "pidfd_open";
    case 435: return "clone3";
    case 436: return "close_range";
    case 437: return "openat2";
    case 438: return "pidfd_getfd";
    case 439: return "faccessat2";
    case 440: return "process_madvise";
    case 441: return "epoll_pwait2";
    case 442: return "mount_setattr";
    case 443: return "quotactl_fd";
    case 444: return "landlock_create_ruleset";
    case 445: return "landlock_add_rule";
    case 446: return "landlock_restrict_self";
    case 447: return "memfd_secret";
    case 448: return "process_mrelease";
    case 449: return "futex_waitv";
    case 450: return "set_mempolicy_home_node";
    case 451: return "cachestat";
    case 452: return "fchmodat2";
    case 453: return "map_shadow_stack";
    case 454: return "futex_wake";
    case 455: return "futex_wait";
    case 456: return "futex_requeue";
    case 462: return "mseal";
    default: return "unknown";
    }
}

static uint64_t sup_fnv1a(const char *s, int follow) {
    uint64_t h = 1469598103934665603ULL ^ (uint64_t)(follow ? 1U : 0U);
    for (size_t i = 0; s[i]; i++) h = (h ^ (uint8_t)s[i]) * 1099511628211ULL;
    return h;
}

static inline void sup_ro_cache_invalidate(struct sandbox_policy *pol) {
    pol->ro_cache_gen++;
}

static const struct sup_ro_cache_entry *sup_ro_cache_lookup(const struct sandbox_policy *pol,
                                                            const char *raw, int follow) {
    if (!raw || raw[0] != '/') return NULL;
    int in_rf = (pol->rootfs_fd >= 0 && pol->rootfs_len > 0 &&
                 strncmp(raw, pol->rootfs, pol->rootfs_len) == 0 && raw[pol->rootfs_len] == '/');
    int in_up = (!in_rf && pol->upper_fd >= 0 && pol->upper_len > 0 &&
                 strncmp(raw, pol->upper, pol->upper_len) == 0 && raw[pol->upper_len] == '/');
    if (!in_rf && !in_up) return NULL;
    uint64_t h = sup_fnv1a(raw, follow);
    const struct sup_ro_cache_entry *e = &pol->ro_cache[h & (SUP_RO_CACHE_SZ - 1)];
    if (e->gen == pol->ro_cache_gen && e->hash == h && e->follow == follow &&
        strcmp(e->raw, raw) == 0) {
        return e;
    }
    return NULL;
}

static void sup_ro_cache_store(struct sandbox_policy *pol, const char *raw,
                               int follow, const char *canon) {
    if (!raw || !canon) return;
    int is_upper = 0;
    const char *rel = NULL;
    if (pol->rootfs_fd >= 0 && pol->rootfs_len > 0 &&
        strncmp(raw, pol->rootfs, pol->rootfs_len) == 0 && raw[pol->rootfs_len] == '/' &&
        strncmp(canon, pol->rootfs, pol->rootfs_len) == 0 && canon[pol->rootfs_len] == '/') {
        is_upper = 0;
        rel = canon + pol->rootfs_len + 1;
    } else if (pol->upper_fd >= 0 && pol->upper_len > 0 &&
               strncmp(raw, pol->upper, pol->upper_len) == 0 && raw[pol->upper_len] == '/' &&
               strncmp(canon, pol->upper, pol->upper_len) == 0 && canon[pol->upper_len] == '/') {
        is_upper = 1;
        rel = canon + pol->upper_len + 1;
    } else {
        return;
    }
    if (strstr(raw, "..") != NULL || strstr(canon, "..") != NULL) return;
    if (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_any(pol, canon) || sup_open_denied(canon)) {
        return;
    }
    struct stat st;
    if (lstat(canon, &st) != 0 || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))) return;
    if (*rel == '\0' || strlen(rel) >= MAX_PATH) return;
    uint64_t h = sup_fnv1a(raw, follow);
    struct sup_ro_cache_entry *e = &pol->ro_cache[h & (SUP_RO_CACHE_SZ - 1)];
    e->gen = pol->ro_cache_gen;
    e->hash = h;
    e->follow = follow;
    e->is_symlink = (strcmp(raw, canon) != 0) ? 1 : 0;
    e->is_upper = is_upper;
    snprintf(e->raw, sizeof(e->raw), "%s", raw);
    snprintf(e->rel, sizeof(e->rel), "%s", rel);
    snprintf(e->canon, sizeof(e->canon), "%s", canon);
}

static int sup_openat_confined(const struct sandbox_policy *pol, const char *canon,
                               int flags, mode_t mode) {
    if (pol->has_openat2) {
        int anchor_fd = -1;
        const char *rel = NULL;
        if (pol->upper_len > 0 && pol->upper_fd >= 0 &&
            strncmp(canon, pol->upper, pol->upper_len) == 0 &&
            canon[pol->upper_len] == '/') {
            anchor_fd = pol->upper_fd;
            rel = canon + pol->upper_len + 1;
        } else if (pol->rootfs_len > 0 && pol->rootfs_fd >= 0 &&
                   strncmp(canon, pol->rootfs, pol->rootfs_len) == 0 &&
                   canon[pol->rootfs_len] == '/') {
            anchor_fd = pol->rootfs_fd;
            rel = canon + pol->rootfs_len + 1;
        } else if (pol->dedup_dir_len > 0 && pol->dedup_fd >= 0 &&
                   strncmp(canon, pol->dedup_dir, pol->dedup_dir_len) == 0 &&
                   canon[pol->dedup_dir_len] == '/') {
            anchor_fd = pol->dedup_fd;
            rel = canon + pol->dedup_dir_len + 1;
        }
        if (anchor_fd >= 0 && rel && *rel != '\0') {
            struct vroot_open_how how;
            memset(&how, 0, sizeof(how));
            how.flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC | O_NOFOLLOW);
            how.mode = (flags & (O_CREAT | O_TMPFILE)) ? (uint64_t)(mode & 07777) : 0;
            how.resolve = VROOT_RESOLVE_BENEATH | VROOT_RESOLVE_NO_SYMLINKS;
            int fd = (int)syscall(__NR_openat2, anchor_fd, rel, &how, sizeof(how));
            if (fd >= 0) return fd;
            return -errno;
        }
    }
    int pdir = AT_FDCWD, pdir_owned = 0;
    char leaf[MAX_PATH];
    int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
    if (rsc < 0) return rsc;
    int oflags = flags | O_CLOEXEC;
    if (pdir != AT_FDCWD) oflags |= O_NOFOLLOW;
    int sfd = openat(pdir, leaf, oflags, mode);
    int saved_err = (sfd < 0) ? errno : 0;
    if (pdir_owned) close(pdir);
    return (sfd >= 0) ? sfd : -saved_err;
}

// --- Offloaded Blocking openat() Workers (Prevents Single-Threaded FIFO Deadlock!) ---
// Opening a FIFO with O_RDONLY or O_WRONLY (without O_NONBLOCK) blocks in the kernel until
// the peer end opens the FIFO. Running that openat() inline on the single-threaded supervisor
// loop would deadlock the entire container (the peer's openat() sits queued in USER_NOTIF!).
#define MAX_OPEN_WORKERS 64
static volatile int g_open_workers = 0;
static pthread_mutex_t g_open_slots_mtx = PTHREAD_MUTEX_INITIALIZER;

struct open_worker_slot {
    int in_use;
    uint64_t id;
    pid_t rpid;
    pthread_t th;
};
static struct open_worker_slot g_open_slots[MAX_OPEN_WORKERS];

struct open_task {
    int nfd;
    uint64_t id;
    int pdir;
    int oflags;
    int orig_flags;
    mode_t mode;
    int slot;
    char leaf[MAX_PATH];
};

static void sup_sigusr2_noop(int sig) { (void)sig; }

#define SUP_SIGBIT(s) (1ULL << (unsigned)((s) - 1))

static int sup_parse_proc_hex_u64(const char *p, uint64_t *out) {
    while (*p == ' ' || *p == '\t') p++;
    uint64_t v = 0;
    int digits = 0;
    for (; *p && *p != '\n'; p++) {
        char c = *p;
        uint64_t d;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
        else return 0;
        v = (v << 4) | d;
        digits++;
    }
    if (digits == 0) return 0;
    *out = v;
    return 1;
}

// Inspect /proc/<tid>/status to detect pending unblocked deliverable signals while the task
// waits in SECCOMP_RET_USER_NOTIF (TASK_KILLABLE), ignoring signals blocked/ignored or
// default-ignored without a handler (SIGCHLD, SIGURG, SIGWINCH, SIGCONT). Fails closed (0)
// if /proc/<tid>/status cannot be read so spurious -EINTR is never triggered.
static int sup_task_has_deliverable_signal(pid_t tid) {
    if (tid <= 0) return 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;

    char buf[4096];
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (total == 0) return 0;
    buf[total] = '\0';

    uint64_t sig_pnd = 0, shd_pnd = 0, sig_blk = 0, sig_ign = 0, sig_cgt = 0;
    unsigned int found = 0;
    const char *line = buf;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen >= 7 && strncmp(line, "SigPnd:", 7) == 0) {
            if (sup_parse_proc_hex_u64(line + 7, &sig_pnd)) found |= 1U;
        } else if (llen >= 7 && strncmp(line, "ShdPnd:", 7) == 0) {
            if (sup_parse_proc_hex_u64(line + 7, &shd_pnd)) found |= 2U;
        } else if (llen >= 7 && strncmp(line, "SigBlk:", 7) == 0) {
            if (sup_parse_proc_hex_u64(line + 7, &sig_blk)) found |= 4U;
        } else if (llen >= 7 && strncmp(line, "SigIgn:", 7) == 0) {
            if (sup_parse_proc_hex_u64(line + 7, &sig_ign)) found |= 8U;
        } else if (llen >= 7 && strncmp(line, "SigCgt:", 7) == 0) {
            if (sup_parse_proc_hex_u64(line + 7, &sig_cgt)) found |= 16U;
        }
        if (found == 0x1FU) break;
        if (!nl) break;
        line = nl + 1;
    }
    if (found != 0x1FU) return 0;

    uint64_t default_ign_mask =
        SUP_SIGBIT(SIGCHLD) | SUP_SIGBIT(SIGURG) |
        SUP_SIGBIT(SIGWINCH) | SUP_SIGBIT(SIGCONT);
    uint64_t deliverable =
        (sig_pnd | shd_pnd) & ~sig_blk & ~sig_ign & ~(default_ign_mask & ~sig_cgt);
    return deliverable != 0ULL;
}

static void sup_cancel_stale_open_workers(int nfd) {
    if (__atomic_load_n(&g_open_workers, __ATOMIC_ACQUIRE) <= 0) return;
    pthread_mutex_lock(&g_open_slots_mtx);
    for (int i = 0; i < MAX_OPEN_WORKERS; i++) {
        if (!g_open_slots[i].in_use) continue;
        if (check_notif_valid(nfd, g_open_slots[i].id) != 0 ||
            (g_open_slots[i].rpid > 0 && sup_task_has_deliverable_signal(g_open_slots[i].rpid))) {
            (void)pthread_kill(g_open_slots[i].th, SIGUSR2);
        }
    }
    pthread_mutex_unlock(&g_open_slots_mtx);
}

static void *open_worker_thread(void *arg) {
    struct open_task *ot = (struct open_task *)arg;
    int sfd = openat(ot->pdir, ot->leaf, ot->oflags, ot->mode);
    int saved_err = (sfd < 0) ? errno : 0;

    // Mask SIGUSR2 immediately after blocking openat() completes so ADDFD/NOTIF_SEND
    // cannot be disrupted by late worker-wake signals.
    sigset_t u2_set;
    sigemptyset(&u2_set);
    sigaddset(&u2_set, SIGUSR2);
    (void)pthread_sigmask(SIG_BLOCK, &u2_set, NULL);

    // Release active slot under mutex BEFORE exiting so sup_cancel_stale_open_workers()
    // can never signal an exited pthread_t!
    pthread_mutex_lock(&g_open_slots_mtx);
    if (ot->slot >= 0 && ot->slot < MAX_OPEN_WORKERS) {
        g_open_slots[ot->slot].in_use = 0;
        g_open_slots[ot->slot].rpid = 0;
    }
    pthread_mutex_unlock(&g_open_slots_mtx);

    if (ot->pdir >= 0 && ot->pdir != AT_FDCWD) close(ot->pdir);

    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = ot->id;
    int already_sent = 0;

    if (sfd >= 0) {
        if (check_notif_valid(ot->nfd, ot->id) == 0) {
            inject_open_fd(ot->nfd, ot->id, sfd, ot->orig_flags, &resp, &already_sent);
            if (!already_sent) {
                while (ioctl(ot->nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0 && errno == EINTR) {}
            }
        } else {
            close(sfd);
        }
    } else if (check_notif_valid(ot->nfd, ot->id) == 0) {
        // Note: USER_NOTIF cannot return kernel-internal -ERESTARTSYS from userspace even if the
        // guest installed SA_RESTART; returning -EINTR intentionally releases TASK_KILLABLE so
        // pending signals (SIGALRM/SIGTERM/SIGINT) are delivered cleanly per POSIX.
        resp.error = -saved_err;
        while (ioctl(ot->nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0 && errno == EINTR) {}
    }

    free(ot);
    __atomic_sub_fetch(&g_open_workers, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int sup_spawn_blocking_open(const struct sandbox_policy *pol, int nfd, uint64_t id,
                                   pid_t rpid, const char *canon, int flags, mode_t mode) {
    int pdir = AT_FDCWD, pdir_owned = 0;
    char leaf[MAX_PATH];
    int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
    if (rsc < 0) return rsc;

    int worker_dir = pdir;
    if (pdir != AT_FDCWD && !pdir_owned) {
        worker_dir = fcntl(pdir, F_DUPFD_CLOEXEC, 3);
        if (worker_dir < 0) return -errno;
    }

    struct open_task *ot = (struct open_task *)calloc(1, sizeof(*ot));
    if (!ot) {
        if (worker_dir >= 0 && worker_dir != AT_FDCWD) close(worker_dir);
        return -ENOMEM;
    }
    ot->nfd = nfd;
    ot->id = id;
    ot->pdir = worker_dir;
    ot->oflags = flags | O_CLOEXEC | ((pdir != AT_FDCWD) ? O_NOFOLLOW : 0);
    ot->orig_flags = flags;
    ot->mode = mode;
    snprintf(ot->leaf, sizeof(ot->leaf), "%s", leaf);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    {
        size_t stksz = 65536;
#ifdef PTHREAD_STACK_MIN
        if (stksz < (size_t)PTHREAD_STACK_MIN) stksz = (size_t)PTHREAD_STACK_MIN;
#endif
        (void)pthread_attr_setstacksize(&attr, stksz);
    }

    pthread_mutex_lock(&g_open_slots_mtx);
    int slot = -1;
    for (int i = 0; i < MAX_OPEN_WORKERS; i++) {
        if (!g_open_slots[i].in_use) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_open_slots_mtx);
        pthread_attr_destroy(&attr);
        if (worker_dir >= 0 && worker_dir != AT_FDCWD) close(worker_dir);
        free(ot);
        return -EAGAIN;
    }
    ot->slot = slot;
    g_open_slots[slot].in_use = 1;
    g_open_slots[slot].id = id;
    g_open_slots[slot].rpid = rpid;
    __atomic_add_fetch(&g_open_workers, 1, __ATOMIC_ACQ_REL);
    int prc = pthread_create(&g_open_slots[slot].th, &attr, open_worker_thread, ot);
    if (prc != 0) {
        g_open_slots[slot].in_use = 0;
        g_open_slots[slot].rpid = 0;
        __atomic_sub_fetch(&g_open_workers, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_open_slots_mtx);
    pthread_attr_destroy(&attr);

    if (prc != 0) {
        if (worker_dir >= 0 && worker_dir != AT_FDCWD) close(worker_dir);
        free(ot);
        return -EAGAIN;
    }
    return 0;
}

// Hand a (possibly) blocking FIFO open to a worker thread. Shared by the lstat() fast pre-check
// and the post-open race detector below. Returns 0 when the worker owns the response (the caller
// must set already_sent), otherwise a negative errno for the guest.
static int sup_dispatch_blocking_open(const struct sandbox_policy *pol, int nfd, uint64_t id,
                                      pid_t rpid, const char *canon, int flags, mode_t mode) {
    if (check_notif_valid(nfd, id) != 0) return -ENOENT;
    if (flags & O_CREAT) {
        mode = (mode & 07777) & ~lookup_guest_umask(nfd, id, rpid);
    }
    return sup_spawn_blocking_open(pol, nfd, id, rpid, canon, flags, mode);
}

// Shared policy core dispatcher for Category A (supervisor-emulated FS/metadata),
// Category B (clone/kill/tgkill control), and SANDBOX_MODE_AUDIT fallback.
// Works identically for both USER_NOTIF (nfd >= 0) and SECCOMP_RET_TRACE (nfd < 0).
// --- Modular Supervisor Policy Evaluators (Stage 2B-2) ---
static __attribute__((noinline)) int sup_eval_fs_stat(
    struct sandbox_policy *pol, int nfd, uint64_t id,
    pid_t rpid, long nr, const uint64_t a[6], struct sup_verdict *out
) {
    switch (nr) {
    case __NR_newfstatat: {
        uint8_t kbuf[K_STAT_SZ];
        int flags = (int)a[3];
        char raw[MAX_PATH], canon[MAX_PATH];
        int empty = 0;
        if ((flags & AT_EMPTY_PATH) && a[1] == 0) {
            empty = 1;
        } else {
            int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { out->err = rrc; return 1; }
            if ((flags & AT_EMPTY_PATH) && raw[0] == '\0') empty = 1;
        }
        long r = -1;
        if (empty) {
            if (nfd < 0) {
                // PTRACE backend: AT_EMPTY_PATH operates strictly on an already-authorized guest FD;
                // pin non-NULL x1 to an immutable NUL byte in pt_scratch so kernel cannot race-reread!
                out->kind = a[1] ? SUP_VERDICT_PIN_EMPTY : SUP_VERDICT_CONTINUE;
                return 1;
            }
            int sfd = dup_guest_fd(nfd, id, rpid, (int)a[0], 1);
            if (sfd < 0) { out->err = sfd; return 1; }
            r = syscall(__NR_newfstatat, sfd, "", kbuf, flags);
            if (r != 0) out->err = -errno;
            close(sfd);
        } else {
            int follow = !(flags & AT_SYMLINK_NOFOLLOW);
            const struct sup_ro_cache_entry *ce = sup_ro_cache_lookup(pol, raw, follow);
            if (ce) {
                int anchor_fd = ce->is_upper ? pol->upper_fd : pol->rootfs_fd;
                r = syscall(__NR_newfstatat, anchor_fd, ce->rel, kbuf, flags & ~AT_EMPTY_PATH);
                if (r != 0) {
                    int e = errno;
                    if (e == ENOENT || e == ELOOP) sup_ro_cache_invalidate(pol);
                    out->err = -e;
                }
            } else {
                int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, follow, canon, sizeof(canon));
                if (crc < 0) { out->err = crc; return 1; }
                if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                    supervisor_log_block(pol, rpid, "newfstatat", canon);
                    out->err = -EACCES;
                    return 1;
                }
                sup_ro_cache_store(pol, raw, follow, canon);
                int pdir = AT_FDCWD, pdir_owned = 0;
                char leaf[MAX_PATH];
                int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
                if (rsc < 0) { out->err = rsc; return 1; }
                int sfl = (flags & ~AT_EMPTY_PATH) | (pdir != AT_FDCWD ? AT_SYMLINK_NOFOLLOW : 0);
                r = syscall(__NR_newfstatat, pdir, leaf, kbuf, sfl);
                if (r != 0) out->err = -errno;
                if (pdir_owned) close(pdir);
            }
        }
        if (r == 0) {
            int wrc = write_guest_mem(nfd, id, rpid, a[2], kbuf, sizeof(kbuf));
            if (wrc < 0) out->err = wrc;
        }
        return 1;
    }
    case __NR_statx: {
        uint8_t kbuf[K_STATX_SZ];
        int flags = (int)a[2];
        char raw[MAX_PATH], canon[MAX_PATH];
        int empty = 0;
        if ((flags & AT_EMPTY_PATH) && a[1] == 0) {
            empty = 1;
        } else {
            int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { out->err = rrc; return 1; }
            if ((flags & AT_EMPTY_PATH) && raw[0] == '\0') empty = 1;
        }
        long r = -1;
        if (empty) {
            if (nfd < 0) {
                out->kind = a[1] ? SUP_VERDICT_PIN_EMPTY : SUP_VERDICT_CONTINUE;
                return 1;
            }
            int sfd = dup_guest_fd(nfd, id, rpid, (int)a[0], 1);
            if (sfd < 0) { out->err = sfd; return 1; }
            r = syscall(__NR_statx, sfd, "", flags, (unsigned int)a[3], kbuf);
            if (r != 0) out->err = -errno;
            close(sfd);
        } else {
            int follow = !(flags & AT_SYMLINK_NOFOLLOW);
            const struct sup_ro_cache_entry *ce = sup_ro_cache_lookup(pol, raw, follow);
            if (ce) {
                int anchor_fd = ce->is_upper ? pol->upper_fd : pol->rootfs_fd;
                r = syscall(__NR_statx, anchor_fd, ce->rel, flags & ~AT_EMPTY_PATH, (unsigned int)a[3], kbuf);
                if (r != 0) {
                    int e = errno;
                    if (e == ENOENT || e == ELOOP) sup_ro_cache_invalidate(pol);
                    out->err = -e;
                }
            } else {
                int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, follow, canon, sizeof(canon));
                if (crc < 0) { out->err = crc; return 1; }
                if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                    supervisor_log_block(pol, rpid, "statx", canon);
                    out->err = -EACCES;
                    return 1;
                }
                sup_ro_cache_store(pol, raw, follow, canon);
                int pdir = AT_FDCWD, pdir_owned = 0;
                char leaf[MAX_PATH];
                int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
                if (rsc < 0) { out->err = rsc; return 1; }
                int sfl = (flags & ~AT_EMPTY_PATH) | (pdir != AT_FDCWD ? AT_SYMLINK_NOFOLLOW : 0);
                r = syscall(__NR_statx, pdir, leaf, sfl, (unsigned int)a[3], kbuf);
                if (r != 0) out->err = -errno;
                if (pdir_owned) close(pdir);
            }
        }
        if (r == 0) {
            int wrc = write_guest_mem(nfd, id, rpid, a[4], kbuf, sizeof(kbuf));
            if (wrc < 0) out->err = wrc;
        }
        return 1;
    }
    case __NR_faccessat:
    case __NR_faccessat2: {
        int flags = (nr == __NR_faccessat2) ? (int)a[3] : 0;
        char raw[MAX_PATH], canon[MAX_PATH];
        int empty = 0;
        if (nr == __NR_faccessat2 && (flags & AT_EMPTY_PATH) && a[1] == 0) {
            empty = 1;
        } else {
            int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { out->err = rrc; return 1; }
            if (nr == __NR_faccessat2 && (flags & AT_EMPTY_PATH) && raw[0] == '\0') empty = 1;
        }
        if (empty) {
            if (nfd < 0) {
                out->kind = a[1] ? SUP_VERDICT_PIN_EMPTY : SUP_VERDICT_CONTINUE;
                return 1;
            }
            uint8_t kbuf[K_STAT_SZ];
            int sfd = dup_guest_fd(nfd, id, rpid, (int)a[0], 1);
            if (sfd < 0) { out->err = sfd; return 1; }
            if (syscall(__NR_newfstatat, sfd, "", kbuf, AT_EMPTY_PATH) != 0) out->err = -errno;
            close(sfd);
            return 1;
        }
        int follow = !(flags & AT_SYMLINK_NOFOLLOW);
        const struct sup_ro_cache_entry *ce = sup_ro_cache_lookup(pol, raw, follow);
        if (ce) {
            int anchor_fd = ce->is_upper ? pol->upper_fd : pol->rootfs_fd;
            if (flags & AT_SYMLINK_NOFOLLOW) {
                uint8_t kbuf[K_STAT_SZ];
                if (syscall(__NR_newfstatat, anchor_fd, ce->rel, kbuf, AT_SYMLINK_NOFOLLOW) != 0) {
                    int e = errno;
                    if (e == ENOENT || e == ELOOP) sup_ro_cache_invalidate(pol);
                    out->err = -e;
                }
            } else if (syscall(__NR_faccessat, anchor_fd, ce->rel, (int)a[2], 0) != 0) {
                int e = errno;
                if (e == ENOENT || e == ELOOP) sup_ro_cache_invalidate(pol);
                out->err = -e;
            }
            return 1;
        }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, follow, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
            supervisor_log_block(pol, rpid, nr == __NR_faccessat2 ? "faccessat2" : "faccessat", canon);
            out->err = -EACCES;
            return 1;
        }
        sup_ro_cache_store(pol, raw, follow, canon);
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        if ((flags & AT_SYMLINK_NOFOLLOW) || pdir != AT_FDCWD) {
            uint8_t kbuf[K_STAT_SZ];
            if (syscall(__NR_newfstatat, pdir, leaf, kbuf, AT_SYMLINK_NOFOLLOW) != 0) {
                out->err = -errno;
                if (pdir_owned) close(pdir);
                return 1;
            }
            uint32_t st_mode = 0;
            memcpy(&st_mode, kbuf + 16, sizeof(st_mode));
            if (S_ISLNK(st_mode)) {
                if (!(flags & AT_SYMLINK_NOFOLLOW)) out->err = -ELOOP;
                if (pdir_owned) close(pdir);
                return 1;
            }
        }
        if (syscall(__NR_faccessat, pdir, leaf, (int)a[2]) != 0) out->err = -errno;
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_readlinkat: {
        ssize_t bufsiz = (ssize_t)a[3];
        if (bufsiz <= 0) { out->err = -EINVAL; return 1; }
        char raw[MAX_PATH], canon[MAX_PATH], lbuf[MAX_PATH];
        int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
        if (rrc < 0) { out->err = rrc; return 1; }
        size_t want = (size_t)bufsiz < sizeof(lbuf) ? (size_t)bufsiz : sizeof(lbuf);
        long n = -1;
        if (raw[0] == '\0') {
            if (nfd < 0) {
                out->kind = a[1] ? SUP_VERDICT_PIN_EMPTY : SUP_VERDICT_CONTINUE;
                return 1;
            }
            int sfd = dup_guest_fd(nfd, id, rpid, (int)a[0], 0);
            if (sfd < 0) { out->err = sfd; return 1; }
            n = syscall(__NR_readlinkat, sfd, "", lbuf, want);
            if (n < 0) out->err = -errno;
            close(sfd);
        } else {
            int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, 0, canon, sizeof(canon));
            if (crc < 0) { out->err = crc; return 1; }
            if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                supervisor_log_block(pol, rpid, "readlinkat", canon);
                out->err = -EACCES;
                return 1;
            }
            if (strcmp(canon, "/proc/self") == 0 || strcmp(canon, "/proc/thread-self") == 0) {
                pid_t tgid = rpid;
                if (lookup_tgid(nfd, id, rpid, &tgid) != 0) { out->err = -ENOENT; return 1; }
                char tmp[64];
                int tl = (strcmp(canon, "/proc/self") == 0)
                             ? snprintf(tmp, sizeof(tmp), "%d", (int)tgid)
                             : snprintf(tmp, sizeof(tmp), "%d/task/%d", (int)tgid, (int)rpid);
                n = (tl > 0) ? (long)((size_t)tl < want ? (size_t)tl : want) : 0;
                if (n > 0) memcpy(lbuf, tmp, (size_t)n);
            } else {
                // Defense-in-depth: block raw host readlinkat("/proc/<pid>[/task/<tid>]/exe")
                // so a raw svc #0 bypass can never leak the host vroot binary path.
                if (strncmp(canon, "/proc/", 6) == 0 && canon[6] >= '0' && canon[6] <= '9') {
                    const char *sl = strchr(canon + 6, '/');
                    if (sl) {
                        const char *sub = sl;
                        if (strncmp(sl, "/task/", 6) == 0) {
                            const char *tsl = strchr(sl + 6, '/');
                            sub = tsl ? tsl : "";
                        }
                        if (strcmp(sub, "/exe") == 0) {
                            supervisor_log_block(pol, rpid, "readlinkat", canon);
                            out->err = -EACCES;
                            return 1;
                        }
                    }
                }
                int pdir = AT_FDCWD, pdir_owned = 0;
                char leaf[MAX_PATH];
                int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
                if (rsc < 0) { out->err = rsc; return 1; }
                n = syscall(__NR_readlinkat, pdir, leaf, lbuf, want);
                if (n < 0) out->err = -errno;
                if (pdir_owned) close(pdir);
            }
        }
        if (n >= 0) {
            int wrc = write_guest_mem(nfd, id, rpid, a[2], lbuf, (size_t)n);
            if (wrc < 0) out->err = wrc;
            else out->val = n;
        }
        return 1;
    }
    case __NR_statfs: {
        char raw[MAX_PATH], canon[MAX_PATH];
        uint8_t kbuf[K_STATFS_SZ];
        int rrc = read_guest_str(nfd, id, rpid, a[0], raw, sizeof(raw));
        if (rrc < 0) { out->err = rrc; return 1; }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, AT_FDCWD, raw, 1, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
            supervisor_log_block(pol, rpid, "statfs", canon);
            out->err = -EACCES;
            return 1;
        }
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        long sr = -1;
        if (pdir != AT_FDCWD) {
            uint8_t stbuf[K_STAT_SZ];
            if (syscall(__NR_newfstatat, pdir, leaf, stbuf, AT_SYMLINK_NOFOLLOW) != 0) {
                out->err = -errno;
            } else {
                sr = syscall(__NR_fstatfs, pdir, kbuf);
                if (sr != 0) out->err = -errno;
            }
        } else {
            sr = syscall(__NR_statfs, canon, kbuf);
            if (sr != 0) out->err = -errno;
        }
        if (pdir_owned) close(pdir);
        if (sr == 0) {
            int wrc = write_guest_mem(nfd, id, rpid, a[1], kbuf, sizeof(kbuf));
            if (wrc < 0) out->err = wrc;
        }
        return 1;
    }
    default:
        return 0;
    }
}

static __attribute__((noinline)) int sup_eval_fs_mutate(
    struct sandbox_policy *pol, int nfd, uint64_t id,
    pid_t rpid, long nr, const uint64_t a[6], struct sup_verdict *out
) {
    switch (nr) {
    case __NR_unlinkat: {
        sup_ro_cache_invalidate(pol);
        char raw[MAX_PATH], canon[MAX_PATH];
        int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
        if (rrc < 0) { out->err = rrc; return 1; }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, 0, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_dir(pol, canon))) al = 0;
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, "unlinkat", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        if (unlinkat(pdir, leaf, (int)a[2]) != 0) out->err = -errno;
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_mknodat: {
        sup_ro_cache_invalidate(pol);
        mode_t mode = (mode_t)a[2];
        mode_t ftype = mode & S_IFMT;
        // Only named pipes (S_IFIFO) are permitted inside --sandbox; device nodes (S_IFCHR/S_IFBLK) stay -EPERM!
        if (ftype != S_IFIFO) {
            out->err = -EPERM;
            return 1;
        }
        char raw[MAX_PATH], canon[MAX_PATH];
        int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
        if (rrc < 0) { out->err = rrc; return 1; }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, 0, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_any(pol, canon))) al = 0;
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, "mknodat", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        mode_t eff_fifo_mode = (mode & 0777) & ~lookup_guest_umask(nfd, id, rpid);
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        if (mknodat(pdir, leaf, S_IFIFO | eff_fifo_mode, 0) != 0) out->err = -errno;
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_mkdirat: {
        sup_ro_cache_invalidate(pol);
        char raw[MAX_PATH], canon[MAX_PATH];
        int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
        if (rrc < 0) { out->err = rrc; return 1; }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, 0, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, canon) ||
                         (sup_is_vroot_hl_any(pol, canon) && !sup_is_vroot_hl_dir(pol, canon)))) {
            al = 0;
        }
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, "mkdirat", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        mode_t eff_dir_mode = ((mode_t)a[2] & 07777) & ~lookup_guest_umask(nfd, id, rpid);
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        if (mkdirat(pdir, leaf, eff_dir_mode) != 0) out->err = -errno;
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_symlinkat: {
        sup_ro_cache_invalidate(pol);
        char target[MAX_PATH], raw[MAX_PATH], canon[MAX_PATH];
        if (read_guest_str(nfd, id, rpid, a[0], target, sizeof(target)) < 0 ||
            read_guest_str(nfd, id, rpid, a[2], raw, sizeof(raw)) < 0) {
            out->err = -EFAULT;
            return 1;
        }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[1], raw, 0, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        // C-01 & C-05: Never allow creating symlinks inside isolated sock_dir or over upper sidecars / .vroot_hl!
        if (al == 1 &&
            ((pol->sock_dir_len > 0 && is_under_prefix(canon, pol->sock_dir, pol->sock_dir_len)) ||
             sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_any(pol, canon))) {
            al = 0;
        }
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, "symlinkat", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        if (symlinkat(target, pdir, leaf) != 0) out->err = -errno;
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_renameat:
    case __NR_renameat2: {
        sup_ro_cache_invalidate(pol);
        char raw1[MAX_PATH], raw2[MAX_PATH], c1[MAX_PATH], c2[MAX_PATH];
        if (read_guest_str(nfd, id, rpid, a[1], raw1, sizeof(raw1)) < 0 ||
            read_guest_str(nfd, id, rpid, a[3], raw2, sizeof(raw2)) < 0) {
            out->err = -EFAULT;
            return 1;
        }
        int rc1 = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw1, 0, c1, sizeof(c1));
        int rc2 = canonicalize_host_path(pol, nfd, id, rpid, (int)a[2], raw2, 0, c2, sizeof(c2));
        if (rc1 < 0) { out->err = rc1; return 1; }
        if (rc2 < 0) { out->err = rc2; return 1; }
        int al1 = sandbox_path_allowed(pol, rpid, c1, 1);
        int al2 = sandbox_path_allowed(pol, rpid, c2, 1);
        if (al1 == 1 && (sup_is_upper_sidecar(pol, c1) || sup_is_vroot_hl_dir(pol, c1))) al1 = 0;
        if (al2 == 1 && (sup_is_upper_sidecar(pol, c2) || sup_is_vroot_hl_dir(pol, c2))) al2 = 0;
        if (al1 != 1 || al2 != 1) {
            int err = (al1 == 0 || al2 == 0) ? -EACCES : ((al1 < 0) ? al1 : al2);
            if (err == -EACCES || pol->debug) supervisor_log_block(pol, rpid, "renameat", c1);
            out->err = err;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        int pdir1 = AT_FDCWD, pdir1_owned = 0, pdir2 = AT_FDCWD, pdir2_owned = 0;
        char leaf1[MAX_PATH], leaf2[MAX_PATH];
        int rsc1 = safe_resolve_confined(pol, c1, &pdir1, &pdir1_owned, leaf1, sizeof(leaf1));
        if (rsc1 < 0) { out->err = rsc1; return 1; }
        int rsc2 = safe_resolve_confined(pol, c2, &pdir2, &pdir2_owned, leaf2, sizeof(leaf2));
        if (rsc2 < 0) {
            if (pdir1_owned) close(pdir1);
            out->err = rsc2;
            return 1;
        }
        // Only regular files may ever enter <upper>/.vroot_hl/* (never move/exchange symlinks, dirs, or special files in).
        if ((sup_is_vroot_hl_any(pol, c2) && sup_path_is_reg_nofollow(pdir1, leaf1) != 1) ||
            (sup_is_vroot_hl_any(pol, c1) && nr == __NR_renameat2 &&
             ((unsigned int)a[4] & 2U /* RENAME_EXCHANGE */) &&
             sup_path_is_reg_nofollow(pdir2, leaf2) != 1)) {
            if (pdir1_owned) close(pdir1);
            if (pdir2_owned) close(pdir2);
            if (pol->debug) supervisor_log_block(pol, rpid, "renameat", c2);
            out->err = -EACCES;
            return 1;
        }
        long r = (nr == __NR_renameat2)
                     ? syscall(__NR_renameat2, pdir1, leaf1, pdir2, leaf2, (unsigned int)a[4])
                     : syscall(__NR_renameat, pdir1, leaf1, pdir2, leaf2);
        if (r != 0) out->err = -errno;
        if (pdir1_owned) close(pdir1);
        if (pdir2_owned) close(pdir2);
        return 1;
    }
    case __NR_truncate: {
        sup_ro_cache_invalidate(pol);
        char raw[MAX_PATH], canon[MAX_PATH];
        if (read_guest_str(nfd, id, rpid, a[0], raw, sizeof(raw)) < 0) { out->err = -EFAULT; return 1; }
        int crc = canonicalize_host_path(pol, nfd, id, rpid, AT_FDCWD, raw, 1, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_dir(pol, canon))) al = 0;
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, "truncate", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        // H-06: Open with O_NONBLOCK so truncate(FIFO) NEVER deadlocks the supervisor!
        int tfd = openat(pdir, leaf, O_WRONLY | O_NONBLOCK | O_CLOEXEC | (pdir != AT_FDCWD ? O_NOFOLLOW : 0));
        if (tfd < 0) {
            out->err = (errno == ENXIO) ? -EINVAL : -errno;
        } else {
            struct stat tst;
            if (fstat(tfd, &tst) == 0 && S_ISFIFO(tst.st_mode)) {
                out->err = -EINVAL;
            } else if (ftruncate(tfd, (off_t)a[1]) != 0) {
                out->err = -errno;
            }
            close(tfd);
        }
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_fchmodat:
    case __NR_fchmodat2: {
        sup_ro_cache_invalidate(pol);
        int flags = (nr == __NR_fchmodat2) ? (int)a[3] : 0;
        if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) { out->err = -EINVAL; return 1; }
        char raw[MAX_PATH], canon[MAX_PATH];
        int empty = 0;
        if (nr == __NR_fchmodat2 && (flags & AT_EMPTY_PATH) && a[1] == 0) {
            empty = 1;
        } else {
            int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { out->err = rrc; return 1; }
            if (nr == __NR_fchmodat2 && (flags & AT_EMPTY_PATH) && raw[0] == '\0') empty = 1;
        }
        if (empty) {
            if ((int)a[0] < 0) { out->err = -EBADF; return 1; }
            int rc = sup_exec_fd_fchmod(pol, nfd, id, rpid, (int)a[0], (mode_t)a[2], "fchmodat2(fd)");
            if (rc < 0) out->err = rc;
            return 1;
        }
        int follow = !(flags & AT_SYMLINK_NOFOLLOW);
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, follow, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_dir(pol, canon))) al = 0;
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, nr == __NR_fchmodat2 ? "fchmodat2" : "fchmodat", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        // F-01: Pin target inode via O_PATH | O_NOFOLLOW before fchmodat("/proc/self/fd/<tfd>")
        // so concurrent shared-bind symlink swaps between check and chmod cannot hit host targets.
        int tfd = openat(pdir, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (tfd < 0) {
            int e = errno;
            out->err = (e == ELOOP) ? ((flags & AT_SYMLINK_NOFOLLOW) ? -EOPNOTSUPP : -ELOOP) : -e;
            if (pdir_owned) close(pdir);
            return 1;
        }
        struct stat tst;
        if (fstat(tfd, &tst) != 0) {
            out->err = -errno;
            close(tfd);
            if (pdir_owned) close(pdir);
            return 1;
        }
        if (S_ISLNK(tst.st_mode)) {
            out->err = (flags & AT_SYMLINK_NOFOLLOW) ? -EOPNOTSUPP : -ELOOP;
            close(tfd);
            if (pdir_owned) close(pdir);
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) {
            close(tfd);
            if (pdir_owned) close(pdir);
            out->err = -ENOENT;
            return 1;
        }
        char spath[64];
        snprintf(spath, sizeof(spath), "/proc/self/fd/%d", tfd);
        if (syscall(__NR_fchmodat, AT_FDCWD, spath, (mode_t)a[2]) != 0) out->err = -errno;
        close(tfd);
        if (pdir_owned) close(pdir);
        return 1;
    }
    case __NR_linkat: {
        sup_ro_cache_invalidate(pol);
        char raw1[MAX_PATH], raw2[MAX_PATH], c1[MAX_PATH], c2[MAX_PATH];
        if (read_guest_str(nfd, id, rpid, a[1], raw1, sizeof(raw1)) < 0 ||
            read_guest_str(nfd, id, rpid, a[3], raw2, sizeof(raw2)) < 0) {
            out->err = -EFAULT;
            return 1;
        }
        int follow = ((int)a[4] & AT_SYMLINK_FOLLOW) != 0;
        int rc1 = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw1, follow, c1, sizeof(c1));
        int rc2 = canonicalize_host_path(pol, nfd, id, rpid, (int)a[2], raw2, 0, c2, sizeof(c2));
        if (rc1 < 0) { out->err = rc1; return 1; }
        if (rc2 < 0) { out->err = rc2; return 1; }
        // C-02 & C-01/C-05: Require write permission on BOTH linkat source (hardlinks share inode!)
        // and destination; reject sock_dir and upper sidecars.
        int pinned_src_fd = -1;
        int al1 = sandbox_path_allowed(pol, rpid, c1, 1);
        if (nfd >= 0 && al1 == 0 && follow && strncmp(c1, "/proc/", 6) == 0 &&
            c1[6] >= '0' && c1[6] <= '9') {
            const char *p = c1 + 6;
            long fpid_l = 0;
            while (*p >= '0' && *p <= '9') {
                if (fpid_l < 100000000L) fpid_l = fpid_l * 10L + (long)(*p - '0');
                p++;
            }
            if (fpid_l > 0 && strncmp(p, "/fd/", 4) == 0 && p[4] >= '0' && p[4] <= '9') {
                const char *fp = p + 4;
                long gfd_l = 0;
                while (*fp >= '0' && *fp <= '9') {
                    if (gfd_l < 1000000L) gfd_l = gfd_l * 10L + (long)(*fp - '0');
                    fp++;
                }
                pid_t fpid = (pid_t)fpid_l;
                if (*fp == '\0' && (fpid == rpid || sup_pid_in_sandbox(pol, fpid))) {
                    int bfd = dup_guest_fd(nfd, id, fpid, (int)gfd_l, 0);
                    if (bfd >= 0) {
                        struct stat bst;
                        char selfp[64], ftgt[MAX_PATH];
                        snprintf(selfp, sizeof(selfp), "/proc/self/fd/%d", bfd);
                        ssize_t fn = -1;
                        if (fstat(bfd, &bst) == 0 && S_ISREG(bst.st_mode) && bst.st_nlink == 0) {
                            fn = readlink(selfp, ftgt, sizeof(ftgt) - 1);
                        }
                        if (fn > 10) {
                            ftgt[fn] = '\0';
                            if (strcmp(ftgt + fn - 10, " (deleted)") == 0) {
                                ftgt[fn - 10] = '\0';
                                if (sandbox_path_allowed(pol, rpid, ftgt, 1) == 1 &&
                                    !sup_is_upper_sidecar(pol, ftgt) &&
                                    !sup_is_vroot_hl_any(pol, ftgt) &&
                                    !(pol->sock_dir_len > 0 && is_under_prefix(ftgt, pol->sock_dir, pol->sock_dir_len)) &&
                                    !(pol->dedup_dir_len > 0 && is_under_prefix(ftgt, pol->dedup_dir, pol->dedup_dir_len))) {
                                    al1 = 1;
                                    pinned_src_fd = bfd;
                                    bfd = -1;
                                }
                            }
                        }
                        if (bfd >= 0) close(bfd);
                    }
                }
            }
        }
        int al2 = sandbox_path_allowed(pol, rpid, c2, 1);
        if (pinned_src_fd < 0 && al1 == 1 &&
            (sup_is_upper_sidecar(pol, c1) || sup_is_vroot_hl_any(pol, c1) ||
             (pol->sock_dir_len > 0 && is_under_prefix(c1, pol->sock_dir, pol->sock_dir_len)))) al1 = 0;
        if (al2 == 1 && (sup_is_upper_sidecar(pol, c2) || sup_is_vroot_hl_any(pol, c2) ||
                         (pol->sock_dir_len > 0 && is_under_prefix(c2, pol->sock_dir, pol->sock_dir_len)))) al2 = 0;
        if (al1 != 1 || al2 != 1) {
            if (pinned_src_fd >= 0) close(pinned_src_fd);
            int err = (al1 == 0 || al2 == 0) ? -EACCES : ((al2 < 0) ? al2 : al1);
            if (err == -EACCES || pol->debug) supervisor_log_block(pol, rpid, "linkat", c1);
            out->err = err;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) {
            if (pinned_src_fd >= 0) close(pinned_src_fd);
            out->err = -ENOENT;
            return 1;
        }
        int pdir1 = AT_FDCWD, pdir1_owned = 0, pdir2 = AT_FDCWD, pdir2_owned = 0;
        char leaf1[MAX_PATH], leaf2[MAX_PATH];
        if (pinned_src_fd >= 0) {
            snprintf(leaf1, sizeof(leaf1), "/proc/self/fd/%d", pinned_src_fd);
        } else {
            int rsc1 = safe_resolve_confined(pol, c1, &pdir1, &pdir1_owned, leaf1, sizeof(leaf1));
            if (rsc1 < 0) { out->err = rsc1; return 1; }
        }
        int rsc2 = safe_resolve_confined(pol, c2, &pdir2, &pdir2_owned, leaf2, sizeof(leaf2));
        if (rsc2 < 0) {
            if (pinned_src_fd >= 0) close(pinned_src_fd);
            if (pdir1_owned) close(pdir1);
            out->err = rsc2;
            return 1;
        }
        int lfl = (pinned_src_fd >= 0) ? AT_SYMLINK_FOLLOW
                                       : ((int)a[4] & ~(pdir1 != AT_FDCWD ? AT_SYMLINK_FOLLOW : 0));
        if (linkat(pdir1, leaf1, pdir2, leaf2, lfl) != 0) out->err = -errno;
        if (pinned_src_fd >= 0) close(pinned_src_fd);
        if (pdir1_owned) close(pdir1);
        if (pdir2_owned) close(pdir2);
        return 1;
    }
    case __NR_fchmod: {
        // H-03 & Issue #26: Block fchmod() on read-only base-image / :ro bind FDs across BOTH
        // USER_NOTIF (dup_guest_fd) and ptrace (O_PATH pinning via /proc/<tid>/fd/<gfd>).
        int rc = sup_exec_fd_fchmod(pol, nfd, id, rpid, (int)a[0], (mode_t)a[1], "fchmod");
        if (rc < 0) out->err = rc;
        return 1;
    }
    case __NR_utimensat: {
        sup_ro_cache_invalidate(pol);
        struct timespec ts[2];
        const struct timespec *tsp = NULL;
        if (a[2] != 0) {
            int trc = read_guest_mem(nfd, id, rpid, a[2], ts, sizeof(ts));
            if (trc < 0) { out->err = trc; return 1; }
            tsp = ts;
        }
        if (a[1] == 0) {
            // H-03 & Issue #26: Validate FD target path is writable (blocks base-image / :ro bind timestamp tampering!)
            if (nfd < 0) {
                if ((int)a[3] != 0) { out->err = -EINVAL; return 1; }
                int pfd = sup_pin_guest_fd_opath(rpid, (int)a[0]);
                if (pfd < 0) { out->err = pfd; return 1; }
                int wrc = sup_check_owned_fd_writable(pol, rpid, pfd, "utimensat(fd)");
                if (wrc < 0) {
                    close(pfd);
                    out->err = wrc;
                    return 1;
                }
                char spath[64];
                snprintf(spath, sizeof(spath), "/proc/self/fd/%d", pfd);
                if (syscall(__NR_utimensat, AT_FDCWD, spath, tsp, 0) != 0) out->err = -errno;
                close(pfd);
                return 1;
            }
            int sfd = dup_guest_fd(nfd, id, rpid, (int)a[0], 0);
            if (sfd < 0) { out->err = sfd; return 1; }
            int wrc = sup_check_owned_fd_writable(pol, rpid, sfd, "utimensat(fd)");
            if (wrc < 0) {
                close(sfd);
                out->err = wrc;
                return 1;
            }
            if (check_notif_valid(nfd, id) != 0) {
                close(sfd);
                out->err = -ENOENT;
                return 1;
            }
            if (syscall(__NR_utimensat, sfd, 0, tsp, (int)a[3]) != 0) out->err = -errno;
            close(sfd);
            return 1;
        }
        char raw[MAX_PATH], canon[MAX_PATH];
        int rrc = read_guest_str(nfd, id, rpid, a[1], raw, sizeof(raw));
        if (rrc < 0) { out->err = rrc; return 1; }
        int follow = !((a[3] & AT_SYMLINK_NOFOLLOW) != 0);
        int crc = canonicalize_host_path(pol, nfd, id, rpid, (int)a[0], raw, follow, canon, sizeof(canon));
        if (crc < 0) { out->err = crc; return 1; }
        int al = sandbox_path_allowed(pol, rpid, canon, 1);
        if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_dir(pol, canon))) al = 0;
        if (al != 1) {
            if (al == 0 || pol->debug) supervisor_log_block(pol, rpid, "utimensat", canon);
            out->err = (al < 0) ? al : -EACCES;
            return 1;
        }
        if (check_notif_valid(nfd, id) != 0) { out->err = -ENOENT; return 1; }
        int pdir = AT_FDCWD, pdir_owned = 0;
        char leaf[MAX_PATH];
        int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
        if (rsc < 0) { out->err = rsc; return 1; }
        int ufl = (int)a[3] | (pdir != AT_FDCWD ? AT_SYMLINK_NOFOLLOW : 0);
        if (syscall(__NR_utimensat, pdir, leaf, tsp, ufl) != 0) out->err = -errno;
        if (pdir_owned) close(pdir);
        return 1;
    }
    default:
        return 0;
    }
}

static __attribute__((noinline)) int sup_eval_proc_sig(
    struct sandbox_policy *pol, int nfd, uint64_t id,
    pid_t rpid, long nr, const uint64_t a[6], struct sup_verdict *out
) {
    (void)nfd; (void)id;
    switch (nr) {
    case __NR_prlimit64:
    case __NR_sched_setaffinity:
    case __NR_sched_setparam:
    case __NR_sched_setscheduler:
    case __NR_sched_setattr: {
        // H-02: Prevent same-UID cross-process resource/scheduler DoS against host/supervisor!
        pid_t target = (pid_t)a[0];
        if (target == 0 || target == rpid || sup_pid_in_sandbox(pol, target)) {
            out->kind = SUP_VERDICT_CONTINUE;
            return 1;
        }
        char nb[32];
        snprintf(nb, sizeof(nb), "pid=%d", (int)target);
        supervisor_log_block(pol, rpid, sandbox_syscall_name(nr), nb);
        out->err = -EPERM;
        return 1;
    }
    case __NR_setpriority: {
        int which = (int)a[0];
        pid_t who = (pid_t)a[1];
        int allow = 0;
        if (which == PRIO_PROCESS) {
            allow = (who == 0 || who == rpid || sup_pid_in_sandbox(pol, who));
        } else if (which == PRIO_PGRP) {
            allow = (who == 0 || who == pol->root_child_pid || sup_pid_in_sandbox(pol, who));
        }
        if (allow) {
            out->kind = SUP_VERDICT_CONTINUE;
            return 1;
        }
        char nb[40];
        snprintf(nb, sizeof(nb), "which=%d who=%d", which, (int)who);
        supervisor_log_block(pol, rpid, "setpriority", nb);
        out->err = -EPERM;
        return 1;
    }
    case __NR_ioprio_set: {
        int which = (int)a[0];
        pid_t who = (pid_t)a[1];
        int allow = 0;
        if (which == 1 /* IOPRIO_WHO_PROCESS */) {
            allow = (who == 0 || who == rpid || sup_pid_in_sandbox(pol, who));
        } else if (which == 2 /* IOPRIO_WHO_PGRP */) {
            if (who == 0) {
                pid_t pg = getpgid(rpid);
                allow = (pg > 0 && (pg == pol->root_child_pid || sup_pid_in_sandbox(pol, pg)));
            } else if (who > 0) {
                allow = (who == pol->root_child_pid || sup_pid_in_sandbox(pol, who));
            }
        }
        // IOPRIO_WHO_USER (3) and unknown `which` are unconditionally denied!
        if (allow) {
            out->kind = SUP_VERDICT_CONTINUE;
            return 1;
        }
        char nb[40];
        snprintf(nb, sizeof(nb), "which=%d who=%d", which, (int)who);
        supervisor_log_block(pol, rpid, "ioprio_set", nb);
        out->err = -EPERM;
        return 1;
    }
    case __NR_clone: {
        if (pol->pids_limit > 0) {
            int live = sup_count_sandbox_tasks(pol);
            if (live >= pol->pids_limit) {
                char nb[32];
                snprintf(nb, sizeof(nb), "%d/%d", live, pol->pids_limit);
                supervisor_log_block(pol, rpid, "clone(--pids-limit)", nb);
                out->err = -EAGAIN;
                return 1;
            }
        }
        out->kind = SUP_VERDICT_CONTINUE;
        return 1;
    }
    case __NR_kill: {
        pid_t target = (pid_t)a[0];
        int allow = 0;
        if (target == -1) {
            // NEVER allow kill(-1, sig) — would broadcast to all same-UID host processes (Termux/supervisor)!
            allow = 0;
        } else if (target == 0) {
            pid_t pg = getpgid(rpid);
            if (pg > 0 && (pg == pol->root_child_pid || sup_pid_in_sandbox(pol, pg))) allow = 1;
        } else if (target < -1) {
            pid_t pg = -target;
            if (pg > 0 && (pg == pol->root_child_pid || sup_pid_in_sandbox(pol, pg))) allow = 1;
        } else if (target == rpid || sup_pid_in_sandbox(pol, target)) {
            allow = 1;
        }
        if (allow) {
            out->kind = SUP_VERDICT_CONTINUE;
        } else {
            pid_t chk = (target > 1 || target < -1) ? target : 0;
            out->err = sup_signal_deny(pol, rpid, "kill", target, chk, (int)a[1]);
        }
        return 1;
    }
    case __NR_tgkill: {
        pid_t tgid = (pid_t)a[0];
        if (tgid > 0 && (tgid == rpid || sup_pid_in_sandbox(pol, tgid))) {
            out->kind = SUP_VERDICT_CONTINUE;
        } else {
            pid_t chk = (tgid > 1) ? tgid : 0;
            out->err = sup_signal_deny(pol, rpid, "tgkill", tgid, chk, (int)a[2]);
        }
        return 1;
    }
    case __NR_prctl: {
        if (a[0] != 1ULL /* PR_SET_PDEATHSIG */) return 0;
        pid_t tgid = rpid;
        if (lookup_tgid(nfd, id, rpid, &tgid) != 0) {
            out->err = -EPERM;
            return 1;
        }
        if (a[1] == 9ULL /* SIGKILL */) {
            out->kind = SUP_VERDICT_CONTINUE;
            return 1;
        }
        // AUD-02: Prevent root_child_pid (direct child of supervisor) from replacing its
        // supervisor-assigned PR_SET_PDEATHSIG(SIGKILL) with a catchable/ignorable signal
        // (e.g. SIGTERM + SIG_IGN), which would let it survive supervisor death under USER_NOTIF.
        if (tgid == pol->root_child_pid || rpid == pol->root_child_pid) {
            supervisor_log_block(pol, rpid, "prctl(PR_SET_PDEATHSIG)", "root_child_pid");
            out->err = -EPERM;
            return 1;
        }
        // Descendant workers (e.g. Postgres 16 backends) may still request fatal-by-default signals.
        if (a[1] == 3ULL /* SIGQUIT */ || a[1] == 10ULL /* SIGUSR1 */ ||
            a[1] == 12ULL /* SIGUSR2 */ || a[1] == 15ULL /* SIGTERM */ ||
            a[1] == 30ULL /* SIGPWR */) {
            out->kind = SUP_VERDICT_CONTINUE;
        } else {
            out->err = -EPERM;
        }
        return 1;
    }
    default:
        return 0;
    }
}

static __attribute__((noinline)) ssize_t sup_send_one_msg(
    int nfd, uint64_t id, pid_t rpid, int sfd,
    const struct msghdr *gmsg, const uint8_t *payload, size_t plen,
    struct sockaddr *dst_ptr, socklen_t dst_len, int flags)
{
    if (gmsg->msg_control && gmsg->msg_controllen > 0) {
        if (gmsg->msg_controllen > 4096) return -EINVAL;
        union {
            struct cmsghdr align;
            uint8_t buf[4096];
        } cb;
        memset(cb.buf, 0, sizeof(cb.buf));
        int crc = read_guest_mem(nfd, id, rpid, (uint64_t)(uintptr_t)gmsg->msg_control,
                                 cb.buf, gmsg->msg_controllen);
        if (crc < 0) return crc;
        struct iovec iov = { payload ? (void *)(uintptr_t)payload : (void *)"", plen };
        struct msghdr sm;
        memset(&sm, 0, sizeof(sm));
        sm.msg_name = dst_ptr;
        sm.msg_namelen = dst_len;
        sm.msg_iov = &iov;
        sm.msg_iovlen = 1;
        sm.msg_control = cb.buf;
        sm.msg_controllen = gmsg->msg_controllen;
        int dup_fds[128];
        int n_dup = 0;
        int cmsg_err = 0;
        size_t c_off = 0;
        size_t c_tot = (size_t)gmsg->msg_controllen;
        while (c_off + sizeof(struct cmsghdr) <= c_tot) {
            struct cmsghdr *cm = (struct cmsghdr *)(cb.buf + c_off);
            size_t clen = (size_t)cm->cmsg_len;
            if (clen < sizeof(struct cmsghdr) || clen > c_tot - c_off) {
                cmsg_err = -EINVAL;
                break;
            }
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                if (clen < CMSG_LEN(0)) {
                    cmsg_err = -EINVAL;
                    break;
                }
                size_t dlen = clen - CMSG_LEN(0);
                size_t nfds = dlen / sizeof(int);
                int *farr = (int *)CMSG_DATA(cm);
                for (size_t fi = 0; fi < nfds; fi++) {
                    if (n_dup >= 128) { cmsg_err = -EMFILE; break; }
                    int bfd = dup_guest_fd(nfd, id, rpid, farr[fi], 0);
                    if (bfd < 0) { cmsg_err = bfd; break; }
                    dup_fds[n_dup++] = bfd;
                    farr[fi] = bfd;
                }
                if (cmsg_err) break;
            } else if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS) {
                struct { pid_t pid; uid_t uid; gid_t gid; } *ucr;
                if (clen < CMSG_LEN(sizeof(*ucr))) {
                    cmsg_err = -EINVAL;
                    break;
                }
                ucr = (void *)CMSG_DATA(cm);
                pid_t tgid = rpid;
                (void)lookup_tgid(nfd, id, rpid, &tgid);
                if (ucr->pid != rpid && ucr->pid != tgid) {
                    cmsg_err = -EPERM;
                    break;
                }
                ucr->pid = getpid();
            }
            size_t step = CMSG_ALIGN(clen);
            if (step < sizeof(struct cmsghdr) || step > c_tot - c_off) break;
            c_off += step;
        }
        ssize_t ret;
        if (cmsg_err) {
            ret = cmsg_err;
        } else {
            ssize_t sn = sendmsg(sfd, &sm, flags);
            ret = (sn < 0) ? -errno : sn;
        }
        for (int fi = 0; fi < n_dup; fi++) close(dup_fds[fi]);
        return ret;
    }
    ssize_t sn = sendto(sfd, payload ? (const void *)payload : (const void *)"", plen,
                        flags, dst_ptr, dst_len);
    return (sn < 0) ? -errno : sn;
}

static int sup_dispatch_common_syscall(struct sandbox_policy *pol, int nfd, uint64_t id,
                                       pid_t rpid, long nr, const uint64_t a[6],
                                       struct sup_verdict *out) {
    memset(out, 0, sizeof(*out));
    out->kind = SUP_VERDICT_REPLY;
    if (sup_eval_fs_stat(pol, nfd, id, rpid, nr, a, out)) return 1;
    if (sup_eval_fs_mutate(pol, nfd, id, rpid, nr, a, out)) return 1;
    if (sup_eval_proc_sig(pol, nfd, id, rpid, nr, a, out)) return 1;
    return 0;
}

static void sup_handle_unexpected_syscall(struct sandbox_policy *pol, pid_t rpid,
                                          long nr, struct sup_verdict *out) {
    memset(out, 0, sizeof(*out));
    if (pol->sandbox_mode == SANDBOX_MODE_AUDIT) {
        if (nr >= 0 && nr < 640) {
            uint64_t bit = 1ULL << (nr & 63);
            if (!(pol->audit_seen[nr >> 6] & bit)) {
                pol->audit_seen[nr >> 6] |= bit;
                fprintf(stderr, "[vroot-sandbox-audit] nr=%ld (%s) pid=%d\n",
                        nr, sandbox_syscall_name(nr), (int)rpid);
            }
        } else {
            fprintf(stderr, "[vroot-sandbox-audit] nr=%ld (%s) pid=%d\n",
                    nr, sandbox_syscall_name(nr), (int)rpid);
        }
        out->kind = SUP_VERDICT_CONTINUE;
    } else {
        // Production --sandbox / --sandbox-strict NEVER continues unexpected notifications!
        out->kind = SUP_VERDICT_REPLY;
        out->err = -ENOSYS;
    }
}

static int supervisor_loop(int nfd, struct sandbox_policy *pol, int *reaped_status) {
    struct sigaction sa_u2;
    memset(&sa_u2, 0, sizeof(sa_u2));
    sa_u2.sa_handler = sup_sigusr2_noop;
    sa_u2.sa_flags = 0; // Explicitly NO SA_RESTART so pthread_kill wakes blocked FIFO openat() with EINTR!
    sigaction(SIGUSR2, &sa_u2, NULL);

    struct seccomp_notif req;
    struct seccomp_notif_resp resp;
    struct pollfd pfd;
    pfd.fd = nfd;
    pfd.events = POLLIN;
    int reaped = 0;
    unsigned int loop_iter = 0;

    for (;;) {
        if (g_sup_ckpt_requested) {
            sup_arm_and_forward_ckpt(pol);
        }
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) {
                if (g_sup_ckpt_requested) sup_arm_and_forward_ckpt(pol);
                continue;
            }
            break;
        }
        if (pr == 0 || (++loop_iter & 63U) == 0) {
            sup_cancel_stale_open_workers(nfd);
        }
        if (pr == 0) {
            int wst = 0;
            if (waitpid(pol->root_child_pid, &wst, WNOHANG) == pol->root_child_pid) {
                if (reaped_status) *reaped_status = wst;
                reaped = 1;
                break;
            }
            continue;
        }
        if (!(pfd.revents & POLLIN)) {
            if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) break;
            continue;
        }

        memset(&req, 0, sizeof(req));
        if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) {
            if (errno == EINTR || errno == ENOENT) continue;
            break;
        }

        memset(&resp, 0, sizeof(resp));
        resp.id = req.id;
        long nr = req.data.nr;
        __u64 *a = req.data.args;
        pid_t rpid = (pid_t)req.pid;
        int already_sent = 0;

        uint64_t args6[6] = { a[0], a[1], a[2], a[3], a[4], a[5] };
        struct sup_verdict cv;
        if (sup_dispatch_common_syscall(pol, nfd, req.id, rpid, nr, args6, &cv)) {
            if (cv.kind == SUP_VERDICT_CONTINUE) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            } else {
                resp.val = cv.val;
                resp.error = cv.err;
            }
            (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
            continue;
        }

        switch (nr) {
        case __NR_openat:
        case __NR_openat2: {
            char raw[MAX_PATH], canon[MAX_PATH];
            int rrc = read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { resp.error = rrc; break; }
            struct vroot_open_how how;
            memset(&how, 0, sizeof(how));
            int flags;
            mode_t mode;
            if (nr == __NR_openat2) {
                int hrc = sup_read_validate_open_how(nfd, req.id, rpid, a[2], a[3], &how);
                if (hrc < 0) { resp.error = hrc; break; }
                flags = (int)(how.flags | ((how.resolve & VROOT_RESOLVE_NO_SYMLINKS) ? (uint64_t)O_NOFOLLOW : 0ULL));
                mode = (mode_t)how.mode;
            } else {
                flags = (int)a[2];
                mode = (mode_t)a[3];
            }
            int follow = !(flags & O_NOFOLLOW);
            int want_write = (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | 0x400000 /* __O_TMPFILE */)) != 0;
            if (want_write) {
                sup_ro_cache_invalidate(pol);
            } else if (how.resolve == 0ULL) {
                // Fast-path: verified read-only rootfs/upper cache hit skips realpath() walk!
                const struct sup_ro_cache_entry *ce = sup_ro_cache_lookup(pol, raw, follow);
                if (ce && !ce->is_symlink) {
                    if (check_notif_valid(nfd, req.id) != 0) { resp.error = -ENOENT; break; }
                    int anchor_fd = ce->is_upper ? pol->upper_fd : pol->rootfs_fd;
                    int oflags = flags | O_CLOEXEC | O_NOFOLLOW;
                    int sfd = openat(anchor_fd, ce->rel, oflags, mode);
                    if (sfd >= 0) {
                        inject_open_fd(nfd, req.id, sfd, flags, &resp, &already_sent);
                        if (!already_sent && resp.error == -EBADF && (flags & O_PATH)) {
                            int rflags = (flags & ~O_PATH) | O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW;
                            int rsfd = openat(anchor_fd, ce->rel, rflags, mode);
                            if (rsfd >= 0) {
                                struct stat rst;
                                if (fstat(rsfd, &rst) == 0 && !S_ISFIFO(rst.st_mode)) {
                                    int fl = fcntl(rsfd, F_GETFL);
                                    if (fl >= 0 && (fl & O_NONBLOCK) && !(flags & O_NONBLOCK))
                                        (void)fcntl(rsfd, F_SETFL, fl & ~O_NONBLOCK);
                                }
                                resp.error = 0;
                                inject_open_fd(nfd, req.id, rsfd, flags, &resp, &already_sent);
                            }
                        }
                        break;
                    }
                    if (errno == ELOOP || errno == ENOENT) {
                        sup_ro_cache_invalidate(pol);
                    } else {
                        resp.error = -errno;
                        break;
                    }
                }
            }
            int crc = (how.resolve != 0ULL)
                          ? sup_canonicalize_openat2(pol, nfd, req.id, rpid, (int)a[0], raw,
                                                     how.resolve, follow, canon, sizeof(canon))
                          : canonicalize_host_path(pol, nfd, req.id, rpid, (int)a[0], raw,
                                                   follow, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            int al = sandbox_path_allowed(pol, rpid, canon, want_write);
            if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_dir(pol, canon))) al = 0;
            if (al == 1 && sup_is_vroot_hl_any(pol, canon)) {
                uint64_t rlo = (uint64_t)(uintptr_t)real_svc_start;
                uint64_t rhi = (uint64_t)(uintptr_t)real_svc_end;
                if (req.data.instruction_pointer < rlo || req.data.instruction_pointer > rhi) al = 0;
            }
            int ckpt_open = 0;
            int internal_maps = 0;
            if (al == 0 && sup_is_vmeta_grow_open(pol, canon, req.data.instruction_pointer, 0, flags)) al = 1;
            if (al == 0 && sup_is_ckpt_allowed_open(pol, rpid, canon,
                                                  req.data.instruction_pointer, 0,
                                                  flags, &ckpt_open)) al = 1;
            if (al == 0 && sup_is_internal_maps_open(pol, rpid, canon,
                                                     req.data.instruction_pointer, 0,
                                                     want_write, flags)) {
                al = 1;
                internal_maps = 1;
            }
            if (al == 1 && !internal_maps && sup_open_denied(canon)) al = 0;
            if (al != 1) {
                if (al == 0 || pol->debug) {
                    supervisor_log_block(pol, rpid, (nr == __NR_openat2) ? "openat2" : "openat", canon);
                }
                resp.error = (al < 0) ? al : -EACCES;
                break;
            }
            // Blocking FIFO open (O_RDONLY / O_WRONLY without O_NONBLOCK): offload to a worker
            // thread so the peer's openat() can be serviced without deadlocking the supervisor!
            int may_block_fifo = !(flags & (O_NONBLOCK | O_PATH | O_DIRECTORY | O_TMPFILE)) &&
                                 ((flags & O_ACCMODE) != O_RDWR);
            // probe_nb: the path looked like a non-FIFO at lstat() time, but a guest can swap a FIFO
            // in before the real open (TOCTOU). Open with O_NONBLOCK so the supervisor can never block,
            // then fall back to the worker thread if the target turned out to be a FIFO.
            int probe_nb = 0;
            if (may_block_fifo) {
                struct stat fst;
                if (lstat(canon, &fst) == 0 && S_ISFIFO(fst.st_mode)) {
                    int src = sup_dispatch_blocking_open(pol, nfd, req.id, rpid, canon, flags, mode);
                    if (src == 0) {
                        already_sent = 1;
                    } else {
                        resp.error = src;
                    }
                    break;
                }
                probe_nb = 1;
            }
            if (!want_write && !ckpt_open && how.resolve == 0ULL) {
                sup_ro_cache_store(pol, raw, follow, canon);
            }
            // TOCTOU-FREE: openat2(RESOLVE_IN_ROOT) when supported, else confined O_NOFOLLOW walk + atomic ADDFD!
            if (check_notif_valid(nfd, req.id) != 0) { resp.error = -ENOENT; break; }
            if (flags & (O_CREAT | O_TMPFILE)) {
                mode = (mode & 07777) & ~lookup_guest_umask(nfd, req.id, rpid);
            }
            int sfd = sup_openat_confined(pol, canon, probe_nb ? (flags | O_NONBLOCK) : flags, mode);
            if (probe_nb) {
                int to_worker = 0;
                if (sfd == -ENXIO && (flags & O_ACCMODE) == O_WRONLY) {
                    // O_WRONLY|O_NONBLOCK on a FIFO without a reader: let the worker block properly
                    // (if it is not a FIFO, the worker's own open reports the same ENXIO).
                    to_worker = 1;
                } else if (sfd >= 0) {
                    struct stat pst;
                    if (fstat(sfd, &pst) == 0 && S_ISFIFO(pst.st_mode)) {
                        close(sfd);
                        to_worker = 1;
                    } else {
                        // Not a FIFO: restore the guest-visible status flags (no leaked O_NONBLOCK).
                        int fl = fcntl(sfd, F_GETFL);
                        if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(sfd, F_SETFL, fl & ~O_NONBLOCK);
                    }
                }
                if (to_worker) {
                    int src = sup_dispatch_blocking_open(pol, nfd, req.id, rpid, canon, flags, mode);
                    if (src == 0) {
                        already_sent = 1;
                    } else {
                        resp.error = src;
                    }
                    break;
                }
            }
            if (sfd < 0) {
                resp.error = sfd;
                break;
            }
            // C-04: Track container-allocated PTY numbers from /dev/ptmx so container pty works
            // while blocking all foreign host /dev/pts/* terminals!
            if (strcmp(canon, "/dev/ptmx") == 0) {
                int ptn = -1;
#ifdef TIOCGPTN
                if (ioctl(sfd, TIOCGPTN, &ptn) == 0 && ptn >= 0) sup_add_own_pts(pol, ptn);
#else
                if (ioctl(sfd, 0x80045430U, &ptn) == 0 && ptn >= 0) sup_add_own_pts(pol, ptn);
#endif
            }
            inject_open_fd(nfd, req.id, sfd, flags, &resp, &already_sent);
            // Linux 5.15 SECCOMP_IOCTL_NOTIF_ADDFD uses fget(), which rejects O_PATH FDs with -EBADF.
            // Retry with O_RDONLY | O_NONBLOCK (H-06: never deadlock supervisor on FIFO!).
            if (!already_sent && resp.error == -EBADF && (flags & O_PATH)) {
                int rflags = (flags & ~O_PATH) | O_RDONLY | O_NONBLOCK;
                int rsfd = sup_openat_confined(pol, canon, rflags, mode);
                if (rsfd >= 0) {
                    struct stat rst;
                    if (fstat(rsfd, &rst) == 0 && !S_ISFIFO(rst.st_mode)) {
                        int fl = fcntl(rsfd, F_GETFL);
                        if (fl >= 0 && (fl & O_NONBLOCK) && !(flags & O_NONBLOCK))
                            (void)fcntl(rsfd, F_SETFL, fl & ~O_NONBLOCK);
                    }
                    resp.error = 0;
                    inject_open_fd(nfd, req.id, rsfd, flags, &resp, &already_sent);
                }
            }
            break;
        }
        case __NR_connect:
        case __NR_bind: {
            // Borrow kernel socket via pidfd_getfd; inspect immutable kernel SO_DOMAIN!
            // Execute connect/bind directly inside supervisor (ZERO CONTINUE -> closes FD-swap TOCTOU!).
            int sfd = dup_guest_fd(nfd, req.id, rpid, (int)a[0], 0);
            if (sfd < 0) { resp.error = sfd; break; }
            int dom = -1;
            socklen_t dl = sizeof(dom);
            if (getsockopt(sfd, SOL_SOCKET, SO_DOMAIN, &dom, &dl) != 0) {
                int e = errno;
                close(sfd);
                resp.error = -e;
                break;
            }
            if (pol->no_net && (dom == AF_INET || dom == AF_INET6)) {
                supervisor_log_block(pol, rpid, nr == __NR_connect ? "connect(--no-net)" : "bind(--no-net)", "AF_INET/6");
                close(sfd);
                resp.error = -EACCES;
                break;
            }
            size_t alen = (size_t)a[2];
            if (dom != AF_UNIX) {
                if (!a[1] || alen < sizeof(sa_family_t) || alen > sizeof(struct sockaddr_storage)) {
                    close(sfd);
                    resp.error = a[1] ? -EINVAL : -EFAULT;
                    break;
                }
                struct sockaddr_storage ss;
                memset(&ss, 0, sizeof(ss));
                int mrc = read_guest_mem(nfd, req.id, rpid, a[1], &ss, alen);
                if (mrc < 0) { close(sfd); resp.error = mrc; break; }
                if (nr == __NR_bind) {
                    if (bind(sfd, (struct sockaddr *)&ss, (socklen_t)alen) != 0) {
                        resp.error = -errno;
                    } else {
                        sup_record_bound_socket(pol, sfd, dom);
                    }
                    close(sfd);
                    break;
                }
                if (dom == AF_INET || dom == AF_INET6) {
                    int c_stype = 0;
                    socklen_t c_stl = sizeof(c_stype);
                    (void)getsockopt(sfd, SOL_SOCKET, SO_TYPE, &c_stype, &c_stl);
                    char lb_desc[64];
                    if (!sup_loopback_connect_allowed_ex(pol, c_stype, &ss, alen, lb_desc, sizeof(lb_desc))) {
                        supervisor_log_block(pol, rpid, "connect(loopback)", lb_desc);
                        close(sfd);
                        resp.error = -EACCES;
                        break;
                    }
                }
                int fl = fcntl(sfd, F_GETFL);
                int stype = 0;
                socklen_t stl = sizeof(stype);
                (void)getsockopt(sfd, SOL_SOCKET, SO_TYPE, &stype, &stl);
                // Non-blocking sockets, UDP/DGRAM, and non-INET sockets never stall the supervisor loop!
                if ((fl >= 0 && (fl & O_NONBLOCK)) || stype == SOCK_DGRAM ||
                    (dom != AF_INET && dom != AF_INET6)) {
                    if (connect(sfd, (struct sockaddr *)&ss, (socklen_t)alen) != 0) resp.error = -errno;
                    close(sfd);
                    break;
                }
                // Blocking TCP connect: offload to a bounded detached supervisor thread so other guest
                // syscalls keep flowing while STILL holding sfd (zero FD-swap TOCTOU, bounded DoS!).
                if (__atomic_add_fetch(&g_connect_workers, 1, __ATOMIC_ACQ_REL) > MAX_CONNECT_WORKERS) {
                    __atomic_sub_fetch(&g_connect_workers, 1, __ATOMIC_RELEASE);
                    close(sfd);
                    resp.error = -EAGAIN;
                    break;
                }
                struct connect_task *ct = (struct connect_task *)malloc(sizeof(*ct));
                if (!ct) {
                    __atomic_sub_fetch(&g_connect_workers, 1, __ATOMIC_RELEASE);
                    close(sfd);
                    resp.error = -ENOMEM;
                    break;
                }
                ct->nfd = nfd;
                ct->id = req.id;
                ct->sfd = sfd;
                ct->ss = ss;
                ct->alen = (socklen_t)alen;
                pthread_t th;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                {
                    size_t stksz = 65536;
#ifdef PTHREAD_STACK_MIN
                    if (stksz < (size_t)PTHREAD_STACK_MIN) stksz = (size_t)PTHREAD_STACK_MIN;
#endif
                    (void)pthread_attr_setstacksize(&attr, stksz);
                }
                int prc = pthread_create(&th, &attr, connect_worker_thread, ct);
                pthread_attr_destroy(&attr);
                if (prc != 0) {
                    __atomic_sub_fetch(&g_connect_workers, 1, __ATOMIC_RELEASE);
                    close(sfd);
                    free(ct);
                    resp.error = -EAGAIN;
                    break;
                }
                already_sent = 1;
                break;
            }
            if (!a[1] || alen < sizeof(sa_family_t) || alen > sizeof(struct sockaddr_un)) {
                close(sfd);
                resp.error = a[1] ? -EINVAL : -EFAULT;
                break;
            }
            struct sockaddr_un su;
            memset(&su, 0, sizeof(su));
            int mrc = read_guest_mem(nfd, req.id, rpid, a[1], &su, alen);
            if (mrc < 0) { close(sfd); resp.error = mrc; break; }
            if (su.sun_family != AF_UNIX) {
                close(sfd);
                resp.error = -EINVAL;
                break;
            }
            // Block abstract namespace Unix sockets (sun_path[0] == '\0') & autobind sockets!
            if (alen <= offsetof(struct sockaddr_un, sun_path) || su.sun_path[0] == '\0') {
                // Keep libxcb/libX11 DISPLAY=:0 working when /tmp/.X11-unix is bind-mounted:
                // X11 probes abstract @/tmp/.X11-unix/XN first and ONLY falls back to filesystem
                // /tmp/.X11-unix/XN on ENOENT or ECONNREFUSED (aborting immediately on EACCES).
                int is_x11_abs = (nr == __NR_connect &&
                                  alen >= (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 17) &&
                                  memcmp(su.sun_path + 1, "/tmp/.X11-unix/X", 16) == 0);
                if (!is_x11_abs || pol->debug) {
                    supervisor_log_block(pol, rpid,
                                         nr == __NR_connect ? "connect(AF_UNIX@abstract)" : "bind(AF_UNIX@abstract)",
                                         "@abstract");
                }
                close(sfd);
                resp.error = (nr == __NR_connect) ? -ECONNREFUSED : -EACCES;
                break;
            }
            size_t plen = alen - offsetof(struct sockaddr_un, sun_path);
            char raw_u[sizeof(su.sun_path) + 1];
            memcpy(raw_u, su.sun_path, plen);
            raw_u[plen] = '\0';
            char canon[MAX_PATH];
            // C-01: Linux follows final symlink on AF_UNIX connect() (NOT bind())!
            int follow_u = (nr == __NR_connect) ? 1 : 0;
            int crc = canonicalize_host_path(pol, nfd, req.id, rpid, AT_FDCWD, raw_u, follow_u, canon, sizeof(canon));
            if (crc < 0 || sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, nr == __NR_connect ? "connect(AF_UNIX)" : "bind(AF_UNIX)",
                                     crc == 0 ? canon : raw_u);
                close(sfd);
                resp.error = -EACCES;
                break;
            }
            struct sockaddr_un su_c;
            socklen_t clen = 0;
            int pin_fd = -1;
            int prc = sup_pin_unix_path(pol, canon, nr == __NR_bind, 1, &pin_fd, &su_c, &clen);
            if (prc < 0) {
                if (prc == -EACCES) {
                    supervisor_log_block(pol, rpid, nr == __NR_connect ? "connect(AF_UNIX)" : "bind(AF_UNIX)", canon);
                }
                close(sfd);
                resp.error = prc;
                break;
            }
            int sr = (nr == __NR_connect) ? connect(sfd, (struct sockaddr *)&su_c, clen)
                                          : bind(sfd, (struct sockaddr *)&su_c, clen);
            if (sr != 0) resp.error = -errno;
            if (pin_fd >= 0) close(pin_fd);
            close(sfd);
            break;
        }
        case __NR_sendto: {
            // Unconnected sendto(fd, buf, len, flags, dest_addr, addrlen) with non-NULL dest_addr:
            // validate dest_addr with exact connect() loopback + AF_UNIX policy & execute on borrowed FD!
            int sfd = dup_guest_fd(nfd, req.id, rpid, (int)a[0], 0);
            if (sfd < 0) { resp.error = sfd; break; }
            int dom = -1;
            socklen_t dl = sizeof(dom);
            if (getsockopt(sfd, SOL_SOCKET, SO_DOMAIN, &dom, &dl) != 0) {
                int e = errno; close(sfd); resp.error = -e; break;
            }
            struct sockaddr_storage dst_ss;
            socklen_t dst_len = 0;
            struct sockaddr *dst_ptr = NULL;
            int pin_fd = -1;
            if (a[4] && a[5] > 0) {
                int vrc = sup_validate_dest_sockaddr(pol, nfd, req.id, rpid, sfd, dom,
                                                     a[4], (size_t)a[5], &dst_ss, &dst_len, "sendto", &pin_fd);
                if (vrc < 0) { close(sfd); resp.error = vrc; break; }
                dst_ptr = (struct sockaddr *)&dst_ss;
            }
            size_t len = (size_t)a[2];
            if (len > 262144) { if (pin_fd >= 0) close(pin_fd); close(sfd); resp.error = -EMSGSIZE; break; }
            uint8_t *payload = NULL;
            if (len > 0) {
                payload = (uint8_t *)malloc(len);
                if (!payload) { if (pin_fd >= 0) close(pin_fd); close(sfd); resp.error = -ENOMEM; break; }
                int mrc = read_guest_mem(nfd, req.id, rpid, a[1], payload, len);
                if (mrc < 0) { free(payload); if (pin_fd >= 0) close(pin_fd); close(sfd); resp.error = mrc; break; }
            }
            ssize_t sn = sendto(sfd, payload ? (const void *)payload : (const void *)"", len,
                                (int)a[3], dst_ptr, dst_len);
            if (sn < 0) resp.error = -errno;
            else resp.val = (int64_t)sn;
            free(payload);
            if (pin_fd >= 0) close(pin_fd);
            close(sfd);
            break;
        }
        case __NR_sendmsg: {
            // H-01: NEVER use SECCOMP_USER_NOTIF_FLAG_CONTINUE (eliminates FD-swap TOCTOU!).
            // Execute directly on borrowed sfd, translating SCM_RIGHTS FDs via pidfd_getfd if present.
            int sfd = dup_guest_fd(nfd, req.id, rpid, (int)a[0], 0);
            if (sfd < 0) { resp.error = sfd; break; }
            int is_conn_stream = sup_sock_is_connected_stream(sfd);
            int dom = -1;
            socklen_t dl = sizeof(dom);
            if (getsockopt(sfd, SOL_SOCKET, SO_DOMAIN, &dom, &dl) != 0) {
                int e = errno; close(sfd); resp.error = -e; break;
            }
            struct msghdr gmsg;
            int mrc = read_guest_mem(nfd, req.id, rpid, a[1], &gmsg, sizeof(gmsg));
            if (mrc < 0) { close(sfd); resp.error = mrc; break; }
            struct sockaddr_storage dst_ss;
            socklen_t dst_len = 0;
            struct sockaddr *dst_ptr = NULL;
            int pin_fd = -1;
            if (!is_conn_stream && gmsg.msg_name && gmsg.msg_namelen > 0) {
                int vrc = sup_validate_dest_sockaddr(pol, nfd, req.id, rpid, sfd, dom,
                                                     (uint64_t)(uintptr_t)gmsg.msg_name, gmsg.msg_namelen,
                                                     &dst_ss, &dst_len, "sendmsg", &pin_fd);
                if (vrc < 0) { close(sfd); resp.error = vrc; break; }
                dst_ptr = (struct sockaddr *)&dst_ss;
            }
            uint8_t *payload = NULL;
            ssize_t plen = sup_read_iov_flat(nfd, req.id, rpid,
                                             (uint64_t)(uintptr_t)gmsg.msg_iov, gmsg.msg_iovlen,
                                             &payload, 262144);
            if (plen < 0) { if (pin_fd >= 0) close(pin_fd); close(sfd); resp.error = (int)plen; break; }
            ssize_t sn = sup_send_one_msg(nfd, req.id, rpid, sfd, &gmsg, payload, (size_t)plen,
                                          dst_ptr, dst_len, (int)a[2]);
            if (sn < 0) resp.error = (int)sn;
            else resp.val = (int64_t)sn;
            free(payload);
            if (pin_fd >= 0) close(pin_fd);
            close(sfd);
            break;
        }
        case __NR_sendmmsg: {
            // H-01: Execute directly on borrowed sfd (zero CONTINUE -> zero FD-swap TOCTOU!).
            int sfd = dup_guest_fd(nfd, req.id, rpid, (int)a[0], 0);
            if (sfd < 0) { resp.error = sfd; break; }
            int is_conn_stream = sup_sock_is_connected_stream(sfd);
            int dom = -1;
            socklen_t dl = sizeof(dom);
            if (getsockopt(sfd, SOL_SOCKET, SO_DOMAIN, &dom, &dl) != 0) {
                int e = errno; close(sfd); resp.error = -e; break;
            }
            unsigned int vlen = (unsigned int)a[2];
            if (vlen > 32) vlen = 32;
            if (vlen == 0) { close(sfd); resp.val = 0; break; }
            struct mmsghdr vec[32];
            int mrc = read_guest_mem(nfd, req.id, rpid, a[1], vec, vlen * sizeof(struct mmsghdr));
            if (mrc < 0) { close(sfd); resp.error = mrc; break; }
            unsigned int sent_cnt = 0;
            int first_err = 0;
            for (unsigned int k = 0; k < vlen; k++) {
                struct msghdr *gm = &vec[k].msg_hdr;
                struct sockaddr_storage dst_ss;
                socklen_t dst_len = 0;
                struct sockaddr *dst_ptr = NULL;
                int pin_fd = -1;
                if (!is_conn_stream && gm->msg_name && gm->msg_namelen > 0) {
                    int vrc = sup_validate_dest_sockaddr(pol, nfd, req.id, rpid, sfd, dom,
                                                         (uint64_t)(uintptr_t)gm->msg_name, gm->msg_namelen,
                                                         &dst_ss, &dst_len, "sendmmsg", &pin_fd);
                    if (vrc < 0) { first_err = vrc; break; }
                    dst_ptr = (struct sockaddr *)&dst_ss;
                }
                uint8_t *payload = NULL;
                ssize_t plen = sup_read_iov_flat(nfd, req.id, rpid,
                                                 (uint64_t)(uintptr_t)gm->msg_iov, gm->msg_iovlen,
                                                 &payload, 262144);
                if (plen < 0) { if (pin_fd >= 0) close(pin_fd); first_err = (int)plen; break; }
                ssize_t sn = sup_send_one_msg(nfd, req.id, rpid, sfd, gm, payload, (size_t)plen,
                                              dst_ptr, dst_len, (int)a[3]);
                free(payload);
                if (pin_fd >= 0) close(pin_fd);
                if (sn < 0) { first_err = (int)sn; break; }
                unsigned int ulen = (unsigned int)sn;
                uint64_t dst_off = a[1] + (uint64_t)k * sizeof(struct mmsghdr) + offsetof(struct mmsghdr, msg_len);
                write_guest_mem(nfd, req.id, rpid, dst_off, &ulen, sizeof(ulen));
                sent_cnt++;
            }
            close(sfd);
            if (sent_cnt > 0) resp.val = (int64_t)sent_cnt;
            else resp.error = first_err ? first_err : -EIO;
            break;
        }
        case __NR_inotify_add_watch: {
            // inotify_add_watch(fd, pathname, mask): confined O_NOFOLLOW walk + /proc/self/fd/<tfd> on borrowed FD!
            char raw[MAX_PATH], canon[MAX_PATH];
            int rrc = read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { resp.error = rrc; break; }
            int crc = canonicalize_host_path(pol, nfd, req.id, rpid, AT_FDCWD, raw, 1, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                supervisor_log_block(pol, rpid, "inotify_add_watch", canon);
                resp.error = -EACCES;
                break;
            }
            int pdir = AT_FDCWD, pdir_owned = 0;
            char leaf[MAX_PATH];
            int rsc = safe_resolve_confined(pol, canon, &pdir, &pdir_owned, leaf, sizeof(leaf));
            if (rsc < 0) { resp.error = rsc; break; }
            int sfd = dup_guest_fd(nfd, req.id, rpid, (int)a[0], 0);
            if (sfd < 0) {
                if (pdir_owned) close(pdir);
                resp.error = sfd;
                break;
            }
            long wd = -1;
            if (pdir != AT_FDCWD) {
                int tfd = openat(pdir, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC);
                if (tfd < 0) {
                    resp.error = -errno;
                } else {
                    char procfd[64];
                    snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", tfd);
                    wd = syscall(__NR_inotify_add_watch, sfd, procfd, (uint32_t)a[2]);
                    if (wd < 0) resp.error = -errno;
                    else resp.val = wd;
                    close(tfd);
                }
            } else {
                wd = syscall(__NR_inotify_add_watch, sfd, canon, (uint32_t)a[2]);
                if (wd < 0) resp.error = -errno;
                else resp.val = wd;
            }
            if (pdir_owned) close(pdir);
            close(sfd);
            break;
        }
        default: {
            struct sup_verdict uv;
            sup_handle_unexpected_syscall(pol, rpid, nr, &uv);
            if (uv.kind == SUP_VERDICT_CONTINUE) resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            else resp.error = uv.err;
            break;
        }
        }

        if (!already_sent) {
            (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
        }
    }
    return reaped;
}

static int cmp_u32_asc(const void *a, const void *b) {
    uint32_t ua = *(const uint32_t *)a;
    uint32_t ub = *(const uint32_t *)b;
    return (ua > ub) - (ua < ub);
}

static size_t sort_u32_dedup(const uint32_t *src, size_t n, uint32_t *dst) {
    if (n == 0) return 0;
    memcpy(dst, src, n * sizeof(uint32_t));
    qsort(dst, n, sizeof(uint32_t), cmp_u32_asc);
    size_t out = 1;
    for (size_t i = 1; i < n; i++) {
        if (dst[i] != dst[out - 1]) dst[out++] = dst[i];
    }
    return out;
}

static void bpf_emit_bsearch_sub(struct sock_filter *f, size_t *idx,
                                 const uint32_t *c, size_t lo, size_t hi,
                                 size_t match_pos, size_t miss_pos) {
    size_t cur = *idx;
    if (lo == hi) {
        f[(*idx)++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, c[lo],
            (uint8_t)(match_pos - cur - 1),
            (uint8_t)(miss_pos - cur - 1));
        return;
    }
    size_t mid = lo + (hi - lo + 1) / 2;
    size_t left_n = mid - lo;
    size_t left_insns = 2 * left_n - 1;
    f[(*idx)++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JGE | BPF_K, c[mid],
        (uint8_t)left_insns, 0);
    bpf_emit_bsearch_sub(f, idx, c, lo, mid - 1, match_pos, miss_pos);
    bpf_emit_bsearch_sub(f, idx, c, mid, hi, match_pos, miss_pos);
}

// Emit O(log N) chunked binary search (chunks <= 64, max jump offset <= 128 < 255).
// Assumes BPF accumulator A holds seccomp_data.nr. Returns 0 on success, -1 on overflow.
static int bpf_emit_bsearch_table(struct sock_filter *f, size_t *idx, size_t cap,
                                  const uint32_t *raw_arr, size_t raw_n, uint32_t ret_action) {
    uint32_t sorted[256];
    if (raw_n > sizeof(sorted) / sizeof(sorted[0])) return -1;
    size_t n = sort_u32_dedup(raw_arr, raw_n, sorted);
    if (n == 0) return 0;

    const size_t CHUNK = 64;
    for (size_t off = 0; off < n; off += CHUNK) {
        size_t m = (n - off > CHUNK) ? CHUNK : (n - off);
        int has_next = (off + m < n);
        size_t need = (has_next ? 1U : 0U) + (2 * m);
        if (*idx + need > cap) return -1;
        if (has_next) {
            f[(*idx)++] = (struct sock_filter)BPF_JUMP(
                BPF_JMP | BPF_JGT | BPF_K, sorted[off + m - 1],
                (uint8_t)(2 * m), 0);
        }
        size_t base = *idx;
        size_t match_pos = base + (2 * m - 1);
        size_t miss_pos = match_pos + 1;
        bpf_emit_bsearch_sub(f, idx, sorted + off, 0, m - 1, match_pos, miss_pos);
        f[(*idx)++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_action);
    }
    return 0;
}

#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef __NR_getrandom
#define __NR_getrandom 278
#endif
#ifndef __NR_membarrier
#define __NR_membarrier 283
#endif
#ifndef __NR_copy_file_range
#define __NR_copy_file_range 285
#endif
#ifndef __NR_preadv2
#define __NR_preadv2 286
#endif
#ifndef __NR_pwritev2
#define __NR_pwritev2 287
#endif
#ifndef __NR_rseq
#define __NR_rseq 293
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_epoll_pwait2
#define __NR_epoll_pwait2 441
#endif
#ifndef __NR_statmount
#define __NR_statmount 457
#endif
#ifndef __NR_listmount
#define __NR_listmount 458
#endif
#ifndef __NR_setxattrat
#define __NR_setxattrat 463
#endif
#ifndef __NR_getxattrat
#define __NR_getxattrat 464
#endif
#ifndef __NR_listxattrat
#define __NR_listxattrat 465
#endif
#ifndef __NR_removexattrat
#define __NR_removexattrat 466
#endif
#ifndef __NR_file_getattr
#define __NR_file_getattr 468
#endif
#ifndef __NR_file_setattr
#define __NR_file_setattr 469
#endif
#ifndef __NR_tkill
#define __NR_tkill 130
#endif
#ifndef __NR_rt_sigqueueinfo
#define __NR_rt_sigqueueinfo 138
#endif
#ifndef __NR_rt_tgsigqueueinfo
#define __NR_rt_tgsigqueueinfo 240
#endif
#ifndef __NR_msgget
#define __NR_msgget 186
#endif
#ifndef __NR_msgctl
#define __NR_msgctl 187
#endif
#ifndef __NR_msgrcv
#define __NR_msgrcv 188
#endif
#ifndef __NR_msgsnd
#define __NR_msgsnd 189
#endif
#ifndef __NR_semget
#define __NR_semget 190
#endif
#ifndef __NR_semctl
#define __NR_semctl 191
#endif
#ifndef __NR_semtimedop
#define __NR_semtimedop 192
#endif
#ifndef __NR_semop
#define __NR_semop 193
#endif

#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
#ifndef NETLINK_ROUTE
#define NETLINK_ROUTE 0
#endif
#ifndef __NR_ioprio_set
#define __NR_ioprio_set 30
#endif
#ifndef __NR_get_robust_list
#define __NR_get_robust_list 100
#endif
#ifndef __NR_migrate_pages
#define __NR_migrate_pages 238
#endif
#ifndef __NR_move_pages
#define __NR_move_pages 239
#endif
#ifndef __NR_sched_setattr
#define __NR_sched_setattr 274
#endif

// Shared dangerous escape/host-inspection/cross-process syscalls hard-denied in kernel
// for BOTH --sandbox (5.9+/4.14+) and Hardened Fast Mode (--hardened / --no-net).
static const uint32_t g_sandbox_deny_syscalls[] = {
    __NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev,
    __NR_bpf, __NR_kexec_load, __NR_init_module, __NR_finit_module,
    __NR_delete_module, __NR_perf_event_open, __NR_open_by_handle_at,
    __NR_userfaultfd,
    __NR_mount, __NR_umount2, __NR_pivot_root, __NR_chroot,
    __NR_setns, __NR_unshare,
    __NR_execve, __NR_execveat, __NR_chdir,
    __NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register,
    __NR_open_tree, __NR_move_mount, __NR_mount_setattr,
    __NR_fsopen, __NR_fsconfig, __NR_fsmount, __NR_fspick,
    __NR_name_to_handle_at,
    __NR_keyctl, __NR_add_key, __NR_request_key, __NR_kcmp,
    __NR_reboot, __NR_swapon, __NR_swapoff,
    __NR_pidfd_getfd, __NR_pidfd_send_signal, __NR_process_madvise,
    __NR_migrate_pages, __NR_move_pages,
    __NR_setxattr, __NR_lsetxattr, __NR_fsetxattr, __NR_getxattr, __NR_lgetxattr,
    __NR_listxattr, __NR_llistxattr, __NR_removexattr, __NR_lremovexattr, __NR_fremovexattr,
    __NR_fchownat,
    __NR_fanotify_init, __NR_fanotify_mark,
    __NR_mq_open, __NR_mq_unlink,
    __NR_quotactl, __NR_acct,
    __NR_shmget, __NR_shmctl, __NR_shmat, __NR_shmdt,
    // C-08 & H-05: Same-UID signal bypasses, SysV msg/sem IPC, and Linux 6.x mount/xattrat/file_setattr
    __NR_tkill, __NR_rt_sigqueueinfo, __NR_rt_tgsigqueueinfo,
    __NR_msgget, __NR_msgctl, __NR_msgrcv, __NR_msgsnd,
    __NR_semget, __NR_semctl, __NR_semtimedop, __NR_semop,
    __NR_statmount, __NR_listmount,
    __NR_setxattrat, __NR_getxattrat, __NR_listxattrat, __NR_removexattrat,
    __NR_file_getattr, __NR_file_setattr,
};

static int bpf_emit_scratch_guard(struct sock_filter *f, size_t *idxp, size_t f_cap,
                                  uint64_t scratch_lo, uint64_t scratch_hi,
                                  uint32_t notify_action) {
    size_t idx = *idxp;
    if (idx + 32 >= f_cap) return -1;

    uint32_t slo_hi = (uint32_t)(scratch_lo >> 32);
    uint32_t slo_lo = (uint32_t)scratch_lo;
    uint32_t shi_hi = (uint32_t)(scratch_hi >> 32);
    uint32_t shi_lo = (uint32_t)scratch_hi;
    uint32_t pg = (uint32_t)((g_page_size > 0) ? g_page_size : 4096UL);

    // Expects A == seccomp_data.nr; fast-allows mprotect/munmap only when strictly
    // outside [scratch_lo, scratch_hi) with len < 4 GiB and zero 64-bit wraparound.
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 1, 0);
    size_t j_not_m = idx++;

    size_t j_not_jt[10];
    size_t n_not = 0;
    size_t j_alw_jt[2];
    size_t n_alw = 0;

    // 1. len_hi != 0 (>= 4 GiB) -> notify
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4);
    j_not_jt[n_not++] = idx;
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 1U, 0, 0);

    // 2. addr_hi >= 0x00010000 (>= 2^48) -> notify
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4);
    j_not_jt[n_not++] = idx;
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x00010000U, 0, 0);

    // 3. Strictly above scratch_hi
    j_alw_jt[n_alw++] = idx;
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, shi_hi, 0, 0);
    size_t j_eq_shi_hi = idx++;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    size_t j_above_lo = idx++;

    // 4. Below scratch_lo
    size_t l_try_below = idx;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4);
    j_not_jt[n_not++] = idx;
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, slo_hi, 0, 0);
    size_t j_same_slo_hi = idx++;

    // 4a. addr_hi < slo_hi: safe if no 32-bit carry on addr_lo + len_lo + pg
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    j_not_jt[n_not++] = idx;
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 0x7FFFFFFFU, 0, 0);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    size_t j_lt_shi_len = idx++;

    // 4b. addr_hi == slo_hi: safe if slo_lo > pg && len_lo <= limit && addr_lo <= limit - len_lo
    size_t l_same_slo_hi = idx;
    size_t j_same_hi_cmp = (size_t)-1;
    if (slo_lo > pg) {
        uint32_t limit = slo_lo - pg;
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
        j_not_jt[n_not++] = idx;
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, limit, 0, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_MISC | BPF_TAX, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_IMM, limit);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_ALU | BPF_SUB | BPF_X, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_MISC | BPF_TAX, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
        j_same_hi_cmp = idx++;
    }

    size_t l_notify = idx;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
    size_t l_allow = idx;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    size_t l_end = idx;

    f[j_not_m] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_munmap, 0, (uint8_t)(l_end - (j_not_m + 1)));
    for (size_t i = 0; i < n_not; i++) {
        size_t pos = j_not_jt[i];
        f[pos].jt = (uint8_t)(l_notify - (pos + 1));
    }
    for (size_t i = 0; i < n_alw; i++) {
        size_t pos = j_alw_jt[i];
        f[pos].jt = (uint8_t)(l_allow - (pos + 1));
    }
    f[j_eq_shi_hi] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, shi_hi, 0, (uint8_t)(l_try_below - (j_eq_shi_hi + 1)));
    f[j_above_lo] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, shi_lo, (uint8_t)(l_allow - (j_above_lo + 1)), (uint8_t)(l_try_below - (j_above_lo + 1)));
    f[j_same_slo_hi] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, slo_hi, (uint8_t)(l_same_slo_hi - (j_same_slo_hi + 1)), 0);
    f[j_lt_shi_len] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 0x7FFFFFFFU - pg, (uint8_t)(l_notify - (j_lt_shi_len + 1)), (uint8_t)(l_allow - (j_lt_shi_len + 1)));
    if (j_same_hi_cmp != (size_t)-1) {
        f[j_same_hi_cmp] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_X, 0, (uint8_t)(l_notify - (j_same_hi_cmp + 1)), (uint8_t)(l_allow - (j_same_hi_cmp + 1)));
    }
    *idxp = idx;
    return 0;
}

// Pure-cBPF outer filter for Hardened Fast Mode (works down to Linux 4.14/4.19!):
// No USER_NOTIF overhead and NO real_svc_start IP-range bypass — blocks dangerous
// syscalls (EPERM), TIOCSTI/TIOCLINUX, clone3, CLONE_PARENT/NEW*, prctl escapes,
// enforces AUDIT_ARCH_AARCH64, and optionally blocks AF_INET/AF_INET6 (EACCES).
int install_hardened_fast_filter(int no_net) {
    struct sock_filter f[512];
    const size_t f_cap = sizeof(f) / sizeof(f[0]);
    size_t idx = 0;

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xc00000b7U
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    size_t arch_kill_idx = idx;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // H-05: Block clone3 & openat2 (-> ENOSYS so libc/Go/Rust fall back to clone & openat),
    // CLONE_PARENT/NEW*, dangerous prctl, and TIOCSTI/TIOCLINUX!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat2, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x7e028000U, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Hardened Fast Mode (no supervisor): allow fatal-by-default PR_SET_PDEATHSIG signals; deny 0/non-fatal, PR_SET_MM, PR_SET_PTRACER.
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 15);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1U /* PR_SET_PDEATHSIG */, 0, 9);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 9);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 3U  /* SIGQUIT */, 8, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9U  /* SIGKILL */, 7, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 10U /* SIGUSR1 */, 6, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 12U /* SIGUSR2 */, 5, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 15U /* SIGTERM */, 4, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 30U /* SIGPWR  */, 3, 2);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 35U /* PR_SET_MM */, 1, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x59616d61U /* PR_SET_PTRACER */, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 5);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x5412U /* TIOCSTI */, 1, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x541CU /* TIOCLINUX */, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Allow mknodat ONLY for S_IFIFO (named pipes / mkfifo); deny S_IFCHR/S_IFBLK device nodes with EPERM!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mknodat, 0, 5);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (uint32_t)S_IFMT);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)S_IFIFO, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    if (no_net) {
        // Air-gap allowlist: permit ONLY AF_UNIX and AF_NETLINK (NETLINK_ROUTE only);
        // deny AF_INET, AF_INET6, AF_PACKET, AF_VSOCK, AF_ALG, other netlink protocols with EACCES!
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 7);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 4, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 2);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NETLINK_ROUTE, 1, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    } else {
        // Restrict socket domains to AF_UNIX, AF_INET, AF_INET6, and AF_NETLINK (NETLINK_ROUTE only).
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 9);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 6, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 5, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 4, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 2);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NETLINK_ROUTE, 1, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    }
    // Lock get_robust_list() to self only (arg0 == 0); deny cross-PID robust_list inspection with EPERM!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_get_robust_list, 0, 6);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 2);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 1, 0);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    if (bpf_emit_bsearch_table(f, &idx, f_cap, g_sandbox_deny_syscalls,
                               sizeof(g_sandbox_deny_syscalls) / sizeof(g_sandbox_deny_syscalls[0]),
                               SECCOMP_RET_ERRNO | EPERM) != 0) {
        errno = E2BIG;
        return -1;
    }
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)idx, .filter = f };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        f[arch_kill_idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -1;
    }
    return 0;
}

// Shared cBPF outer sandbox filter builder used by BOTH USER_NOTIF (5.9+) and SECCOMP_RET_TRACE (<5.9).
static int build_sandbox_bpf_filter(struct sock_filter *f, size_t f_cap,
                                    int no_net, int pids_limit, int sandbox_mode,
                                    uint32_t notify_action,
                                    uint64_t scratch_lo, uint64_t scratch_hi,
                                    size_t *out_len, size_t *out_arch_kill_idx) {
    // Enforce out-of-process supervisor execution (ZERO IP-range bypass!)
    static const uint32_t notif_syscalls[] = {
        __NR_openat, __NR_unlinkat, __NR_mkdirat, __NR_mknodat, __NR_symlinkat, __NR_linkat,
        __NR_renameat, __NR_renameat2, __NR_truncate, __NR_fchmodat, __NR_fchmodat2, __NR_fchmod,
        __NR_utimensat,
        __NR_newfstatat, __NR_statx, __NR_faccessat, __NR_faccessat2, __NR_readlinkat, __NR_statfs,
        __NR_connect, __NR_bind, __NR_sendmsg, __NR_sendmmsg,
        __NR_kill, __NR_tgkill,
        __NR_prlimit64, __NR_setpriority, __NR_ioprio_set,
        __NR_sched_setaffinity, __NR_sched_setparam, __NR_sched_setscheduler, __NR_sched_setattr,
        __NR_inotify_add_watch,
    };
    // Default-deny allowlist for --sandbox-strict (and baseline for --sandbox-audit).
    // Only safe ARM64 Linux syscalls already disjoint from deny_syscalls & notif_syscalls.
    static const uint32_t strict_allow_syscalls[] = {
        // FD / I/O on already-authorized file descriptors
        __NR_getcwd, __NR_eventfd2, __NR_epoll_create1, __NR_epoll_ctl, __NR_epoll_pwait,
        __NR_dup, __NR_dup3, __NR_fcntl, __NR_inotify_init1, __NR_inotify_rm_watch,
        __NR_ioctl, __NR_flock, __NR_fstatfs, __NR_ftruncate, __NR_fallocate,
        __NR_fchdir, __NR_fchown, __NR_close, __NR_pipe2,
        __NR_getdents64, __NR_lseek, __NR_read, __NR_write, __NR_readv, __NR_writev,
        __NR_pread64, __NR_pwrite64, __NR_preadv, __NR_pwritev, __NR_sendfile,
        __NR_pselect6, __NR_ppoll, __NR_signalfd4, __NR_splice, __NR_tee,
        __NR_fstat, __NR_fsync, __NR_fdatasync, __NR_sync_file_range,
        __NR_timerfd_create, __NR_timerfd_settime, __NR_timerfd_gettime,
        __NR_copy_file_range, __NR_preadv2, __NR_pwritev2, __NR_close_range, __NR_epoll_pwait2,
        __NR_readahead, __NR_fadvise64, __NR_memfd_create,
        // Process, threads, synchronization, signals
        __NR_capget, __NR_exit, __NR_exit_group, __NR_waitid, __NR_set_tid_address,
        __NR_futex, __NR_set_robust_list, __NR_get_robust_list,
        __NR_nanosleep, __NR_clock_nanosleep, __NR_getitimer, __NR_setitimer,
        __NR_timer_create, __NR_timer_gettime, __NR_timer_getoverrun,
        __NR_timer_settime, __NR_timer_delete, __NR_clock_gettime, __NR_clock_getres,
        __NR_sched_getscheduler, __NR_sched_getparam, __NR_sched_getaffinity,
        __NR_sched_yield, __NR_sched_get_priority_max, __NR_sched_get_priority_min,
        __NR_sched_rr_get_interval, __NR_restart_syscall,
        __NR_sigaltstack, __NR_rt_sigsuspend, __NR_rt_sigaction,
        __NR_rt_sigprocmask, __NR_rt_sigpending, __NR_rt_sigtimedwait,
        __NR_rt_sigreturn,
        __NR_getpriority, __NR_setpgid, __NR_getpgid,
        __NR_getsid, __NR_setsid, __NR_getgroups, __NR_uname, __NR_umask,
        __NR_prctl, __NR_getcpu, __NR_gettimeofday, __NR_getrlimit, __NR_setrlimit,
        __NR_getrusage, __NR_sysinfo, __NR_times,
        __NR_getpid, __NR_getppid, __NR_getuid, __NR_geteuid,
        __NR_getgid, __NR_getegid, __NR_gettid, __NR_getresuid, __NR_getresgid,
        __NR_clone, __NR_wait4, __NR_getrandom, __NR_membarrier, __NR_rseq,
        // Sockets (connect & bind are intercepted above by notif_syscalls; socket checked by no_net)
        __NR_socket, __NR_socketpair, __NR_listen, __NR_accept, __NR_accept4,
        __NR_getsockname, __NR_getpeername, __NR_recvfrom,
        __NR_setsockopt, __NR_getsockopt, __NR_shutdown, __NR_recvmsg,
        __NR_recvmmsg,
        // Memory management & seccomp (vseccomp traps guest seccomp via inner filter)
        __NR_brk, __NR_munmap, __NR_mremap, __NR_mmap, __NR_mprotect,
        __NR_msync, __NR_mlock, __NR_munlock, __NR_madvise, __NR_mincore,
        __NR_seccomp,
        // Misc safe POSIX
        __NR_mlock2,
    };

    size_t idx = 0;

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xc00000b7U
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
    // First instruction: enforce AArch64 syscall ABI so 32-bit compat syscalls
    // (CONFIG_COMPAT=y, completely different syscall numbers) can never bypass
    // the filter table below.
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    if (out_arch_kill_idx) *out_arch_kill_idx = idx;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Route clone3 to ENOSYS so glibc/Go/Rust fall back to clone;
    // mediate openat2 via supervisor USER_NOTIF / ptrace with full struct open_how + RESOLVE_* checks!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat2, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
    // Socket domain allowlist:
    // - Air-gap (--no-net): allow ONLY AF_UNIX and AF_NETLINK (NETLINK_ROUTE only); deny rest with EACCES.
    // - Normal sandbox: allow ONLY AF_UNIX, AF_INET, AF_INET6, and AF_NETLINK (NETLINK_ROUTE only); deny rest with EPERM.
    // Reload nr instead of returning ALLOW directly so ptrace socket() exit-tracking still runs!
    if (no_net) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 7);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 4, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 2);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NETLINK_ROUTE, 1, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    } else {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 9);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 6, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 5, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 4, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 2);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NETLINK_ROUTE, 1, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    }
    // Lock get_robust_list() to self only (arg0 == 0); deny cross-PID robust_list inspection with EPERM!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_get_robust_list, 0, 6);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 2);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 1, 0);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Fast-path connected sendto(fd, buf, len, flags, NULL, 0) in kernel; route any non-NULL
    // dest_addr (args[4]) to supervisor so unconnected UDP/AF_UNIX obeys loopback & @abstract policy!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 0, 6);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4]) + 4);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
    // H1: Always deny CLONE_PARENT (0x8000) & CLONE_NEW* (0x7e020000) even when pids_limit == 0!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x7e028000U, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // H1 / AUD-02: Deny PR_SET_MM & PR_SET_PTRACER; allow PR_SET_PDEATHSIG(SIGKILL) directly,
    // route fatal-by-default signals (SIGQUIT/USR1/USR2/TERM/PWR) to supervisor so root_child_pid
    // stays locked to SIGKILL while descendants (e.g. Postgres 16) keep working, and deny all else.
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 16);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1U /* PR_SET_PDEATHSIG */, 0, 11);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 11);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9U  /* SIGKILL */, 10, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 3U  /* SIGQUIT */, 5, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 10U /* SIGUSR1 */, 4, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 12U /* SIGUSR2 */, 3, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 15U /* SIGTERM */, 2, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 30U /* SIGPWR  */, 1, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JA | BPF_K, 3, 0, 0);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 35U /* PR_SET_MM */, 1, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x59616d61U /* PR_SET_PTRACER */, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // M5: Deny TIOCSTI (0x5412) and TIOCLINUX (0x541C) TTY pushback ioctls with zero normal ioctl overhead!
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 5);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x5412U /* TIOCSTI */, 1, 0);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x541CU /* TIOCLINUX */, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Phase 2 RET_TRACE memory-protection & socket/PTY tracking guards (ptrace backend only):
    if (scratch_lo != 0 && scratch_hi > scratch_lo) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MAP_FIXED, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        // C-04: Track container-allocated PTY numbers via ioctl(TIOCGPTN) with zero overhead on other ioctls
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x80045430U /* TIOCGPTN */, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        if (bpf_emit_scratch_guard(f, &idx, f_cap, scratch_lo, scratch_hi, notify_action) != 0) {
            errno = E2BIG;
            return -1;
        }
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mremap, 1, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
    }
    if (bpf_emit_bsearch_table(f, &idx, f_cap, g_sandbox_deny_syscalls,
                               sizeof(g_sandbox_deny_syscalls) / sizeof(g_sandbox_deny_syscalls[0]),
                               SECCOMP_RET_ERRNO | EPERM) != 0) {
        errno = E2BIG;
        return -1;
    }
    if (bpf_emit_bsearch_table(f, &idx, f_cap, notif_syscalls,
                               sizeof(notif_syscalls) / sizeof(notif_syscalls[0]),
                               notify_action) != 0) {
        errno = E2BIG;
        return -1;
    }
    if (pids_limit > 0) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, notify_action);
    }
    if (sandbox_mode == SANDBOX_MODE_STRICT || sandbox_mode == SANDBOX_MODE_AUDIT) {
        if (bpf_emit_bsearch_table(f, &idx, f_cap, strict_allow_syscalls,
                                   sizeof(strict_allow_syscalls) / sizeof(strict_allow_syscalls[0]),
                                   SECCOMP_RET_ALLOW) != 0) {
            errno = E2BIG;
            return -1;
        }
        // Strict default-deny returns ENOSYS (clean fallback for modern optional syscalls while
        // denying execution); audit mode routes unallowlisted syscalls to supervisor logger.
        uint32_t def_act = (sandbox_mode == SANDBOX_MODE_AUDIT)
                               ? notify_action
                               : (SECCOMP_RET_ERRNO | ENOSYS);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, def_act);
    } else {
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    }
    *out_len = idx;
    return 0;
}

static int install_sandbox_unotif_filter(int no_net, int pids_limit, int sandbox_mode) {
    struct sock_filter f[1024];
    size_t flen = 0;
    if (build_sandbox_bpf_filter(f, sizeof(f) / sizeof(f[0]), no_net, pids_limit, sandbox_mode,
                                 SECCOMP_RET_USER_NOTIF, 0, 0, &flen, NULL) != 0) {
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)flen, .filter = f };
    return (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

static int install_sandbox_trace_filter(int no_net, int pids_limit, int sandbox_mode,
                                        uint64_t scratch_lo, uint64_t scratch_hi) {
    struct sock_filter f[1024];
    size_t flen = 0, arch_kill_idx = 0;
    if (build_sandbox_bpf_filter(f, sizeof(f) / sizeof(f[0]), no_net, pids_limit, sandbox_mode,
                                 SECCOMP_RET_TRACE | VROOT_TRACE_EVENT_SYSCALL,
                                 scratch_lo, scratch_hi, &flen, &arch_kill_idx) != 0) {
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)flen, .filter = f };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        // Fallback for kernels < 4.14 that lack SECCOMP_RET_KILL_PROCESS
        f[arch_kill_idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -1;
    }
    return 0;
}

static int probe_isolated(int (*fn)(void));
static int probe_pidfd_getfd_fn(void);
static int probe_openat2_fn(void);
static int probe_ptrace_seccomp_fn(void);
static void probe_user_notif_all(int *has_unotif, int *has_addfd, int *has_addfd_send);

// --- Phase 1 SECCOMP_RET_TRACE + PTRACE_SEIZE + PTRACE_O_TRACESECCOMP Foundation ---

static int pt_get_regs(pid_t tid, struct vroot_pt_regs *regs) {
    struct iovec iov = { regs, sizeof(*regs) };
    return (ptrace(PTRACE_GETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0) ? 0 : -errno;
}

static int pt_set_regs(pid_t tid, const struct vroot_pt_regs *regs) {
    struct iovec iov = { (void *)regs, sizeof(*regs) };
    return (ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_PRSTATUS, &iov) == 0) ? 0 : -errno;
}

static int pt_skip_syscall(pid_t tid, struct vroot_pt_regs *regs, int64_t ret_val) {
    int nr_skip = -1;
    struct iovec iov_nr = { &nr_skip, sizeof(nr_skip) };
    if (ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_ARM_SYSTEM_CALL, &iov_nr) != 0) {
        return -errno;
    }
    regs->regs[0] = (uint64_t)ret_val;
    return pt_set_regs(tid, regs);
}

#define PT_MAX_TASKS 1024

enum pt_task_state {
    PT_STATE_RUNNING      = 0,
    PT_STATE_IN_SYSCALL   = 1,
    PT_STATE_WAIT_SLOT    = 2,
    PT_STATE_WAIT_BARRIER = 3,
};

struct pt_task_entry {
    int in_use;
    pid_t tid;
    pid_t tgid;
    enum pt_task_state state;
    int scratch_slot;    /* 0..PT_SCRATCH_SLOTS-1, or -1 */
    int holds_barrier;      /* 1 if this in-flight non-blocking openat/inotify holds the TOCTOU barrier */
    int holds_fifo_barrier; /* 1 if this in-flight blocking openat holds a path/ancestor FIFO barrier */
    int is_bind_track;      /* 1 if bind() exit should record bind_ep on x0 == 0 */
    int is_sock_track;   /* 1 if socket() exit should record (tgid, fd)->socktype */
    int is_gptn_track;   /* 1 if ioctl(TIOCGPTN) exit should record own_pts */
    int bind_fd;
    struct sup_bound_endpoint bind_ep;
    int pending_socktype;
    uint64_t gptn_uaddr;
    long saved_nr;
    uint64_t saved_x[6]; /* original x0..x5 saved before scratch rewrite; x1..x5 restored on syscall-exit */
};

#define PT_MAX_PUB_SOCKS 32
struct pt_pub_sock {
    pid_t tgid;
    int fd;
    uint16_t port;
    int socktype;
};

#define PT_MAX_SOCK_TYPES 256
struct pt_sock_type_ent {
    pid_t tgid;
    int fd;
    int socktype;
};

struct pt_task_table {
    struct pt_task_entry entries[PT_MAX_TASKS];
    int live_count;
    int max_used_idx;
    pid_t last_tid;
    int last_idx;
    uint32_t slot_busy_mask;
    int in_flight_barrier;
    int in_flight_fifo_barrier;
    struct pt_pub_sock pub_socks[PT_MAX_PUB_SOCKS];
    int pub_sock_count;
    struct pt_sock_type_ent sock_types[PT_MAX_SOCK_TYPES];
    int sock_type_next;
    pid_t slot_wait_q[PT_MAX_TASKS];
    int slot_wait_head;
    int slot_wait_tail;
    int slot_wait_cnt;
    pid_t barrier_wait_q[PT_MAX_TASKS];
    int barrier_wait_head;
    int barrier_wait_tail;
    int barrier_wait_cnt;
};

static struct pt_task_entry *pt_task_find(struct pt_task_table *tbl, pid_t tid) {
    if (!tbl || tid <= 0) return NULL;
    if (tid <= 0) return NULL;
    if (tbl->last_tid == tid && tbl->last_idx >= 0 && tbl->last_idx <= tbl->max_used_idx &&
        tbl->entries[tbl->last_idx].in_use && tbl->entries[tbl->last_idx].tid == tid) {
        return &tbl->entries[tbl->last_idx];
    }
    int hi = tbl->max_used_idx;
    if (hi >= PT_MAX_TASKS) hi = PT_MAX_TASKS - 1;
    for (int i = 0; i <= hi; i++) {
        if (tbl->entries[i].in_use && tbl->entries[i].tid == tid) {
            tbl->last_tid = tid;
            tbl->last_idx = i;
            return &tbl->entries[i];
        }
    }
    return NULL;
}

static pid_t pt_mem_resolve_tgid(struct pt_task_table *tbl, pid_t tid) {
    if (!tbl || tid <= 0) return tid;
    struct pt_task_entry *e = pt_task_find(tbl, tid);
    return (e && e->tgid > 0) ? e->tgid : tid;
}

static struct pt_task_entry *pt_task_add(struct pt_task_table *tbl, pid_t tid, pid_t tgid) {
    struct pt_task_entry *e = pt_task_find(tbl, tid);
    if (e) {
        if (tgid > 0) e->tgid = tgid;
        return e;
    }
    for (int i = 0; i < PT_MAX_TASKS; i++) {
        if (!tbl->entries[i].in_use) {
            memset(&tbl->entries[i], 0, sizeof(tbl->entries[i]));
            tbl->entries[i].in_use = 1;
            tbl->entries[i].tid = tid;
            tbl->entries[i].tgid = (tgid > 0) ? tgid : tid;
            tbl->entries[i].state = PT_STATE_RUNNING;
            tbl->entries[i].scratch_slot = -1;
            tbl->live_count++;
            if (i > tbl->max_used_idx) tbl->max_used_idx = i;
            tbl->last_tid = tid;
            tbl->last_idx = i;
            return &tbl->entries[i];
        }
    }
    return NULL;
}

static int pt_alloc_slot(struct pt_task_table *tbl) {
    for (int s = 0; s < PT_SCRATCH_SLOTS; s++) {
        if (!(tbl->slot_busy_mask & (1U << s))) {
            tbl->slot_busy_mask |= (1U << s);
            return s;
        }
    }
    return -1;
}

static void pt_free_slot(struct pt_task_table *tbl, int slot) {
    if (slot >= 0 && slot < PT_SCRATCH_SLOTS) {
        tbl->slot_busy_mask &= ~(1U << slot);
    }
}

static void pt_enqueue_slot_waiter(struct pt_task_table *tbl, struct pt_task_entry *e) {
    if (tbl->slot_wait_cnt >= PT_MAX_TASKS) return;
    e->state = PT_STATE_WAIT_SLOT;
    tbl->slot_wait_q[tbl->slot_wait_tail] = e->tid;
    tbl->slot_wait_tail = (tbl->slot_wait_tail + 1) % PT_MAX_TASKS;
    tbl->slot_wait_cnt++;
}

static pid_t pt_dequeue_slot_waiter(struct pt_task_table *tbl) {
    if (tbl->slot_wait_cnt <= 0) return -1;
    pid_t tid = tbl->slot_wait_q[tbl->slot_wait_head];
    tbl->slot_wait_head = (tbl->slot_wait_head + 1) % PT_MAX_TASKS;
    tbl->slot_wait_cnt--;
    return tid;
}

static void pt_enqueue_barrier_waiter(struct pt_task_table *tbl, struct pt_task_entry *e) {
    if (tbl->barrier_wait_cnt >= PT_MAX_TASKS) return;
    e->state = PT_STATE_WAIT_BARRIER;
    tbl->barrier_wait_q[tbl->barrier_wait_tail] = e->tid;
    tbl->barrier_wait_tail = (tbl->barrier_wait_tail + 1) % PT_MAX_TASKS;
    tbl->barrier_wait_cnt++;
}

static pid_t pt_dequeue_barrier_waiter(struct pt_task_table *tbl) {
    if (tbl->barrier_wait_cnt <= 0) return -1;
    pid_t tid = tbl->barrier_wait_q[tbl->barrier_wait_head];
    tbl->barrier_wait_head = (tbl->barrier_wait_head + 1) % PT_MAX_TASKS;
    tbl->barrier_wait_cnt--;
    return tid;
}

static void pt_queue_purge_tid(pid_t *q, int *head, int *tail, int *cnt, pid_t tid) {
    int n = *cnt;
    if (n <= 0) return;
    int kept = 0;
    int h = *head;
    for (int i = 0; i < n; i++) {
        pid_t cur = q[(h + i) % PT_MAX_TASKS];
        if (cur != tid) {
            q[(h + kept) % PT_MAX_TASKS] = cur;
            kept++;
        }
    }
    *tail = (h + kept) % PT_MAX_TASKS;
    *cnt = kept;
}

static int pt_range_overlaps_scratch(uint64_t addr, uint64_t len, uint64_t slo, uint64_t shi) {
    if (!slo || shi <= slo) return 0;
    if (len == 0) return (addr >= slo && addr < shi);
    uint64_t pmask = (uint64_t)(g_page_size - 1);
    uint64_t a_lo = addr & ~pmask;
    uint64_t a_end = 0;
    if (__builtin_add_overflow(addr, len, &a_end)) return 1;
    uint64_t a_hi = 0;
    if (__builtin_add_overflow(a_end, pmask, &a_hi)) a_hi = UINT64_MAX;
    else a_hi &= ~pmask;
    return (a_lo < shi && a_hi > slo);
}

static int pt_is_barrier_mutating_nr(long nr) {
    return (nr == __NR_linkat || nr == __NR_symlinkat ||
            nr == __NR_renameat || nr == __NR_renameat2 ||
            nr == __NR_unlinkat);
}

static void pt_record_sock_type(struct pt_task_table *tbl, pid_t tgid, int fd, int stype) {
    if (fd < 0) return;
    // Also clear any stale published-UDP entry on recycled FD!
    for (int i = 0; i < tbl->pub_sock_count; ) {
        if (tbl->pub_socks[i].tgid == tgid && tbl->pub_socks[i].fd == fd) {
            tbl->pub_socks[i] = tbl->pub_socks[--tbl->pub_sock_count];
        } else {
            i++;
        }
    }
    for (int i = 0; i < PT_MAX_SOCK_TYPES; i++) {
        if (tbl->sock_types[i].tgid == tgid && tbl->sock_types[i].fd == fd) {
            tbl->sock_types[i].socktype = stype;
            return;
        }
    }
    int idx = tbl->sock_type_next % PT_MAX_SOCK_TYPES;
    tbl->sock_type_next = (idx + 1) % PT_MAX_SOCK_TYPES;
    tbl->sock_types[idx].tgid = tgid;
    tbl->sock_types[idx].fd = fd;
    tbl->sock_types[idx].socktype = stype;
}

static int pt_lookup_sock_type(const struct pt_task_table *tbl, pid_t tgid, int fd) {
    if (fd < 0) return 0;
    for (int i = 0; i < PT_MAX_SOCK_TYPES; i++) {
        if (tbl->sock_types[i].tgid == tgid && tbl->sock_types[i].fd == fd) {
            return tbl->sock_types[i].socktype;
        }
    }
    return 0;
}

static void pt_record_pub_sock(const struct sandbox_policy *pol, struct pt_task_table *tbl,
                               pid_t tgid, int fd, uint16_t port, int socktype) {
    if (fd < 0 || port == 0 || socktype != SOCK_DGRAM) return;
    int is_pub = 0;
    for (int i = 0; i < pol->published_port_count; i++) {
        if (pol->published_ports[i] == port) { is_pub = 1; break; }
    }
    if (!is_pub) return;
    for (int i = 0; i < tbl->pub_sock_count; i++) {
        if (tbl->pub_socks[i].tgid == tgid && tbl->pub_socks[i].fd == fd) {
            tbl->pub_socks[i].port = port;
            tbl->pub_socks[i].socktype = socktype;
            return;
        }
    }
    if (tbl->pub_sock_count < PT_MAX_PUB_SOCKS) {
        tbl->pub_socks[tbl->pub_sock_count].tgid = tgid;
        tbl->pub_socks[tbl->pub_sock_count].fd = fd;
        tbl->pub_socks[tbl->pub_sock_count].port = port;
        tbl->pub_socks[tbl->pub_sock_count].socktype = socktype;
        tbl->pub_sock_count++;
    }
}

static int pt_is_published_udp_reply(const struct sandbox_policy *pol, const struct pt_task_table *tbl,
                                     pid_t tgid, int fd, const struct sockaddr_storage *ss, size_t alen) {
    if (pol->no_net || pol->published_port_count == 0 || fd < 0) return 0;
    uint16_t dst_port = 0;
    uint32_t dv4 = 0;
    int dis_v6 = 0;
    if (!sup_is_loopback_sockaddr(ss, alen, &dst_port, &dv4, &dis_v6)) return 0;
    if (dst_port < 32768) return 0;
    for (int i = 0; i < tbl->pub_sock_count; i++) {
        if (tbl->pub_socks[i].tgid == tgid && tbl->pub_socks[i].fd == fd &&
            tbl->pub_socks[i].socktype == SOCK_DGRAM) return 1;
    }
    return 0;
}

static char g_pt_fifo_paths[PT_SCRATCH_SLOTS][MAX_PATH];

static int pt_path_conflicts_fifo(const char *p) {
    if (!p || !p[0]) return 0;
    size_t plen = strlen(p);
    for (int i = 0; i < PT_SCRATCH_SLOTS; i++) {
        const char *fp = g_pt_fifo_paths[i];
        if (!fp[0]) continue;
        size_t flen = strlen(fp);
        if (strcmp(p, fp) == 0 ||
            is_under_prefix(fp, p, plen) ||
            is_under_prefix(p, fp, flen)) {
            return 1;
        }
    }
    return 0;
}

static int pt_mutating_conflicts_fifo(const struct sandbox_policy *pol,
                                      const struct pt_task_table *tbl,
                                      pid_t tid, long nr, const uint64_t a[6]) {
    if (tbl->in_flight_fifo_barrier <= 0) return 0;
    char raw[MAX_PATH], canon[MAX_PATH];
    if (nr == __NR_linkat || nr == __NR_renameat || nr == __NR_renameat2) {
        if (read_guest_str(-1, 0, tid, a[1], raw, sizeof(raw)) == 0 &&
            canonicalize_host_path(pol, -1, 0, tid, (int)a[0], raw, 0, canon, sizeof(canon)) == 0 &&
            pt_path_conflicts_fifo(canon)) {
            return 1;
        }
        if (read_guest_str(-1, 0, tid, a[3], raw, sizeof(raw)) == 0 &&
            canonicalize_host_path(pol, -1, 0, tid, (int)a[2], raw, 0, canon, sizeof(canon)) == 0 &&
            pt_path_conflicts_fifo(canon)) {
            return 1;
        }
        return 0;
    }
    if (nr == __NR_symlinkat) {
        if (read_guest_str(-1, 0, tid, a[2], raw, sizeof(raw)) == 0 &&
            canonicalize_host_path(pol, -1, 0, tid, (int)a[1], raw, 0, canon, sizeof(canon)) == 0 &&
            pt_path_conflicts_fifo(canon)) {
            return 1;
        }
        return 0;
    }
    if (nr == __NR_unlinkat) {
        if (read_guest_str(-1, 0, tid, a[1], raw, sizeof(raw)) == 0 &&
            canonicalize_host_path(pol, -1, 0, tid, (int)a[0], raw, 0, canon, sizeof(canon)) == 0 &&
            pt_path_conflicts_fifo(canon)) {
            return 1;
        }
        return 0;
    }
    return 0;
}

static void pt_enter_rewritten_syscall(struct pt_task_table *tbl, struct pt_task_entry *e,
                                       pid_t tid, const struct vroot_pt_regs *new_regs,
                                       int slot, int holds_barrier,
                                       int is_bind_track, int bind_fd,
                                       const struct sup_bound_endpoint *bind_ep) {
    e->state = PT_STATE_IN_SYSCALL;
    e->scratch_slot = slot;
    e->holds_barrier = holds_barrier;
    e->is_bind_track = is_bind_track;
    e->is_sock_track = 0;
    e->is_gptn_track = 0;
    e->bind_fd = bind_fd;
    if (bind_ep) e->bind_ep = *bind_ep;
    else memset(&e->bind_ep, 0, sizeof(e->bind_ep));
    e->saved_nr = (long)new_regs->regs[8];
    if (holds_barrier) tbl->in_flight_barrier++;
    if (pt_set_regs(tid, new_regs) != 0) {
        // Task died concurrently; clean up immediately
        if (e->holds_fifo_barrier) {
            if (slot >= 0 && slot < PT_SCRATCH_SLOTS) g_pt_fifo_paths[slot][0] = '\0';
            if (tbl->in_flight_fifo_barrier > 0) tbl->in_flight_fifo_barrier--;
            e->holds_fifo_barrier = 0;
        }
        pt_free_slot(tbl, slot);
        if (holds_barrier && tbl->in_flight_barrier > 0) tbl->in_flight_barrier--;
        e->state = PT_STATE_RUNNING;
        e->scratch_slot = -1;
        e->holds_barrier = 0;
        e->is_bind_track = 0;
        return;
    }
    (void)ptrace(PTRACE_SYSCALL, tid, 0, 0);
}

static void pt_handle_seccomp_stop(struct sandbox_policy *pol, struct pt_task_table *tbl, pid_t tid);

static void pt_drain_waiters(struct sandbox_policy *pol, struct pt_task_table *tbl) {
    // 1) Drain barrier waiters first whenever in_flight_barrier == 0 so mutating dir ops never starve
    //    (bounded to current queue length so waiters still conflicting with a FIFO path barrier stay queued).
    int b_tries = tbl->barrier_wait_cnt;
    for (int i = 0; i < b_tries && tbl->in_flight_barrier == 0 && tbl->barrier_wait_cnt > 0; i++) {
        pid_t wtid = pt_dequeue_barrier_waiter(tbl);
        struct pt_task_entry *we = pt_task_find(tbl, wtid);
        if (!we || we->state != PT_STATE_WAIT_BARRIER) continue;
        we->state = PT_STATE_RUNNING;
        pt_handle_seccomp_stop(pol, tbl, wtid);
    }
    // 2) Drain slot waiters in FIFO order while any of the 16 scratch slots is free
    while (tbl->slot_wait_cnt > 0 && tbl->slot_busy_mask != ((1U << PT_SCRATCH_SLOTS) - 1U)) {
        pid_t wtid = pt_dequeue_slot_waiter(tbl);
        struct pt_task_entry *we = pt_task_find(tbl, wtid);
        if (!we || we->state != PT_STATE_WAIT_SLOT) continue;
        we->state = PT_STATE_RUNNING;
        pt_handle_seccomp_stop(pol, tbl, wtid);
    }
}

static void pt_task_remove(struct sandbox_policy *pol, struct pt_task_table *tbl, pid_t tid) {
    struct pt_task_entry *e = pt_task_find(tbl, tid);
    if (!e) return;
    int freed_any = 0;
    if (e->state == PT_STATE_WAIT_SLOT) {
        pt_queue_purge_tid(tbl->slot_wait_q, &tbl->slot_wait_head, &tbl->slot_wait_tail, &tbl->slot_wait_cnt, tid);
    } else if (e->state == PT_STATE_WAIT_BARRIER) {
        pt_queue_purge_tid(tbl->barrier_wait_q, &tbl->barrier_wait_head, &tbl->barrier_wait_tail, &tbl->barrier_wait_cnt, tid);
    }
    if (e->holds_fifo_barrier) {
        if (e->scratch_slot >= 0 && e->scratch_slot < PT_SCRATCH_SLOTS) {
            g_pt_fifo_paths[e->scratch_slot][0] = '\0';
        }
        if (tbl->in_flight_fifo_barrier > 0) tbl->in_flight_fifo_barrier--;
        e->holds_fifo_barrier = 0;
        freed_any = 1;
    }
    if (e->scratch_slot >= 0) {
        pt_free_slot(tbl, e->scratch_slot);
        e->scratch_slot = -1;
        freed_any = 1;
    }
    if (e->holds_barrier) {
        if (tbl->in_flight_barrier > 0) tbl->in_flight_barrier--;
        e->holds_barrier = 0;
        freed_any = 1;
    }
    pid_t old_tgid = e->tgid;
    if (tbl->last_tid == tid) {
        tbl->last_tid = 0;
        tbl->last_idx = -1;
    }
    e->in_use = 0;
    e->tid = 0;
    e->tgid = 0;
    e->state = PT_STATE_RUNNING;
    if (tbl->live_count > 0) tbl->live_count--;
    if (old_tgid > 0) {
        int still_live = 0;
        int hi = tbl->max_used_idx;
        if (hi >= PT_MAX_TASKS) hi = PT_MAX_TASKS - 1;
        for (int i = 0; i <= hi; i++) {
            if (tbl->entries[i].in_use && tbl->entries[i].tgid == old_tgid) {
                still_live = 1;
                break;
            }
        }
        if (!still_live) pt_mem_cache_evict(old_tgid);
    }
    if (tid > 0 && tid != old_tgid) pt_mem_cache_evict(tid);
    if (freed_any) pt_drain_waiters(pol, tbl);
}

static void pt_handle_syscall_exit(struct sandbox_policy *pol, struct pt_task_table *tbl,
                                   struct pt_task_entry *e, pid_t tid) {
    struct vroot_pt_regs exit_regs;
    if (pt_get_regs(tid, &exit_regs) == 0) {
        int64_t ret_x0 = (int64_t)exit_regs.regs[0];
        if (e->is_sock_track && ret_x0 >= 0) {
            pt_record_sock_type(tbl, e->tgid, (int)ret_x0, e->pending_socktype);
        } else if (e->is_gptn_track && ret_x0 == 0 && e->gptn_uaddr != 0) {
            int ptn = -1;
            if (read_guest_mem(-1, 0, tid, e->gptn_uaddr, &ptn, sizeof(ptn)) == 0 && ptn >= 0) {
                sup_add_own_pts(pol, ptn);
            }
        } else if (e->is_bind_track && ret_x0 == 0 && e->bind_ep.port > 0) {
            sup_add_bound_endpoint(pol, &e->bind_ep);
            pt_record_pub_sock(pol, tbl, e->tgid, e->bind_fd, e->bind_ep.port, e->bind_ep.socktype);
        }
        // Preserve AArch64 ABI: keep kernel return value in x0, restore original x1..x5 verbatim!
        if (e->scratch_slot >= 0) {
            for (int r = 1; r <= 5; r++) exit_regs.regs[r] = e->saved_x[r];
            (void)pt_set_regs(tid, &exit_regs);
        }
    }
    if (e->holds_fifo_barrier) {
        if (e->scratch_slot >= 0 && e->scratch_slot < PT_SCRATCH_SLOTS) {
            g_pt_fifo_paths[e->scratch_slot][0] = '\0';
        }
        if (tbl->in_flight_fifo_barrier > 0) tbl->in_flight_fifo_barrier--;
        e->holds_fifo_barrier = 0;
    }
    if (e->scratch_slot >= 0) {
        pt_free_slot(tbl, e->scratch_slot);
        e->scratch_slot = -1;
    }
    if (e->holds_barrier) {
        if (tbl->in_flight_barrier > 0) tbl->in_flight_barrier--;
        e->holds_barrier = 0;
    }
    e->is_bind_track = 0;
    e->is_sock_track = 0;
    e->is_gptn_track = 0;
    memset(&e->bind_ep, 0, sizeof(e->bind_ep));
    e->state = PT_STATE_RUNNING;
    (void)ptrace(PTRACE_CONT, tid, 0, 0);
    pt_drain_waiters(pol, tbl);
}

// Phase 2 SECCOMP_RET_TRACE handler:
// - Protects 64 KiB PROT_READ scratch region against mprotect/munmap/mremap/mmap(MAP_FIXED)
// - Serializes linkat/symlinkat/renameat*/unlinkat behind in-flight non-blocking openat barrier
// - Rewrites openat/inotify_add_watch/connect/bind/sendto into pre-faulted 16x4KiB PROT_READ slots
//   with PTRACE_SYSCALL exit cleanup restoring original x1..x5 registers verbatim!
static void pt_handle_seccomp_stop(struct sandbox_policy *pol, struct pt_task_table *tbl, pid_t tid) {
    struct pt_task_entry *e = pt_task_find(tbl, tid);
    if (!e) e = pt_task_add(tbl, tid, tid);

    struct vroot_pt_regs regs;
    if (pt_get_regs(tid, &regs) != 0) {
        (void)ptrace(PTRACE_CONT, tid, 0, 0);
        return;
    }
    long nr = (long)regs.regs[8];
    uint64_t a[6] = { regs.regs[0], regs.regs[1], regs.regs[2], regs.regs[3], regs.regs[4], regs.regs[5] };

    // 0) Exact 64-bit overlap protection for the 64 KiB PROT_READ scratch region
    if (nr == __NR_mprotect || nr == __NR_munmap || nr == __NR_mremap || nr == __NR_mmap) {
        int deny = 0;
        if (nr == __NR_mmap) {
            if ((a[3] & MAP_FIXED) &&
                pt_range_overlaps_scratch(a[0], a[1], pol->pt_scratch_lo, pol->pt_scratch_hi)) {
                deny = 1;
            }
        } else if (nr == __NR_mprotect || nr == __NR_munmap) {
            if (pt_range_overlaps_scratch(a[0], a[1], pol->pt_scratch_lo, pol->pt_scratch_hi)) {
                deny = 1;
            }
        } else if (nr == __NR_mremap) {
            if (pt_range_overlaps_scratch(a[0], a[1], pol->pt_scratch_lo, pol->pt_scratch_hi)) {
                deny = 1;
            }
            if ((a[3] & MREMAP_FIXED) &&
                pt_range_overlaps_scratch(a[4], a[2], pol->pt_scratch_lo, pol->pt_scratch_hi)) {
                deny = 1;
            }
        }
        if (deny) {
            supervisor_log_block(pol, tid, sandbox_syscall_name(nr), "pt_scratch_region");
            (void)pt_skip_syscall(tid, &regs, -EPERM);
        }
        (void)ptrace(PTRACE_CONT, tid, 0, 0);
        return;
    }

    // 0b) Ptrace-only lightweight exit tracking for socket() (SOCK_STREAM vs SOCK_DGRAM) and ioctl(TIOCGPTN)
    if (nr == __NR_socket && e) {
        e->state = PT_STATE_IN_SYSCALL;
        e->scratch_slot = -1;
        e->holds_barrier = 0;
        e->is_bind_track = 0;
        e->is_sock_track = 1;
        e->is_gptn_track = 0;
        e->pending_socktype = (int)(a[1] & 0xfU);
        (void)ptrace(PTRACE_SYSCALL, tid, 0, 0);
        return;
    }
    if (nr == __NR_ioctl && (uint32_t)a[1] == 0x80045430U /* TIOCGPTN */ && e) {
        e->state = PT_STATE_IN_SYSCALL;
        e->scratch_slot = -1;
        e->holds_barrier = 0;
        e->is_bind_track = 0;
        e->is_sock_track = 0;
        e->is_gptn_track = 1;
        e->gptn_uaddr = a[2];
        (void)ptrace(PTRACE_SYSCALL, tid, 0, 0);
        return;
    }

    // Fast --pids-limit check using live supervisor task table for clone()
    if (nr == __NR_clone && pol->pids_limit > 0 && tbl->live_count >= pol->pids_limit) {
        char nb[32];
        snprintf(nb, sizeof(nb), "%d/%d", tbl->live_count, pol->pids_limit);
        supervisor_log_block(pol, tid, "clone(--pids-limit)", nb);
        (void)pt_skip_syscall(tid, &regs, -EAGAIN);
        (void)ptrace(PTRACE_CONT, tid, 0, 0);
        return;
    }

    // Serialization barrier: defer linkat/symlinkat/renameat*/unlinkat while non-blocking openat/inotify
    // is in-flight, OR while a blocking FIFO/device openat holds a conflicting path/ancestor barrier!
    if (pt_is_barrier_mutating_nr(nr) && e &&
        (tbl->in_flight_barrier > 0 || pt_mutating_conflicts_fifo(pol, tbl, tid, nr, a))) {
        pt_enqueue_barrier_waiter(tbl, e);
        return; /* task remains stopped until conflicting barrier clears */
    }

    // 1) Shared Category A (supervisor-emulated FS/metadata) & Category B (clone/kill/tgkill)
    struct sup_verdict cv;
    if (sup_dispatch_common_syscall(pol, -1, 0, tid, nr, a, &cv)) {
        if (cv.kind == SUP_VERDICT_PIN_EMPTY) {
            if (!e) {
                (void)pt_skip_syscall(tid, &regs, -EAGAIN);
                (void)ptrace(PTRACE_CONT, tid, 0, 0);
                return;
            }
            if (!pol->pt_scratch_lo) {
                (void)pt_skip_syscall(tid, &regs, -EFAULT);
                (void)ptrace(PTRACE_CONT, tid, 0, 0);
                return;
            }
            int slot = pt_alloc_slot(tbl);
            if (slot < 0) {
                pt_enqueue_slot_waiter(tbl, e);
                return;
            }
            uint64_t slot_addr = pol->pt_scratch_lo + ((uint64_t)slot * PT_SCRATCH_SLOT_SZ);
            if (pt_poke_mem(tid, slot_addr, "", 1) != 0) {
                pt_free_slot(tbl, slot);
                (void)pt_skip_syscall(tid, &regs, -EFAULT);
                (void)ptrace(PTRACE_CONT, tid, 0, 0);
                return;
            }
            memcpy(e->saved_x, a, sizeof(e->saved_x));
            regs.regs[1] = slot_addr;
            pt_enter_rewritten_syscall(tbl, e, tid, &regs, slot, 0, 0, -1, NULL);
            return;
        }
        if (cv.kind == SUP_VERDICT_REPLY) {
            (void)pt_skip_syscall(tid, &regs, cv.err < 0 ? (int64_t)cv.err : cv.val);
        }
        (void)ptrace(PTRACE_CONT, tid, 0, 0);
        return;
    }

    // 2) Category C/D: rewrite validated path/sockaddr into pre-faulted 64 KiB PROT_READ scratch slot
    switch (nr) {
    case __NR_openat:
    case __NR_openat2: {
        char raw[MAX_PATH], canon[MAX_PATH];
        int rrc = read_guest_str(-1, 0, tid, a[1], raw, sizeof(raw));
        if (rrc < 0) { (void)pt_skip_syscall(tid, &regs, rrc); break; }
        struct vroot_open_how how;
        memset(&how, 0, sizeof(how));
        int eff_flags;
        mode_t eff_mode;
        if (nr == __NR_openat2) {
            int hrc = sup_read_validate_open_how(-1, 0, tid, a[2], a[3], &how);
            if (hrc < 0) { (void)pt_skip_syscall(tid, &regs, hrc); break; }
            eff_flags = (int)(how.flags | ((how.resolve & VROOT_RESOLVE_NO_SYMLINKS) ? (uint64_t)O_NOFOLLOW : 0ULL));
            eff_mode = (mode_t)how.mode;
        } else {
            eff_flags = (int)a[2];
            eff_mode = (mode_t)a[3];
        }
        int follow = !(eff_flags & O_NOFOLLOW);
        int want_write = (eff_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | 0x400000 /* __O_TMPFILE */)) != 0;
        int cache_hit = 0;
        int ckpt_open = 0;
        int internal_maps = 0;
        int al = 0;
        if (want_write) {
            sup_ro_cache_invalidate(pol);
        } else if (how.resolve == 0ULL) {
            const struct sup_ro_cache_entry *ce = sup_ro_cache_lookup(pol, raw, follow);
            if (ce && !ce->is_symlink) {
                snprintf(canon, sizeof(canon), "%s", ce->canon);
                cache_hit = 1;
                al = 1;
            }
        }
        if (!cache_hit) {
            int crc = (how.resolve != 0ULL)
                          ? sup_canonicalize_openat2(pol, -1, 0, tid, (int)a[0], raw,
                                                     how.resolve, follow, canon, sizeof(canon))
                          : canonicalize_host_path(pol, -1, 0, tid, (int)a[0], raw,
                                                   follow, canon, sizeof(canon));
            if (crc < 0) { (void)pt_skip_syscall(tid, &regs, crc); break; }
            al = sandbox_path_allowed(pol, tid, canon, want_write);
            if (al == 1 && (sup_is_upper_sidecar(pol, canon) || sup_is_vroot_hl_dir(pol, canon))) al = 0;
            if (al == 1 && sup_is_vroot_hl_any(pol, canon)) {
                uint64_t rlo = (uint64_t)(uintptr_t)real_svc_start;
                uint64_t rhi = (uint64_t)(uintptr_t)real_svc_end;
                if (regs.pc < rlo || regs.pc > rhi) al = 0;
            }
            if (al == 0 && sup_is_vmeta_grow_open(pol, canon, regs.pc, regs.regs[30], eff_flags)) al = 1;
            if (al == 0 && sup_is_ckpt_allowed_open(pol, tid, canon,
                                                  regs.pc, regs.regs[30],
                                                  eff_flags, &ckpt_open)) al = 1;
            if (al == 0 && sup_is_internal_maps_open(pol, tid, canon,
                                                     regs.pc, regs.regs[30],
                                                     want_write, eff_flags)) {
                al = 1;
                internal_maps = 1;
            }
            if (al == 1 && !internal_maps && sup_open_denied(canon)) al = 0;
            if (al != 1) {
                if (al == 0 || pol->debug) {
                    supervisor_log_block(pol, tid, (nr == __NR_openat2) ? "openat2" : "openat", canon);
                }
                (void)pt_skip_syscall(tid, &regs, (al < 0) ? al : -EACCES);
                break;
            }
            if (!want_write && !ckpt_open && !internal_maps && how.resolve == 0ULL) {
                sup_ro_cache_store(pol, raw, follow, canon);
            }
        }
        // Single-task zero-rewrite fast-path: strictly read-only, non-special openat(AT_FDCWD, raw, ...)
        // where raw == canon and sole tracee is stopped in seccomp -> resume with PTRACE_CONT!
        if (nr == __NR_openat && !want_write && !ckpt_open && !internal_maps &&
            tbl->live_count == 1 && (int)a[0] == AT_FDCWD &&
            (cache_hit || strcmp(raw, canon) == 0)) {
            break;
        }
        size_t clen = strlen(canon);
        if (clen + 1 > PT_SCRATCH_SLOT_SZ) {
            (void)pt_skip_syscall(tid, &regs, -ENAMETOOLONG);
            break;
        }
        if (!e) { (void)pt_skip_syscall(tid, &regs, -EAGAIN); break; }
        int slot = pt_alloc_slot(tbl);
        if (slot < 0) {
            // >16 concurrent threads: queue tracee stopped until a scratch slot is freed!
            pt_enqueue_slot_waiter(tbl, e);
            return;
        }
        uint64_t slot_addr = pol->pt_scratch_lo + ((uint64_t)slot * PT_SCRATCH_SLOT_SZ);
        if (pt_poke_mem(tid, slot_addr, canon, clen + 1) != 0) {
            pt_free_slot(tbl, slot);
            (void)pt_skip_syscall(tid, &regs, -EFAULT);
            break;
        }
        // AUD-03: Only treat nodes as blocking when the open flags can actually block in the kernel.
        // Blocking FIFO/device opens skip the global barrier (so peer openat() can unblock them)
        // but hold a path/ancestor FIFO barrier so renameat2(RENAME_EXCHANGE)/unlinkat/symlinkat
        // cannot swap the path or any parent directory to an outside symlink mid-lookup.
        int may_block = !(eff_flags & (O_NONBLOCK | O_PATH | O_DIRECTORY | 0x400000 /* __O_TMPFILE */)) &&
                        ((eff_flags & O_ACCMODE) != O_RDWR);
        int is_blocking = 0;
        if (!cache_hit && may_block) {
            struct stat fst;
            is_blocking = (lstat(canon, &fst) == 0 &&
                           (S_ISFIFO(fst.st_mode) || S_ISCHR(fst.st_mode) || S_ISBLK(fst.st_mode)));
        }
        int holds_barrier = !is_blocking;
        memcpy(e->saved_x, a, sizeof(e->saved_x));
        if (is_blocking) {
            snprintf(g_pt_fifo_paths[slot], sizeof(g_pt_fifo_paths[slot]), "%s", canon);
            e->holds_fifo_barrier = 1;
            tbl->in_flight_fifo_barrier++;
        }
        // AUD-01: Force O_NOFOLLOW on non-magiclink canonicalized paths as defense-in-depth
        // against dangling symlinks or last-component symlink swaps.
        int run_flags = eff_flags;
        if (!sup_is_magiclink_host(canon)) run_flags |= O_NOFOLLOW;
        if (nr == __NR_openat2) {
            int new_nr = __NR_openat;
            struct iovec iov_nr = { &new_nr, sizeof(new_nr) };
            if (ptrace(PTRACE_SETREGSET, tid, (void *)(uintptr_t)NT_ARM_SYSTEM_CALL, &iov_nr) != 0) {
                if (e->holds_fifo_barrier) {
                    g_pt_fifo_paths[slot][0] = '\0';
                    if (tbl->in_flight_fifo_barrier > 0) tbl->in_flight_fifo_barrier--;
                    e->holds_fifo_barrier = 0;
                }
                pt_free_slot(tbl, slot);
                (void)pt_skip_syscall(tid, &regs, -errno);
                break;
            }
            regs.regs[2] = (uint64_t)(unsigned long)run_flags;
            regs.regs[3] = (uint64_t)(unsigned long)eff_mode;
            regs.regs[8] = (uint64_t)__NR_openat;
        } else if (run_flags != eff_flags) {
            regs.regs[2] = (uint64_t)(unsigned long)run_flags;
        }
        regs.regs[0] = (uint64_t)(long)AT_FDCWD;
        regs.regs[1] = slot_addr;
        pt_enter_rewritten_syscall(tbl, e, tid, &regs, slot, holds_barrier, 0, -1, NULL);
        return;
    }
    case __NR_inotify_add_watch: {
        char raw[MAX_PATH], canon[MAX_PATH];
        int rrc = read_guest_str(-1, 0, tid, a[1], raw, sizeof(raw));
        if (rrc < 0) { (void)pt_skip_syscall(tid, &regs, rrc); break; }
        int crc = canonicalize_host_path(pol, -1, 0, tid, AT_FDCWD, raw, 1, canon, sizeof(canon));
        if (crc < 0) { (void)pt_skip_syscall(tid, &regs, crc); break; }
        if (sandbox_path_allowed(pol, tid, canon, 0) == 0) {
            supervisor_log_block(pol, tid, "inotify_add_watch", canon);
            (void)pt_skip_syscall(tid, &regs, -EACCES);
            break;
        }
        size_t clen = strlen(canon);
        if (clen + 1 > PT_SCRATCH_SLOT_SZ) { (void)pt_skip_syscall(tid, &regs, -ENAMETOOLONG); break; }
        if (!e) { (void)pt_skip_syscall(tid, &regs, -EAGAIN); break; }
        int slot = pt_alloc_slot(tbl);
        if (slot < 0) {
            pt_enqueue_slot_waiter(tbl, e);
            return;
        }
        uint64_t slot_addr = pol->pt_scratch_lo + ((uint64_t)slot * PT_SCRATCH_SLOT_SZ);
        if (pt_poke_mem(tid, slot_addr, canon, clen + 1) != 0) {
            pt_free_slot(tbl, slot);
            (void)pt_skip_syscall(tid, &regs, -EFAULT);
            break;
        }
        memcpy(e->saved_x, a, sizeof(e->saved_x));
        regs.regs[1] = slot_addr;
        // AUD-03: inotify_add_watch() is non-blocking; hold the TOCTOU barrier against RENAME_EXCHANGE.
        pt_enter_rewritten_syscall(tbl, e, tid, &regs, slot, 1, 0, -1, NULL);
        return;
    }
    case __NR_connect:
    case __NR_bind:
    case __NR_sendto: {
        uint64_t uaddr = (nr == __NR_sendto) ? a[4] : a[1];
        size_t alen = (nr == __NR_sendto) ? (size_t)a[5] : (size_t)a[2];
        if (nr == __NR_sendto && (uaddr == 0 || alen == 0)) break;
        if (!uaddr || alen < sizeof(sa_family_t) || alen > sizeof(struct sockaddr_storage)) {
            (void)pt_skip_syscall(tid, &regs, uaddr ? -EINVAL : -EFAULT);
            break;
        }
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        int mrc = read_guest_mem(-1, 0, tid, uaddr, &ss, alen);
        if (mrc < 0) { (void)pt_skip_syscall(tid, &regs, mrc); break; }
        int dom = ss.ss_family;
        const char *op = (nr == __NR_bind) ? "bind" : (nr == __NR_sendto ? "sendto" : "connect");
        size_t out_len = alen;
        int is_bind_track = 0;
        struct sup_bound_endpoint bind_ep;
        memset(&bind_ep, 0, sizeof(bind_ep));
        pid_t cur_tgid = e ? e->tgid : tid;
        int socktype = pt_lookup_sock_type(tbl, cur_tgid, (int)a[0]);
        if (socktype == 0 && nr == __NR_sendto) socktype = SOCK_DGRAM;

        if (pol->no_net && (dom == AF_INET || dom == AF_INET6)) {
            supervisor_log_block(pol, tid, op, "AF_INET/6 (--no-net)");
            (void)pt_skip_syscall(tid, &regs, -EACCES);
            break;
        }
        if (dom == AF_INET || dom == AF_INET6) {
            if (nr == __NR_bind) {
                if (sup_parse_bound_endpoint(&ss, alen, socktype, &bind_ep)) {
                    is_bind_track = 1;
                }
            } else {
                char lb_desc[64];
                if (!sup_loopback_connect_allowed_ex(pol, socktype, &ss, alen, lb_desc, sizeof(lb_desc)) &&
                    !(nr == __NR_sendto && pt_is_published_udp_reply(pol, tbl, cur_tgid, (int)a[0], &ss, alen))) {
                    supervisor_log_block(pol, tid, op, lb_desc);
                    (void)pt_skip_syscall(tid, &regs, -EACCES);
                    break;
                }
            }
        } else if (dom == AF_UNIX) {
            struct sockaddr_un *su = (struct sockaddr_un *)&ss;
            if (alen > sizeof(struct sockaddr_un) || alen <= offsetof(struct sockaddr_un, sun_path) || su->sun_path[0] == '\0') {
                int is_x11_abs = (nr == __NR_connect &&
                                  alen >= offsetof(struct sockaddr_un, sun_path) + 17 &&
                                  memcmp(su->sun_path + 1, "/tmp/.X11-unix/X", 16) == 0);
                if (!is_x11_abs || pol->debug) {
                    supervisor_log_block(pol, tid, op, "@abstract");
                }
                (void)pt_skip_syscall(tid, &regs, (nr == __NR_connect) ? -ECONNREFUSED : -EACCES);
                break;
            }
            size_t plen = alen - offsetof(struct sockaddr_un, sun_path);
            char raw_u[sizeof(su->sun_path) + 1], canon[MAX_PATH];
            memcpy(raw_u, su->sun_path, plen);
            raw_u[plen] = '\0';
            // C-01: Follow final symlink on connect/sendto (NOT bind)!
            int follow_u = (nr == __NR_bind) ? 0 : 1;
            int crc = canonicalize_host_path(pol, -1, 0, tid, AT_FDCWD, raw_u, follow_u, canon, sizeof(canon));
            if (crc < 0 || sandbox_path_allowed(pol, tid, canon, 1) != 1) {
                supervisor_log_block(pol, tid, op, crc == 0 ? canon : raw_u);
                (void)pt_skip_syscall(tid, &regs, -EACCES);
                break;
            }
            int prc = sup_pin_unix_path(pol, canon, (nr == __NR_bind), 0, NULL, su, (socklen_t *)&out_len);
            if (prc < 0) {
                if (prc == -EACCES) supervisor_log_block(pol, tid, op, canon);
                (void)pt_skip_syscall(tid, &regs, prc);
                break;
            }
        } else if (dom != AF_UNSPEC && dom != AF_NETLINK) {
            supervisor_log_block(pol, tid, op, "disallowed_family");
            (void)pt_skip_syscall(tid, &regs, -EACCES);
            break;
        }

        if (!e) { (void)pt_skip_syscall(tid, &regs, -EAGAIN); break; }
        int slot = pt_alloc_slot(tbl);
        if (slot < 0) {
            pt_enqueue_slot_waiter(tbl, e);
            return;
        }
        uint64_t slot_addr = pol->pt_scratch_lo + ((uint64_t)slot * PT_SCRATCH_SLOT_SZ);
        if (pt_poke_mem(tid, slot_addr, &ss, out_len) != 0) {
            pt_free_slot(tbl, slot);
            (void)pt_skip_syscall(tid, &regs, -EFAULT);
            break;
        }
        memcpy(e->saved_x, a, sizeof(e->saved_x));
        if (nr == __NR_sendto) {
            regs.regs[4] = slot_addr;
            regs.regs[5] = (uint64_t)out_len;
        } else {
            regs.regs[1] = slot_addr;
            regs.regs[2] = (uint64_t)out_len;
        }
        // Hold ptrace serialization barrier on AF_UNIX bind/connect/sendto so no sibling thread can
        // swap an ancestor directory or leaf to a symlink between pin-check and kernel entry!
        int holds_barrier = (dom == AF_UNIX);
        pt_enter_rewritten_syscall(tbl, e, tid, &regs, slot, holds_barrier, is_bind_track, (int)a[0], is_bind_track ? &bind_ep : NULL);
        return;
    }
    case __NR_sendmsg:
    case __NR_sendmmsg: {
        if (nr == __NR_sendmmsg) {
            // Validate & log any disallowed msg_name destinations before returning -ENOSYS fallback!
            unsigned int vlen = (unsigned int)a[2];
            if (vlen > 16) vlen = 16;
            int blocked_err = 0;
            pid_t cur_tgid = e ? e->tgid : tid;
            int socktype = pt_lookup_sock_type(tbl, cur_tgid, (int)a[0]);
            if (socktype == 0) socktype = SOCK_DGRAM;
            for (unsigned int i = 0; i < vlen; i++) {
                struct mmsghdr mm;
                memset(&mm, 0, sizeof(mm));
                if (read_guest_mem(-1, 0, tid, a[1] + (uint64_t)i * sizeof(mm), &mm, sizeof(mm)) < 0) {
                    blocked_err = -EFAULT;
                    break;
                }
                if (!mm.msg_hdr.msg_name || mm.msg_hdr.msg_namelen == 0) continue;
                if (mm.msg_hdr.msg_namelen < sizeof(sa_family_t) ||
                    mm.msg_hdr.msg_namelen > sizeof(struct sockaddr_storage)) {
                    blocked_err = -EINVAL;
                    break;
                }
                struct sockaddr_storage ss;
                memset(&ss, 0, sizeof(ss));
                if (read_guest_mem(-1, 0, tid, (uint64_t)(uintptr_t)mm.msg_hdr.msg_name,
                                   &ss, mm.msg_hdr.msg_namelen) < 0) {
                    blocked_err = -EFAULT;
                    break;
                }
                if (pol->no_net && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
                    supervisor_log_block(pol, tid, "sendmmsg", "AF_INET/6 (--no-net)");
                    blocked_err = -EACCES;
                    break;
                }
                if (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) {
                    char lb_desc[64];
                    if (!sup_loopback_connect_allowed_ex(pol, socktype, &ss, mm.msg_hdr.msg_namelen, lb_desc, sizeof(lb_desc)) &&
                        !pt_is_published_udp_reply(pol, tbl, cur_tgid, (int)a[0], &ss, mm.msg_hdr.msg_namelen)) {
                        supervisor_log_block(pol, tid, "sendmmsg", lb_desc);
                        blocked_err = -EACCES;
                        break;
                    }
                } else if (ss.ss_family == AF_UNIX) {
                    struct sockaddr_un *su = (struct sockaddr_un *)&ss;
                    if (mm.msg_hdr.msg_namelen > sizeof(struct sockaddr_un) ||
                        mm.msg_hdr.msg_namelen <= offsetof(struct sockaddr_un, sun_path) || su->sun_path[0] == '\0') {
                        supervisor_log_block(pol, tid, "sendmmsg", "@abstract");
                        blocked_err = -EACCES;
                        break;
                    }
                    size_t plen = mm.msg_hdr.msg_namelen - offsetof(struct sockaddr_un, sun_path);
                    char raw_u[sizeof(su->sun_path) + 1], canon[MAX_PATH];
                    memcpy(raw_u, su->sun_path, plen);
                    raw_u[plen] = '\0';
                    int crc = canonicalize_host_path(pol, -1, 0, tid, AT_FDCWD, raw_u, 1, canon, sizeof(canon));
                    if (crc < 0 || sandbox_path_allowed(pol, tid, canon, 1) != 1) {
                        supervisor_log_block(pol, tid, "sendmmsg", crc == 0 ? canon : raw_u);
                        blocked_err = -EACCES;
                        break;
                    }
                    int prc = sup_pin_unix_path(pol, canon, 0, 0, NULL, NULL, NULL);
                    if (prc < 0) {
                        if (prc == -EACCES) supervisor_log_block(pol, tid, "sendmmsg", canon);
                        blocked_err = prc;
                        break;
                    }
                }
            }
            (void)pt_skip_syscall(tid, &regs, blocked_err ? blocked_err : -ENOSYS);
            break;
        }
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        int mrc = read_guest_mem(-1, 0, tid, a[1], &mh, sizeof(mh));
        if (mrc < 0) { (void)pt_skip_syscall(tid, &regs, mrc); break; }
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        size_t out_len = 0;
        int has_name = (mh.msg_name && mh.msg_namelen > 0);
        if (has_name) {
            if (mh.msg_namelen < sizeof(sa_family_t) || mh.msg_namelen > sizeof(struct sockaddr_storage)) {
                (void)pt_skip_syscall(tid, &regs, -EINVAL);
                break;
            }
            if (read_guest_mem(-1, 0, tid, (uint64_t)(uintptr_t)mh.msg_name, &ss, mh.msg_namelen) < 0) {
                (void)pt_skip_syscall(tid, &regs, -EFAULT);
                break;
            }
            out_len = mh.msg_namelen;
            pid_t cur_tgid = e ? e->tgid : tid;
            int socktype = pt_lookup_sock_type(tbl, cur_tgid, (int)a[0]);
            if (socktype == 0) socktype = SOCK_DGRAM;
            if (pol->no_net && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
                supervisor_log_block(pol, tid, "sendmsg", "AF_INET/6 (--no-net)");
                (void)pt_skip_syscall(tid, &regs, -EACCES);
                break;
            }
            if (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) {
                char lb_desc[64];
                if (!sup_loopback_connect_allowed_ex(pol, socktype, &ss, mh.msg_namelen, lb_desc, sizeof(lb_desc)) &&
                    !pt_is_published_udp_reply(pol, tbl, cur_tgid, (int)a[0], &ss, mh.msg_namelen)) {
                    supervisor_log_block(pol, tid, "sendmsg", lb_desc);
                    (void)pt_skip_syscall(tid, &regs, -EACCES);
                    break;
                }
            } else if (ss.ss_family == AF_UNIX) {
                struct sockaddr_un *su = (struct sockaddr_un *)&ss;
                if (mh.msg_namelen > sizeof(struct sockaddr_un) ||
                    mh.msg_namelen <= offsetof(struct sockaddr_un, sun_path) || su->sun_path[0] == '\0') {
                    supervisor_log_block(pol, tid, "sendmsg", "@abstract");
                    (void)pt_skip_syscall(tid, &regs, -EACCES);
                    break;
                }
                size_t plen = mh.msg_namelen - offsetof(struct sockaddr_un, sun_path);
                char raw_u[sizeof(su->sun_path) + 1], canon[MAX_PATH];
                memcpy(raw_u, su->sun_path, plen);
                raw_u[plen] = '\0';
                int crc = canonicalize_host_path(pol, -1, 0, tid, AT_FDCWD, raw_u, 1, canon, sizeof(canon));
                if (crc < 0 || sandbox_path_allowed(pol, tid, canon, 1) != 1) {
                    supervisor_log_block(pol, tid, "sendmsg", crc == 0 ? canon : raw_u);
                    (void)pt_skip_syscall(tid, &regs, -EACCES);
                    break;
                }
                int prc = sup_pin_unix_path(pol, canon, 0, 0, NULL, su, (socklen_t *)&out_len);
                if (prc < 0) {
                    if (prc == -EACCES) supervisor_log_block(pol, tid, "sendmsg", canon);
                    (void)pt_skip_syscall(tid, &regs, prc);
                    break;
                }
            } else if (ss.ss_family != AF_UNSPEC && ss.ss_family != AF_NETLINK) {
                supervisor_log_block(pol, tid, "sendmsg", "disallowed_family");
                (void)pt_skip_syscall(tid, &regs, -EACCES);
                break;
            }
        }
        // ALWAYS rewrite msghdr into the PROT_READ scratch slot (even when msg_name == NULL!)
        // so a sibling thread CANNOT swap msg_name/msg_namelen before kernel entry (H-01 ptrace fix)!
        if (!e) { (void)pt_skip_syscall(tid, &regs, -EAGAIN); break; }
        int slot = pt_alloc_slot(tbl);
        if (slot < 0) {
            pt_enqueue_slot_waiter(tbl, e);
            return;
        }
        uint64_t slot_addr = pol->pt_scratch_lo + ((uint64_t)slot * PT_SCRATCH_SLOT_SZ);
        if (has_name) {
            uint64_t ss_addr = slot_addr + 256;
            mh.msg_name = (void *)(uintptr_t)ss_addr;
            mh.msg_namelen = (socklen_t)out_len;
            if (pt_poke_mem(tid, slot_addr, &mh, sizeof(mh)) != 0 ||
                pt_poke_mem(tid, ss_addr, &ss, out_len) != 0) {
                pt_free_slot(tbl, slot);
                (void)pt_skip_syscall(tid, &regs, -EFAULT);
                break;
            }
        } else {
            mh.msg_name = NULL;
            mh.msg_namelen = 0;
            if (pt_poke_mem(tid, slot_addr, &mh, sizeof(mh)) != 0) {
                pt_free_slot(tbl, slot);
                (void)pt_skip_syscall(tid, &regs, -EFAULT);
                break;
            }
        }
        memcpy(e->saved_x, a, sizeof(e->saved_x));
        regs.regs[1] = slot_addr;
        pt_enter_rewritten_syscall(tbl, e, tid, &regs, slot, (has_name && ss.ss_family == AF_UNIX), 0, -1, NULL);
        return;
    }
    default: {
        struct sup_verdict uv;
        sup_handle_unexpected_syscall(pol, tid, nr, &uv);
        if (uv.kind == SUP_VERDICT_REPLY) {
            (void)pt_skip_syscall(tid, &regs, uv.err);
        }
        break;
    }
    }
    (void)ptrace(PTRACE_CONT, tid, 0, 0);
}

static int ptrace_supervisor_loop(struct sandbox_policy *pol, int *reaped_status) {
    struct pt_task_table tbl;
    memset(&tbl, 0, sizeof(tbl));
    memset(g_pt_fifo_paths, 0, sizeof(g_pt_fifo_paths));
    tbl.max_used_idx = -1;
    tbl.last_idx = -1;
    pt_mem_cache_close_all();
    g_pt_active_tbl = &tbl;
    const char *mm_env = getenv("VROOT_PT_MEM_MODE");
    if (mm_env && strcmp(mm_env, "procmem") == 0) g_pt_mem_mode = PT_MEM_PROCMEM;
    else if (mm_env && strcmp(mm_env, "peekpoke") == 0) g_pt_mem_mode = PT_MEM_PEEKPOKE;
    else g_pt_mem_mode = PT_MEM_AUTO;
    pt_task_add(&tbl, pol->root_child_pid, pol->root_child_pid);

    int use_ckpt_wait = (pol->ckpt_ctl_path[0] != '\0');
    sigset_t ckpt_blk, ckpt_orig;
    sigemptyset(&ckpt_blk);
    sigemptyset(&ckpt_orig);
    if (use_ckpt_wait) {
        struct sigaction csa_chld;
        memset(&csa_chld, 0, sizeof(csa_chld));
        csa_chld.sa_handler = sup_sigchld_noop;
        sigemptyset(&csa_chld.sa_mask);
        sigaction(SIGCHLD, &csa_chld, NULL);
        sigaddset(&ckpt_blk, SIGCHLD);
        sigaddset(&ckpt_blk, VROOT_CKPT_SIG);
        sigprocmask(SIG_BLOCK, &ckpt_blk, &ckpt_orig);
    }

    int root_reaped = 0;
    for (;;) {
        if (g_sup_ckpt_requested) {
            sup_arm_and_forward_ckpt(pol);
        }
        int st = 0;
        pid_t tid;
        if (use_ckpt_wait) {
            tid = waitpid(-1, &st, __WALL | WNOHANG);
            if (tid == 0) {
                struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
                (void)ppoll(NULL, 0, &ts, &ckpt_orig);
                continue;
            }
        } else {
            tid = waitpid(-1, &st, __WALL);
        }
        if (tid < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            break;
        }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            pt_task_remove(pol, &tbl, tid);
            if (tid == pol->root_child_pid) {
                if (reaped_status) *reaped_status = st;
                root_reaped = 1;
            }
            if (root_reaped && tbl.live_count == 0) break;
            continue;
        }
        if (!WIFSTOPPED(st)) continue;

        int sig = WSTOPSIG(st);
        int ev = (st >> 16) & 0xffff;

        struct pt_task_entry *e = pt_task_find(&tbl, tid);
        if (!e) {
            // Out-of-order stop for newly cloned/forked child before parent's PTRACE_EVENT_CLONE
            e = pt_task_add(&tbl, tid, tid);
        }

        if (ev == PTRACE_EVENT_SECCOMP) {
            pt_handle_seccomp_stop(pol, &tbl, tid);
        } else if (ev == 0 && sig == (SIGTRAP | 0x80)) {
            // Unambiguous syscall-exit-stop (PTRACE_O_TRACESYSGOOD) for rewritten syscalls!
            if (e && e->state == PT_STATE_IN_SYSCALL) {
                pt_handle_syscall_exit(pol, &tbl, e, tid);
            } else {
                (void)ptrace(PTRACE_CONT, tid, 0, 0);
            }
        } else if (ev == PTRACE_EVENT_CLONE || ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK) {
            unsigned long child_tid = 0;
            if (ptrace(PTRACE_GETEVENTMSG, tid, 0, &child_tid) == 0 && child_tid > 0) {
                pid_t child_tgid = (ev == PTRACE_EVENT_CLONE && e) ? e->tgid : (pid_t)child_tid;
                if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK ||
                    child_tgid != (pid_t)child_tid) {
                    pt_mem_cache_evict((pid_t)child_tid);
                }
                pt_task_add(&tbl, (pid_t)child_tid, child_tgid);
            }
            (void)ptrace(PTRACE_CONT, tid, 0, 0);
        } else if (ev == PTRACE_EVENT_EXEC) {
            // Guest execve/execveat is strictly in-process via elf_loader.c (raw execve is EPERM in BPF).
            // If an unexpected host execve ever occurs, the scratch VMA is gone -> fail closed!
            pt_mem_cache_evict(tid);
            if (e && e->tgid > 0) pt_mem_cache_evict(e->tgid);
            supervisor_log_block(pol, tid, "execve(unexpected)", "pt_scratch_invalidated");
            (void)kill(tid, SIGKILL);
            (void)ptrace(PTRACE_CONT, tid, 0, 0);
        } else if (ev == PTRACE_EVENT_STOP) {
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
                (void)ptrace(PTRACE_LISTEN, tid, 0, 0);
            } else {
                (void)ptrace(PTRACE_CONT, tid, 0, 0);
            }
        } else {
            // Signal-delivery-stop: forward faithfully (preserves SIGSYS for --no-rewrite, SIGALRM, SIGUSR1, etc.)
            // If stopped inside a rewritten syscall (e.g. SIGALRM interrupting a blocking FIFO open),
            // keep PTRACE_SYSCALL active so we still catch the syscall-exit stop and restore x1..x5 + free slot!
            if (e && e->state == PT_STATE_IN_SYSCALL) {
                (void)ptrace(PTRACE_SYSCALL, tid, 0, (void *)(uintptr_t)sig);
            } else {
                (void)ptrace(PTRACE_CONT, tid, 0, (void *)(uintptr_t)sig);
            }
        }
    }
    pt_mem_cache_close_all();
    g_pt_active_tbl = NULL;
    if (use_ckpt_wait) {
        sigprocmask(SIG_SETMASK, &ckpt_orig, NULL);
    }
    return root_reaped;
}

static void sup_init_policy(struct sandbox_policy *pol, int no_net, int sandbox_mode,
                            enum sup_backend_kind backend) {
    memset(pol, 0, sizeof(*pol));
    pol->rootfs_fd = -1;
    pol->upper_fd = -1;
    pol->dedup_fd = -1;
    pol->sock_dir_fd = -1;
    for (int i = 0; i < MAX_BIND_MOUNTS; i++) pol->bind_fds[i] = -1;
    pol->no_net = no_net;
    pol->sandbox_mode = sandbox_mode;
    pol->backend = (int)backend;
    pol->ro_cache_gen = 1;
    pol->has_openat2 = probe_isolated(probe_openat2_fn);
    snprintf(pol->rootfs, sizeof(pol->rootfs), "%s", g_rootfs);
    pol->rootfs_len = g_rootfs_len;
    snprintf(pol->upper, sizeof(pol->upper), "%s", g_upper);
    pol->upper_len = g_upper_len;
    snprintf(pol->meta_dir, sizeof(pol->meta_dir), "%s", g_meta_dir);
    pol->meta_dir_len = g_meta_dir_len;
    snprintf(pol->dedup_dir, sizeof(pol->dedup_dir), "%s", g_dedup_dir);
    pol->dedup_dir_len = g_dedup_dir_len;
    snprintf(pol->sock_dir, sizeof(pol->sock_dir), "%s", g_sock_dir);
    pol->sock_dir_len = strlen(pol->sock_dir);
    if (g_ckpt_ctl_path[0]) {
        if (sup_canon_parent_leaf(g_ckpt_ctl_path, pol->ckpt_ctl_path, sizeof(pol->ckpt_ctl_path)) == 0) {
            snprintf(pol->ckpt_done_path, sizeof(pol->ckpt_done_path), "%s.done", pol->ckpt_ctl_path);
        }
    }
    if (g_vstate) {
        pol->bind_count = g_vstate->bind_count;
        for (int i = 0; i < pol->bind_count; i++) pol->binds[i] = g_vstate->binds[i];
        pol->debug = g_vstate->debug;
        pol->log_blocks = env_flag_on("VROOT_SANDBOX_LOG");
        pol->gpu = g_vstate->gpu;
        pol->read_only = g_vstate->read_only;
        pol->pids_limit = g_vstate->pids_limit;
        for (int i = 0; i < g_vstate->allow_loopback_count; i++) {
            sup_add_port_unique(pol->allow_ports, &pol->allow_port_count, g_vstate->allow_loopback[i]);
        }
        for (int i = 0; i < g_vstate->port_map_count; i++) {
            sup_add_port_unique(pol->allow_ports, &pol->allow_port_count, g_vstate->port_maps[i].host_port);
            sup_add_port_unique(pol->published_ports, &pol->published_port_count, g_vstate->port_maps[i].host_port);
        }
    }
    // C-04: Record ONLY the container's own attached /dev/pts/<N> from stdin/stdout/stderr!
    for (int fd = 0; fd <= 2; fd++) {
        char lp[32], tgt[64];
        snprintf(lp, sizeof(lp), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(lp, tgt, sizeof(tgt) - 1);
        if (n > 9 && strncmp(tgt, "/dev/pts/", 9) == 0) {
            tgt[n] = '\0';
            const char *p = tgt + 9;
            if (*p >= '0' && *p <= '9') {
                int ptn = atoi(p);
                sup_add_own_pts(pol, ptn);
            }
        }
    }
}

static void sup_open_anchor_fds(struct sandbox_policy *pol) {
    if (pol->rootfs_len > 0) pol->rootfs_fd = open(pol->rootfs, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pol->upper_len > 0) pol->upper_fd = open(pol->upper, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pol->dedup_dir_len > 0) pol->dedup_fd = open(pol->dedup_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pol->sock_dir_len > 0) pol->sock_dir_fd = open(pol->sock_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (int i = 0; i < pol->bind_count; i++) {
        pol->bind_fds[i] = open(pol->binds[i].host_prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
}

static void sup_close_anchor_fds(struct sandbox_policy *pol) {
    if (pol->rootfs_fd >= 0) { close(pol->rootfs_fd); pol->rootfs_fd = -1; }
    if (pol->upper_fd >= 0) { close(pol->upper_fd); pol->upper_fd = -1; }
    if (pol->dedup_fd >= 0) { close(pol->dedup_fd); pol->dedup_fd = -1; }
    if (pol->sock_dir_len > 0 && pol->sock_dir_fd >= 0) { close(pol->sock_dir_fd); pol->sock_dir_fd = -1; }
    for (int i = 0; i < pol->bind_count; i++) {
        if (pol->bind_fds[i] >= 0) { close(pol->bind_fds[i]); pol->bind_fds[i] = -1; }
    }
}

static int sandbox_unotif_supported(void) {
    struct utsname u;
    int maj = 0, min = 0;
    if (uname(&u) == 0 && sscanf(u.release, "%d.%d", &maj, &min) == 2 &&
        (maj > 5 || (maj == 5 && min >= 9))) {
        return 1;
    }
    int has_unotif = 0, has_addfd = 0, has_addfd_send = 0;
    probe_user_notif_all(&has_unotif, &has_addfd, &has_addfd_send);
    int has_pgetfd = probe_isolated(probe_pidfd_getfd_fn);
    return (has_unotif && has_addfd && has_pgetfd) ? 1 : 0;
}

static enum sup_backend_kind select_sandbox_backend(void) {
    const char *env = getenv("VROOT_SANDBOX_BACKEND");
    if (env && strcmp(env, "ptrace") == 0) {
        if (!probe_isolated(probe_ptrace_seccomp_fn)) {
            fprintf(stderr,
                    "[vroot --sandbox] VROOT_SANDBOX_BACKEND=ptrace requested, but kernel/SELinux "
                    "rejected PTRACE_SEIZE + SECCOMP_RET_TRACE.\n");
            _exit(125);
        }
        return SUP_BACKEND_PTRACE;
    }
    if (env && (strcmp(env, "unotif") == 0 || strcmp(env, "user_notif") == 0)) {
        if (!sandbox_unotif_supported()) {
            fprintf(stderr,
                    "[vroot --sandbox] VROOT_SANDBOX_BACKEND=unotif requested, but host kernel lacks "
                    "USER_NOTIF+ADDFD+pidfd_getfd.\n");
            _exit(125);
        }
        return SUP_BACKEND_UNOTIF;
    }
    if (env && env[0] != '\0' && strcmp(env, "auto") != 0) {
        fprintf(stderr,
                "[vroot --sandbox] Unknown VROOT_SANDBOX_BACKEND='%s' "
                "(expected auto, unotif, or ptrace).\n",
                env);
        _exit(125);
    }
    // Default ("auto"): prefer USER_NOTIF+ADDFD+pidfd_getfd on Linux 5.9+,
    // automatically falling back to SECCOMP_RET_TRACE+PTRACE_SEIZE on Linux 4.14–5.8!
    if (sandbox_unotif_supported()) {
        return SUP_BACKEND_UNOTIF;
    }
    if (probe_isolated(probe_ptrace_seccomp_fn)) {
        if ((g_vstate && g_vstate->debug) || env_flag_on("VROOT_SANDBOX_LOG")) {
            struct utsname u;
            const char *rel = (uname(&u) == 0) ? u.release : "unknown";
            fprintf(stderr,
                    "[vroot --sandbox] Host kernel %s lacks USER_NOTIF+ADDFD; "
                    "activating SECCOMP_RET_TRACE + PTRACE_SEIZE fallback supervisor.\n",
                    rel);
        }
        return SUP_BACKEND_PTRACE;
    }
    {
        struct utsname u;
        const char *rel = (uname(&u) == 0) ? u.release : "unknown";
        int has_unotif = 0, has_addfd = 0, has_addfd_send = 0;
        probe_user_notif_all(&has_unotif, &has_addfd, &has_addfd_send);
        int has_pgetfd = probe_isolated(probe_pidfd_getfd_fn);
        fprintf(stderr,
                "[vroot --sandbox] Host kernel %s lacks required --sandbox features "
                "(user_notif=%d addfd=%d pidfd_getfd=%d ptrace_seccomp=0).\n"
                "[vroot --sandbox] --sandbox requires Linux 5.9+ (USER_NOTIF+ADDFD+pidfd_getfd) "
                "or Linux 4.14+ with SECCOMP_RET_TRACE+PTRACE_SEIZE; run 'vrun doctor' or use --hardened / Fast Mode.\n",
                rel, has_unotif, has_addfd, has_pgetfd);
        _exit(125);
    }
}

int sandbox_kernel_supported(void) {
    const char *env = getenv("VROOT_SANDBOX_BACKEND");
    if (env && (strcmp(env, "unotif") == 0 || strcmp(env, "user_notif") == 0)) return sandbox_unotif_supported();
    if (env && strcmp(env, "ptrace") == 0) return probe_isolated(probe_ptrace_seccomp_fn);
    if (env && env[0] != '\0' && strcmp(env, "auto") != 0) {
        fprintf(stderr,
                "[vroot --sandbox] Unknown VROOT_SANDBOX_BACKEND='%s' "
                "(expected auto, unotif, or ptrace).\n",
                env);
        _exit(125);
    }
    if (sandbox_unotif_supported()) return 1;
    return probe_isolated(probe_ptrace_seccomp_fn);
}

// Called in main() right before install_vroot_seccomp() when --sandbox is enabled!
// Forks an out-of-process supervisor (USER_NOTIF or PTRACE_SEIZE/SECCOMP_RET_TRACE);
// parent NEVER returns (waits for child exit code), child returns 0 with outer filter armed
// and g_vstate->sandbox active for both backends.
int enter_sandbox_supervisor(int no_net, int sandbox_mode) {
    enum sup_backend_kind backend = select_sandbox_backend();
    const struct sup_backend_ops *ops = sup_backend_for_kind(backend);
    (void)ops;

    struct sandbox_policy pol;
    sup_init_policy(&pol, no_net, sandbox_mode, backend);

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp) != 0) {
        perror("sandbox socketpair");
        return -1;
    }

    pid_t sup_pid = getpid();
    pol.sup_pid = sup_pid;
    if (g_vstate) g_vstate->sandbox_sup_pid = sup_pid;
    int sup_tty_fd = -1, sup_had_fg_tty = 0, sup_have_termios = 0;
    pid_t sup_orig_pgid = -1;
    struct termios sup_orig_termios;
    if (isatty(0)) {
        int tfd = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (tfd >= 0) {
            pid_t my_pg = getpgrp(), fg_pg = tcgetpgrp(tfd);
            if (fg_pg > 0 && fg_pg == my_pg) {
                sup_tty_fd = tfd;
                sup_orig_pgid = my_pg;
                sup_had_fg_tty = 1;
                if (tcgetattr(tfd, &sup_orig_termios) == 0) sup_have_termios = 1;
            } else close(tfd);
        }
    }
    // H1: Make supervisor a child subreaper so setsid()/setpgid() orphans reparent here and get killed on exit!
    (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    pid_t cpid = fork();
    if (cpid < 0) {
        perror("sandbox fork");
        if (sup_tty_fd >= 0) close(sup_tty_fd);
        close(sp[0]); close(sp[1]);
        return -1;
    }
    if (cpid == 0) {
        if (sup_tty_fd >= 0) close(sup_tty_fd);
        close(sp[0]);
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() != sup_pid) _exit(125);
        (void)setpgid(0, 0);
        if (g_vstate) {
            g_vstate->sandbox = 1;
            if (g_vstate->init_pid > 0) {
                pid_t c_init = getpid();
                g_vstate->init_pid = c_init;
                g_vstate->vpids[0].host_pid = c_init;
                prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
            }
        }
        if (backend == SUP_BACKEND_PTRACE) {
            // Pre-fault 64 KiB (16 x 4 KiB) MAP_PRIVATE|MAP_ANONYMOUS scratch region while RW,
            // then lock to PROT_READ so PTRACE_POKEDATA (FOLL_FORCE) avoids Linux 4.19 zero-page COW quirks!
            void *sm = mmap(NULL, PT_SCRATCH_TOTAL, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (sm == MAP_FAILED) { close(sp[1]); _exit(125); }
            volatile uint8_t *vp = (volatile uint8_t *)sm;
            for (size_t off = 0; off < PT_SCRATCH_TOTAL; off += 4096) vp[off] = 0;
            if (mprotect(sm, PT_SCRATCH_TOTAL, PROT_READ) != 0) {
                munmap(sm, PT_SCRATCH_TOTAL);
                close(sp[1]);
                _exit(125);
            }
            g_pt_scratch_lo = (uintptr_t)sm;
            g_pt_scratch_hi = g_pt_scratch_lo + PT_SCRATCH_TOTAL;
            uint64_t saddr = (uint64_t)g_pt_scratch_lo;
            // Send scratch base address to supervisor and wait for PTRACE_SEIZE attach BEFORE arming RET_TRACE!
            ssize_t wn;
            do { wn = write(sp[1], &saddr, sizeof(saddr)); } while (wn < 0 && errno == EINTR);
            if (wn != (ssize_t)sizeof(saddr)) { close(sp[1]); _exit(125); }
            char ack = 0;
            ssize_t rn;
            do { rn = read(sp[1], &ack, 1); } while (rn < 0 && errno == EINTR);
            if (rn != 1 || ack != 'R') { close(sp[1]); _exit(125); }
            close(sp[1]);
            if (install_sandbox_trace_filter(no_net, pol.pids_limit, sandbox_mode,
                                             g_pt_scratch_lo, g_pt_scratch_hi) != 0) {
                perror("install_sandbox_trace_filter");
                _exit(125);
            }
            return 0;
        }
        int nfd = install_sandbox_unotif_filter(no_net, pol.pids_limit, sandbox_mode);
        if (nfd < 0) {
            int e = errno;
            fprintf(stderr,
                    "[vroot --sandbox] Host kernel does not support SECCOMP_FILTER_FLAG_NEW_LISTENER (%s).\n"
                    "[vroot --sandbox] --sandbox requires Linux 5.9+ (USER_NOTIF+ADDFD); run 'vrun doctor' or omit --sandbox for Fast Mode.\n",
                    strerror(e));
            _exit(125);
        }
        // Pass nfd number via plain write() (never sendmsg, which is trapped by USER_NOTIF!)
        // and keep nfd open until supervisor borrows it via pidfd_getfd() and sends ready ack!
        if (write(sp[1], &nfd, sizeof(nfd)) != (ssize_t)sizeof(nfd)) {
            close(nfd);
            close(sp[1]);
            _exit(125);
        }
        char ack = 0;
        (void)read(sp[1], &ack, 1);
        close(nfd);
        close(sp[1]);
        return 0; // Child proceeds to install_vroot_seccomp() + in_process_execve_trampoline()!
    }

    // Parent = Out-of-Process Security Supervisor!
    close(sp[1]);
    if (g_restore_fd >= 0) {
        close(g_restore_fd);
        g_restore_fd = -1;
    }
    (void)setpgid(cpid, cpid);
    g_sup_child_pgid = cpid;
    {
        struct sigaction fsa;
        memset(&fsa, 0, sizeof(fsa));
        fsa.sa_handler = sup_forward_term;
        sigemptyset(&fsa.sa_mask);
        sigaction(SIGTERM, &fsa, NULL);
        sigaction(SIGINT, &fsa, NULL);
        sigaction(SIGHUP, &fsa, NULL);
        // Supervisor-mediated live checkpointing (Mini-CRIU v6): never checkpoint the supervisor
        // itself; instead arm one-shot authorization for the exact ctl/out/done paths and forward
        // VROOT_CKPT_SIG to pol.root_child_pid! (sa_flags=0 so poll()/ppoll() wake immediately.)
        struct sigaction csa_sup;
        memset(&csa_sup, 0, sizeof(csa_sup));
        csa_sup.sa_handler = sup_on_ckpt_sig;
        sigemptyset(&csa_sup.sa_mask);
        sigaction(VROOT_CKPT_SIG, &csa_sup, NULL);
    }
    if (sup_had_fg_tty && sup_tty_fd >= 0) {
        struct sigaction ign;
        memset(&ign, 0, sizeof(ign));
        ign.sa_handler = SIG_IGN;
        sigemptyset(&ign.sa_mask);
        sigaction(SIGTTOU, &ign, NULL);
        sigaction(SIGTTIN, &ign, NULL);
        (void)tcsetpgrp(sup_tty_fd, cpid);
    }
    // Harden supervisor against same-UID ptrace / /proc/<sup_pid>/mem introspection
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    // Clear supervisor umask so supervisor applies the exact guest process umask from /proc/<pid>/status!
    umask(0);
    sup_open_anchor_fds(&pol);
    pol.root_child_pid = cpid;

    int status = 0;
    int already_reaped = 0;

    if (backend == SUP_BACKEND_PTRACE) {
        uint64_t saddr = 0;
        int attached = 0;
        ssize_t rn;
        do { rn = read(sp[0], &saddr, sizeof(saddr)); } while (rn < 0 && errno == EINTR);
        if (rn == (ssize_t)sizeof(saddr) && saddr != 0) {
            pol.pt_scratch_lo = saddr;
            pol.pt_scratch_hi = saddr + PT_SCRATCH_TOTAL;
            unsigned long popts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACESECCOMP |
                                  PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK |
                                  PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC |
                                  PTRACE_O_EXITKILL;
            if (ptrace(PTRACE_SEIZE, cpid, 0, (void *)(uintptr_t)popts) == 0) {
                attached = 1;
            } else {
                fprintf(stderr, "[vroot --sandbox] PTRACE_SEIZE(%d) failed: %s\n", (int)cpid, strerror(errno));
            }
        }
        if (!attached) {
            close(sp[0]);
            (void)kill(cpid, SIGKILL);
            waitpid(cpid, &status, 0);
            sup_close_anchor_fds(&pol);
            if (sup_had_fg_tty && sup_tty_fd >= 0) {
        if (sup_have_termios) (void)tcsetattr(sup_tty_fd, TCSANOW, &sup_orig_termios);
        (void)tcsetpgrp(sup_tty_fd, sup_orig_pgid);
        close(sup_tty_fd);
    }
            _exit(125);
        }
        char ready = 'R';
        (void)write(sp[0], &ready, 1);
        close(sp[0]);
        already_reaped = ptrace_supervisor_loop(&pol, &status);
    } else {
        int child_nfd = -1;
        int nfd = -1;
        if (read(sp[0], &child_nfd, sizeof(child_nfd)) == (ssize_t)sizeof(child_nfd) && child_nfd >= 0) {
            int cpfd = (int)syscall(__NR_pidfd_open, cpid, 0);
            if (cpfd >= 0) {
                nfd = (int)syscall(__NR_pidfd_getfd, cpfd, child_nfd, 0);
                close(cpfd);
            }
        }
        if (nfd < 0) {
            close(sp[0]);
            waitpid(cpid, &status, 0);
            sup_close_anchor_fds(&pol);
            if (sup_had_fg_tty && sup_tty_fd >= 0) {
        if (sup_have_termios) (void)tcsetattr(sup_tty_fd, TCSANOW, &sup_orig_termios);
        (void)tcsetpgrp(sup_tty_fd, sup_orig_pgid);
        close(sup_tty_fd);
    }
            _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 125);
        }
        char ready = 'R';
        (void)write(sp[0], &ready, 1);
        close(sp[0]);
        already_reaped = supervisor_loop(nfd, &pol, &status);
        close(nfd);
    }

    sup_close_anchor_fds(&pol);
    if (!already_reaped) {
        (void)kill(-cpid, SIGKILL);
        while (waitpid(cpid, &status, 0) < 0 && errno == EINTR) {}
    }
    sup_kill_all_descendants(&pol);
    sup_cleanup_ephemeral_sock_dir(&pol);
    if (sup_had_fg_tty && sup_tty_fd >= 0) {
        if (sup_have_termios) (void)tcsetattr(sup_tty_fd, TCSANOW, &sup_orig_termios);
        (void)tcsetpgrp(sup_tty_fd, sup_orig_pgid);
        close(sup_tty_fd);
    }
    if (WIFEXITED(status)) _exit(WEXITSTATUS(status));
    if (WIFSIGNALED(status)) _exit(128 + WTERMSIG(status));
    _exit(0);
}

#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif

static int probe_isolated(int (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        _exit(fn() == 0 ? 0 : 1);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 1 : 0;
}

static int probe_trap_fn(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)(sizeof(f) / sizeof(f[0])), .filter = f };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -1;
    errno = 0;
    long r = syscall(__NR_getuid);
    return (r == -1 && errno == EPERM) ? 0 : -1;
}

static int probe_memfd_fn(void) {
    int fd = (int)syscall(__NR_memfd_create, "vp", 1 /* MFD_CLOEXEC */);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

static int probe_statx_fn(void) {
    uint8_t kbuf[K_STATX_SZ];
    return syscall(__NR_statx, AT_FDCWD, "/dev/null", 0, 0x7ff, kbuf) == 0 ? 0 : -1;
}

static int probe_faccessat2_fn(void) {
    return syscall(__NR_faccessat2, AT_FDCWD, "/dev/null", 0, 0) == 0 ? 0 : -1;
}

static int probe_openat2_fn(void) {
    int dfd = open("/dev", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -1;
    struct vroot_open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = O_RDONLY | O_CLOEXEC;
    how.resolve = VROOT_RESOLVE_IN_ROOT;
    int fd = (int)syscall(__NR_openat2, dfd, "null", &how, sizeof(how));
    close(dfd);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

static int probe_pidfd_fn(int test_getfd) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return -1;
    pid_t cpid = fork();
    if (cpid < 0) { close(sp[0]); close(sp[1]); return -1; }
    if (cpid == 0) {
        close(sp[0]);
        int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        (void)write(sp[1], &nfd, sizeof(nfd));
        char c;
        (void)read(sp[1], &c, 1);
        _exit(0);
    }
    close(sp[1]);
    int c_nfd = -1;
    ssize_t rn = read(sp[0], &c_nfd, sizeof(c_nfd));
    int ok = -1;
    if (rn == (ssize_t)sizeof(c_nfd) && c_nfd >= 0) {
        int pfd = (int)syscall(__NR_pidfd_open, cpid, 0);
        if (pfd >= 0) {
            if (!test_getfd) {
                ok = 0;
            } else {
                int gfd = (int)syscall(__NR_pidfd_getfd, pfd, c_nfd, 0);
                if (gfd >= 0) { ok = 0; close(gfd); }
            }
            close(pfd);
        }
    }
    (void)write(sp[0], "q", 1);
    close(sp[0]);
    waitpid(cpid, NULL, 0);
    return ok;
}

static int probe_pidfd_open_fn(void) { return probe_pidfd_fn(0); }
static int probe_pidfd_getfd_fn(void) { return probe_pidfd_fn(1); }

static void probe_user_notif_all(int *has_unotif, int *has_addfd, int *has_addfd_send) {
    *has_unotif = 0; *has_addfd = 0; *has_addfd_send = 0;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp) != 0) return;
    pid_t cpid = fork();
    if (cpid < 0) { close(sp[0]); close(sp[1]); return; }
    if (cpid == 0) {
        close(sp[0]);
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(1);
        struct sock_fprog prog = { .len = (unsigned short)(sizeof(f) / sizeof(f[0])), .filter = f };
        int nfd = (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        if (nfd < 0) _exit(1);
        if (send_fd_scm(sp[1], nfd) != 0) { close(nfd); _exit(1); }
        close(nfd);
        char b = 0;
        (void)read(sp[1], &b, 1);
        int fd1 = (int)syscall(__NR_openat, AT_FDCWD, "/dev/null", O_RDONLY | O_CLOEXEC, 0);
        if (fd1 >= 0) close(fd1);
        int fd2 = (int)syscall(__NR_openat, AT_FDCWD, "/dev/null", O_RDONLY | O_CLOEXEC, 0);
        if (fd2 >= 0) close(fd2);
        close(sp[1]);
        _exit((fd1 >= 0 && fd2 >= 0) ? 0 : 2);
    }
    close(sp[1]);
    int nfd = recv_fd_scm(sp[0]);
    if (nfd >= 0) {
        *has_unotif = 1;
        (void)write(sp[0], "R", 1);
        for (int round = 0; round < 2; round++) {
            struct seccomp_notif req;
            memset(&req, 0, sizeof(req));
            if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) break;
            int sfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            int sent = 0;
            if (sfd >= 0) {
                struct seccomp_notif_addfd af;
                memset(&af, 0, sizeof(af));
                af.id = req.id;
                af.srcfd = (uint32_t)sfd;
                af.newfd_flags = O_CLOEXEC;
                if (round == 0) {
                    af.flags = SECCOMP_ADDFD_FLAG_SEND;
                    if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &af) >= 0) {
                        *has_addfd = 1;
                        *has_addfd_send = 1;
                        sent = 1;
                    }
                } else {
                    af.flags = 0;
                    int rfd = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &af);
                    if (rfd >= 0) {
                        *has_addfd = 1;
                        struct seccomp_notif_resp resp;
                        memset(&resp, 0, sizeof(resp));
                        resp.id = req.id;
                        resp.val = rfd;
                        (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
                        sent = 1;
                    }
                }
                close(sfd);
            }
            if (!sent) {
                struct seccomp_notif_resp resp;
                memset(&resp, 0, sizeof(resp));
                resp.id = req.id;
                resp.error = -ENOSYS;
                (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
            }
        }
        close(nfd);
    }
    close(sp[0]);
    waitpid(cpid, NULL, 0);
}

static int probe_ptrace_seccomp_fn(void) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return -1;
    pid_t cpid = fork();
    if (cpid < 0) { close(sp[0]); close(sp[1]); return -1; }
    if (cpid == 0) {
        close(sp[0]);
        char req = 'A';
        if (write(sp[1], &req, 1) != 1) _exit(1);
        char ack = 0;
        if (read(sp[1], &ack, 1) != 1 || ack != 'R') _exit(1);
        close(sp[1]);
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getuid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | 0x42U),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(2);
        struct sock_fprog prog = { .len = (unsigned short)(sizeof(f) / sizeof(f[0])), .filter = f };
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) _exit(3);
        long r = syscall(__NR_getuid);
        _exit((r == 0x1337L) ? 0 : 4);
    }
    close(sp[1]);
    char req = 0;
    int ok = -1;
    if (read(sp[0], &req, 1) == 1 && req == 'A' &&
        ptrace(PTRACE_SEIZE, cpid, 0, (void *)(uintptr_t)(PTRACE_O_TRACESECCOMP | PTRACE_O_EXITKILL)) == 0) {
        char ack = 'R';
        (void)write(sp[0], &ack, 1);
        close(sp[0]);
        int seen_seccomp = 0;
        for (;;) {
            int st = 0;
            pid_t w = waitpid(cpid, &st, __WALL);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                break;
            }
            if (WIFEXITED(st)) {
                if (seen_seccomp && WEXITSTATUS(st) == 0) ok = 0;
                break;
            }
            if (WIFSIGNALED(st)) break;
            if (WIFSTOPPED(st)) {
                int ev = (st >> 16) & 0xffff;
                int sig = WSTOPSIG(st);
                if (ev == PTRACE_EVENT_SECCOMP) {
                    unsigned long msg = 0;
                    struct vroot_pt_regs regs;
                    if (ptrace(PTRACE_GETEVENTMSG, cpid, 0, &msg) == 0 && msg == 0x42UL &&
                        pt_get_regs(cpid, &regs) == 0 && (long)regs.regs[8] == __NR_getuid &&
                        pt_skip_syscall(cpid, &regs, 0x1337L) == 0) {
                        seen_seccomp = 1;
                    }
                    (void)ptrace(PTRACE_CONT, cpid, 0, 0);
                } else if (ev == PTRACE_EVENT_STOP) {
                    (void)ptrace(PTRACE_CONT, cpid, 0, 0);
                } else {
                    (void)ptrace(PTRACE_CONT, cpid, 0, (void *)(uintptr_t)sig);
                }
            }
        }
    } else {
        close(sp[0]);
        (void)kill(cpid, SIGKILL);
        waitpid(cpid, NULL, 0);
    }
    return ok;
}

int vroot_probe_kernel(void) {
    int has_trap = probe_isolated(probe_trap_fn);
    int has_memfd = probe_isolated(probe_memfd_fn);
    int has_pidfd_open = probe_isolated(probe_pidfd_open_fn);
    int has_pidfd_getfd = probe_isolated(probe_pidfd_getfd_fn);
    int has_statx = probe_isolated(probe_statx_fn);
    int has_faccessat2 = probe_isolated(probe_faccessat2_fn);
    int has_openat2 = probe_isolated(probe_openat2_fn);
    int has_ptrace_seccomp = probe_isolated(probe_ptrace_seccomp_fn);
    int has_unotif = 0, has_addfd = 0, has_addfd_send = 0;
    probe_user_notif_all(&has_unotif, &has_addfd, &has_addfd_send);
    printf("{\"trap\":%d,\"memfd\":%d,\"user_notif\":%d,\"pidfd_open\":%d,"
           "\"pidfd_getfd\":%d,\"addfd\":%d,\"addfd_send\":%d,"
           "\"statx\":%d,\"faccessat2\":%d,\"openat2\":%d,\"ptrace_seccomp\":%d,\"page_size\":%zu}\n",
           has_trap, has_memfd, has_unotif, has_pidfd_open,
           has_pidfd_getfd, has_addfd, has_addfd_send,
           has_statx, has_faccessat2, has_openat2, has_ptrace_seccomp, g_page_size);
    return 0;
}
