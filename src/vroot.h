// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef VROOT_H
#define VROOT_H

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#if defined(__GLIBC__) || defined(__ANDROID__)
#include <linux/stat.h>
#endif
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <ucontext.h>
#include <unistd.h>

extern char **environ;
#define VTID_BOOT_ALTSTACK_SLOT_SZ  16384U
#define VTID_BOOT_ALTSTACK_TOTAL_SZ ((size_t)MAX_VTIDS * (size_t)VTID_BOOT_ALTSTACK_SLOT_SZ)

struct clone_thr_ctx {
    uint64_t regs32[32];             // offset 0..255 (regs[0..30], pc at [31]=248)
    volatile int32_t *slot_host_tid; // offset 256: child writes real gettid() here (stlr)
    int32_t *ptid;                   // offset 264: if CLONE_PARENT_SETTID, child writes vtid here
    int32_t *ctid;                   // offset 272: if CLONE_CHILD_SETTID, child writes vtid here
    volatile int32_t *done;          // offset 280: child stores 1 (stlr) when ready
    uint64_t child_sigmask;          // offset 288: guest sigmask restored via rt_sigprocmask before br x16
    int32_t  vtid;                   // offset 296: allocated virtual TID
    int32_t  _pad;                   // offset 300
    stack_t  boot_ss;                // offset 304: per-slot bootstrap sigaltstack (Go runtime.clone red-zone)
    uint64_t *boot_buf;              // offset 328: child-owned {sigmask, x1, x2, x3, x8} read after *done = 1
};
_Static_assert(offsetof(struct clone_thr_ctx, boot_ss) == 304, "clone_thr_ctx.boot_ss offset mismatch");
_Static_assert(offsetof(struct clone_thr_ctx, boot_buf) == 328, "clone_thr_ctx.boot_buf offset mismatch");
#define VTID_BOOT_BUF_WORDS 5

extern long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
long real_svc_clone_thread(long flags, long stack, long ptid, long tls, long ctid,
                           struct clone_thr_ctx *ctx);
extern char real_svc_start[];
extern char real_svc_end[];
extern long real_svc_ckpt6(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
extern char real_svc_ckpt_start[];
extern char real_svc_ckpt_end[];
extern long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
extern char real_svc_maps_start[];
extern char real_svc_maps_end[];
extern void jump_to_guest(uintptr_t entry, uintptr_t guest_sp) __attribute__((noreturn));

static inline long svc_ckpt_open(const char *path, long flags, long mode) {
    return real_svc_ckpt6(__NR_openat, AT_FDCWD, (long)path, flags, mode, 0, 0);
}

static inline long svc_maps_open(const char *path, long flags) {
    return real_svc_maps6(__NR_openat, AT_FDCWD, (long)path, flags, 0, 0, 0);
}

static inline long svc1(long nr, long a0) { return real_svc6(nr, a0, 0, 0, 0, 0, 0); }
static inline long svc2(long nr, long a0, long a1) { return real_svc6(nr, a0, a1, 0, 0, 0, 0); }
static inline long svc3(long nr, long a0, long a1, long a2) { return real_svc6(nr, a0, a1, a2, 0, 0, 0); }
static inline long svc4(long nr, long a0, long a1, long a2, long a3) { return real_svc6(nr, a0, a1, a2, a3, 0, 0); }
static inline long svc5(long nr, long a0, long a1, long a2, long a3, long a4) { return real_svc6(nr, a0, a1, a2, a3, a4, 0); }
static inline long svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) { return real_svc6(nr, a0, a1, a2, a3, a4, a5); }

#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef __NR_rseq
#define __NR_rseq 293
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_copy_file_range
#define __NR_copy_file_range 285
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif

// Linux UAPI <linux/openat2.h> & <linux/close_range.h> constants (aarch64 ABI)
struct vroot_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
#define VROOT_OPEN_HOW_VER0_SIZE     24UL
#define VROOT_RESOLVE_NO_XDEV        0x01ULL
#define VROOT_RESOLVE_NO_MAGICLINKS  0x02ULL
#define VROOT_RESOLVE_NO_SYMLINKS    0x04ULL
#define VROOT_RESOLVE_BENEATH        0x08ULL
#define VROOT_RESOLVE_IN_ROOT        0x10ULL
#define VROOT_RESOLVE_CACHED         0x20ULL
#define VROOT_RESOLVE_ALL            0x3FULL
#define VROOT_CLOSE_RANGE_UNSHARE    2U
#define VROOT_CLOSE_RANGE_CLOEXEC    4U
// Known valid Linux O_* file status/creation flags on AArch64
#define VROOT_VALID_OPEN_FLAGS_AARCH64 0x007FFFC3ULL

static inline long k_chdir_path(const char *host_path) {
    // Open O_RDONLY|O_DIRECTORY via openat (enforced by ADDFD in --sandbox; Linux 5.15 ADDFD
    // rejects O_PATH via fget() -> EBADF) then fchdir(), closing __NR_chdir CONTINUE TOCTOU!
    long fd = svc4(__NR_openat, AT_FDCWD, (long)host_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    long r = svc1(__NR_fchdir, fd);
    svc1(__NR_close, fd);
    return r;
}

// --- Freestanding helpers (never call Bionic after seccomp is active!) ---
static inline size_t k_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static inline void k_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

static inline void k_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
}

static inline int k_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static inline int k_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i];
        if (!a[i]) return 0;
    }
    return 0;
}

static inline void k_strlcpy(char *dst, const char *src, size_t sz) {
    if (!sz) return;
    size_t i = 0;
    while (i + 1 < sz && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static inline void k_write_str(int fd, const char *s) {
    svc3(__NR_write, fd, (long)s, (long)k_strlen(s));
}

static inline void k_utoa(unsigned long v, char *buf) {
    char tmp[32];
    int i = 0;
    if (v == 0) { buf[0] = '0'; buf[1] = '\0'; return; }
    while (v) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    int j = 0;
    while (i > 0) buf[j++] = tmp[--i];
    buf[j] = '\0';
}

static inline void k_itoa(long v, char *buf) {
    if (v < 0) {
        buf[0] = '-';
        k_utoa(0UL - (unsigned long)v, buf + 1);
    } else {
        k_utoa((unsigned long)v, buf);
    }
}

static inline unsigned long k_atou(const char *s) {
    unsigned long v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (unsigned long)(*s - '0'); s++; }
    return v;
}

static inline int k_trylock(volatile int *lk) {
    return __atomic_exchange_n(lk, 1, __ATOMIC_ACQUIRE) == 0;
}

static inline void k_lock(volatile int *lk) {
    while (__atomic_exchange_n(lk, 1, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile("yield");
    }
}

static inline void k_unlock(volatile int *lk) {
    __atomic_store_n(lk, 0, __ATOMIC_RELEASE);
}

// Lightweight native async-signal shield (~300ns, never trapped by vroot/sandbox).
// Prevents async signals (e.g. SIGALRM with SA_RESTART) from interrupting SECCOMP_RET_USER_NOTIF
// mid-mutation (causing double unlinkat/mkdirat/openat) or re-entering g_ovl_lock.
static inline uint64_t k_async_sig_shield_enter(void) {
    uint64_t block = ~0ULL;
    block &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) |
               (1ULL << (SIGSEGV - 1)) | (1ULL << (SIGBUS - 1))  |
               (1ULL << (SIGTRAP - 1)) | (1ULL << (SIGILL - 1))  |
               (1ULL << (SIGFPE - 1))  | (1ULL << (SIGSYS - 1)));
    uint64_t old = 0;
    svc4(__NR_rt_sigprocmask, SIG_BLOCK, (long)&block, (long)&old, 8);
    return old;
}

static inline void k_async_sig_shield_exit(uint64_t old) {
    svc4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&old, 0, 8);
}

static inline void k_lock_shield(volatile int *lk, uint64_t *old_mask) {
    *old_mask = k_async_sig_shield_enter();
    k_lock(lk);
}

static inline int k_trylock_shield(volatile int *lk, uint64_t *old_mask) {
    uint64_t sm = k_async_sig_shield_enter();
    if (k_trylock(lk)) {
        *old_mask = sm;
        return 1;
    }
    k_async_sig_shield_exit(sm);
    return 0;
}

static inline void k_unlock_shield(volatile int *lk, uint64_t old_mask) {
    k_unlock(lk);
    k_async_sig_shield_exit(old_mask);
}

// Resilient (PID, starttime)-owned 64-bit cross-process lock for MAP_SHARED g_vstate spinlocks
// (Issue #9 M-02):
//   - Token format: ((uint64_t)pid << 32) | starttime_tag (nonzero 32-bit fold of /proc/<pid>/stat field 22).
//   - Eliminates PID-reuse ABA livelock on Android's 32768 pid_max and treats kill(pid,0)==-EPERM
//     strictly as ALIVE (never steals a live owner's lock across UID/capability boundaries).
//   - Recovery invariant: all 5 g_vstate tables guarded by k_lock_shared* (tracked_pids, vproc_cmds,
//     vunix_maps, vnet_bound, shms) are fixed-size flat arrays with zero linked lists or heap pointers,
//     so recovering a lock abandoned by a SIGKILL'd owner can never dereference a torn pointer.
static inline int k_read_pid_stat(int pid, char *state_out, uint64_t *starttime_out) {
    char pbuf[48];
    if (pid <= 0) {
        k_strlcpy(pbuf, "/proc/self/stat", sizeof(pbuf));
    } else {
        pbuf[0] = '/'; pbuf[1] = 'p'; pbuf[2] = 'r'; pbuf[3] = 'o'; pbuf[4] = 'c'; pbuf[5] = '/';
        k_utoa((unsigned long)(unsigned int)pid, pbuf + 6);
        size_t pl = k_strlen(pbuf);
        pbuf[pl] = '/'; pbuf[pl + 1] = 's'; pbuf[pl + 2] = 't'; pbuf[pl + 3] = 'a'; pbuf[pl + 4] = 't'; pbuf[pl + 5] = '\0';
    }
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)pbuf, O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0);
    if (fd < 0) return fd;
    char sb[512];
    long n = svc3(__NR_read, fd, (long)sb, (long)(sizeof(sb) - 1));
    svc1(__NR_close, fd);
    if (n <= 0) return -EIO;
    sb[n] = '\0';
    long rp = -1;
    for (long i = n - 1; i >= 0; i--) {
        if (sb[i] == ')') { rp = i; break; }
    }
    if (rp < 0 || rp + 2 >= n) return -EINVAL;
    if (state_out) *state_out = sb[rp + 2];
    if (starttime_out) {
        // After ") ", field 3 is state; skip 19 space-separated tokens (fields 3..21) to reach field 22 (starttime).
        const char *p = sb + rp + 2;
        for (int f = 0; f < 19; f++) {
            while (*p && *p != ' ') p++;
            while (*p == ' ') p++;
        }
        if (*p < '0' || *p > '9') return -EINVAL;
        *starttime_out = (uint64_t)k_atou(p);
    }
    return 0;
}

static inline uint32_t k_fold_starttime(uint64_t start_t) {
    uint32_t tag = (uint32_t)(start_t ^ (start_t >> 32));
    return tag ? tag : 1U;
}

static inline uint64_t k_self_shared_token(void) {
    static uint64_t cached_tok = 0;
    int me = (int)svc1(__NR_getpid, 0);
    if (me <= 0) me = 1;
    uint64_t tok = __atomic_load_n(&cached_tok, __ATOMIC_RELAXED);
    if (__builtin_expect((int)(uint32_t)(tok >> 32) == me && (uint32_t)tok != 0U, 1)) {
        return tok;
    }
    char st = 0;
    uint64_t start_t = 0;
    uint32_t tag = 1U;
    if (k_read_pid_stat(0, &st, &start_t) == 0) {
        tag = k_fold_starttime(start_t);
    }
    tok = ((uint64_t)(uint32_t)me << 32) | (uint64_t)tag;
    __atomic_store_n(&cached_tok, tok, __ATOMIC_RELAXED);
    return tok;
}

static inline int k_owner_is_dead_or_recycled(uint64_t owner_tok) {
    int pid = (int)(uint32_t)(owner_tok >> 32);
    uint32_t expected_tag = (uint32_t)(owner_tok & 0xFFFFFFFFULL);
    if (pid <= 1) return 0;
    long kr = svc2(__NR_kill, (long)pid, 0);
    if (kr == -ESRCH) return 1;
    // Issue #9 M-02(b): kill(pid, 0) == -EPERM means the process EXISTS (un-signalable UID/cap) -> ALIVE!
    char st = 0;
    uint64_t start_t = 0;
    int sr = k_read_pid_stat(pid, &st, &start_t);
    if (sr == -ENOENT) return 1;
    if (sr < 0) return 0; // Unreadable /proc/<pid>/stat (e.g. EACCES/hidepid) -> treat as alive, never steal!
    if (st == 'Z' || st == 'X') return 1;
    // Issue #9 M-02(a): PID recycled by a newer process -> starttime mismatch -> dead original owner!
    if (expected_tag != 0U && k_fold_starttime(start_t) != expected_tag) return 1;
    return 0;
}

static inline void k_lock_shared(volatile uint64_t *lk) {
    uint64_t me_tok = k_self_shared_token();
    unsigned int yields = 0;
    for (;;) {
        uint64_t exp = 0;
        if (__atomic_compare_exchange_n(lk, &exp, me_tok, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        for (int s = 0; s < 256; s++) {
            if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 0) break;
            __asm__ volatile("yield");
        }
        exp = 0;
        if (__atomic_compare_exchange_n(lk, &exp, me_tok, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        svc1(__NR_sched_yield, 0);
        yields++;
        if ((yields & 31U) == 0) {
            uint64_t owner = __atomic_load_n(lk, __ATOMIC_RELAXED);
            if (owner != 0 && owner != me_tok && k_owner_is_dead_or_recycled(owner)) {
                if (__atomic_compare_exchange_n(lk, &owner, me_tok, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    return;
                }
            }
        }
    }
}

static inline void k_unlock_shared(volatile uint64_t *lk) {
    __atomic_store_n(lk, 0ULL, __ATOMIC_RELEASE);
}

static inline void k_lock_shared_shield(volatile uint64_t *lk, uint64_t *old_mask) {
    *old_mask = k_async_sig_shield_enter();
    k_lock_shared(lk);
}

static inline void k_unlock_shared_shield(volatile uint64_t *lk, uint64_t old_mask) {
    k_unlock_shared(lk);
    k_async_sig_shield_exit(old_mask);
}

static inline void k_hex64(uint64_t v, char *buf) {
    static const char hex[] = "0123456789abcdef";
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 15; i >= 0; i--) { buf[2 + (15 - i)] = hex[(v >> (i * 4)) & 0xf]; }
    buf[18] = '\0';
}

#ifndef __NR_tkill
#define __NR_tkill 130
#endif
#ifndef __NR_rt_tgsigqueueinfo
#define __NR_rt_tgsigqueueinfo 240
#endif
#ifndef CLONE_PARENT_SETTID
#define CLONE_PARENT_SETTID 0x00100000
#endif
#ifndef CLONE_CHILD_CLEARTID
#define CLONE_CHILD_CLEARTID 0x00200000
#endif
#ifndef CLONE_CHILD_SETTID
#define CLONE_CHILD_SETTID 0x01000000
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef __NR_pwritev2
#define __NR_pwritev2 287
#endif

// --- Virtual Kernel Constants & State ---
#define VROOT_VERSION "4.4.2"
#define MAX_PATH 4096
#define CKPT_MAX_PATH 1024
#define MAX_VPROC_CMDS 64
#define MAX_VUNIX_MAPS 64
#define MAX_VNET_BOUND_PORTS 64
#ifndef MAX_VPIDS
#define MAX_VPIDS            64
#define MAX_VSPAIRS          64
#define MAX_CKPT_PROCS       16
#define MAX_TREE_SHARED      64
#define TREE_XFER_BUF_SZ     65536
#endif

struct vpid_entry {
    pid_t    host_pid;
    pid_t    vpid;
    pid_t    parent_vpid;
    pid_t    pgid_vpid;
    pid_t    sid_vpid;
    uint32_t flags;
};

struct vspair_entry {
    uint64_t pair_id;
    uint64_t ino0;
    uint64_t ino1;
    int32_t  type;
    int32_t  protocol;
};

enum {
    PTREE_IDLE    = 0,
    PTREE_FREEZE  = 1,
    PTREE_DUMP    = 2,
    PTREE_RELEASE = 3,
};

#ifndef CKPT_STAGE_FD_BASE
#define CKPT_STAGE_FD_BASE   512
#endif
#define MAX_CKPT_HOLDS       32
#define MAX_TREE_SOCKS       32
#define MAX_TREE_OFDS        64
#define MAX_TREE_OFD_TRACK   512

struct vwake_hold_hint {
    uint16_t local_port;
    uint16_t peer_port;
    uint16_t reattach_port;
    uint16_t _pad;
    uint64_t conn_id;
    uint64_t hold_token;
};

enum {
    XFER_EMPTY = 0,
    XFER_FULL  = 1,
    XFER_EOF   = 2,
    XFER_ERR   = 3,
    XFER_RETRY = 4,
};

struct ckpt_tree_ctl {
    volatile int32_t  phase;
    volatile int32_t  freeze_in_progress;
    volatile uint32_t expected_procs;
    volatile uint32_t parked_procs;
    volatile uint32_t dumped_procs;
    volatile uint32_t failed_procs;
    volatile uint32_t released_procs;
    volatile uint32_t restored_procs;
    volatile int32_t  active_dump_vpid;
    volatile int32_t  restore_failed;
    volatile int32_t  restore_fail_rc;
    volatile uint32_t vma_ready_procs;
    volatile uint32_t vma_mapped_procs;
    volatile uint32_t restore_go;
    volatile uint64_t ckpt_epoch;
    volatile uint64_t xfer_total_bytes;
    volatile uint64_t next_ofd_id;
    uint32_t          seen_pipe_cnt;
    uint32_t          seen_spair_cnt;
    uint32_t          seen_shma_cnt;
    uint32_t          seen_uniq_pipe_cnt;
    uint32_t          seen_uniq_spair_cnt;
    uint32_t          seen_uniq_shma_cnt;
    uint32_t          seen_uniq_sock_cnt;
    uint32_t          seen_ofd_track_cnt;
    uint32_t          seen_shared_ofd_cnt;
    uint32_t          hold_hint_cnt;
    uint64_t          seen_pipes[MAX_TREE_SHARED];
    uint64_t          seen_spairs[MAX_TREE_SHARED * 2];
    uint64_t          seen_shma[MAX_TREE_SHARED];
    uint64_t          seen_uniq_pipes[MAX_TREE_SHARED];
    uint64_t          seen_uniq_spairs[MAX_TREE_SHARED];
    uint64_t          seen_uniq_shma[MAX_TREE_SHARED];
    uint64_t          seen_uniq_socks[MAX_TREE_SOCKS];
    uint64_t          seen_ofd_ids[MAX_TREE_OFD_TRACK];
    uint8_t           seen_ofd_procs[MAX_TREE_OFD_TRACK];
    struct vwake_hold_hint hold_hints[MAX_CKPT_HOLDS];
    volatile uint32_t xfer_len;
    volatile uint32_t xfer_state;
    char              xfer_err_status[32];
    uint8_t           xfer_buf[TREE_XFER_BUF_SZ];
};
#define MAX_GUEST_MAPS 64
#define MAX_EXEC_ARGS 16384
#define MAX_EXEC_ENVS 4096
#define EXEC_STRBUF_MAX (2 * 1024 * 1024)
#define MAX_PORT_MAPS 32
#define MAX_LOOPBACK_PORTS 64
#define MAX_TRACKED_PIDS 512
#define MAX_VTIDS 256
#define MAX_BIND_MOUNTS 16
#define MAX_VSHM 32
#define MAX_VSHM_ATTACH 64
#define DEFAULT_PORT_OFFSET 10000
#define MAX_OVL_DIRS 64
#define MAX_OVL_SEEN 2048
#define OVL_SEEN_HT_MAX 65536
#define ALTSTACK_SZ (128 * 1024)
#define LOADER_STACK_SZ (256 * 1024)
#define GUEST_STACK_SZ (4 * 1024 * 1024)
#define VROOT_CKPT_SIG 63
#define VROOT_KILL_THREAD_SIG 64

struct port_map {
    uint16_t guest_port;
    uint16_t host_port;
    uint32_t bind_ip; // network byte order; default htonl(INADDR_LOOPBACK), 0 = INADDR_ANY
};

struct bind_mount {
    char guest_prefix[256];
    size_t guest_len;
    char host_prefix[MAX_PATH];
    int read_only;
};

#define MAX_VSHM_PIDS 64

struct vshm_entry {
    int in_use;
    int id;
    int key;
    size_t size;
    int nattch;
    int rmid;
    pid_t cpid;
    pid_t lpid;
    pid_t attach_pids[MAX_VSHM_PIDS];
    int attach_pid_count;
    char backing_path[MAX_PATH];
};

struct ovl_shm_state {
    uint64_t magic;
    volatile uint64_t gen;           // Incremented atomically on ANY OverlayFS mutation across ALL processes
    volatile uint32_t has_whiteouts; // 0 = zero .wh.* whiteout/opaque files exist in upper/
    uint32_t _pad;
};
#define OVL_SHM_MAGIC 0x56524F544F564C31ULL

struct vproc_cmd_entry {
    pid_t    host_pid;
    uint16_t len;
    uint8_t  has_exe_stat;
    uint8_t  _pad0;
    uint32_t virt_euid;
    uint32_t virt_egid;
    uint64_t exe_dev;
    uint64_t exe_ino;
    char     exe_guest[256];
    char     exe_host[512];
    char     data[512];
};

#define MAX_VUNIX_PEERS 32
#define MAX_VUNIX_SCM   16

struct vunix_scm_entry {
    pid_t host_pid;
    uid_t vuid;
    gid_t vgid;
};

struct vunix_map {
    char host_path[108];
    char guest_path[108];
    int  is_bound;
    pid_t bind_host_pid;
};

struct vunix_peer_entry {
    char  host_path[108];
    pid_t client_host_pid;
    uid_t client_vuid;
    gid_t client_vgid;
};

struct vnet_bound_entry {
    uint16_t port;
    uint16_t _pad;
    uint32_t ip; // network byte order
};

struct vkernel_state {
    char hostname[65];
    pid_t init_pid;
    int port_map_count;
    struct port_map port_maps[MAX_PORT_MAPS];
    int allow_loopback_count;
    uint16_t allow_loopback[MAX_LOOPBACK_PORTS];
    int bind_count;
    struct bind_mount binds[MAX_BIND_MOUNTS];
    uint32_t vnet_ip;
    volatile uint64_t shm_lock __attribute__((aligned(64)));
    char _pad_shm[56];
    int next_shmid;
    struct vshm_entry shms[MAX_VSHM];
    struct ovl_shm_state direct_ovl_shm;
    int debug;
    int trace;
    int no_rewrite;
    int force_vhl;
    int anon_exec;
    int gpu;
    int sandbox;
    int sandbox_mode;
    int no_net;
    int no_dns_remap;
    int read_only;
    int pids_limit;
    volatile uint64_t pids_lock __attribute__((aligned(64)));
    char _pad_pids[56];
    int tracked_pid_count;
    pid_t tracked_pids[MAX_TRACKED_PIDS];
    volatile uint64_t cmd_lock __attribute__((aligned(64)));
    char _pad_cmd[56];
    struct vproc_cmd_entry vproc_cmds[MAX_VPROC_CMDS];
    volatile uint64_t unix_lock __attribute__((aligned(64)));
    char _pad_unix[56];
    int unix_map_next;
    struct vunix_map vunix_maps[MAX_VUNIX_MAPS];
    pid_t sandbox_sup_pid;
    int unix_peer_next;
    struct vunix_peer_entry vunix_peers[MAX_VUNIX_PEERS];
    int unix_scm_next;
    struct vunix_scm_entry vunix_scms[MAX_VUNIX_SCM];
    volatile uint64_t vnet_lock __attribute__((aligned(64)));
    char _pad_vnet[56];
    int vnet_bound_next;
    struct vnet_bound_entry vnet_bound[MAX_VNET_BOUND_PORTS];
    volatile uint64_t vpid_lock __attribute__((aligned(64)));
    char _pad_vpid[56];
    int32_t next_vpid;
    struct vpid_entry vpids[MAX_VPIDS];
    volatile uint64_t spair_lock __attribute__((aligned(64)));
    char _pad_spair[56];
    uint64_t next_spair_id;
    struct vspair_entry spairs[MAX_VSPAIRS];
    struct ckpt_tree_ctl tree __attribute__((aligned(64)));
};
#define VKERNEL_INIT_PID_OFF 68

struct vshm_attach {
    void *addr;
    size_t size;
    int shmid;
};

struct v_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

struct ovl_dir_slot {
    int in_use;
    int fd;
    int lower_fd;
    int phase;
    int is_opaque;
    int open_lower;
    int bind_idx;
    char guest_path[MAX_PATH];
    int seen_count;
    int seen_cap;
    uint64_t *seen_ext;
    uintptr_t seen_ext_lo;
    uintptr_t seen_ext_hi;
    uint64_t seen_hashes[MAX_OVL_SEEN];
};

struct guest_map {
    void *addr;
    size_t len;
};

// --- Shared Globals (defined in src/main.c) ---
extern struct vkernel_state *g_vstate;

// Supervisor-only (-sandbox / RET_TRACE) -EINTR retry allowlist for POSIX syscalls that
// never return EINTR natively but can be interrupted in kernel wait_for_completion_interruptible()
// during SECCOMP_RET_USER_NOTIF when a non-SA_RESTART signal arrives.
// Strictly excludes interruptible syscalls: openat, connect, send*, recv*, ioctl, flock, fcntl.
static inline int vk_eintr_retry_allowed(long nr) {
    switch (nr) {
    case __NR_kill:
    case __NR_tgkill:
    case __NR_newfstatat:
    case __NR_statx:
    case __NR_faccessat:
    case __NR_faccessat2:
    case __NR_readlinkat:
    case __NR_statfs:
    case __NR_mkdirat:
    case __NR_unlinkat:
    case __NR_renameat:
    case __NR_renameat2:
    case __NR_symlinkat:
    case __NR_linkat:
    case __NR_fchmodat:
    case __NR_fchmodat2:
    case __NR_fchownat:
    case __NR_utimensat:
        return 1;
    default:
        return 0;
    }
}

static inline long svc_no_eintr6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    long r = real_svc6(nr, a0, a1, a2, a3, a4, a5);
    if (__builtin_expect(r == -EINTR, 0) && g_vstate && g_vstate->sandbox && vk_eintr_retry_allowed(nr)) {
        do {
            r = real_svc6(nr, a0, a1, a2, a3, a4, a5);
        } while (r == -EINTR);
    }
    return r;
}
static inline long svc_no_eintr2(long nr, long a0, long a1) { return svc_no_eintr6(nr, a0, a1, 0, 0, 0, 0); }
static inline long svc_no_eintr3(long nr, long a0, long a1, long a2) { return svc_no_eintr6(nr, a0, a1, a2, 0, 0, 0); }
static inline long svc_no_eintr4(long nr, long a0, long a1, long a2, long a3) { return svc_no_eintr6(nr, a0, a1, a2, a3, 0, 0); }
static inline long svc_no_eintr5(long nr, long a0, long a1, long a2, long a3, long a4) { return svc_no_eintr6(nr, a0, a1, a2, a3, a4, 0); }
extern struct ovl_shm_state *g_ovl_shm;
extern struct vshm_attach g_shm_attaches[MAX_VSHM_ATTACH];
extern volatile int g_shm_att_lock;
extern char g_rootfs[MAX_PATH];
extern size_t g_rootfs_len;
extern char g_upper[MAX_PATH];
extern size_t g_upper_len;
extern char g_meta_dir[MAX_PATH];
extern size_t g_meta_dir_len;
__attribute__((weak)) char g_dedup_dir[MAX_PATH] = {0};
__attribute__((weak)) size_t g_dedup_dir_len = 0;

static inline const char *vroot_meta_base(size_t *len_out) {
    if (g_meta_dir_len > 0) {
        if (len_out) *len_out = g_meta_dir_len;
        return g_meta_dir;
    }
    if (len_out) *len_out = g_upper_len;
    return g_upper;
}
extern char g_sock_dir[128];
extern int g_sock_dir_ephemeral;
extern struct ovl_dir_slot g_ovl_dirs[MAX_OVL_DIRS];
extern volatile int g_ovl_dir_active;
extern volatile int g_ovl_lock;
extern size_t g_page_size;

static inline uintptr_t k_page_down(uintptr_t a) {
    return a & ~(uintptr_t)(g_page_size - 1);
}

static inline uintptr_t k_page_up(uintptr_t a) {
    return (a + (uintptr_t)(g_page_size - 1)) & ~(uintptr_t)(g_page_size - 1);
}
extern char g_current_exe[MAX_PATH];
extern char g_current_exe_host[MAX_PATH];
extern uint64_t g_current_exe_dev;
extern uint64_t g_current_exe_ino;
extern int g_current_exe_has_stat;
extern char g_current_cmdline[4096];
extern size_t g_current_cmdline_len;
extern uid_t g_host_uid;
extern gid_t g_host_gid;
extern uid_t g_virt_uid, g_virt_euid, g_virt_suid;
extern gid_t g_virt_gid, g_virt_egid, g_virt_sgid;
extern struct guest_map g_guest_maps[MAX_GUEST_MAPS];
extern int g_guest_map_count;
extern uint8_t *g_altstack_mem;
extern uint8_t *g_loader_stack_mem;
extern char g_exec_host_path[MAX_PATH];
extern char g_exec_guest_path[MAX_PATH];
extern void *g_exec_stage_buf;
extern size_t g_exec_stage_sz;
extern char **g_exec_argv;
extern char **g_exec_envp;
extern char **g_exec_guest_argv;
extern char **g_exec_guest_envp;
extern int g_exec_argc_cap;
extern int g_exec_argc;
extern int g_exec_envc;

// --- src/overlayfs.c ---
void ovl_init_shm(void);
void ovl_bump_gen(void);
void ovl_mark_has_whiteouts(void);
void ovl_pcache_reset(void);
int is_host_passthrough(const char *guest_path);
int host_to_guest(const char *host, char *guest, size_t gsz);
int is_rootfs_guest_path(const char *guest);
int is_overlay_path(const char *guest);
int is_vroot_hl_path(const char *gpath);
int ovl_is_host_vhl_path(const char *hpath);
int is_vroot_internal_sidecar(const char *gpath);
void ovl_hl_backing_path(uint64_t hl_ino, char *out, size_t osz);
void ovl_join(const char *base, size_t blen, const char *guest, char *out, size_t osz);
int ovl_lstat_exists(const char *hpath, struct stat *st_out);
int ovl_is_opaque_dir(const char *guest_dir);
int ovl_is_hidden_lower(const char *guest);
void ovl_mkdir_parents(const char *upper_path);
void ovl_clear_whiteout(const char *guest);
void ovl_create_whiteout(const char *guest);
int ovl_copy_fd_data(int sfd, int dfd);
int ovl_copy_up(const char *guest, int skip_file_contents);
int ovl_parse_dedup_target(const char *tgt, size_t tlen, char *rel_out, size_t rsz);
int ovl_is_dedup_gpath(const char *gpath);
int ovl_dedup_backing_path(const char *gpath, char *out, size_t osz);
int ovl_resolve_dedup_lower(const char *lo_path, char *out, size_t osz);
int ovl_is_dedup_pointer_at(int dirfd, const char *name);
void ovl_dir_close_slot(int fd);
void ovl_dir_dup_slot(int oldfd, int newfd);
void ovl_dir_track(int fd, const char *guest, int open_lower);
int ovl_has_child_bind(const char *guest_dir);
int ovl_seen_has(struct ovl_dir_slot *s, const char *name);
void ovl_seen_add(struct ovl_dir_slot *s, const char *name);
void ovl_seen_add_hash(struct ovl_dir_slot *s, uint64_t h);
void ovl_mark_opaque(const char *guest_dir);
int ovl_parent_exists(const char *guest);
int ovl_dir_is_empty(const char *guest_dir);
void ovl_rm_whiteouts_in_dir(const char *up_dir);
int ovl_copy_up_tree(const char *guest, int depth);
void ovl_atfork_reset_child(void);
void guest_to_host(const char *guest, char *host, size_t hsz);
int get_dirfd_guest_path(int dirfd, char *guest_dir, size_t gsz);
int ovl_is_internal_lower_fd(int fd);
int resolve_path(int dirfd, const char *in_path, char *host_out, size_t host_sz,
                 char *guest_out, size_t guest_sz, int follow_last);
int resolve_path_openat2(int dirfd, const char *in_path, uint64_t resolve_flags,
                         char *host_out, size_t host_sz,
                         char *guest_out, size_t guest_sz, int follow_last);
void remap_unix_path(const char *guest_path, char *out, size_t outsz);

// --- src/vproc.c ---
#define VPROC_DIR_ROOT 1
#define VPROC_DIR_TASK 2
void vproc_dir_reset(void);
void vproc_dir_track(int fd);
void vproc_dir_track_kind(int fd, int kind);
void vproc_dir_dup_slot(int oldfd, int newfd);
void vproc_dir_close(int fd);
int vproc_dir_is_tracked(int fd);
int vproc_pid_in_container(long pid);
int vproc_check_guest_path(const char *guest_path);
long vproc_getdents64(int fd, void *user_buf, size_t user_sz);
int vproc_try_open_virtual(const char *guest_path, const char *host_path, long open_flags);
int vproc_is_maps_path(const char *path);
void vproc_record_cmdline(char *const argv[], int argc);
void vproc_publish_creds(void);
void vproc_record_exe(const char *guest_exe, const char *host_exe);
int vproc_lookup_exe(long target_host_pid, char *out_guest, size_t gsz,
                     char *out_host, size_t hsz,
                     uint64_t *dev_out, uint64_t *ino_out, int *has_stat_out);
int vproc_lookup_creds(pid_t host_pid, uid_t *uid_out, gid_t *gid_out);

// --- src/vtid.c ---
void vtid_reset_on_fork_or_exec(void);
int32_t vtid_main_vtid(void);
int32_t vtid_main_host_tid(void);
int32_t vtid_current(void);
int32_t vtid_to_host(int32_t vtid);
int vtid_lookup_own_host(int32_t vtid, int32_t *host_out);
int32_t vtid_from_host(int32_t host_tid);
int vtid_reserve_slot(uint64_t clear_child_tid, int32_t *vtid_out, uint64_t *gen_out,
                      volatile int32_t **host_tid_ptr_out, uint64_t **boot_buf_out);
void vtid_commit_or_abort_slot(int slot, int32_t expected_vtid, uint64_t expected_gen, int32_t host_tid);
void vtid_set_clear_child_tid(uint64_t ctid_addr);
int vtid_lookup_by_host_for_ckpt(int32_t host_tid, int32_t *vtid_out, uint64_t *ctid_out);
void vtid_restore_begin(int32_t main_vtid, int32_t main_host_tid, uint64_t main_ctid, int32_t max_vtid);
int vtid_restore_worker(int32_t vtid, int32_t host_tid, uint64_t ctid);
int vtid_current_slot(void);
void vtid_set_slot_altstack(int slot, uint64_t sp, uint64_t size, int32_t flags);
void vtid_set_guest_altstack(uint64_t sp, uint64_t size, int32_t flags);
int vtid_get_guest_altstack_by_host(int32_t host_tid, uint64_t *sp_out, uint64_t *size_out, int32_t *flags_out);
int vtid_snapshot_live_vtids(int32_t *out_vtids, int max_out);
uintptr_t vtid_boot_altstack_for_slot(int slot);
int vtid_is_boot_altstack(uintptr_t addr);
int vtid_is_boot_altstack_vma(uintptr_t start, uintptr_t end);
int vtid_boot_altstack_bounds(uintptr_t *lo_out, uintptr_t *hi_out);

// --- src/sandbox.c ---
#define SANDBOX_MODE_DEFAULT 0
#define SANDBOX_MODE_STRICT  1
#define SANDBOX_MODE_AUDIT   2
int enter_sandbox_supervisor(int no_net, int sandbox_mode);
int install_hardened_fast_filter(int no_net);
int sandbox_kernel_supported(void);
int vroot_probe_kernel(void);

// --- src/elf_loader.c ---
void debug_segv_handler(int sig, siginfo_t *info, void *uctx);
void kill_sibling_thread_handler(int sig);
void __attribute__((noreturn)) in_process_execve_trampoline(void);
int stage_execve(const char *guest_path, char *const argv[], char *const envp[]);

// --- src/vkernel.c ---
long vroot_dispatch_core(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                         int is_fast_path, int *need_fallback, ucontext_t *uc);
void vroot_sigsys_handler(int sig, siginfo_t *info, void *uctx);
void vroot_sigsys_handler_c(int sig, siginfo_t *info, void *uctx);
int install_vroot_seccomp(void);
void vkernel_on_exec_devfull(void);
void vkernel_on_exec_vopath_sym(void);
int vkernel_is_devfull_fd(int fd);
long vkernel_open_virtual_devfull(long flags);
void vkernel_mark_devfull_fd(int fd);
void vkernel_clear_devfull_fd(int fd);
void vkernel_detach_shm_on_exec(void);
void vkernel_install_vseccomp_trap(void);
void vroot_ckpt_reset_on_exec(void);
int ckpt_is_restore_stack_addr(uintptr_t addr);
void vkernel_reset_sigactions_on_exec(void);
int vkernel_ckpt_get_sigaction(int sig, void *ka_out);
void vkernel_ckpt_set_sigaction(int sig, const void *ka_in);
void vkernel_mark_guest_altstack_used(void);
int vroot_vma_overlaps_protected(uintptr_t start, uintptr_t end);
void vmeta_reset_local_lock(void);
void vseccomp_reset_lock(void);
void vroot_rewriter_reset_lock(void);
void vroot_exec_stage_reset_lock(void);
pid_t vpid_from_host(pid_t hpid);
pid_t vpid_to_host(pid_t vpid);
int vpid_is_tracked_host(pid_t hpid);
int vpid_snapshot_tree(struct vpid_entry *out, int max_n);
int vpid_host_is_zombie(pid_t hpid);
void vpid_reset_for_restore(pid_t init_hpid, int32_t next_vpid);
int vpid_register_restored(pid_t hpid, pid_t vpid, pid_t parent_vpid, pid_t pgid_vpid, pid_t sid_vpid);
void vspair_record(uint64_t ino0, uint64_t ino1, int type, int proto);
void vspair_record_with_id(uint64_t pair_id, uint64_t ino0, uint64_t ino1, int type, int proto);
int vspair_lookup_ino(uint64_t ino, uint64_t *pair_id_out, uint32_t *end_out, int *type_out, int *proto_out);
uint64_t vofd_alloc_id(void);
uint64_t vofd_get(int fd);
void vofd_set(int fd, uint64_t id);
void vofd_assign_new(int fd);
void vofd_dup(int oldfd, int newfd);
void vofd_clear(int fd);
void vofd_on_exec(void);
long vk_handle_mmap(long a0, long a1, long a2, long a3, long a4, long a5);
long vk_mmap_shmanon(long a0, long a1, long a2, long a3, long a4, long a5);

// --- src/vmeta.c (Dynamic Auto-Growing Persistent Virtual Ownership, Mode & Hardlink Store) ---
#define VMETA_HAS_UID     1U
#define VMETA_HAS_GID     2U
#define VMETA_HAS_MODE    4U
#define VMETA_HAS_HL      8U
#define VMETA_IS_HL_INODE 16U
#define VMETA_HL_INO_BASE 0x0000800000000001ULL
void vmeta_init(void);
void vmeta_init_ro(void);
void vmeta_swap(const char *g1, const char *g2);
void vmeta_swap_locked(const char *g1, const char *g2);
int vmeta_internal_fd(void);
int vmeta_is_internal_vma(uintptr_t start, uintptr_t end);
int vmeta_has_entries(void);
int vmeta_has_hl(void);
int vmeta_hl_is_locked(void);
int vmeta_is_writable_ready(void);
int vmeta_ever_had_hl(void);
int vmeta_hl_path_ok(const char *gpath);
int vmeta_parse_hl_gpath(const char *gpath, uint64_t *ino_out);
uint64_t vmeta_hl_lookup_path(const char *gpath);
int vmeta_hl_has_subtree(const char *gpath);
int vmeta_lookup_ext(const char *gpath, uint32_t *uid_out, uint32_t *gid_out,
                     uint32_t *mode_out, uint32_t *flags_out,
                     uint64_t *hl_ino_out, uint64_t *hl_nlink_out);
uint64_t vmeta_hl_lock_enter(void);
void vmeta_hl_lock_exit(uint64_t saved_mask);
int vmeta_hl_reserve_slots_locked(uint32_t needed);
int vmeta_hl_can_rename_locked(const char *old_gpath, const char *new_gpath, int is_exchange);
uint64_t vmeta_hl_lookup_path_locked(const char *gpath);
uint64_t vmeta_hl_alloc_ino_locked(void);
int vmeta_hl_promote_and_link_locked(const char *g1, const char *g2, uint64_t new_ino);
int vmeta_hl_add_link_locked(const char *g2, uint64_t hl_ino);
uint64_t vmeta_hl_unlink_locked(const char *gpath);
uint64_t vmeta_rename_hl_locked(const char *old_gpath, const char *new_gpath);
void vmeta_set_owner_locked(const char *gpath, uid_t uid, gid_t gid);
void vmeta_set_owner_ex_locked(const char *gpath, uid_t uid, gid_t gid, int is_dir);
void vmeta_set_mode_locked(const char *gpath, uint32_t mode_bits);
void vmeta_set_owner(const char *gpath, uid_t uid, gid_t gid);
void vmeta_set_owner_ex(const char *gpath, uid_t uid, gid_t gid, int is_dir);
void vmeta_set_mode(const char *gpath, uint32_t mode_bits);
int vmeta_lookup(const char *gpath, uint32_t *uid_out, uint32_t *gid_out,
                 uint32_t *mode_out, uint32_t *flags_out);
void vmeta_delete(const char *gpath);
void vmeta_rename(const char *old_gpath, const char *new_gpath);

// --- src/vseccomp.c (Userspace cBPF VM for Guest seccomp & PR_SET_NO_NEW_PRIVS) ---
int vseccomp_active(void);
int vseccomp_get_mode(void);
long vseccomp_prctl_nnp(int is_set, long a1, long a2, long a3, long a4);
long vseccomp_prctl_set(long mode, void *uargs);
long vseccomp_syscall(unsigned int op, unsigned int flags, void *uargs);
long vseccomp_rt_sigaction(const void *act, void *oldact, size_t sigsetsize);
void vseccomp_reset_sigsys_on_exec(void);
int vseccomp_check(uint64_t nr, long a0, long a1, long a2, long a3, long a4, long a5,
                   uint64_t ip, ucontext_t *uc, long *out_ret);

// --- src/rewriter.c (ARM64 Dynamic Binary Syscall Rewriting / Zero-SIGSYS) ---
#define RW_VK_STACK_SLOTS     64
#define RW_VK_STACK_USABLE    262144U
#define RW_VK_STACK_SZ        262144U
#define RW_MAX_ISLANDS        64
#define RW_CLASS_FALLBACK     0
#define RW_CLASS_FAST         1
#define RW_CLASS_LEAF         2
#define RW_CLASS_EXEC_HOOK    3
#define RW_CLASS_SECCOMP_GATE 4

extern uint8_t g_syscall_class[512];
extern uint8_t g_vk_stack_used[64];
extern uintptr_t g_vk_stack_arena;
extern size_t g_vk_stack_stride;
extern uintptr_t g_self_lo;
extern uintptr_t g_self_hi;
extern uintptr_t g_pt_scratch_lo;
extern uintptr_t g_pt_scratch_hi;
extern volatile uint64_t g_rw_patched_sites;
extern volatile uint64_t g_rw_fast_hits;

extern uint32_t vroot_island_hdr_template[];
extern uint32_t vroot_stub_template[];
extern void vroot_rewriter_bridge(void);

void vroot_init_self_bounds(void);
void vroot_rewriter_init(void);
void vroot_rewriter_on_guest_seccomp(void);
void vroot_rewriter_reset_on_exec(void);
size_t vroot_rewrite_region_prot(uintptr_t start, size_t len, int restore_prot);
size_t vroot_rewrite_region(uintptr_t start, size_t len);
struct rw_dispatch_ctx {
    int need_fallback;
    int _pad;
    uintptr_t stub_ret;
};

long vroot_rewriter_dispatch(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                             struct rw_dispatch_ctx *ctx);
long vk_do_mmap(long addr, long len, long prot, long flags, long fd, long offset);
int vroot_rw_island_count(void);
uintptr_t vroot_rw_island_base(int idx);
uint32_t vroot_rw_island_size(void);
void vroot_rw_register_restored_island(uintptr_t base);
void vroot_rw_register_anon_elf(uintptr_t vma_lo, uintptr_t vma_hi, size_t map_off,
                                int use_vaddr, uintptr_t load_bias, int fd, size_t file_sz);
long vroot_rw_handle_mprotect(long a0, long a1, long a2);
long vroot_rw_handle_mremap(long a0, long a1, long a2, long a3, long a4);
void vroot_rw_invalidate_anon_range(uintptr_t lo, uintptr_t hi);

// --- src/checkpoint.c (Rootless Live Checkpoint & Restore / Mini-CRIU) ---
extern char g_ckpt_ctl_path[MAX_PATH];
extern char g_restore_img_path[MAX_PATH];
extern int g_restore_fd;
extern uint16_t g_vwake_reattach_port;
extern uintptr_t g_vgpu_icd_table;
void vroot_snapshot_host_vmas(void);
void vroot_ckpt_signal_handler(int sig, siginfo_t *info, void *uctx);
void vroot_ckpt_call_on_stack(ucontext_t *uc, uintptr_t sp_top, void (*fn)(ucontext_t *));
void ckpt_tree_wait_freeze_at_clone(ucontext_t *uc);
void ckpt_wait_uc_push(ucontext_t *uc);
void ckpt_wait_uc_pop(void);
void ckpt_wait_uc_reset_all(void);
void __attribute__((noreturn)) in_process_restore_trampoline(void);

#endif // VROOT_H
