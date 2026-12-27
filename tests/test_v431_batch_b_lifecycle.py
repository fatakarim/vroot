#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""v4.3.1 Batch B security & lifecycle PoC tests (#5/#6/#16/#25, #13/#23/#24/#26, #9/#10/#11/#12/#21/#28, #17/#27)."""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402

VROOT_BIN = REPO_ROOT / "vroot"
VWAKE_BIN = REPO_ROOT / "vwake"
VGPUD_BIN = REPO_ROOT / "vgpud"
VGPU_ICD = REPO_ROOT / "libvulkan_vroot.so"


def _probe_kernel():
    try:
        r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip().startswith("{"):
            return json.loads(r.stdout.strip())
    except Exception:
        pass
    return {}


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = int(s.getsockname()[1])
    s.close()
    return p


PROBE_STATIC_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;

#define __NR_renameat   38
#define __NR_linkat     37
#define __NR_unlinkat   35
#define __NR_mkdirat    34
#define __NR_openat     56
#define __NR_close      57
#define __NR_lseek      62
#define __NR_read       63
#define __NR_write      64
#define __NR_newfstatat 79
#define __NR_fstat      80
#define __NR_exit       93
#define __NR_exit_group 94
#define __NR_set_tid_address 96
#define __NR_nanosleep  101
#define __NR_rt_sigaction 134
#define __NR_rt_sigprocmask 135
#define __NR_rt_sigreturn 139
#define __NR_sigaltstack 132
#define __NR_tkill      130
#define __NR_getpid     172
#define __NR_gettid     178
#define __NR_socket     198
#define __NR_setsockopt 208
#define __NR_bind       200
#define __NR_listen     201
#define __NR_accept     202
#define __NR_munmap     215
#define __NR_clone      220
#define __NR_mmap       222
#define __NR_mprotect   226
#define __NR_wait4      260

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_RDWR          2
#define O_CREAT         0100
#define O_TRUNC         01000
#define O_DIRECTORY     040000
#define O_CLOEXEC       02000000
#define SEEK_SET        0
#define PROT_READ       1
#define PROT_WRITE      2
#define PROT_EXEC       4
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_ANONYMOUS   0x20
#define SIGCHLD         17
#define SIGALRM         14
#define SIG_UNBLOCK     1
#define SA_ONSTACK      0x08000000UL
#define SA_RESTORER     0x04000000UL
#define SA_SIGINFO      0x00000004UL
#define SS_DISABLE      2
#define CLONE_VM        0x00000100UL
#define CLONE_FS        0x00000200UL
#define CLONE_FILES     0x00000400UL
#define CLONE_SIGHAND   0x00000800UL
#define CLONE_THREAD    0x00010000UL
#define CLONE_SETTLS    0x00080000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define AF_INET         2
#define SOCK_STREAM     1
#define SOL_SOCKET      1
#define SO_REUSEADDR    2

struct k_stat {
    u64 st_dev;
    u64 st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u64 __pad1;
    i64 st_size;
    int st_blksize;
    int __pad2;
    i64 st_blocks;
    i64 st_atime_sec;
    i64 st_atime_nsec;
    i64 st_mtime_sec;
    i64 st_mtime_nsec;
    i64 st_ctime_sec;
    i64 st_ctime_nsec;
    u32 __unused[2];
};

typedef struct {
    void *ss_sp;
    int ss_flags;
    int _pad;
    u64 ss_size;
} k_stack_t;

struct k_sigaction {
    u64 sa_handler_u64;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

struct k_ucontext {
    u64 uc_flags;
    void *uc_link;
    k_stack_t uc_stack;
    u64 uc_sigmask;
};

struct k_timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct k_sockaddr_in {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    unsigned char sin_zero[8];
};

static inline long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
        : "memory", "cc");
    return x0;
}
static inline long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static inline long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static inline long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static inline long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }
static inline long sc5(long n, long a0, long a1, long a2, long a3, long a4) { return sc6(n, a0, a1, a2, a3, a4, 0); }

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void clear_icache(unsigned long lo, unsigned long hi) {
    for (unsigned long p = lo & ~63UL; p < hi; p += 64) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (unsigned long p = lo & ~63UL; p < hi; p += 64) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void wstr(const char *s) { sc3(__NR_write, 1, (long)s, slen(s)); }
static void wi64(long v) {
    char b[32]; int i = 0;
    if (v < 0) { sc3(__NR_write, 1, (long)"-", 1); v = -v; }
    if (v == 0) { sc3(__NR_write, 1, (long)"0", 1); return; }
    unsigned long uv = (unsigned long)v;
    while (uv > 0) { b[i++] = (char)('0' + (uv % 10)); uv /= 10; }
    while (i > 0) { sc3(__NR_write, 1, (long)&b[--i], 1); }
}
static void fmt_idx_path(char *out, const char *pfx, int idx) {
    int n = 0;
    while (pfx[n]) { out[n] = pfx[n]; n++; }
    char d[16]; int di = 0;
    int v = idx;
    if (v == 0) d[di++] = '0';
    else while (v > 0) { d[di++] = (char)('0' + (v % 10)); v /= 10; }
    while (di > 0) out[n++] = d[--di];
    out[n] = '\0';
}

__attribute__((naked)) static void sig_restorer(void) {
    __asm__ volatile("mov x8, #139\n svc #0\n");
}

static volatile int g_sig_hits = 0;
static volatile int g_sig_bad_uc = 0;
static void sigalrm_handler(int sig, void *si, void *uctx) {
    (void)sig; (void)si;
    struct k_ucontext *uc = (struct k_ucontext *)uctx;
    if (uc && (uc->uc_stack.ss_flags & SS_DISABLE) == 0 && uc->uc_stack.ss_sp != 0) {
        g_sig_bad_uc = 1;
    }
    __atomic_add_fetch(&g_sig_hits, 1, 0);
}

static volatile int g_thread_ok = 0;
static volatile int g_thread_bad_alt = 0;

static void thread_entry(void *arg) {
    int mode = (int)(long)arg;
    k_stack_t oss;
    oss.ss_sp = (void *)0xdeadbeefULL;
    oss.ss_flags = 0;
    oss.ss_size = 999;
    if (sc2(__NR_sigaltstack, 0, (long)&oss) == 0) {
        if ((oss.ss_flags & SS_DISABLE) == 0 || oss.ss_sp != 0) {
            g_thread_bad_alt = 1;
        }
    }
    if (mode == 1) {
        struct k_timespec ts = { 0, 20000000L };
        sc2(__NR_nanosleep, (long)&ts, 0);
    } else {
        (void)sc1(__NR_gettid, 0);
    }
    __atomic_add_fetch(&g_thread_ok, 1, 0);
    sc1(__NR_exit, 0);
    for (;;) {}
}

__attribute__((naked)) static long spawn_thread(unsigned long flags, void *sp_top,
                                                void (*fn)(void *), void *arg, int *ctid) {
    /* x0=flags, x1=sp_top, x2=fn, x3=arg, x4=ctid */
    __asm__ volatile(
        "sub x1, x1, #32\n"
        "stp x2, x3, [x1]\n"
        "mov x2, #0\n"
        "mov x3, #0\n"
        "mov x8, #220\n"
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldp x9, x0, [sp]\n"
        "add sp, sp, #32\n"
        "br x9\n"
        "1: ret\n"
    );
}

static volatile int g_stack0_ran = 0;
static int test_thread_lifecycle(void) {
    struct k_sigaction sa;
    for (unsigned long i = 0; i < sizeof(sa); i++) ((unsigned char *)&sa)[i] = 0;
    sa.sa_handler_u64 = (u64)sigalrm_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    sa.sa_restorer = (u64)sig_restorer;
    if (sc4(__NR_rt_sigaction, SIGALRM, (long)&sa, 0, 8) != 0) return 10;

    unsigned long stack_sz = 16384;
    long pool = sc6(__NR_mmap, 0, 74 * stack_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pool < 0) return 11;

    /* 1. Rapid clone + tkill(SIGALRM) before/during child startup */
    g_thread_ok = 0;
    for (int i = 0; i < 16; i++) {
        int ctid = 1;
        void *sp = (void *)(pool + (unsigned long)(i + 1) * stack_sz);
        long tid = spawn_thread(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                                CLONE_THREAD | CLONE_CHILD_CLEARTID, sp, thread_entry, (void *)0L, &ctid);
        if (tid <= 0) return 12;
        (void)sc2(__NR_tkill, tid, SIGALRM);
        while (__atomic_load_n(&ctid, 2) != 0) sc2(__NR_nanosleep, (long)&(struct k_timespec){0, 200000L}, 0);
    }

    /* 2. >64 concurrent threads forcing .L_sig_direct + stack altstack check */
    g_thread_ok = 0;
    static int ctids[72];
    for (int i = 0; i < 72; i++) {
        ctids[i] = 1;
        void *sp = (void *)(pool + (unsigned long)(i + 1) * stack_sz);
        long tid = spawn_thread(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                                CLONE_THREAD | CLONE_CHILD_CLEARTID, sp, thread_entry, (void *)1L, &ctids[i]);
        if (tid <= 0) return 13;
    }
    for (int i = 0; i < 72; i++) {
        while (__atomic_load_n(&ctids[i], 2) != 0) sc2(__NR_nanosleep, (long)&(struct k_timespec){0, 1000000L}, 0);
    }
    if (g_thread_ok != 72 || g_thread_bad_alt || g_sig_bad_uc) return 14;

    /* 3. Bare CLONE_VM with stack=0 must be rejected (-EINVAL) */
    long bare = sc6(__NR_clone, CLONE_VM | SIGCHLD, 0, 0, 0, 0, 0);
    if (bare >= 0) {
        if (bare == 0) sc1(__NR_exit_group, 0);
        return 15;
    }

    /* 4. CLONE_THREAD with stack=0 exits cleanly without touching g_vk_stack_arena */
    int ztid = 1;
    long c0 = sc6(__NR_clone, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                  CLONE_THREAD | CLONE_CHILD_CLEARTID, 0, 0, 0, (long)&ztid, 0);
    if (c0 < 0) return 16;
    if (c0 == 0) {
        __atomic_store_n(&g_stack0_ran, 1, 3);
        sc1(__NR_exit, 0);
        for (;;) {}
    }
    while (__atomic_load_n(&ztid, 2) != 0) sc2(__NR_nanosleep, (long)&(struct k_timespec){0, 500000L}, 0);
    if (!g_stack0_ran) return 17;

    sc2(__NR_munmap, pool, 74 * stack_sz);
    wstr("THREAD_SAFE_OK hits="); wi64(g_sig_hits); wstr("\n");
    return 0;
}

static int test_vhl_open_fd_ckpt(void) {
    int fd0 = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/hl_src.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd0 < 0) return 20;
    sc3(__NR_write, fd0, (long)"PRE_", 4);
    sc1(__NR_close, fd0);

    if (sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/hl_src.txt", AT_FDCWD, (long)"/tmp/hl_link.txt", 0) != 0) return 21;
    int hfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/hl_link.txt", O_RDWR, 0);
    if (hfd < 0) return 22;
    sc3(__NR_lseek, hfd, 4, SEEK_SET);
    int rfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/vhl_ready", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (rfd >= 0) { sc3(__NR_write, rfd, (long)"1", 1); sc1(__NR_close, rfd); }

    /* Wait until restore sets trigger file /tmp/vhl_go */
    for (int w = 0; w < 200; w++) {
        int gfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/vhl_go", O_RDONLY, 0);
        if (gfd >= 0) { sc1(__NR_close, gfd); break; }
        sc2(__NR_nanosleep, (long)&(struct k_timespec){0, 50000000L}, 0);
    }
    sc3(__NR_write, hfd, (long)"POST_RESTORE", 12);
    sc1(__NR_close, hfd);

    int sfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/hl_src.txt", O_RDONLY, 0);
    if (sfd < 0) return 23;
    char buf[32]; long nr = sc3(__NR_read, sfd, (long)buf, 31);
    sc1(__NR_close, sfd);
    if (nr != 16) return 24;
    buf[nr] = '\0';
    if (!streq(buf, "PRE_POST_RESTORE")) return 25;
    wstr("VHL_OPEN_FD_OK="); wstr(buf); wstr("\n");
    return 0;
}

static int test_vhl_dir_rename_big_and_bind_exdev(void) {
    if (sc3(__NR_mkdirat, AT_FDCWD, (long)"/opt/bigdir", 0755) != 0) return 30;
    char p1[64], p2[64];
    for (int i = 0; i < 600; i++) {
        fmt_idx_path(p1, "/opt/bigdir/a_", i);
        fmt_idx_path(p2, "/opt/bigdir/b_", i);
        int fd = (int)sc4(__NR_openat, AT_FDCWD, (long)p1, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 31;
        sc3(__NR_write, fd, (long)"X", 1);
        sc1(__NR_close, fd);
        if (sc5(__NR_linkat, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, 0) != 0) return 32;
    }
    if (sc4(__NR_renameat, AT_FDCWD, (long)"/opt/bigdir", AT_FDCWD, (long)"/opt/bigdir2") != 0) return 33;

    /* Verify entry #599 remains hardlinked after directory rename AND vmeta growth past 512 */
    int wfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/opt/bigdir2/a_599", O_RDWR | O_TRUNC, 0644);
    if (wfd < 0) return 34;
    sc3(__NR_write, wfd, (long)"BIG600", 6);
    sc1(__NR_close, wfd);
    int rfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/opt/bigdir2/b_599", O_RDONLY, 0);
    if (rfd < 0) return 35;
    char rb[16]; long nr = sc3(__NR_read, rfd, (long)rb, 15);
    sc1(__NR_close, rfd);
    if (nr != 6) return 36;
    rb[6] = '\0';
    if (!streq(rb, "BIG600")) return 37;

    /* Renaming an overlay dir with HL children onto a bind mount must fail -EXDEV (-18) */
    long bret = sc4(__NR_renameat, AT_FDCWD, (long)"/opt/bigdir2", AT_FDCWD, (long)"/mnt_bind/bigdir2");
    if (bret != -18) return 38;

    wstr("BIG_DIR_RENAME_OK\n");
    return 0;
}

static int test_shmanon_mfd_exec_and_a5(void) {
    /* Non-page-aligned offset with MAP_SHARED|MAP_ANONYMOUS must fail -EINVAL (-22) */
    long bad = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, 0, 123);
    if (bad != -22) return 40;

    /* Non-(-1) fd=0 with PROT_EXEC must still use shmanon memfd with MFD_EXEC */
    long m = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED | MAP_ANONYMOUS, 0, 0);
    if (m < 0 && m > -4096) return 41;
    volatile u32 *code = (volatile u32 *)(u64)m;
    /* ARM64: mov w0, #42; ret -> 0x52800540, 0xd65f03c0 */
    code[0] = 0x52800540U;
    code[1] = 0xd65f03c0U;
    code[64] = 0;
    clear_icache((unsigned long)m, (unsigned long)(m + 16));
    int (*fn)(void) = (int (*)(void))(u64)m;
    if (fn() != 42) return 42;

    long pid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) return 43;
    if (pid == 0) {
        code[64] = 777U;
        sc1(__NR_exit_group, 0);
    }
    int wst = 0;
    sc4(__NR_wait4, pid, (long)&wst, 0, 0);
    if (code[64] != 777U) return 44;

    wstr("SHMANON_EXEC_OK\n");
    return 0;
}

static int test_mtree_vwake_server(const char *port_s) {
    int port = 0;
    for (int i = 0; port_s[i]; i++) port = port * 10 + (port_s[i] - '0');
    int sfd = (int)sc3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) return 50;
    int one = 1;
    sc5(__NR_setsockopt, sfd, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one));
    struct k_sockaddr_in sa;
    for (unsigned long i = 0; i < sizeof(sa); i++) ((unsigned char *)&sa)[i] = 0;
    sa.sin_family = AF_INET;
    sa.sin_port = (u16)(((port & 0xff) << 8) | ((port >> 8) & 0xff));
    sa.sin_addr = 0x0100007fU;
    if (sc3(__NR_bind, sfd, (long)&sa, sizeof(sa)) != 0) return 51;
    if (sc2(__NR_listen, sfd, 16) != 0) return 52;

    int cfd = (int)sc4(__NR_accept, sfd, 0, 0, 0);
    if (cfd < 0) return 54;

    /* Fork worker AFTER accept(): worker owns accepted connection cfd (tested via tree_checkpoint_child),
     * while parent owns listening sfd and idles so MTREE has 2 distinct procs with non-duplicate FDs! */
    long cpid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (cpid < 0) return 53;
    if (cpid > 0) {
        sc1(__NR_close, cfd);
        for (;;) sc2(__NR_nanosleep, (long)&(struct k_timespec){1, 0}, 0);
    }
    sc1(__NR_close, sfd);
    for (;;) {
        char buf[64];
        long r = sc3(__NR_read, cfd, (long)buf, sizeof(buf));
        if (r <= 0) break;
        sc3(__NR_write, cfd, (long)"MTREE:", 6);
        sc3(__NR_write, cfd, (long)buf, r);
    }
    return 0;
}

static void c_main(long *sp);
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl c_main\n");
}
__attribute__((used)) static void c_main(long *sp) {
    int argc = (int)sp[0];
    const char **argv = (const char **)(sp + 1);
    int rc = 1;
    if (argc >= 2) {
        if (streq(argv[1], "threads")) rc = test_thread_lifecycle();
        else if (streq(argv[1], "vhl_fd")) rc = test_vhl_open_fd_ckpt();
        else if (streq(argv[1], "big_dir")) rc = test_vhl_dir_rename_big_and_bind_exdev();
        else if (streq(argv[1], "shmanon")) rc = test_shmanon_mfd_exec_and_a5();
        else if (streq(argv[1], "mtree_vwake") && argc >= 3) rc = test_mtree_vwake_server(argv[2]);
    }
    sc1(__NR_exit_group, rc);
    for (;;) {}
}
"""


RO_SO_C = r"""
#include <stdint.h>
__attribute__((section(".rodata.magic")))
const uint32_t ro_svc_magic[4] = { 0xd4000001u, 0xd4000001u, 0x12345678u, 0xdeadbeefu };

__attribute__((noinline)) uint32_t read_ro_magic(uint32_t *out0, uint32_t *out1) {
    *out0 = ro_svc_magic[0];
    *out1 = ro_svc_magic[1];
    return ro_svc_magic[0] ^ ro_svc_magic[2];
}
"""

RO_HOST_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    void *h = dlopen("/lib/libtest_ro.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen fail: %s\n", dlerror()); return 1; }
    typedef uint32_t (*fn_t)(uint32_t *, uint32_t *);
    fn_t fn = (fn_t)dlsym(h, "read_ro_magic");
    const uint32_t *rm = (const uint32_t *)dlsym(h, "ro_svc_magic");
    if (!fn || !rm) { fprintf(stderr, "dlsym fail\n"); return 2; }

    uint32_t a = 0, b = 0;
    uint32_t x0 = fn(&a, &b);
    if (a != 0xd4000001u || b != 0xd4000001u || x0 != (0xd4000001u ^ 0x12345678u)) {
        fprintf(stderr, "initial rodata corrupt: %08x %08x %08x\n", a, b, x0);
        return 3;
    }

    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return 4;
    char line[512];
    uintptr_t lo = 0, hi = 0;
    uintptr_t target = (uintptr_t)rm;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) == 3) {
            if (target >= (uintptr_t)s && target < (uintptr_t)e) {
                lo = (uintptr_t)s;
                hi = (uintptr_t)e;
                if (strstr(line, "libtest_ro.so") != NULL) {
                    fprintf(stderr, "VMA remained file-backed under --anon-exec: %s", line);
                    fclose(fp);
                    return 5;
                }
                break;
            }
        }
    }
    fclose(fp);
    if (!lo || hi <= lo) { fprintf(stderr, "VMA for ro_svc_magic not found\n"); return 6; }

    if (mprotect((void *)lo, hi - lo, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect RW");
        return 7;
    }
    if (mprotect((void *)lo, hi - lo, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect RX");
        return 8;
    }

    uint32_t a2 = 0, b2 = 0;
    uint32_t x2 = fn(&a2, &b2);
    if (a2 != 0xd4000001u || b2 != 0xd4000001u || x2 != (0xd4000001u ^ 0x12345678u)) {
        fprintf(stderr, "rodata clobbered by mprotect(PROT_EXEC): %08x %08x %08x\n", a2, b2, x2);
        return 9;
    }
    printf("ANON_SO_RODATA_OK %08x\n", x2);
    return 0;
}
"""


class TestV431BatchBLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vroot_batchb_poc_")
        td = Path(cls._td.name)
        cls.cc = shutil.which("clang") or shutil.which("gcc")
        cls.has_cc = bool(cls.cc and VROOT_BIN.exists())
        cls.probe_bin = td / "probe"
        cls.ro_so = td / "libtest_ro.so"
        cls.ro_host = td / "ro_host"
        if cls.has_cc:
            (td / "probe.c").write_text(PROBE_STATIC_C, encoding="utf-8")
            subprocess.check_call(
                [cls.cc, "-O2", "-nostdlib", "-static", "-fno-builtin", "-mno-outline-atomics",
                 "-Wl,-z,max-page-size=16384",
                 str(td / "probe.c"), "-o", str(cls.probe_bin)],
                timeout=30,
            )
            (td / "ro_so.c").write_text(RO_SO_C, encoding="utf-8")
            ro_built = False
            for ro_flag in (["-Wl,--no-rosegment"], ["-Wl,-z,noseparate-code"], []):
                r_so = subprocess.run(
                    [cls.cc, "-O2", "-shared", "-fPIC", *ro_flag, "-Wl,-z,max-page-size=16384",
                     str(td / "ro_so.c"), "-o", str(cls.ro_so)],
                    capture_output=True, text=True, timeout=30,
                )
                if r_so.returncode == 0:
                    ro_built = True
                    break
            if not ro_built:
                raise RuntimeError(f"failed building ro_so: {r_so.stderr}")
            (td / "ro_host.c").write_text(RO_HOST_C, encoding="utf-8")
            subprocess.check_call(
                [cls.cc, "-O2", "-Wl,-z,max-page-size=16384", str(td / "ro_host.c"), "-ldl", "-o", str(cls.ro_host)],
                timeout=30,
            )

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _mk_rf(self, td: Path):
        rf = td / "rootfs"
        up = td / "upper"
        meta = td / "meta"
        bind_dir = td / "bind_ext"
        for d in (rf / "bin", rf / "lib", rf / "opt", rf / "tmp", rf / "mnt_bind", up, meta, bind_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(meta, 0o700)
        shutil.copy2(self.probe_bin, rf / "bin" / "probe")
        return rf, up, meta, bind_dir

    def test_1_trampoline_clone_sigmask_guard_pages_and_stack0(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_b1_") as td_s:
            rf, up, meta, _ = self._mk_rf(Path(td_s))
            r = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta), str(rf), "/bin/probe", "threads"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            self.assertIn("THREAD_SAFE_OK", r.stdout)

    def test_2_open_vhl_fd_ckpt_restore_and_big_dir_rename_vmeta(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        vhl_env = dict(os.environ)
        vhl_env["VROOT_FORCE_VHL"] = "1"
        with tempfile.TemporaryDirectory(prefix="vroot_b2_") as td_s:
            td = Path(td_s)
            rf, up, meta, bind_dir = self._mk_rf(td)
            r_big = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                 "--bind", f"{bind_dir}:/mnt_bind", str(rf), "/bin/probe", "big_dir"],
                capture_output=True, text=True, env=vhl_env, timeout=30,
            )
            self.assertEqual(r_big.returncode, 0, f"rc={r_big.returncode} out={r_big.stdout!r} err={r_big.stderr!r}")
            self.assertIn("BIG_DIR_RENAME_OK", r_big.stdout)

            # Open .vroot_hl/<16hex> FD across checkpoint & restore
            rf2, up2, meta2, _ = self._mk_rf(td / "c2")
            ctl = td / "ckpt.ctl"
            done = td / "ckpt.ctl.done"
            img = td / "vhl_fd.vckpt"
            out_log = td / "guest.out"
            with open(out_log, "wb") as lf:
                proc = subprocess.Popen(
                    [str(VROOT_BIN), "--upper", str(up2), "--meta-dir", str(meta2),
                     "--ckpt-ctl", str(ctl), str(rf2), "/bin/probe", "vhl_fd"],
                    stdout=lf, stderr=subprocess.STDOUT, env=vhl_env,
                )
            try:
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not (up2 / "tmp" / "vhl_ready").exists():
                    time.sleep(0.02)
                self.assertTrue((up2 / "tmp" / "vhl_ready").exists(), "guest never reached vhl_ready")
                done.unlink(missing_ok=True)
                ctl.write_text(f"{img}\n")
                os.kill(proc.pid, 63)
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not done.exists():
                    time.sleep(0.01)
                self.assertTrue(done.exists() and done.read_text().startswith("OK"), done.read_text() if done.exists() else "no done")
            finally:
                try:
                    proc.kill()
                    proc.wait(timeout=5)
                except Exception:
                    pass

            (up2 / "tmp" / "vhl_go").write_text("1")
            r_res = None
            for _ in range(6):
                r_res = subprocess.run(
                    [str(VROOT_BIN), "--upper", str(up2), "--meta-dir", str(meta2),
                     "--restore", str(img), str(rf2)],
                    capture_output=True, text=True, env=vhl_env, timeout=15,
                )
                if r_res.returncode != 75:
                    break
            self.assertEqual(r_res.returncode, 0, f"restore rc={r_res.returncode} out={r_res.stdout!r} err={r_res.stderr!r}")
            self.assertIn("VHL_OPEN_FD_OK=PRE_POST_RESTORE", r_res.stdout)

    def test_3_gpu_resume_no_literal_file_and_mtree_vwake_hold(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        # Part A (#28): late VROOT_CKPT_SIG while ckpt.ctl contains GPU_RESUME must not create ./GPU_RESUME
        with tempfile.TemporaryDirectory(prefix="vroot_b3a_") as td_s:
            td = Path(td_s)
            rf, up, meta, _ = self._mk_rf(td)
            cwd_dir = up / "tmp" / "cwd_test"
            cwd_dir.mkdir(parents=True, exist_ok=True)
            ctl = td / "ckpt.ctl"
            done = td / "ckpt.ctl.done"
            proc = subprocess.Popen(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                 "--workdir", "/tmp/cwd_test", "--ckpt-ctl", str(ctl),
                 str(rf), "/bin/probe", "vhl_fd"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not (up / "tmp" / "vhl_ready").exists():
                    time.sleep(0.02)
                done.unlink(missing_ok=True)
                ctl.write_text("GPU_RESUME\n")
                os.kill(proc.pid, 63)
                time.sleep(0.15)
                self.assertFalse((cwd_dir / "GPU_RESUME").exists(), "GPU_RESUME created literal file in CWD")
                self.assertFalse(done.exists(), f"GPU_RESUME wrote unexpected status: {done.read_text() if done.exists() else ''}")
            finally:
                proc.kill()
                proc.wait(timeout=5)

        # Part B (#11): MTREE VW_HOLD forwarding + reattach across parent+child tree
        if not VWAKE_BIN.exists():
            self.skipTest("vwake missing")
        with tempfile.TemporaryDirectory(prefix="vroot_b3b_") as td_s:
            td = Path(td_s)
            rf, up, meta, _ = self._mk_rf(td)
            be_port = _free_port()
            reattach_port = _free_port()
            ctl = td / "ckpt.ctl"
            done = td / "ckpt.ctl.done"
            img = td / "mtree_hold.vckpt"

            # Stand-in reattach listener mimicking vwake VWH1 handshake
            reattach_conns = []
            rsrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            rsrv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rsrv.bind(("127.0.0.1", reattach_port))
            rsrv.listen(4)
            rsrv.settimeout(5.0)
            r_ev = threading.Event()

            def _accept_reattach():
                try:
                    conn, _ = rsrv.accept()
                    hdr = conn.recv(32)
                    if hdr[:4] == b"VWH1":
                        conn.sendall(b"VWOK")
                    reattach_conns.append((conn, hdr))
                except OSError:
                    pass
                finally:
                    r_ev.set()

            rt = threading.Thread(target=_accept_reattach, daemon=True)
            rt.start()

            proc_log = td / "mtree_proc.log"
            rest_log = td / "mtree_rest.log"
            with open(proc_log, "wb") as plf:
                proc = subprocess.Popen(
                    [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                     "--ckpt-ctl", str(ctl), "--pid1", str(rf), "/bin/probe", "mtree_vwake", str(be_port)],
                    stdout=plf, stderr=subprocess.STDOUT,
                )
            cli = None
            restored = None
            try:
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl:
                    try:
                        cli = socket.create_connection(("127.0.0.1", be_port), timeout=0.5)
                        break
                    except OSError:
                        time.sleep(0.02)
                self.assertIsNotNone(cli, "mtree_vwake backend did not listen")
                # Allow guest accept() + child fork before firing checkpoint
                time.sleep(0.15)
                laddr = cli.getsockname()
                peer = cli.getpeername()
                for _attempt in range(15):
                    done.unlink(missing_ok=True)
                    # Notice: cli connected to guest backend -> guest local is peer[1], peer is laddr[1]
                    ctl.write_text(
                        f"{img}\nVW_HOLD {reattach_port} {peer[1]} {laddr[1]} 1234abcd fedcba9876543210\n"
                    )
                    os.kill(proc.pid, 63)
                    dl = time.monotonic() + 2.0
                    while time.monotonic() < dl and not done.exists():
                        time.sleep(0.01)
                    if done.exists() and done.read_text().startswith("OK procs=2"):
                        break
                self.assertTrue(done.exists() and done.read_text().startswith("OK procs=2"),
                                f"expected MTREE checkpoint status, got: {done.read_text() if done.exists() else 'timeout'}")
                proc.kill()
                proc.wait(timeout=5)
                cli.close()
                cli = None

                # Restore MTREE with --vwake-reattach; reattach socket must connect back to rsrv!
                for _ in range(6):
                    r_ev.clear()
                    with open(rest_log, "wb") as rlf:
                        restored = subprocess.Popen(
                            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                             "--pid1", "--vwake-reattach", str(reattach_port), "--restore", str(img), str(rf)],
                            stdout=rlf, stderr=subprocess.STDOUT,
                        )
                    if r_ev.wait(timeout=3.0) and reattach_conns:
                        break
                    rc_chk = restored.poll()
                    if rc_chk == 75:
                        restored = None
                        continue
                    break
                rlog_txt = rest_log.read_text(errors="replace") if rest_log.exists() else ""
                self.assertEqual(len(reattach_conns), 1, f"MTREE VW_HOLD socket did not reattach: {rlog_txt!r}")
                rconn, rhdr = reattach_conns[0]
                self.assertEqual(rhdr[:4], b"VWH1")
                rconn.sendall(b"PING")
                rconn.settimeout(3.0)
                echo = b""
                while len(echo) < 10:
                    chunk = rconn.recv(32)
                    if not chunk:
                        break
                    echo += chunk
                self.assertEqual(echo, b"MTREE:PING")
            finally:
                for c, _ in reattach_conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                rsrv.close()
                if cli is not None:
                    cli.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if restored is not None and restored.poll() is None:
                    restored.kill()
                    restored.wait(timeout=5)

    def test_4_vwake_broken_freeze_recovery_and_savepoint_gpu_guards(self):
        if not VWAKE_BIN.exists():
            self.skipTest("vwake unavailable")
        # Part A (#10): Corrupt frozen image resets has_frozen_img and allows cold wake recovery
        with tempfile.TemporaryDirectory(prefix="vroot_b4a_") as td_s:
            td = Path(td_s)
            lp = _free_port()
            bp = _free_port()
            ckpt_ctl = td / "ckpt.ctl"
            ckpt_done = td / "ckpt.ctl.done"
            freeze_img = td / "idle.img"
            be_script = td / "be.py"
            be_script.write_text(
                f"import http.server, signal\n"
                f"def on_63(s, f):\n"
                f"  p = open({str(ckpt_ctl)!r}).read().splitlines()[0].strip()\n"
                f"  open(p, 'wb').write(b'BAD_FROZEN_DATA')\n"
                f"  open({str(ckpt_done)!r}, 'w').write('OK mock=1\\n')\n"
                f"signal.signal(63, on_63)\n"
                f"class H(http.server.BaseHTTPRequestHandler):\n"
                f"  def log_message(self, *a): pass\n"
                f"  def do_GET(self):\n"
                f"    self.send_response(200); self.end_headers(); self.wfile.write(b'COLD_OK')\n"
                f"http.server.ThreadingHTTPServer(('127.0.0.1', {bp}), H).serve_forever()\n",
                encoding="utf-8",
            )
            bad_restore = td / "bad_restore.py"
            bad_restore.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")

            vw_log = td / "vw.log"
            with open(vw_log, "wb") as vlf:
                vw = subprocess.Popen(
                    [str(VWAKE_BIN), "--host", "127.0.0.1", "--port", str(lp), "--backend-port", str(bp),
                     "--idle", "0", "--idle-freeze", "0.3", "--idle-freeze-ctl", str(ckpt_ctl),
                     "--idle-freeze-img", str(freeze_img), "--idle-freeze-cpu-ticks", "1000000",
                     "--idle-freeze-io-bytes", "-1", "--ready-timeout", "5",
                     "--", sys.executable, str(be_script), "---", sys.executable, str(bad_restore)],
                    stdout=vlf, stderr=subprocess.STDOUT,
                )
            try:
                # Wait until vwake binds lp before connecting
                dl_lp = time.monotonic() + 3.0
                s1 = None
                while time.monotonic() < dl_lp:
                    try:
                        s1 = socket.create_connection(("127.0.0.1", lp), timeout=5.0)
                        break
                    except OSError:
                        time.sleep(0.02)
                self.assertIsNotNone(s1, "vwake failed to bind listen port")
                # 1. Cold wake -> COLD_OK
                def _recv_all(sock):
                    chunks = []
                    while True:
                        d = sock.recv(4096)
                        if not d:
                            break
                        chunks.append(d)
                    return b"".join(chunks)

                with s1:
                    s1.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    data1 = _recv_all(s1)
                self.assertIn(b"COLD_OK", data1)

                # 2. Wait for idle-freeze to produce freeze_img
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not freeze_img.exists():
                    time.sleep(0.05)
                self.assertTrue(freeze_img.exists(), "vwake did not enter auto-frozen state")

                # 3. Trigger wake against failing bad_restore -> 502 + unlinks broken freeze_img
                with socket.create_connection(("127.0.0.1", lp), timeout=5.0) as s:
                    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    data2 = _recv_all(s)
                self.assertIn(b"502 Bad Gateway", data2)
                time.sleep(0.1)
                self.assertFalse(freeze_img.exists(), "vwake failed to unlink corrupt idle_freeze_img")

                # 4. Next request must recover cleanly via COLD wake -> COLD_OK!
                with socket.create_connection(("127.0.0.1", lp), timeout=5.0) as s:
                    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    data3 = _recv_all(s)
                self.assertIn(b"COLD_OK", data3)
            finally:
                vw.terminate()
                try:
                    vw.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    vw.kill()
                    vw.wait(timeout=5)

        # Part B (#9/#12): vrun wake --gpu --idle-freeze rejected cleanly + _validate_savepoint_bundle ckpt_gpu check
        r_reject = subprocess.run(
            [sys.executable, str(REPO_ROOT / "vrun.py"), "wake", "--image", "alpine:latest",
             "-p", str(_free_port()), "--backend-port", str(_free_port()),
             "--gpu", "--idle-freeze", "1.0"],
            capture_output=True, text=True, timeout=10,
        )
        # Even if alpine isn't pulled, only skip if alpine missing; when pulled it returns 2
        if "not found" not in r_reject.stderr and "pull" not in r_reject.stderr.lower():
            self.assertNotEqual(r_reject.returncode, 0)
            self.assertIn("--idle-freeze is not supported together with --gpu", r_reject.stderr)

        with tempfile.TemporaryDirectory(prefix="vroot_b4b_") as td_s:
            td = Path(td_s)
            fake_vgdir = Path(tempfile.mkdtemp(prefix="vg-b4b-"))
            marker = fake_vgdir / "stale.sock"
            marker.write_text("stale")
            sf = td / "state.json"
            sf.write_text(json.dumps({"vgpud_pid": 9999999, "vgpu_dir": str(fake_vgdir)}))
            try:
                vrun._cleanup_container_vgpu_from_sf(sf)
                self.assertFalse(fake_vgdir.exists(), "dead-PID vgpu_dir was not cleaned up")
            finally:
                shutil.rmtree(fake_vgdir, ignore_errors=True)

            # Verify ckpt_gpu manifest validation catches missing / unexpected ckpt_gpu.img
            sp_dir = td / "sp1"
            (sp_dir / "upper").mkdir(parents=True)
            (sp_dir / "meta").mkdir(parents=True)
            (sp_dir / "rw").mkdir(parents=True)
            (td / "fake_rootfs").mkdir()
            import tests.test_lab_exp17_time_travel as exp17_mod  # noqa: E402
            vckpt = sp_dir / "process.vckpt"
            vckpt.write_bytes(exp17_mod._build_valid_test_ckpt_v7() if hasattr(exp17_mod, "_build_valid_test_ckpt_v7") else b"")
            if vckpt.stat().st_size > 0:
                st_f = sp_dir / "state.json"
                st_f.write_text(json.dumps({"name": "c1", "rootfs": str(td / "fake_rootfs")}))
                (sp_dir / "ckpt_gpu.img").write_bytes(b"TAMPER")
                payload = {
                    "id": "sp1",
                    "container": "c1",
                    "process_vckpt": {"size": vckpt.stat().st_size, "sha256": hashlib.sha256(vckpt.read_bytes()).hexdigest()},
                    "state_json": {"size": st_f.stat().st_size, "sha256": hashlib.sha256(st_f.read_bytes()).hexdigest()},
                    "trees": {"upper": [], "meta": [], "rw": []},
                }
                (sp_dir / "manifest.json").write_text(json.dumps({
                    "version": 1, "payload": payload, "payload_sha256": vrun._canonical_json_sha256(payload),
                }))
                with self.assertRaises(RuntimeError):
                    vrun._validate_savepoint_bundle(sp_dir, expected_container="c1")

    def test_5_shmanon_mfd_exec_a5_and_anon_exec_so_rodata_mprotect(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_b5_") as td_s:
            rf, up, meta, _ = self._mk_rf(Path(td_s))
            r1 = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta), str(rf), "/bin/probe", "shmanon"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r1.returncode, 0, f"rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}")
            self.assertIn("SHMANON_EXEC_OK", r1.stdout)

            # Part B (#27): Dynamic .so with merged R+E .rodata containing 0xd4000001 under --anon-exec + mprotect(RW->RX)
            shutil.copy2(self.ro_host, rf / "bin" / "ro_host")
            shutil.copy2(self.ro_so, rf / "lib" / "libtest_ro.so")
            ld_glibc = Path("/lib/ld-linux-aarch64.so.1")
            if ld_glibc.exists():
                shutil.copy2(os.path.realpath(ld_glibc), rf / "lib" / "ld-linux-aarch64.so.1")
            cmd = [str(VROOT_BIN), "--anon-exec", "--upper", str(up), "--meta-dir", str(meta)]
            for d in ("/system", "/apex", "/lib64", "/usr", "/lib/aarch64-linux-gnu"):
                if os.path.isdir(d):
                    cmd.extend(["--bind", f"{os.path.realpath(d)}:{d}:ro"])
            cmd.extend([str(rf), "/bin/ro_host"])
            r2 = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            self.assertEqual(r2.returncode, 0, f"rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}")
            self.assertIn("ANON_SO_RODATA_OK c6345679", r2.stdout)


if __name__ == "__main__":
    unittest.main()
