#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""v4.3.2 Batch 2 ARM64 security & checkpoint regression tests.

Covers:
1. Shared OFD deduplication (intra-process dup3 + MTREE fork) without __NR_kcmp.
2. MTREE inherited TCP (no SO_REUSEPORT) & AF_UNIX listening sockets.
3. Intra-process & MTREE deduplicated eventfd / timerfd / epoll state.
4. Main thread + cloned worker sigaltstack / SA_ONSTACK & SS_DISABLE boot_ss restore.
5. True MAP_SHARED regular-file persistence & ERR_UNSUPPORTED_MAP_SHARED fail-closed.
6. F-04 per-store HMAC-SHA256 verification (restore/rewind/wake) & legacy policy.
"""
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

VROOT_BIN = REPO_ROOT / "vroot"
VRUN_PY = REPO_ROOT / "vrun.py"
CKPT_CRC_OFF = struct.calcsize("<Q8I6I1024s1024s65s3s")


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = int(s.getsockname()[1])
    s.close()
    return p


def _probe_kernel() -> dict:
    try:
        r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip().startswith("{"):
            return json.loads(r.stdout.strip())
    except Exception:
        pass
    return {}


PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;

#define __NR_eventfd2       19
#define __NR_epoll_create1  20
#define __NR_epoll_ctl      21
#define __NR_epoll_pwait    22
#define __NR_dup3           24
#define __NR_ftruncate      46
#define __NR_openat         56
#define __NR_close          57
#define __NR_pipe2          59
#define __NR_lseek          62
#define __NR_read           63
#define __NR_write          64
#define __NR_timerfd_create 85
#define __NR_timerfd_settime 86
#define __NR_timerfd_gettime 87
#define __NR_exit           93
#define __NR_exit_group     94
#define __NR_nanosleep      101
#define __NR_tgkill         131
#define __NR_sigaltstack    132
#define __NR_rt_sigaction   134
#define __NR_rt_sigreturn   139
#define __NR_getpid         172
#define __NR_gettid         178
#define __NR_socket         198
#define __NR_bind           200
#define __NR_listen         201
#define __NR_accept         202
#define __NR_connect        203
#define __NR_setsockopt     208
#define __NR_clone          220
#define __NR_mmap           222
#define __NR_msync          227
#define __NR_wait4          260
#define __NR_memfd_create   279

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_RDWR          2
#define O_CREAT         0100
#define O_TRUNC         01000
#define SEEK_CUR        1
#define SEEK_SET        0
#define PROT_READ       1
#define PROT_WRITE      2
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_ANONYMOUS   0x20
#define MS_SYNC         4

#define CLOCK_MONOTONIC 1
#define EPOLLIN         1
#define EPOLL_CTL_ADD   1

#define SIGUSR1         10
#define SIGCHLD         17
#define SA_ONSTACK      0x08000000UL
#define SA_RESTORER     0x04000000UL
#define SA_SIGINFO      0x00000004UL
#define SS_DISABLE      2

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL

#define AF_UNIX         1
#define AF_INET         2
#define SOCK_STREAM     1
#define SOL_SOCKET      1
#define SO_REUSEADDR    2

struct k_timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct k_itimerspec {
    struct k_timespec it_interval;
    struct k_timespec it_value;
};

struct k_epoll_event {
    u32 events;
    u32 _pad;
    u64 data_u64;
};

typedef struct {
    void *ss_sp;
    i32 ss_flags;
    i32 _pad;
    u64 ss_size;
} k_stack_t;

struct k_sigaction {
    u64 sa_handler_u64;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

struct k_sockaddr_in {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    unsigned char sin_zero[8];
};

struct k_sockaddr_un {
    u16 sun_family;
    char sun_path[108];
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

static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void wr_str(int fd, const char *s) { (void)sc3(__NR_write, fd, (long)s, (long)slen(s)); }
static void wr_u64(int fd, u64 v) {
    char b[24]; int i = 0;
    if (v == 0) b[i++] = '0';
    else { char r[24]; int k = 0; while (v) { r[k++] = (char)('0' + (v % 10)); v /= 10; } while (k--) b[i++] = r[k]; }
    (void)sc3(__NR_write, fd, (long)b, i);
}
static u64 parse_u64(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (u64)(*s - '0'); s++; }
    return v;
}
static u16 bswap16(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static void sleep_ms(long ms) {
    struct k_timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    (void)sc2(__NR_nanosleep, (long)&ts, 0);
}
static int touch(const char *path) {
    long fd = sc4(__NR_openat, AT_FDCWD, (long)path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    (void)sc3(__NR_write, fd, (long)"1", 1);
    (void)sc1(__NR_close, fd);
    return 0;
}
static void wait_file_exists(const char *path) {
    for (;;) {
        long fd = sc4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
        if (fd >= 0) { (void)sc1(__NR_close, fd); break; }
        sleep_ms(10);
    }
}

__attribute__((naked)) static void sig_restorer(void) {
    __asm__ volatile("mov x8, #139\n svc #0\n");
}

static volatile u64 g_main_sig_sp = 0;
static volatile u64 g_main_sig_cnt = 0;
static volatile u64 g_wrk_sig_sp = 0;
static volatile u64 g_wrk_sig_cnt = 0;
static volatile i32 g_main_tid_expected = 0;
static volatile i32 g_wrk_tid_expected = 0;

static void usr1_handler(int sig, void *info, void *uctx) {
    (void)sig; (void)info; (void)uctx;
    volatile char marker = 0;
    u64 sp_val = (u64)&marker;
    i32 tid = (i32)sc1(__NR_gettid, 0);
    if (tid == g_main_tid_expected) {
        g_main_sig_sp = sp_val;
        __atomic_store_n(&g_main_sig_cnt, 1, __ATOMIC_RELEASE);
    } else if (tid == g_wrk_tid_expected) {
        g_wrk_sig_sp = sp_val;
        __atomic_store_n(&g_wrk_sig_cnt, 1, __ATOMIC_RELEASE);
    }
}

static volatile i32 g_wrk_started = 0;
static volatile i32 g_wrk_phase2_req = 0;
static volatile i32 g_wrk_phase2_done = 0;
static volatile i32 g_wrk_stop = 0;
static volatile u64 g_wrk_alt_base = 0;
static volatile i32 g_wrk_use_custom_alt = 1;
static volatile u64 g_wrk_oss_sp = 0;
static volatile u64 g_wrk_oss_sz = 0;
static volatile i32 g_wrk_oss_flags = -1;
static volatile i32 g_wrk_ctid = 0;

static void __attribute__((noreturn, used)) worker_fn(void) {
    g_wrk_tid_expected = (i32)sc1(__NR_gettid, 0);
    if (g_wrk_use_custom_alt) {
        k_stack_t ss = { (void *)g_wrk_alt_base, 0, 0, 32768ULL };
        (void)sc2(__NR_sigaltstack, (long)&ss, 0);
    }
    __atomic_store_n(&g_wrk_started, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_wrk_phase2_req, __ATOMIC_ACQUIRE)) {
        sleep_ms(5);
    }
    k_stack_t oss = { 0, -1, 0, 0 };
    (void)sc2(__NR_sigaltstack, 0, (long)&oss);
    g_wrk_oss_sp = (u64)oss.ss_sp;
    g_wrk_oss_sz = oss.ss_size;
    g_wrk_oss_flags = oss.ss_flags;
    __atomic_store_n(&g_wrk_phase2_done, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_wrk_stop, __ATOMIC_ACQUIRE)) {
        sleep_ms(5);
    }
    sc1(__NR_exit, 0);
    for (;;) {}
}

__attribute__((naked)) static long clone_worker(void *stack_top, volatile i32 *ctid) {
    /* a0=stack_top, a1=ctid */
    __asm__ volatile(
        "mov x4, x1\n"              /* ctid -> x4 */
        "mov x1, x0\n"              /* child stack -> x1 */
        "movz x0, #0x0f00\n"        /* CLONE_VM|FS|FILES|SIGHAND (0x0f00) */
        "movk x0, #0x0021, lsl #16\n" /* |CLONE_THREAD|CLONE_CHILD_CLEARTID (0x00210000) */
        "mov x2, #0\n"
        "mov x3, #0\n"
        "mov x8, #220\n"
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl worker_fn\n"
        "1:\n"
        "ret\n"
    );
}

static int mode_ofd_intra(void) {
    long fd1 = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/ofd_intra.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd1 < 0) return 10;
    long fd2 = sc3(__NR_dup3, fd1, 10, 0);
    if (fd2 != 10) return 11;
    if (sc3(__NR_write, fd1, (long)"AAA", 3) != 3) return 12;
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    if (sc3(__NR_write, fd2, (long)"BBB", 3) != 3) return 13;
    long off1 = sc3(__NR_lseek, fd1, 0, SEEK_CUR);
    long off2 = sc3(__NR_lseek, fd2, 0, SEEK_CUR);
    (void)sc3(__NR_lseek, fd1, 0, SEEK_SET);
    char buf[32];
    for (int i = 0; i < 32; i++) buf[i] = 0;
    long rd = sc3(__NR_read, fd1, (long)buf, 16);
    wr_str(1, "INTRA_OFF1="); wr_u64(1, (u64)off1);
    wr_str(1, " INTRA_OFF2="); wr_u64(1, (u64)off2);
    wr_str(1, " DATA=");
    if (rd > 0) (void)sc3(__NR_write, 1, (long)buf, rd);
    wr_str(1, "\n");
    return 0;
}

static int mode_ofd_mtree(void) {
    long fd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/ofd_mtree.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 20;
    if (sc3(__NR_write, fd, (long)"P1:", 3) != 3) return 21;
    int pfd[2] = { -1, -1 };
    if (sc2(__NR_pipe2, (long)pfd, 0) < 0) return 22;
    long pid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) return 23;
    if (pid == 0) {
        (void)sc1(__NR_close, pfd[1]);
        char b = 0;
        if (sc3(__NR_read, pfd[0], (long)&b, 1) != 1) sc1(__NR_exit_group, 24);
        if (sc3(__NR_write, fd, (long)"CHD", 3) != 3) sc1(__NR_exit_group, 25);
        long coff = sc3(__NR_lseek, fd, 0, SEEK_CUR);
        wr_str(1, "CHILD_OFF="); wr_u64(1, (u64)coff); wr_str(1, "\n");
        sc1(__NR_exit_group, 0);
    }
    (void)sc1(__NR_close, pfd[0]);
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    if (sc3(__NR_write, fd, (long)"PAR:", 4) != 4) return 26;
    if (sc3(__NR_write, pfd[1], (long)"X", 1) != 1) return 27;
    int st = 0;
    (void)sc4(__NR_wait4, pid, (long)&st, 0, 0);
    long poff = sc3(__NR_lseek, fd, 0, SEEK_CUR);
    (void)sc3(__NR_lseek, fd, 0, SEEK_SET);
    char buf[32];
    for (int i = 0; i < 32; i++) buf[i] = 0;
    long rd = sc3(__NR_read, fd, (long)buf, 20);
    wr_str(1, "PARENT_OFF="); wr_u64(1, (u64)poff);
    wr_str(1, " DATA=");
    if (rd > 0) (void)sc3(__NR_write, 1, (long)buf, rd);
    wr_str(1, "\n");
    return 0;
}

static int mode_sock_mtree(u16 port) {
    int one = 1;
    long ts = sc3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (ts < 0) return 30;
    (void)sc5(__NR_setsockopt, ts, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one));
    struct k_sockaddr_in sin;
    for (unsigned long i = 0; i < sizeof(sin); i++) ((char *)&sin)[i] = 0;
    sin.sin_family = AF_INET;
    sin.sin_port = bswap16(port);
    sin.sin_addr = 0x0100007fU; /* 127.0.0.1 LE */
    if (sc3(__NR_bind, ts, (long)&sin, sizeof(sin)) < 0) return 31;
    if (sc2(__NR_listen, ts, 4) < 0) return 32;

    long us = sc3(__NR_socket, AF_UNIX, SOCK_STREAM, 0);
    if (us < 0) return 33;
    struct k_sockaddr_un sun;
    for (unsigned long i = 0; i < sizeof(sun); i++) ((char *)&sun)[i] = 0;
    sun.sun_family = AF_UNIX;
    const char *up = "/tmp/mtree_s.sock";
    for (u64 i = 0; up[i]; i++) sun.sun_path[i] = up[i];
    if (sc3(__NR_bind, us, (long)&sun, (long)(2 + slen(up) + 1)) < 0) return 34;
    if (sc2(__NR_listen, us, 4) < 0) return 35;

    int pfd[2] = { -1, -1 };
    if (sc2(__NR_pipe2, (long)pfd, 0) < 0) return 36;
    long pid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) return 37;
    if (pid == 0) {
        (void)sc1(__NR_close, pfd[1]);
        char b = 0;
        if (sc3(__NR_read, pfd[0], (long)&b, 1) == 1) {
            long uc = sc3(__NR_socket, AF_UNIX, SOCK_STREAM, 0);
            if (uc >= 0 && sc3(__NR_connect, uc, (long)&sun, (long)(2 + slen(up) + 1)) == 0) {
                char rbuf[32];
                for (int i = 0; i < 32; i++) rbuf[i] = 0;
                long n = sc3(__NR_read, uc, (long)rbuf, 16);
                if (n == 13) {
                    wr_str(1, "UNIX_CLIENT=");
                    (void)sc3(__NR_write, 1, (long)rbuf, n);
                    wr_str(1, "\n");
                }
                (void)sc1(__NR_close, uc);
            }
        }
        sc1(__NR_exit_group, 0);
    }
    (void)sc1(__NR_close, pfd[0]);
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    touch("/tmp/restored");
    long ct = sc3(__NR_accept, ts, 0, 0);
    if (ct < 0) return 38;
    (void)sc3(__NR_write, ct, (long)"TCP_MTREE_OK", 12);
    (void)sc1(__NR_close, ct);
    if (sc3(__NR_write, pfd[1], (long)"G", 1) != 1) return 39;
    long cu = sc3(__NR_accept, us, 0, 0);
    if (cu < 0) return 40;
    (void)sc3(__NR_write, cu, (long)"UNIX_MTREE_OK", 13);
    (void)sc1(__NR_close, cu);
    int st = 0;
    (void)sc4(__NR_wait4, pid, (long)&st, 0, 0);
    wr_str(1, "SOCK_MTREE_DONE=1\n");
    return 0;
}

static int mode_ev_intra(void) {
    long efd = sc2(__NR_eventfd2, 0, 0);
    long efd2 = sc3(__NR_dup3, efd, 11, 0);
    long tfd = sc2(__NR_timerfd_create, CLOCK_MONOTONIC, 0);
    long tfd2 = sc3(__NR_dup3, tfd, 12, 0);
    long epfd = sc1(__NR_epoll_create1, 0);
    long epfd2 = sc3(__NR_dup3, epfd, 13, 0);
    if (efd < 0 || efd2 != 11 || tfd < 0 || tfd2 != 12 || epfd < 0 || epfd2 != 13) return 40;
    struct k_epoll_event ev = { EPOLLIN, 0, (u64)efd };
    if (sc4(__NR_epoll_ctl, epfd, EPOLL_CTL_ADD, efd, (long)&ev) < 0) return 41;
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    u64 v = 5;
    if (sc3(__NR_write, efd, (long)&v, 8) != 8) return 42;
    u64 got = 0;
    if (sc3(__NR_read, efd2, (long)&got, 8) != 8 || got != 5) return 43;
    struct k_itimerspec nval = { {0, 0}, {10, 0} };
    if (sc4(__NR_timerfd_settime, tfd2, 0, (long)&nval, 0) < 0) return 44;
    struct k_itimerspec cur = { {0, 0}, {0, 0} };
    if (sc2(__NR_timerfd_gettime, tfd, (long)&cur) < 0 || cur.it_value.tv_sec <= 0) return 45;
    u64 v1 = 1;
    if (sc3(__NR_write, efd, (long)&v1, 8) != 8) return 46;
    struct k_epoll_event out[2];
    long n = sc5(__NR_epoll_pwait, epfd2, (long)out, 2, 100, 0);
    if (n != 1 || out[0].data_u64 != (u64)efd) return 47;
    wr_str(1, "EV_INTRA_OK=1\n");
    return 0;
}

static int mode_ev_mtree(void) {
    long efd = sc2(__NR_eventfd2, 0, 0);
    long tfd = sc2(__NR_timerfd_create, CLOCK_MONOTONIC, 0);
    long epfd = sc1(__NR_epoll_create1, 0);
    if (efd < 0 || tfd < 0 || epfd < 0) return 50;
    struct k_epoll_event ev = { EPOLLIN, 0, 0x1234ULL };
    if (sc4(__NR_epoll_ctl, epfd, EPOLL_CTL_ADD, efd, (long)&ev) < 0) return 51;
    int pfd[2] = { -1, -1 };
    if (sc2(__NR_pipe2, (long)pfd, 0) < 0) return 52;
    long pid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) return 53;
    if (pid == 0) {
        (void)sc1(__NR_close, pfd[1]);
        char b = 0;
        if (sc3(__NR_read, pfd[0], (long)&b, 1) != 1) sc1(__NR_exit_group, 54);
        u64 got = 0;
        if (sc3(__NR_read, efd, (long)&got, 8) != 8 || got != 7) sc1(__NR_exit_group, 55);
        struct k_itimerspec cur = { {0, 0}, {0, 0} };
        if (sc2(__NR_timerfd_gettime, tfd, (long)&cur) < 0 || cur.it_value.tv_sec <= 0) sc1(__NR_exit_group, 56);
        u64 one = 1;
        if (sc3(__NR_write, efd, (long)&one, 8) != 8) sc1(__NR_exit_group, 57);
        struct k_epoll_event out[2];
        long n = sc5(__NR_epoll_pwait, epfd, (long)out, 2, 100, 0);
        if (n != 1 || out[0].data_u64 != 0x1234ULL) sc1(__NR_exit_group, 58);
        wr_str(1, "EV_MTREE_CHILD_OK=1\n");
        sc1(__NR_exit_group, 0);
    }
    (void)sc1(__NR_close, pfd[0]);
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    struct k_itimerspec nval = { {0, 0}, {10, 0} };
    if (sc4(__NR_timerfd_settime, tfd, 0, (long)&nval, 0) < 0) return 59;
    u64 v7 = 7;
    if (sc3(__NR_write, efd, (long)&v7, 8) != 8) return 60;
    if (sc3(__NR_write, pfd[1], (long)"G", 1) != 1) return 61;
    int st = 0;
    (void)sc4(__NR_wait4, pid, (long)&st, 0, 0);
    if (((st >> 8) & 0xff) != 0) return 62;
    wr_str(1, "EV_MTREE_PARENT_OK=1\n");
    return 0;
}

static int mode_altstack(int custom_alt) {
    struct k_sigaction sa;
    sa.sa_handler_u64 = (u64)usr1_handler;
    sa.sa_flags = SA_RESTORER | SA_SIGINFO | (custom_alt ? SA_ONSTACK : 0);
    sa.sa_restorer = (u64)sig_restorer;
    sa.sa_mask = 0;
    if (sc4(__NR_rt_sigaction, SIGUSR1, (long)&sa, 0, 8) < 0) return 70;

    u64 alt_main = 0;
    if (custom_alt) {
        long m = sc6(__NR_mmap, 0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        long w = sc6(__NR_mmap, 0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0 || w < 0) return 71;
        alt_main = (u64)m;
        g_wrk_alt_base = (u64)w;
        k_stack_t mss = { (void *)alt_main, 0, 0, 32768ULL };
        if (sc2(__NR_sigaltstack, (long)&mss, 0) < 0) return 72;
    } else {
        k_stack_t dss = { 0, SS_DISABLE, 0, 0 };
        (void)sc2(__NR_sigaltstack, (long)&dss, 0);
    }
    g_main_tid_expected = (i32)sc1(__NR_gettid, 0);
    g_wrk_use_custom_alt = custom_alt;
    long wstk = sc6(__NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (wstk < 0) return 73;
    if (clone_worker((void *)(wstk + 65536), &g_wrk_ctid) < 0) return 74;
    while (!__atomic_load_n(&g_wrk_started, __ATOMIC_ACQUIRE)) sleep_ms(5);

    k_stack_t pre_oss = { 0, -1, 0, 0 };
    (void)sc2(__NR_sigaltstack, 0, (long)&pre_oss);
    if (!custom_alt && !(pre_oss.ss_flags & SS_DISABLE)) return 75;

    touch("/tmp/ready");
    wait_file_exists("/tmp/go");

    __atomic_store_n(&g_wrk_phase2_req, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_wrk_phase2_done, __ATOMIC_ACQUIRE)) sleep_ms(5);

    k_stack_t post_moss = { 0, -1, 0, 0 };
    (void)sc2(__NR_sigaltstack, 0, (long)&post_moss);

    long pid = sc1(__NR_getpid, 0);
    (void)sc3(__NR_tgkill, pid, g_main_tid_expected, SIGUSR1);
    (void)sc3(__NR_tgkill, pid, g_wrk_tid_expected, SIGUSR1);
    for (int i = 0; i < 200; i++) {
        if (__atomic_load_n(&g_main_sig_cnt, __ATOMIC_ACQUIRE) >= 1 &&
            __atomic_load_n(&g_wrk_sig_cnt, __ATOMIC_ACQUIRE) >= 1) break;
        sleep_ms(5);
    }
    __atomic_store_n(&g_wrk_stop, 1, __ATOMIC_RELEASE);
    sleep_ms(20);

    int ok = 1;
    if (custom_alt) {
        if (post_moss.ss_flags != 0 || (u64)post_moss.ss_sp != alt_main || post_moss.ss_size != 32768ULL) ok = 0;
        if (g_wrk_oss_flags != 0 || g_wrk_oss_sp != g_wrk_alt_base || g_wrk_oss_sz != 32768ULL) ok = 0;
        if (g_main_sig_sp < alt_main || g_main_sig_sp >= alt_main + 32768ULL) ok = 0;
        if (g_wrk_sig_sp < g_wrk_alt_base || g_wrk_sig_sp >= g_wrk_alt_base + 32768ULL) ok = 0;
    } else {
        if (!(post_moss.ss_flags & SS_DISABLE) || !(g_wrk_oss_flags & SS_DISABLE)) ok = 0;
        if (g_main_sig_cnt < 1 || g_wrk_sig_cnt < 1) ok = 0;
    }
    wr_str(1, ok ? "ALTSTACK_OK=1\n" : "ALTSTACK_FAIL=1\n");
    return ok ? 0 : 79;
}

static int mode_map_shared_file(void) {
    long fd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/shfile.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 80;
    if (sc2(__NR_ftruncate, fd, 8192) < 0) return 81;
    if (sc3(__NR_write, fd, (long)"KEEP0", 5) != 5) return 82;
    (void)sc3(__NR_lseek, fd, 4096, SEEK_SET);
    if (sc3(__NR_write, fd, (long)"OLD_PAGE1", 9) != 9) return 83;
    long mp = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4096);
    if (mp < 0) return 84;
    (void)sc1(__NR_close, fd);
    char *p = (char *)mp;
    if (p[0] != 'O' || p[4] != 'P') return 85;
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    const char *nw = "NEW_SHFILE_DATA";
    for (int i = 0; nw[i]; i++) p[i] = nw[i];
    p[15] = '\0';
    (void)sc3(__NR_msync, mp, 4096, MS_SYNC);
    wr_str(1, "SHFILE_RESTORE_OK=1\n");
    return 0;
}

static int mode_map_shared_memfd(void) {
    long mfd = sc2(__NR_memfd_create, (long)"custom-shared", 0);
    if (mfd < 0) return 90;
    if (sc2(__NR_ftruncate, mfd, 4096) < 0) return 91;
    long mp = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (mp < 0) return 92;
    touch("/tmp/ready");
    wait_file_exists("/tmp/go");
    return 0;
}

static int mode_hmac_srv(u16 port) {
    int one = 1;
    long ts = sc3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (ts < 0) return 95;
    (void)sc5(__NR_setsockopt, ts, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one));
    struct k_sockaddr_in sin;
    for (unsigned long i = 0; i < sizeof(sin); i++) ((char *)&sin)[i] = 0;
    sin.sin_family = AF_INET;
    sin.sin_port = bswap16(port);
    sin.sin_addr = 0;
    if (sc3(__NR_bind, ts, (long)&sin, sizeof(sin)) < 0) return 96;
    if (sc2(__NR_listen, ts, 4) < 0) return 97;
    long epfd = sc1(__NR_epoll_create1, 0);
    if (epfd < 0) return 98;
    struct k_epoll_event lev = { EPOLLIN, 0, 1 };
    if (sc4(__NR_epoll_ctl, epfd, EPOLL_CTL_ADD, ts, (long)&lev) < 0) return 99;
    touch("/tmp/ready");
    for (;;) {
        struct k_epoll_event evs[2];
        long nf = sc5(__NR_epoll_pwait, epfd, (long)evs, 2, 50, 0);
        if (nf <= 0) continue;
        long c = sc3(__NR_accept, ts, 0, 0);
        if (c >= 0) {
            (void)sc3(__NR_write, c, (long)"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", 40);
            (void)sc1(__NR_close, c);
        }
    }
}

int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (streq(argv[1], "ofd_intra")) return mode_ofd_intra();
    if (streq(argv[1], "ofd_mtree")) return mode_ofd_mtree();
    if (streq(argv[1], "sock_mtree") && argc >= 3) return mode_sock_mtree((u16)parse_u64(argv[2]));
    if (streq(argv[1], "ev_intra")) return mode_ev_intra();
    if (streq(argv[1], "ev_mtree")) return mode_ev_mtree();
    if (streq(argv[1], "alt_custom")) return mode_altstack(1);
    if (streq(argv[1], "alt_disable")) return mode_altstack(0);
    if (streq(argv[1], "shfile")) return mode_map_shared_file();
    if (streq(argv[1], "shmemfd")) return mode_map_shared_memfd();
    if (streq(argv[1], "hmac_srv") && argc >= 3) return mode_hmac_srv((u16)parse_u64(argv[2]));
    return 3;
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "ldr x0, [sp]\n"
        "add x1, sp, #8\n"
        "bl run_main\n"
        "mov x8, #94\n"
        "svc #0\n"
    );
}
"""


def _compile_probe(out_path: Path) -> bool:
    src = out_path.with_suffix(".c")
    src.write_text(PROBE_C, encoding="utf-8")
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists():
        return False
    r = subprocess.run(
        [
            cc, "-O2", "-nostdlib", "-static", "-ffreestanding",
            "-fno-stack-protector", "-fno-builtin",
            "-Wl,-z,max-page-size=16384",
            str(src), "-o", str(out_path),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"probe compile failed: {r.stderr}")
    os.chmod(out_path, 0o755)
    return True


def _recompute_ckpt_crc32(raw: bytearray) -> bytes:
    """Forge a valid CRC-32 after tampering raw bytes of a v7 checkpoint."""
    zeroed = bytes(raw[:CKPT_CRC_OFF]) + b"\x00\x00\x00\x00" + bytes(raw[CKPT_CRC_OFF + 4:])
    crc = zlib.crc32(zeroed) & 0xFFFFFFFF
    struct.pack_into("<I", raw, CKPT_CRC_OFF, crc)
    return bytes(raw)


class TestV432Batch2SharedAltstack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vr_b2_"))
        cls.rf = cls.td / "rootfs"
        for d in ("bin", "tmp", "run", "etc"):
            (cls.rf / d).mkdir(parents=True, exist_ok=True)
        cls.probe = cls.rf / "bin" / "probe"
        cls.has_cc = _compile_probe(cls.probe)
        cls.kinfo = _probe_kernel()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _dump_and_kill(self, case_dir: Path, probe_args, extra_flags=()):
        up = case_dir / "up"
        meta = case_dir / "meta"
        (up / "tmp").mkdir(parents=True, exist_ok=True)
        meta.mkdir(parents=True, exist_ok=True)
        ctl = case_dir / "ckpt.ctl"
        done = case_dir / "ckpt.ctl.done"
        img = case_dir / "ckpt.img"
        proc = subprocess.Popen(
            [str(VROOT_BIN)] + list(extra_flags) + [
                "--upper", str(up), "--meta-dir", str(meta),
                "--ckpt-ctl", str(ctl), str(self.rf), "/bin/probe",
            ] + list(probe_args),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl and not (up / "tmp" / "ready").exists():
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"guest exited early rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue((up / "tmp" / "ready").exists(), "guest never reached ready")
            status = "TIMEOUT"
            for attempt in range(25):
                done.unlink(missing_ok=True)
                ctl.write_text(f"{img}\nHOLD\n", encoding="utf-8")
                os.kill(proc.pid, 63)
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl and not done.exists():
                    time.sleep(0.01)
                status = done.read_text(encoding="utf-8").strip() if done.exists() else "TIMEOUT"
                if status.startswith("RETRY"):
                    time.sleep(0.01 + 0.002 * (attempt % 4))
                    continue
                break
        finally:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass
        return up, meta, img, status

    def _restore_retry(self, up: Path, meta: Path, img: Path, extra_flags=(), timeout=12):
        res = None
        for _ in range(10):
            res = subprocess.run(
                [str(VROOT_BIN)] + list(extra_flags) + [
                    "--upper", str(up), "--meta-dir", str(meta),
                    "--restore", str(img), str(self.rf),
                ],
                capture_output=True, text=True, timeout=timeout,
            )
            if res.returncode != 75:
                break
        return res

    def test_1_shared_ofd_intra_and_mtree(self):
        if not self.has_cc:
            self.skipTest("compiler/vroot unavailable")
        # Intra-process dup3 non-O_APPEND shared offset
        c1 = self.td / "t1_intra"
        up1, meta1, img1, st1 = self._dump_and_kill(c1, ["ofd_intra"])
        self.assertTrue(st1.startswith("OK"), f"intra dump status={st1!r}")
        (up1 / "tmp" / "go").write_text("1", encoding="utf-8")
        r1 = self._restore_retry(up1, meta1, img1)
        self.assertEqual(r1.returncode, 0, f"rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}")
        self.assertIn("INTRA_OFF1=6 INTRA_OFF2=6 DATA=AAABBB", r1.stdout)

        # MTREE parent+child inherited regular file FD shared offset
        c2 = self.td / "t1_mtree"
        up2, meta2, img2, st2 = self._dump_and_kill(c2, ["ofd_mtree"], extra_flags=("--pid1",))
        self.assertTrue(st2.startswith("OK"), f"mtree dump status={st2!r}")
        (up2 / "tmp" / "go").write_text("1", encoding="utf-8")
        r2 = self._restore_retry(up2, meta2, img2, extra_flags=("--pid1",))
        self.assertEqual(r2.returncode, 0, f"rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}")
        self.assertIn("CHILD_OFF=10", r2.stdout)
        self.assertIn("PARENT_OFF=10 DATA=P1:PAR:CHD", r2.stdout)

    def test_2_mtree_inherited_tcp_and_unix_listening_sockets(self):
        if not self.has_cc:
            self.skipTest("compiler/vroot unavailable")
        port = _free_port()
        cdir = self.td / "t2_sock"
        up, meta, img, st = self._dump_and_kill(cdir, ["sock_mtree", str(port)], extra_flags=("--pid1",))
        self.assertTrue(st.startswith("OK"), f"sock mtree dump failed: {st!r}")
        (up / "tmp" / "go").write_text("1", encoding="utf-8")

        rest = None
        for _ in range(10):
            (up / "tmp" / "restored").unlink(missing_ok=True)
            proc = subprocess.Popen(
                [str(VROOT_BIN), "--pid1", "--upper", str(up), "--meta-dir", str(meta),
                 "--restore", str(img), str(self.rf)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                if (up / "tmp" / "restored").exists():
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.01)
            if proc.poll() == 75:
                proc.communicate(timeout=2)
                continue
            try:
                self.assertTrue((up / "tmp" / "restored").exists(), f"restore stalled rc={proc.poll()}")
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    tcp_msg = s.recv(64)
                out, err = proc.communicate(timeout=8)
                rest = (proc.returncode, out, err, tcp_msg)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except Exception:
                            pass
            break

        self.assertIsNotNone(rest)
        rc, out, err, tcp_msg = rest
        self.assertEqual(rc, 0, f"sock mtree restore rc={rc} out={out!r} err={err!r}")
        self.assertEqual(tcp_msg, b"TCP_MTREE_OK")
        self.assertIn("UNIX_CLIENT=UNIX_MTREE_OK", out)
        self.assertIn("SOCK_MTREE_DONE=1", out)

    def test_3_shared_eventfd_timerfd_epoll_intra_and_mtree(self):
        if not self.has_cc:
            self.skipTest("compiler/vroot unavailable")
        c1 = self.td / "t3_intra"
        up1, meta1, img1, st1 = self._dump_and_kill(c1, ["ev_intra"])
        self.assertTrue(st1.startswith("OK"), f"ev_intra dump status={st1!r}")
        (up1 / "tmp" / "go").write_text("1", encoding="utf-8")
        r1 = self._restore_retry(up1, meta1, img1)
        self.assertEqual(r1.returncode, 0, f"rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}")
        self.assertIn("EV_INTRA_OK=1", r1.stdout)

        c2 = self.td / "t3_mtree"
        up2, meta2, img2, st2 = self._dump_and_kill(c2, ["ev_mtree"], extra_flags=("--pid1",))
        self.assertTrue(st2.startswith("OK"), f"ev_mtree dump status={st2!r}")
        (up2 / "tmp" / "go").write_text("1", encoding="utf-8")
        r2 = self._restore_retry(up2, meta2, img2, extra_flags=("--pid1",))
        self.assertEqual(r2.returncode, 0, f"rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}")
        self.assertIn("EV_MTREE_CHILD_OK=1", r2.stdout)
        self.assertIn("EV_MTREE_PARENT_OK=1", r2.stdout)

    def test_4_altstack_main_and_worker_restore(self):
        if not self.has_cc:
            self.skipTest("compiler/vroot unavailable")
        modes = [()]
        if self.kinfo.get("user_notif") or self.kinfo.get("ptrace_seccomp"):
            modes.append(("--sandbox-strict",))
        for flags in modes:
            tag = "sbx" if flags else "fast"
            ca = self.td / f"t4_custom_{tag}"
            up1, meta1, img1, st1 = self._dump_and_kill(ca, ["alt_custom"], extra_flags=flags)
            self.assertTrue(st1.startswith("OK"), f"{tag} alt_custom dump status={st1!r}")
            (up1 / "tmp" / "go").write_text("1", encoding="utf-8")
            r1 = self._restore_retry(up1, meta1, img1, extra_flags=flags)
            self.assertEqual(r1.returncode, 0, f"{tag} custom rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}")
            self.assertIn("ALTSTACK_OK=1", r1.stdout)

            cd = self.td / f"t4_dis_{tag}"
            up2, meta2, img2, st2 = self._dump_and_kill(cd, ["alt_disable"], extra_flags=flags)
            self.assertTrue(st2.startswith("OK"), f"{tag} alt_disable dump status={st2!r}")
            (up2 / "tmp" / "go").write_text("1", encoding="utf-8")
            r2 = self._restore_retry(up2, meta2, img2, extra_flags=flags)
            self.assertEqual(r2.returncode, 0, f"{tag} dis rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}")
            self.assertIn("ALTSTACK_OK=1", r2.stdout)

    def test_5_map_shared_file_and_memfd_fail_closed(self):
        if not self.has_cc:
            self.skipTest("compiler/vroot unavailable")
        c1 = self.td / "t5_shfile"
        up1, meta1, img1, st1 = self._dump_and_kill(c1, ["shfile"])
        self.assertTrue(st1.startswith("OK"), f"shfile dump status={st1!r}")
        (up1 / "tmp" / "go").write_text("1", encoding="utf-8")
        r1 = self._restore_retry(up1, meta1, img1)
        self.assertEqual(r1.returncode, 0, f"shfile rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}")
        self.assertIn("SHFILE_RESTORE_OK=1", r1.stdout)
        host_shf = (up1 / "tmp" / "shfile.bin").read_bytes()
        self.assertTrue(host_shf.startswith(b"KEEP0"), host_shf[:16])
        self.assertEqual(host_shf[4096:4111], b"NEW_SHFILE_DATA")

        c2 = self.td / "t5_shmemfd"
        _, _, img2, st2 = self._dump_and_kill(c2, ["shmemfd"])
        self.assertTrue(st2.startswith("ERR_UNSUPPORTED_MAP_SHARED"), f"expected fail-closed status, got {st2!r}")
        self.assertFalse(img2.exists(), "failed dump must not leave partial checkpoint image")

    def test_6_f04_hmac_tamper_and_legacy_policy(self):
        if not self.has_cc:
            self.skipTest("compiler/vroot unavailable")
        with tempfile.TemporaryDirectory(prefix="vr_hmac_") as s_td_s:
            s_td = Path(s_td_s)
            store = s_td / "store"
            img_dir = store / "images" / "library_hmacprobe__v1"
            rf = img_dir / "rootfs"
            for d in ("bin", "tmp", "run", "etc"):
                (rf / d).mkdir(parents=True, exist_ok=True)
            shutil.copy2(self.probe, rf / "bin" / "probe")
            port = _free_port()
            (img_dir / "meta.json").write_text(
                json.dumps({"config": {"Cmd": ["/bin/probe", "hmac_srv", str(port)], "WorkingDir": "/"}}),
                encoding="utf-8",
            )

            def run_vrun(argv, extra_env=None, check=False):
                env = dict(os.environ)
                env["VROOT_STORE_DIR"] = str(store)
                env.pop("VROOT_REQUIRE_CKPT_HMAC", None)
                if extra_env:
                    env.update(extra_env)
                r = subprocess.run([sys.executable, str(VRUN_PY)] + list(argv), env=env, capture_output=True, text=True, timeout=30)
                if check and r.returncode != 0:
                    self.fail(f"vrun {argv} failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
                return r

            try:
                run_vrun(["run", "-d", "--name", "c1", "-p", f"{port}:{port}", "hmacprobe:v1"], check=True)
                dl = time.monotonic() + 5.0
                ready = store / "containers" / "c1" / "rw" / "tmp" / "ready"
                while time.monotonic() < dl and not ready.exists():
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "hmacprobe never became ready")

                run_vrun(["checkpoint", "c1", "ck1", "--leave-running"], check=True)
                run_vrun(["savepoint", "c1", "sp1", "-m", "hmac"], check=True)

                key_path = store / ".ckpt_hmac.key"
                self.assertTrue(key_path.is_file())
                self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

                ck1_dir = store / "checkpoints" / "ck1"
                sp1_dir = store / "savepoints" / "sp1"
                ck1_meta = json.loads((ck1_dir / "ckpt.json").read_text(encoding="utf-8"))
                self.assertRegex(ck1_meta.get("hmac_sha256", ""), r"^[0-9a-f]{64}$")
                sp1_mf = json.loads((sp1_dir / "manifest.json").read_text(encoding="utf-8"))
                self.assertRegex(sp1_mf.get("payload_hmac_sha256", ""), r"^[0-9a-f]{64}$")
                self.assertRegex(sp1_mf["payload"]["process_vckpt"].get("hmac_sha256", ""), r"^[0-9a-f]{64}$")

                # Prepare unsigned legacy copies BEFORE tampering
                ck_leg = store / "checkpoints" / "ck_legacy"
                shutil.copytree(ck1_dir, ck_leg)
                leg_cm = json.loads((ck_leg / "ckpt.json").read_text(encoding="utf-8"))
                leg_cm.pop("hmac_sha256", None)
                (ck_leg / "ckpt.json").write_text(json.dumps(leg_cm, indent=2), encoding="utf-8")

                sp_leg = store / "savepoints" / "sp_legacy"
                shutil.copytree(sp1_dir, sp_leg)
                leg_sm = json.loads((sp_leg / "manifest.json").read_text(encoding="utf-8"))
                leg_sm["id"] = "sp_legacy"
                leg_sm["payload"]["id"] = "sp_legacy"
                leg_sm.pop("payload_hmac_sha256", None)
                leg_sm["payload"]["process_vckpt"].pop("hmac_sha256", None)
                canon = json.dumps(leg_sm["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
                leg_sm["payload_sha256"] = hashlib.sha256(canon).hexdigest()
                (sp_leg / "manifest.json").write_text(json.dumps(leg_sm, indent=2), encoding="utf-8")

                # Forged CRC-32 + tampered data on ck1 -> restore & wake must reject via HMAC
                ck_raw = bytearray((ck1_dir / "ckpt.img").read_bytes())
                ck_raw[-17] ^= 0x5A
                (ck1_dir / "ckpt.img").write_bytes(_recompute_ckpt_crc32(ck_raw))
                r_tamp = run_vrun(["restore", "ck1", "--name", "c1_tamp"])
                self.assertNotEqual(r_tamp.returncode, 0)
                self.assertIn("HMAC", r_tamp.stderr)

                wport = _free_port()
                w_tamp = run_vrun(["wake", "ck1", "-p", str(wport), "--backend-port", str(port)])
                self.assertNotEqual(w_tamp.returncode, 0)
                self.assertIn("HMAC", w_tamp.stderr)

                # Forged CRC-32 + SHA-256 + tampered process.vckpt on sp1 -> rewind must reject via HMAC
                sp_raw = bytearray((sp1_dir / "process.vckpt").read_bytes())
                sp_raw[-17] ^= 0x5A
                sp_forged = _recompute_ckpt_crc32(sp_raw)
                (sp1_dir / "process.vckpt").write_bytes(sp_forged)
                sp1_mf["payload"]["process_vckpt"]["sha256"] = hashlib.sha256(sp_forged).hexdigest()
                canon_sp1 = json.dumps(sp1_mf["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
                sp1_mf["payload_sha256"] = hashlib.sha256(canon_sp1).hexdigest()
                (sp1_dir / "manifest.json").write_text(json.dumps(sp1_mf, indent=2), encoding="utf-8")
                rew_tamp = run_vrun(["rewind", "c1", "sp1"])
                self.assertNotEqual(rew_tamp.returncode, 0)
                self.assertIn("HMAC", rew_tamp.stderr)

                # Legacy unsigned rejection under --require-hmac & VROOT_REQUIRE_CKPT_HMAC=1
                r_req = run_vrun(["restore", "ck_legacy", "--name", "c1_req", "--require-hmac"])
                self.assertNotEqual(r_req.returncode, 0)
                self.assertIn("HMAC", r_req.stderr)

                r_env = run_vrun(["restore", "ck_legacy", "--name", "c1_env"], extra_env={"VROOT_REQUIRE_CKPT_HMAC": "1"})
                self.assertNotEqual(r_env.returncode, 0)
                self.assertIn("HMAC", r_env.stderr)

                rew_req = run_vrun(["rewind", "c1", "sp_legacy", "--require-hmac"])
                self.assertNotEqual(rew_req.returncode, 0)
                self.assertIn("HMAC", rew_req.stderr)

                w_req = run_vrun(["wake", "ck_legacy", "-p", str(_free_port()), "--backend-port", str(port), "--require-hmac"])
                self.assertNotEqual(w_req.returncode, 0)
                self.assertIn("HMAC", w_req.stderr)

                # Default mode still permits unsigned legacy checkpoint with warning (retry on transient rc=75)
                run_vrun(["rm", "-f", "c1"])
                r_leg = None
                for _ in range(8):
                    r_leg = run_vrun(["restore", "ck_legacy", "-d", "--name", "c1_leg"])
                    if r_leg.returncode == 0:
                        break
                self.assertIsNotNone(r_leg)
                self.assertEqual(r_leg.returncode, 0, f"legacy restore failed: {r_leg.stderr!r}")
                self.assertIn("WARNING", r_leg.stderr)
                self.assertIn("HMAC-SHA256", r_leg.stderr)
            finally:
                for cname in ("c1", "c1_tamp", "c1_req", "c1_env", "c1_leg"):
                    run_vrun(["rm", "-f", cname])


if __name__ == "__main__":
    unittest.main()
