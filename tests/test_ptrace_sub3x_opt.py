#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Regression tests for PR #46 pre-5.9 ptrace optimizations (cache, fast-path, cBPF guard)."""
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"

PROBE_C = r"""
typedef unsigned char u8;
typedef unsigned int u32;
typedef long long s64;
typedef unsigned long long u64;

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0x40
#define O_TRUNC 0x200
#define O_NONBLOCK 0x800
#define O_NOFOLLOW 0x8000
#define F_GETFL 3
#define S_IFIFO 0010000
#define S_IFMT 0170000
#define S_IFLNK 0120000
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define SIGCHLD 17
#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1

#define __NR_mknodat 33
#define __NR_unlinkat 35
#define __NR_symlinkat 36
#define __NR_linkat 37
#define __NR_renameat 38
#define __NR_faccessat 48
#define __NR_openat 56
#define __NR_close 57
#define __NR_read 63
#define __NR_write 64
#define __NR_newfstatat 79
#define __NR_exit 93
#define __NR_exit_group 94
#define __NR_futex 98
#define __NR_nanosleep 101
#define __NR_fcntl 25
#define __NR_munmap 215
#define __NR_clone 220
#define __NR_mmap 222
#define __NR_mprotect 226
#define __NR_wait4 260

struct k_ts { s64 tv_sec; s64 tv_nsec; };

static inline s64 sc1(s64 nr, s64 a0) {
    register s64 x8 __asm__("x8") = nr, x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}
static inline s64 sc2(s64 nr, s64 a0, s64 a1) {
    register s64 x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}
static inline s64 sc3(s64 nr, s64 a0, s64 a1, s64 a2) {
    register s64 x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
static inline s64 sc4(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3) {
    register s64 x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2, x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}
static inline s64 sc5(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3, s64 a4) {
    register s64 x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2, x3 __asm__("x3") = a3, x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
    return x0;
}
static inline s64 sc6(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3, s64 a4, s64 a5) {
    register s64 x8 __asm__("x8") = nr, x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2, x3 __asm__("x3") = a3, x4 __asm__("x4") = a4, x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static int k_streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static int k_streq_n(const char *a, const char *b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static void k_bzero(void *p, s64 n) { u8 *b = (u8 *)p; for (s64 i = 0; i < n; i++) b[i] = 0; }
static void put_s(const char *s) { s64 n = 0; while (s[n]) n++; sc3(__NR_write, 1, (s64)s, n); }
static void put_i64(s64 v) {
    char buf[32]; int i = 31; buf[i] = 0;
    if (v == 0) { put_s("0"); return; }
    u64 u = (v < 0) ? (u64)(-v) : (u64)v;
    while (u > 0) { buf[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) buf[--i] = '-';
    put_s(buf + i);
}
static void kv(const char *k, s64 v) { put_s(k); put_s("="); put_i64(v); put_s(" "); }
static void kv_str(const char *k, const char *v) { put_s(k); put_s("="); put_s(v); put_s(" "); }

static u32 stat_mode(const u8 *st) {
    u32 m = 0;
    for (int i = 0; i < 4; i++) m |= ((u32)st[16 + i]) << (i * 8);
    return m;
}

static int mode_upper_inv(void) {
    u8 st[128];
    char buf[32];
    k_bzero(st, sizeof(st));

    s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/target.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 11;
    sc3(__NR_write, fd, (s64)"V1", 2);
    sc1(__NR_close, fd);

    /* Warm upper ro_cache across openat/newfstatat/faccessat */
    for (int i = 0; i < 10; i++) {
        sc4(__NR_newfstatat, AT_FDCWD, (s64)"/work/target.txt", (s64)st, 0);
        sc4(__NR_faccessat, AT_FDCWD, (s64)"/work/target.txt", 4, 0);
        fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/target.txt", O_RDONLY, 0);
        if (fd >= 0) {
            k_bzero(buf, sizeof(buf));
            sc3(__NR_read, fd, (s64)buf, sizeof(buf) - 1);
            sc1(__NR_close, fd);
        }
    }
    kv_str("warm1", buf);

    s64 ulk = sc3(__NR_unlinkat, AT_FDCWD, (s64)"/work/target.txt", 0);
    s64 post_ulk_open = sc4(__NR_openat, AT_FDCWD, (s64)"/work/target.txt", O_RDONLY, 0);
    s64 post_ulk_stat = sc4(__NR_newfstatat, AT_FDCWD, (s64)"/work/target.txt", (s64)st, 0);
    s64 post_ulk_acc = sc4(__NR_faccessat, AT_FDCWD, (s64)"/work/target.txt", 4, 0);
    kv("ulk", ulk);
    kv("post_ulk_open", post_ulk_open);
    kv("post_ulk_stat", post_ulk_stat);
    kv("post_ulk_acc", post_ulk_acc);

    /* Rename overwrite invalidation */
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { sc3(__NR_write, fd, (s64)"OLD", 3); sc1(__NR_close, fd); }
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/src.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { sc3(__NR_write, fd, (s64)"V2", 2); sc1(__NR_close, fd); }
    for (int i = 0; i < 6; i++) {
        fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_RDONLY, 0);
        if (fd >= 0) sc1(__NR_close, fd);
        sc4(__NR_newfstatat, AT_FDCWD, (s64)"/work/src.txt", (s64)st, 0);
    }
    s64 ren = sc4(__NR_renameat, AT_FDCWD, (s64)"/work/src.txt", AT_FDCWD, (s64)"/work/dst.txt");
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_RDONLY, 0);
    k_bzero(buf, sizeof(buf));
    if (fd >= 0) { sc3(__NR_read, fd, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd); }
    s64 post_ren_src = sc4(__NR_openat, AT_FDCWD, (s64)"/work/src.txt", O_RDONLY, 0);
    kv("ren", ren);
    kv_str("post_ren_dst", buf);
    kv("post_ren_src", post_ren_src);

    /* Symlink replacement invalidation */
    sc3(__NR_unlinkat, AT_FDCWD, (s64)"/work/dst.txt", 0);
    s64 sym = sc3(__NR_symlinkat, (s64)"/outside_sym.txt", AT_FDCWD, (s64)"/work/dst.txt");
    s64 sym_st = sc4(__NR_newfstatat, AT_FDCWD, (s64)"/work/dst.txt", (s64)st, AT_SYMLINK_NOFOLLOW);
    s64 is_lnk = (sym_st == 0 && (stat_mode(st) & S_IFMT) == S_IFLNK) ? 1 : 0;
    s64 sym_nof = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_RDONLY | O_NOFOLLOW, 0);
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_RDONLY, 0);
    k_bzero(buf, sizeof(buf));
    if (fd >= 0) { sc3(__NR_read, fd, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd); }
    kv("sym", sym);
    kv("is_lnk", is_lnk);
    kv("sym_nof", sym_nof);
    kv_str("sym_data", buf);

    /* FIFO replacement after cache warm must not deadlock */
    sc3(__NR_unlinkat, AT_FDCWD, (s64)"/work/dst.txt", 0);
    s64 mkn = sc4(__NR_mknodat, AT_FDCWD, (s64)"/work/dst.txt", S_IFIFO | 0600, 0);
    s64 fst = sc4(__NR_newfstatat, AT_FDCWD, (s64)"/work/dst.txt", (s64)st, 0);
    s64 is_fifo = (fst == 0 && (stat_mode(st) & S_IFMT) == S_IFIFO) ? 1 : 0;
    s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (cpid == 0) {
        struct k_ts ts = { 0, 50000000LL };
        sc2(__NR_nanosleep, (s64)&ts, 0);
        s64 wfd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_WRONLY, 0);
        if (wfd >= 0) {
            sc3(__NR_write, wfd, (s64)"FIFO_UP", 7);
            sc1(__NR_close, wfd);
        }
        sc1(__NR_exit_group, wfd >= 0 ? 0 : 1);
    }
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/dst.txt", O_RDONLY, 0);
    s64 rfl = (fd >= 0) ? sc2(__NR_fcntl, fd, F_GETFL) : -1;
    k_bzero(buf, sizeof(buf));
    if (fd >= 0) { sc3(__NR_read, fd, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd); }
    int wst = -1;
    if (cpid > 0) sc4(__NR_wait4, cpid, (s64)&wst, 0, 0);
    kv("mkn", mkn);
    kv("is_fifo", is_fifo);
    kv("fifo_nb", (fd >= 0 && rfl >= 0) ? ((rfl & O_NONBLOCK) ? 1 : 0) : -1);
    kv_str("fifo_up", buf);
    kv("wst", wst);
    put_s("\n");
    return 0;
}

static int mode_scratch_guard(void) {
    /* Handshake with test runner via pre-created FIFOs /work/req and /work/rep */
    s64 qfd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/req", O_WRONLY, 0);
    if (qfd < 0) return 21;
    sc3(__NR_write, qfd, (s64)"R", 1);
    sc1(__NR_close, qfd);

    s64 rfd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/rep", O_RDONLY, 0);
    if (rfd < 0) return 22;
    u64 bounds[2] = { 0, 0 };
    s64 nr = sc3(__NR_read, rfd, (s64)bounds, sizeof(bounds));
    sc1(__NR_close, rfd);
    if (nr != (s64)sizeof(bounds) || bounds[0] == 0 || bounds[1] <= bounds[0]) return 23;

    u64 slo = bounds[0], shi = bounds[1];
    s64 mp_lo = sc3(__NR_mprotect, (s64)slo, 4096, PROT_READ | PROT_WRITE);
    s64 mu_lo = sc2(__NR_munmap, (s64)slo, 4096);
    s64 mp_straddle = sc3(__NR_mprotect, (s64)(slo - 4096), 8192, PROT_READ);
    s64 mu_hi_edge = sc2(__NR_munmap, (s64)(shi - 4096), 4096);
    s64 mp_4gb = sc3(__NR_mprotect, (s64)(slo - 4096), (s64)0x100000000ULL, PROT_READ);

    /* Non-overlapping edges MUST reach kernel (never return -EPERM = -1) */
    s64 mp_below_adj = sc3(__NR_mprotect, (s64)(slo - 4096), 4096, PROT_READ);
    s64 mp_above_adj = sc3(__NR_mprotect, (s64)shi, 4096, PROT_READ);

    /* Normal anon mmap + mprotect + munmap outside scratch must succeed (cBPF fast-allow) */
    s64 anon = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    s64 anon_mp = (anon > 0) ? sc3(__NR_mprotect, anon, 4096, PROT_READ) : -1;
    s64 anon_mu = (anon > 0) ? sc2(__NR_munmap, anon, 4096) : -1;

    kv("mp_lo", mp_lo);
    kv("mu_lo", mu_lo);
    kv("mp_straddle", mp_straddle);
    kv("mu_hi_edge", mu_hi_edge);
    kv("mp_4gb", mp_4gb);
    kv("mp_below_adj", mp_below_adj);
    kv("mp_above_adj", mp_above_adj);
    kv("anon_ok", (anon > 0 && anon_mp == 0 && anon_mu == 0) ? 1 : 0);
    put_s("\n");
    return 0;
}

static volatile int g_mt_done = 0;
static volatile int g_mt_err = 0;

__attribute__((used, noinline)) static void mt_worker_fn(void) {
    for (int i = 0; i < 60; i++) {
        s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/outside_sym.txt", O_RDONLY, 0);
        if (fd < 0) g_mt_err++;
        else sc1(__NR_close, fd);
        if ((i & 3) == 0) {
            fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/worker.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) sc1(__NR_close, fd);
            sc3(__NR_unlinkat, AT_FDCWD, (s64)"/work/worker.tmp", 0);
        }
    }
    __atomic_store_n(&g_mt_done, 1, 3 /* __ATOMIC_RELEASE */);
    sc3(__NR_futex, (s64)&g_mt_done, FUTEX_WAKE, 1);
    sc1(__NR_exit, 0);
}

static inline s64 spawn_thread(void *stack_top) {
    register s64 x0 __asm__("x0") = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register s64 x1 __asm__("x1") = (s64)stack_top;
    register s64 x8 __asm__("x8") = __NR_clone;
    s64 ret;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "bl mt_worker_fn\n"
        "1:\n"
        : "=r"(ret)
        : "r"(x0), "r"(x1), "r"(x8)
        : "x2", "x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "memory", "cc"
    );
    return ret;
}

static int mode_mt_trans(void) {
    /* 1. Single-task fast-path warm */
    int main_err = 0;
    for (int i = 0; i < 40; i++) {
        s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/outside_sym.txt", O_RDONLY, 0);
        if (fd < 0) main_err++;
        else sc1(__NR_close, fd);
    }

    /* 2. Spawn 2nd thread: supervisor transitions live_count > 1 cleanly */
    s64 st = sc6(__NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st <= 0) return 31;
    __atomic_store_n(&g_mt_done, 0, 0);
    s64 ctid = spawn_thread((void *)(st + 65536));
    if (ctid <= 0) return 32;

    for (int i = 0; i < 60; i++) {
        s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/outside_sym.txt", O_RDONLY, 0);
        if (fd < 0) main_err++;
        else sc1(__NR_close, fd);
    }
    while (__atomic_load_n(&g_mt_done, 2 /* __ATOMIC_ACQUIRE */) == 0) {
        sc4(__NR_futex, (s64)&g_mt_done, FUTEX_WAIT, 0, 0);
    }
    struct k_ts ts = { 0, 20000000LL };
    sc2(__NR_nanosleep, (s64)&ts, 0);
    sc2(__NR_munmap, st, 65536);

    /* 3. Back to live_count == 1: fast-path resumes safely */
    for (int i = 0; i < 40; i++) {
        s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/outside_sym.txt", O_RDONLY, 0);
        if (fd < 0) main_err++;
        else sc1(__NR_close, fd);
    }
    kv("main_err", main_err);
    kv("th_err", g_mt_err);
    put_s("\n");
    return 0;
}

static void mk_race_path(char *out, const char *pfx, int idx) {
    int p = 0;
    while (pfx[p]) { out[p] = pfx[p]; p++; }
    out[p++] = (char)('0' + (idx / 10));
    out[p++] = (char)('0' + (idx % 10));
    out[p++] = '.'; out[p++] = 't'; out[p++] = 'x'; out[p++] = 't'; out[p] = 0;
}

static int mode_mut_vhl_fifo(void) {
    char buf[32];
    /* (a) Single-thread cache warm + mutating O_WRONLY|O_CREAT|O_TRUNC open */
    s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/mut.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 41;
    sc3(__NR_write, fd, (s64)"INIT", 4);
    sc1(__NR_close, fd);
    for (int i = 0; i < 4; i++) {
        fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/mut.txt", O_RDONLY, 0);
        if (fd >= 0) sc1(__NR_close, fd);
    }
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/mut.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { sc3(__NR_write, fd, (s64)"MUTATED", 7); sc1(__NR_close, fd); }
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/mut.txt", O_RDONLY, 0);
    k_bzero(buf, sizeof(buf));
    if (fd >= 0) { sc3(__NR_read, fd, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd); }
    kv_str("mut_val", buf);

    /* (b) Upper FIFO open while vmeta_has_hl() == 1 must not hold vmeta_hl_lock! */
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/hl_a.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { sc3(__NR_write, fd, (s64)"HL", 2); sc1(__NR_close, fd); }
    s64 l1 = sc5(__NR_linkat, AT_FDCWD, (s64)"/work/hl_a.txt", AT_FDCWD, (s64)"/work/hl_b.txt", 0);
    s64 mkn = sc4(__NR_mknodat, AT_FDCWD, (s64)"/work/hl_fifo", S_IFIFO | 0600, 0);
    if (l1 != 0 || mkn != 0) return 42;

    s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (cpid < 0) return 43;
    if (cpid == 0) {
        struct k_ts ts = { 0, 40000000LL };
        sc2(__NR_nanosleep, (s64)&ts, 0);
        /* Must acquire vmeta_hl_lock while parent blocks on /work/hl_fifo! */
        s64 l2 = sc5(__NR_linkat, AT_FDCWD, (s64)"/work/hl_a.txt", AT_FDCWD, (s64)"/work/hl_c.txt", 0);
        s64 wfd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/hl_fifo", O_WRONLY, 0);
        if (wfd >= 0) {
            sc3(__NR_write, wfd, (s64)"VHL_FIFO", 8);
            sc1(__NR_close, wfd);
        }
        sc1(__NR_exit_group, (l2 == 0 && wfd >= 0) ? 0 : 1);
    }
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/hl_fifo", O_RDONLY, 0);
    k_bzero(buf, sizeof(buf));
    if (fd >= 0) { sc3(__NR_read, fd, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd); }
    int wst = -1;
    sc4(__NR_wait4, cpid, (s64)&wst, 0, 0);
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/work/hl_c.txt", O_RDONLY, 0);
    s64 c_ok = (fd >= 0) ? 1 : 0;
    if (fd >= 0) sc1(__NR_close, fd);
    kv_str("vhl_fifo", buf);
    kv("hl_c_ok", c_ok);
    kv("wst", wst);
    put_s("\n");
    return 0;
}

static int mode_vhl_first_race(void) {
    char psrc[32], pdst[32], buf[32];
    for (int i = 0; i < 20; i++) {
        mk_race_path(psrc, "/work/r", i);
        s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)psrc, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 51;
        sc3(__NR_write, fd, (s64)"NONEMPTY_PAYLOAD", 16);
        sc1(__NR_close, fd);
    }
    s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (cpid < 0) return 52;
    if (cpid == 0) {
        int lerr = 0;
        for (int i = 0; i < 20; i++) {
            mk_race_path(psrc, "/work/r", i);
            mk_race_path(pdst, "/work/l", i);
            if (sc5(__NR_linkat, AT_FDCWD, (s64)psrc, AT_FDCWD, (s64)pdst, 0) != 0) lerr++;
        }
        sc1(__NR_exit_group, lerr);
    }
    int zero_reads = 0, bad_reads = 0;
    for (int pass = 0; pass < 5; pass++) {
        for (int i = 0; i < 20; i++) {
            mk_race_path(psrc, "/work/r", i);
            s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)psrc, O_RDONLY, 0);
            if (fd < 0) { bad_reads++; continue; }
            s64 nr = sc3(__NR_read, fd, (s64)buf, sizeof(buf));
            sc1(__NR_close, fd);
            if (nr == 0) zero_reads++;
            else if (nr != 16 || !k_streq_n(buf, "NONEMPTY_PAYLOAD", 16)) bad_reads++;
        }
    }
    int wst = -1;
    sc4(__NR_wait4, cpid, (s64)&wst, 0, 0);
    kv("zero_reads", zero_reads);
    kv("bad_reads", bad_reads);
    kv("wst", wst);
    put_s("\n");
    return 0;
}

static void c_main(s64 *sp);
__attribute__((naked)) void _start(void) { __asm__ volatile("mov x0, sp\n bl c_main\n"); }
__attribute__((used)) static void c_main(s64 *sp) {
    int argc = (int)sp[0];
    const char **argv = (const char **)(sp + 1);
    int rc = 2;
    if (argc >= 2) {
        if (k_streq(argv[1], "upper_inv")) rc = mode_upper_inv();
        else if (k_streq(argv[1], "scratch_guard")) rc = mode_scratch_guard();
        else if (k_streq(argv[1], "mt_trans")) rc = mode_mt_trans();
        else if (k_streq(argv[1], "mut_vhl_fifo")) rc = mode_mut_vhl_fifo();
        else if (k_streq(argv[1], "vhl_first_race")) rc = mode_vhl_first_race();
    }
    sc1(__NR_exit_group, rc);
}
"""


def _probe_kernel() -> dict:
    if not VROOT_BIN.exists():
        return {}
    out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
    return json.loads(out.strip())


def _parse_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in stdout.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _sandbox_backends() -> list[str]:
    kp = _probe_kernel()
    bes: list[str] = []
    if kp.get("ptrace_seccomp"):
        bes.append("ptrace")
    if kp.get("user_notif") and kp.get("addfd") and kp.get("pidfd_getfd"):
        bes.append("user_notif")
    return bes


def _find_guest_scratch_vma(sup_pid: int) -> tuple[int, int] | None:
    """Locate the guest's 64 KiB PROT_READ scratch VMA under sup_pid's child."""
    cand_pids: list[int] = []
    for stat_p in Path("/proc").glob("[0-9]*/stat"):
        try:
            raw = stat_p.read_text(encoding="utf-8", errors="ignore")
            rp = raw.rfind(")")
            if rp < 0:
                continue
            fields = raw[rp + 2:].split()
            if len(fields) >= 2 and int(fields[1]) == sup_pid:
                cand_pids.append(int(stat_p.parent.name))
        except (OSError, ValueError):
            continue
    for pid in cand_pids:
        maps_p = Path(f"/proc/{pid}/maps")
        try:
            txt = maps_p.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in txt.splitlines():
            m = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+r--p\s+00000000\s+00:00\s+0(?:\s.*)?$", line.strip())
            if m:
                lo = int(m.group(1), 16)
                hi = int(m.group(2), 16)
                if hi - lo == 65536:
                    return (lo, hi)
    return None


class TestPtraceSub3xOpt(unittest.TestCase):
    td: Path
    rootfs: Path
    backends: list[str]

    @classmethod
    def setUpClass(cls):
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc or not VROOT_BIN.exists():
            raise unittest.SkipTest("C compiler or vroot binary unavailable")
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_pt_sub3x_"))
        cls.rootfs = cls.td / "rootfs"
        (cls.rootfs / "bin").mkdir(parents=True)
        (cls.rootfs / "tmp").mkdir()
        (cls.rootfs / "work").mkdir()
        (cls.rootfs / "outside_sym.txt").write_text("SYM_DATA", encoding="utf-8")

        cfile = cls.td / "probe.c"
        binfile = cls.rootfs / "bin" / "probe"
        cfile.write_text(PROBE_C, encoding="utf-8")
        r = subprocess.run(
            [
                cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector",
                "-fno-builtin", "-mno-outline-atomics", "-Wl,-z,max-page-size=16384",
                "-o", str(binfile), str(cfile),
            ],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            r = subprocess.run(
                [
                    cc, "-O2", "-nostdlib", "-static-pie", "-fno-stack-protector",
                    "-fno-builtin", "-mno-outline-atomics", "-Wl,-z,max-page-size=16384",
                    "-o", str(binfile), str(cfile),
                ],
                capture_output=True, text=True,
            )
        if r.returncode != 0:
            raise RuntimeError(f"Failed to compile probe:\n{r.stderr}")
        os.chmod(binfile, 0o755)
        cls.backends = _sandbox_backends()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_sandbox_submode(self, submode: str, backend: str, extra_env: dict[str, str] | None = None,
                            timeout: int = 20) -> dict[str, str]:
        up = Path(tempfile.mkdtemp(dir=str(self.td), prefix="up_"))
        meta = Path(tempfile.mkdtemp(dir=str(self.td), prefix="md_"))
        os.chmod(meta, 0o700)
        env = dict(os.environ)
        env["VROOT_SANDBOX_BACKEND"] = backend
        if extra_env:
            env.update(extra_env)
        cmd = [
            str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
            "--sandbox-strict", str(self.rootfs), "/bin/probe", submode,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
            self.assertEqual(r.returncode, 0, f"submode={submode} be={backend} stderr={r.stderr!r}")
            return _parse_kv(r.stdout)
        finally:
            shutil.rmtree(up, ignore_errors=True)
            shutil.rmtree(meta, ignore_errors=True)

    def test_ptrace_upper_cache_invalidation_on_unlink_rename_symlink_and_fifo(self):
        if not self.backends:
            self.skipTest("no sandbox backend available")
        for be in self.backends:
            with self.subTest(backend=be):
                kv = self._run_sandbox_submode("upper_inv", be)
                self.assertEqual(kv["warm1"], "V1", kv)
                self.assertEqual(kv["ulk"], "0", kv)
                self.assertEqual(kv["post_ulk_open"], "-2", kv)
                self.assertEqual(kv["post_ulk_stat"], "-2", kv)
                self.assertEqual(kv["post_ulk_acc"], "-2", kv)
                self.assertEqual(kv["ren"], "0", kv)
                self.assertEqual(kv["post_ren_dst"], "V2", kv)
                self.assertEqual(kv["post_ren_src"], "-2", kv)
                self.assertEqual(kv["sym"], "0", kv)
                self.assertEqual(kv["is_lnk"], "1", kv)
                self.assertEqual(kv["sym_nof"], "-40", kv)
                self.assertEqual(kv["sym_data"], "SYM_DATA", kv)
                self.assertEqual(kv["mkn"], "0", kv)
                self.assertEqual(kv["is_fifo"], "1", kv)
                self.assertEqual(kv["fifo_nb"], "0", kv)
                self.assertEqual(kv["fifo_up"], "FIFO_UP", kv)
                self.assertEqual(kv["wst"], "0", kv)

    def test_ptrace_cbpf_mprotect_munmap_scratch_guard_boundaries(self):
        if "ptrace" not in self.backends:
            self.skipTest("ptrace seccomp backend unavailable")
        up = Path(tempfile.mkdtemp(dir=str(self.td), prefix="up_sg_"))
        meta = Path(tempfile.mkdtemp(dir=str(self.td), prefix="md_"))
        os.chmod(meta, 0o700)
        (up / "work").mkdir(parents=True)
        os.mkfifo(up / "work" / "req", 0o600)
        os.mkfifo(up / "work" / "rep", 0o600)
        env = dict(os.environ)
        env["VROOT_SANDBOX_BACKEND"] = "ptrace"
        cmd = [
            str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
            "--sandbox-strict", str(self.rootfs), "/bin/probe", "scratch_guard",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        try:
            def responder() -> None:
                with open(up / "work" / "req", "rb") as rf:
                    _ = rf.read(1)
                bounds = None
                for _ in range(40):
                    bounds = _find_guest_scratch_vma(proc.pid)
                    if bounds is not None:
                        break
                    time.sleep(0.01)
                payload = struct.pack("<QQ", *(bounds if bounds else (0, 0)))
                with open(up / "work" / "rep", "wb") as wf:
                    wf.write(payload)

            th = threading.Thread(target=responder, daemon=True)
            th.start()
            stdout, stderr = proc.communicate(timeout=15)
            th.join(timeout=2)
            self.assertEqual(proc.returncode, 0, f"stderr={stderr!r} stdout={stdout!r}")
            kv = _parse_kv(stdout)
            self.assertEqual(kv["mp_lo"], "-1", kv)
            self.assertEqual(kv["mu_lo"], "-1", kv)
            self.assertEqual(kv["mp_straddle"], "-1", kv)
            self.assertEqual(kv["mu_hi_edge"], "-1", kv)
            self.assertEqual(kv["mp_4gb"], "-1", kv)
            self.assertNotEqual(kv["mp_below_adj"], "-1", kv)
            self.assertNotEqual(kv["mp_above_adj"], "-1", kv)
            self.assertEqual(kv["anon_ok"], "1", kv)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            shutil.rmtree(up, ignore_errors=True)
            shutil.rmtree(meta, ignore_errors=True)

    def test_ptrace_multithread_openat_exits_single_task_fastpath_safely(self):
        if "ptrace" not in self.backends:
            self.skipTest("ptrace seccomp backend unavailable")
        kv = self._run_sandbox_submode("mt_trans", "ptrace")
        self.assertEqual(kv["main_err"], "0", kv)
        self.assertEqual(kv["th_err"], "0", kv)

    def test_ptrace_write_path_and_vhl_fifo_and_first_linkat_race(self):
        if not self.backends:
            self.skipTest("no sandbox backend available")
        vhl_env = {"VROOT_FORCE_VHL": "1"}
        for be in self.backends:
            with self.subTest(case="mut_vhl_fifo", backend=be):
                kv = self._run_sandbox_submode("mut_vhl_fifo", be, extra_env=vhl_env, timeout=15)
                self.assertEqual(kv["mut_val"], "MUTATED", kv)
                self.assertEqual(kv["vhl_fifo"], "VHL_FIFO", kv)
                self.assertEqual(kv["hl_c_ok"], "1", kv)
                self.assertEqual(kv["wst"], "0", kv)
            with self.subTest(case="vhl_first_race", backend=be):
                kv = self._run_sandbox_submode("vhl_first_race", be, extra_env=vhl_env, timeout=15)
                self.assertEqual(kv["zero_reads"], "0", kv)
                self.assertEqual(kv["bad_reads"], "0", kv)
                self.assertEqual(kv["wst"], "0", kv)


if __name__ == "__main__":
    unittest.main()
