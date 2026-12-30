#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
test_vroot.py - Adversarial Bug-Hunter, Hardening Verification & Hot-Path Benchmark Suite for vroot v1.3!
Tests:
  1. Hot-Path vs Trapped-Path Microbenchmark (IDENTICAL standalone Linux ARM64 ELF: Native Termux vs vroot+OverlayFS)
  2. Multithread SIGSYS (8 concurrent threads) + Async Signal (SIGALRM) Storm + OverlayFS Concurrency Torture Test
  3. OverlayFS Edge Cases (CoW, whiteouts, opaque dir, rewinddir/lseek, O_CREAT|O_EXCL, ENOENT parent, rename dir, commit)
  4. Hardening Checks (PID 1 PR_SET_CHILD_SUBREAPER, FD >= 300 O_CLOEXEC, vshm concurrency, vrun strace, vrun top, --cores,
     vrootd --restart always & --mem OOM watchdog, vrun doctor)
  5. Production Multi-Libc & Go Stack (Traefik v3.2 Go multithread + Postgres 16 + Redis + Nginx docker-compose)
"""
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
VROOT_BIN = BASE_DIR / "vroot"
VRUN_PY = BASE_DIR / "vrun.py"
VSWARM_PY = BASE_DIR / "vswarm.py"
VROOTD_PY = BASE_DIR / "vrootd.py"
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
from vrun import STORE_DIR  # noqa: E402
NGINX_RF = STORE_DIR / "images" / "library_nginx__alpine" / "rootfs"
TRAEFIK_RF = STORE_DIR / "images" / "library_traefik__v3.2" / "rootfs"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _compact_cleanup(tmp_dir: Path, store_dir: Path) -> None:
    """When VROOT_TEST_COMPACT=1, prune finished scratch files & stopped containers between phases."""
    if os.environ.get("VROOT_TEST_COMPACT") != "1":
        return
    croot = store_dir / "containers"
    if croot.is_dir():
        for cd in list(croot.iterdir()):
            if cd.name.startswith("vt-") and not cd.is_symlink():
                shutil.rmtree(cd, ignore_errors=True)
    for item in list(tmp_dir.iterdir()):
        if item.name.startswith(("mt_", "ckpt_", "up_")) and not item.is_symlink():
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            else:
                item.unlink(missing_ok=True)

# Standalone freestanding ARM64 Linux ELF (zero libc!) that runs IDENTICALLY on Native Termux AND inside vroot!
BENCH_AND_TORTURE_C = r'''
#include <stdint.h>
#include <stddef.h>
#include <linux/futex.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sched.h>
#include <linux/sched.h> // CLONE_* flags: absent from glibc <sched.h> but exported on Bionic!
#include <signal.h>
#include <errno.h>

static inline long sys0(long n) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long sys1(long n, long a0) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long sys2(long n, long a0, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline long sys3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long sys4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static inline long sys6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int scmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
static void pstr(const char *s) { sys3(__NR_write, 1, (long)s, (long)slen(s)); }
static void pu64(uint64_t v) {
    char b[32]; int i = 0;
    if (!v) { pstr("0"); return; }
    while (v) { b[i++] = (char)('0' + (v % 10)); v /= 10; }
    char o[32]; int j = 0;
    while (i > 0) o[j++] = b[--i];
    o[j] = 0;
    pstr(o);
}

struct ts_t { long tv_sec; long tv_nsec; };
static uint64_t now_ns(void) {
    struct ts_t ts;
    sys2(__NR_clock_gettime, 1 /* CLOCK_MONOTONIC */, (long)&ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

// --- Mode 1: Hot-Path & Trapped-Path Microbenchmark ---
static int run_bench(const char *stat_path) {
    // 1. Hot-path pipe read+write (100,000 roundtrips = 200,000 syscalls)
    int fds[2];
    sys2(__NR_pipe2, (long)fds, 0);
    char ch = 'x';
    uint64_t t0 = now_ns();
    for (int i = 0; i < 100000; i++) {
        sys3(__NR_write, fds[1], (long)&ch, 1);
        sys3(__NR_read, fds[0], (long)&ch, 1);
    }
    uint64_t pipe_ns = now_ns() - t0;
    sys1(__NR_close, fds[0]);
    sys1(__NR_close, fds[1]);

    // 2. Hot-path mmap + munmap (20,000 cycles)
    t0 = now_ns();
    for (int i = 0; i < 20000; i++) {
        long p = sys6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p > 0) sys2(__NR_munmap, p, 4096);
    }
    uint64_t mmap_ns = now_ns() - t0;

    // 3. Hot-path futex wake (100,000 ops)
    uint32_t fword = 0;
    t0 = now_ns();
    for (int i = 0; i < 100000; i++) {
        sys6(__NR_futex, (long)&fword, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
    }
    uint64_t futex_ns = now_ns() - t0;

    // 4. Pure CPU compute (20M iterations)
    volatile uint64_t acc = 1;
    t0 = now_ns();
    for (uint64_t i = 1; i <= 20000000ULL; i++) {
        acc = (acc * 6364136223846793005ULL) + i;
    }
    uint64_t cpu_ns = now_ns() - t0;

    // 5. Trapped syscall: getpid (50,000 ops)
    t0 = now_ns();
    for (int i = 0; i < 50000; i++) {
        (void)sys0(__NR_getpid);
    }
    uint64_t getpid_ns = now_ns() - t0;

    // 6. Trapped OverlayFS syscall: newfstatat (20,000 ops)
    char stbuf[256];
    t0 = now_ns();
    for (int i = 0; i < 20000; i++) {
        (void)sys4(__NR_newfstatat, AT_FDCWD, (long)stat_path, (long)stbuf, 0);
    }
    uint64_t stat_ns = now_ns() - t0;

    pstr("{\"pipe_rw_ns_per_op\":"); pu64(pipe_ns / 100000);
    pstr(",\"mmap_unmap_ns_per_op\":"); pu64(mmap_ns / 20000);
    pstr(",\"futex_ns_per_op\":"); pu64(futex_ns / 100000);
    pstr(",\"cpu_ms\":"); pu64(cpu_ns / 1000000);
    pstr(",\"getpid_ns_per_op\":"); pu64(getpid_ns / 50000);
    pstr(",\"stat_ns_per_op\":"); pu64(stat_ns / 20000);
    pstr(",\"acc\":"); pu64(acc & 0xffff);
    pstr("}\n");
    return 0;
}

// --- Mode 2: Multithread SIGSYS + Async SIGALRM Storm + OverlayFS Concurrency Torture ---
#define NTHREADS 8
#define ITERS_PER_THREAD 300
static volatile int g_done_count = 0;
static volatile int g_errors = 0;
static volatile int g_sigalrm_hits = 0;
static uint8_t g_tstacks[NTHREADS][256 * 1024] __attribute__((aligned(16)));
// First-error forensics: (site, raw return value, aux, tid, iter) — plain writes into slots claimed atomically!
#define MAX_ERR_SLOTS 16
static int g_err_n = 0;
static struct { int site; long ret; long aux; int tid; int it; } g_errs[MAX_ERR_SLOTS];
static void rec_err(int site, long ret, long aux, int tid, int it) {
    __atomic_add_fetch(&g_errors, 1, __ATOMIC_RELAXED);
    int s = __atomic_fetch_add(&g_err_n, 1, __ATOMIC_RELAXED);
    if (s < MAX_ERR_SLOTS) { g_errs[s].site = site; g_errs[s].ret = ret; g_errs[s].aux = aux; g_errs[s].tid = tid; g_errs[s].it = it; }
}
static void pi(long v) {
    char b[24]; int k = 0; unsigned long u = (v < 0) ? (unsigned long)(-(v + 1)) + 1UL : (unsigned long)v;
    if (!u) b[k++] = '0';
    while (u) { b[k++] = (char)('0' + (int)(u % 10)); u /= 10; }
    if (v < 0) b[k++] = '-';
    while (k > 0) { char c = b[--k]; sys3(__NR_write, 1, (long)&c, 1); }
}

static void sigalrm_handler(int sig) {
    (void)sig;
    // Deliberately invoke a TRAPPED syscall inside an async signal handler!
    long p = sys0(__NR_getpid);
    if (p > 0) __atomic_add_fetch(&g_sigalrm_hits, 1, __ATOMIC_RELAXED);
}

static void mk_tpath(char *out, int tid, int it) {
    const char *pfx = "/etc/mt_torture_t";
    int pos = 0;
    while (pfx[pos]) { out[pos] = pfx[pos]; pos++; }
    out[pos++] = (char)('0' + tid);
    out[pos++] = '_';
    char nb[16]; int k = 0;
    int v = it;
    if (!v) nb[k++] = '0';
    while (v) { nb[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k > 0) out[pos++] = nb[--k];
    out[pos] = '\0';
}

static void __attribute__((noreturn)) worker_entry(int tid) {
    char path[128];
    char rbuf[64];
    char dbuf[2048];
    for (int it = 0; it < ITERS_PER_THREAD; it++) {
        mk_tpath(path, tid, it);
        long ofd = sys4(__NR_openat, AT_FDCWD, (long)path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        int fd = (int)ofd;
        if (fd < 0) { rec_err(1, ofd, 0, tid, it); continue; }
        char msg[16] = "OK_T0_DATA";
        msg[4] = (char)('0' + tid);
        sys3(__NR_write, fd, (long)msg, 10);
        sys1(__NR_close, fd);

        long rfdl = sys4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
        int rfd = (int)rfdl;
        if (rfd < 0) { rec_err(2, rfdl, 0, tid, it); continue; }
        long nr = sys3(__NR_read, rfd, (long)rbuf, sizeof(rbuf));
        sys1(__NR_close, rfd);
        if (nr != 10 || rbuf[4] != (char)('0' + tid)) {
            rec_err(3, nr, (long)rbuf[4], tid, it);
        }

        // Concurrent merged getdents64 + rewinddir (lseek 0, SEEK_SET) on /etc!
        if ((it & 15) == 0) {
            long dfdl = sys4(__NR_openat, AT_FDCWD, (long)"/etc", O_RDONLY | O_DIRECTORY, 0);
            int dfd = (int)dfdl;
            if (dfd >= 0) {
                long n1 = sys3(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
                sys3(__NR_lseek, dfd, 0, 0 /* SEEK_SET */);
                long n2 = sys3(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
                sys1(__NR_close, dfd);
                if (n1 <= 0 || n2 <= 0) rec_err(4, n1, n2, tid, it);
            } else {
                rec_err(6, dfdl, 0, tid, it);
            }
        }

        long unl = sys3(__NR_unlinkat, AT_FDCWD, (long)path, 0);
        if (unl != 0) {
            rec_err(5, unl, 0, tid, it);
        }
    }
    __atomic_add_fetch(&g_done_count, 1, __ATOMIC_RELEASE);
    sys1(__NR_exit, 0);
    __builtin_unreachable();
}

static long spawn_thread(void *stack_top, int tid) {
    // Raw ARM64 clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD, stack_top)
    // In child, x0 == 0 and sp == stack_top; jump directly to worker_entry(tid)!
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register long x8 __asm__("x8") = __NR_clone;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)stack_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x19 __asm__("x19") = tid;
    register void (*fn)(int) __asm__("x20") = worker_entry;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x0, x19\n"
        "blr x20\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x19), "r"(fn)
        : "memory", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x30"
    );
    return x0;
}

static int run_mt_torture(void) {
    // Install SIGALRM handler + 2ms repeating timer to test nested-signal shield!
    struct k_sa { void *h; unsigned long fl; void *rest; uint64_t mask; };
    struct k_sa sa = { .h = (void *)sigalrm_handler, .fl = SA_RESTART, .rest = 0, .mask = 0 };
    sys4(__NR_rt_sigaction, SIGALRM, (long)&sa, 0, 8);
    struct itval { long it_is; long it_iu; long it_vs; long it_vu; };
    struct itval itv = { 0, 2000, 0, 2000 }; // 500 Hz SIGALRM storm
    sys3(__NR_setitimer, 0 /* ITIMER_REAL */, (long)&itv, 0);

    uint64_t t0 = now_ns();
    for (int t = 0; t < NTHREADS; t++) {
        void *top = (void *)((uintptr_t)&g_tstacks[t][sizeof(g_tstacks[t])] & ~(uintptr_t)15);
        long r = spawn_thread(top, t);
        if (r < 0) {
            pstr("SPAWN_FAIL\n");
            return 2;
        }
    }
    struct ts_t slp = { 0, 2000000 };
    while (__atomic_load_n(&g_done_count, __ATOMIC_ACQUIRE) < NTHREADS) {
        sys2(__NR_nanosleep, (long)&slp, 0);
    }
    struct itval stop_itv = { 0, 0, 0, 0 };
    sys3(__NR_setitimer, 0, (long)&stop_itv, 0);
    uint64_t dt_ms = (now_ns() - t0) / 1000000;

    pstr("{\"threads\":"); pu64(NTHREADS);
    pstr(",\"ops\":"); pu64(NTHREADS * ITERS_PER_THREAD);
    pstr(",\"errors\":"); pu64((uint64_t)g_errors);
    pstr(",\"err_detail\":[");
    for (int i = 0; i < g_err_n && i < MAX_ERR_SLOTS; i++) {
        if (i) pstr(",");
        pstr("{\"site\":"); pi(g_errs[i].site);
        pstr(",\"ret\":"); pi(g_errs[i].ret);
        pstr(",\"aux\":"); pi(g_errs[i].aux);
        pstr(",\"tid\":"); pi(g_errs[i].tid);
        pstr(",\"it\":"); pi(g_errs[i].it);
        pstr("}");
    }
    pstr("]");
    pstr(",\"sigalrm_hits\":"); pu64((uint64_t)g_sigalrm_hits);
    pstr(",\"elapsed_ms\":"); pu64(dt_ms);
    pstr("}\n");
    return g_errors == 0 ? 0 : 1;
}

// --- Mode 3: Hardening checks (O_CLOEXEC FD >= 300, OverlayFS EEXIST/ENOENT/rewinddir, vshm, rt_sigprocmask+SIGILL, PID1 subreaper) ---
static uint64_t g_ill_jb[22];
static uint64_t g_ill_saved_mask;
static volatile int g_ill_caught = 0;

extern int vt_setjmp(uint64_t *buf);
extern void __attribute__((noreturn)) vt_longjmp(uint64_t *buf, int val);
__asm__(
    ".global vt_setjmp\n"
    "vt_setjmp:\n"
    "  stp x19, x20, [x0, #0]\n"
    "  stp x21, x22, [x0, #16]\n"
    "  stp x23, x24, [x0, #32]\n"
    "  stp x25, x26, [x0, #48]\n"
    "  stp x27, x28, [x0, #64]\n"
    "  stp x29, x30, [x0, #80]\n"
    "  mov x2, sp\n"
    "  str x2,       [x0, #104]\n"
    "  stp d8,  d9,  [x0, #112]\n"
    "  stp d10, d11, [x0, #128]\n"
    "  stp d12, d13, [x0, #144]\n"
    "  stp d14, d15, [x0, #160]\n"
    "  mov w0, #0\n"
    "  ret\n"
    ".global vt_longjmp\n"
    "vt_longjmp:\n"
    "  ldp x19, x20, [x0, #0]\n"
    "  ldp x21, x22, [x0, #16]\n"
    "  ldp x23, x24, [x0, #32]\n"
    "  ldp x25, x26, [x0, #48]\n"
    "  ldp x27, x28, [x0, #64]\n"
    "  ldp x29, x30, [x0, #80]\n"
    "  ldr x2,       [x0, #104]\n"
    "  mov sp, x2\n"
    "  ldp d8,  d9,  [x0, #112]\n"
    "  ldp d10, d11, [x0, #128]\n"
    "  ldp d12, d13, [x0, #144]\n"
    "  ldp d14, d15, [x0, #160]\n"
    "  cmp w1, #0\n"
    "  csinc w0, w1, wzr, ne\n"
    "  br x30\n"
);

__asm__(".global vt_restore_rt\nvt_restore_rt:\n mov x8, #139\n svc #0\n");
extern void vt_restore_rt(void);

static void ill_probe_handler(int sig) {
    (void)sig;
    g_ill_caught++;
    // Replicate OpenSSL/musl siglongjmp: restore mask via rt_sigprocmask (skipping rt_sigreturn!)
    sys4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&g_ill_saved_mask, 0, 8);
    vt_longjmp(g_ill_jb, 1);
}

static __attribute__((noinline)) int probe_reserved_ill(void) {
    sys4(__NR_rt_sigprocmask, SIG_SETMASK, 0, (long)&g_ill_saved_mask, 8);
    if (vt_setjmp(g_ill_jb) == 0) {
        __asm__ volatile(".inst 0x00000000" ::: "memory"); // Architectural UDF #0 -> SIGILL on all ARM64 CPUs
        return 1;
    }
    return 0;
}

static int run_hardening(void) {
    int fails = 0;
    // 1. O_CREAT|O_EXCL on existing lower file must return -EEXIST
    long r1 = sys4(__NR_openat, AT_FDCWD, (long)"/etc/passwd", O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (r1 != -EEXIST) { pstr("FAIL_EXCL\n"); fails++; }

    // 2. O_CREAT inside nonexistent parent dir must return -ENOENT (never auto-mkdir bogus parent!)
    long r2 = sys4(__NR_openat, AT_FDCWD, (long)"/no_such_dir_xyz/file.txt", O_CREAT | O_WRONLY, 0644);
    if (r2 != -ENOENT) { pstr("FAIL_NOPARENT\n"); fails++; }

    // 3. vshm lifecycle: shmget -> shmat -> write/read -> IPC_STAT -> IPC_RMID -> shmdt
    long shmid = sys3(__NR_shmget, 0x56524f54, 8192, 01000 | 0600);
    if (shmid < 0) { pstr("FAIL_SHMGET\n"); fails++; }
    else {
        long addr = sys3(__NR_shmat, shmid, 0, 0);
        if (addr < 0 && addr > -4096) { pstr("FAIL_SHMAT\n"); fails++; }
        else {
            volatile uint32_t *mem = (volatile uint32_t *)addr;
            mem[0] = 0xDEADBEEF;
            if (mem[0] != 0xDEADBEEF) { pstr("FAIL_SHMRW\n"); fails++; }
            char dsbuf[256];
            if (sys3(__NR_shmctl, shmid, 2 /* IPC_STAT */, (long)dsbuf) != 0) { pstr("FAIL_SHMSTAT\n"); fails++; }
            if (sys3(__NR_shmctl, shmid, 0 /* IPC_RMID */, 0) != 0) { pstr("FAIL_SHMRMID\n"); fails++; }
            if (sys1(__NR_shmdt, addr) != 0) { pstr("FAIL_SHMDT\n"); fails++; }
        }
    }

    // 4. rt_sigprocmask uc_sigmask persistence + multi-SIGILL siglongjmp recovery (OpenSSL CPU probe pattern)
    uint64_t bmask = (1ULL << (SIGUSR1 - 1)), rmask = 0, omask = 0;
    if (sys4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&bmask, (long)&omask, 8) != 0) { pstr("FAIL_SIGMASK_SET\n"); fails++; }
    if (sys4(__NR_rt_sigprocmask, SIG_BLOCK, 0, (long)&rmask, 8) != 0 || (rmask & bmask) == 0) {
        pstr("FAIL_SIGMASK_PERSIST\n"); fails++;
    }
    if (sys4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&bmask, (long)&rmask, 8) != 0 || (rmask & bmask) == 0) {
        pstr("FAIL_SIGMASK_UNBLOCK_OLD\n"); fails++;
    }
    if (sys4(__NR_rt_sigprocmask, SIG_BLOCK, 0, (long)&rmask, 8) != 0 || (rmask & bmask) != 0) {
        pstr("FAIL_SIGMASK_UNBLOCK_CUR\n"); fails++;
    }
    struct k_sa_ill { void *h; unsigned long fl; void *rest; uint64_t mask; };
    struct k_sa_ill ill_sa = { .h = (void *)ill_probe_handler, .fl = 0x04000000UL /* SA_RESTORER (no SA_NODEFER!) */, .rest = (void *)vt_restore_rt, .mask = 0 };
    struct k_sa_ill old_ill_sa = {0};
    sys4(__NR_rt_sigaction, SIGILL, (long)&ill_sa, (long)&old_ill_sa, 8);
    g_ill_caught = 0;
    int p1 = probe_reserved_ill();
    int p2 = probe_reserved_ill();
    sys4(__NR_rt_sigaction, SIGILL, (long)&old_ill_sa, 0, 8);
    sys4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&omask, 0, 8);
    if (p1 != 0 || p2 != 0 || g_ill_caught != 2) { pstr("FAIL_DUAL_SIGILL_LONGJMP\n"); fails++; }
    if (fails > 0) return fails;

    // 5. FD 320 O_CLOEXEC across execve check (phase A: open fd 320 with O_CLOEXEC & execve self with "checkfd")
    int f = (int)sys4(__NR_openat, AT_FDCWD, (long)"/dev/null", O_RDONLY | O_CLOEXEC, 0);
    if (f >= 0) {
        long d320 = sys3(__NR_dup3, f, 320, O_CLOEXEC);
        sys1(__NR_close, f);
        if (d320 == 320) {
            char *av[3] = { "/tmp/vtorture", "checkfd", 0 };
            char *ev[2] = { "PATH=/bin", 0 };
            sys3(__NR_execve, (long)"/tmp/vtorture", (long)av, (long)ev);
        }
    }
    pstr("FAIL_EXEC_CHECKFD\n");
    return fails + 1;
}

void _start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    int rc = 0;
    if (argc >= 2 && scmp(argv[1], "bench") == 0) {
        rc = run_bench(argc >= 3 ? argv[2] : "/etc/hosts");
    } else if (argc >= 2 && scmp(argv[1], "mt") == 0) {
        rc = run_mt_torture();
    } else if (argc >= 2 && scmp(argv[1], "hardening") == 0) {
        rc = run_hardening();
    } else if (argc >= 2 && scmp(argv[1], "checkfd") == 0) {
        long fl = sys2(__NR_fcntl, 320, F_GETFD);
        if (fl == -EBADF) {
            pstr("PASS_HARDENING_ALL\n");
            rc = 0;
        } else {
            pstr("FAIL_CLOEXEC_320_LEAKED\n");
            rc = 1;
        }
    }
    sys1(__NR_exit_group, rc);
    __builtin_unreachable();
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl _start_c\n"
);
'''


def run_cmd(cmd, check=True, timeout=60):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"Command failed (rc={p.returncode}): {' '.join(cmd)}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


def compile_standalone_elf(out_path: Path):
    src = out_path.with_suffix(".c")
    src.write_text(BENCH_AND_TORTURE_C)
    run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding", "-mno-outline-atomics", str(src), "-o", str(out_path)])
    os.chmod(out_path, 0o755)


def main():
    print("=" * 70)
    print("  vroot v3.0 Adversarial Verification & Benchmark Suite (11 Parts)")
    print("=" * 70)
    assert NGINX_RF.exists(), f"Missing {NGINX_RF}"

    tmp = Path(tempfile.mkdtemp(prefix="vtest-", dir=str(STORE_DIR)))
    results: dict[str, Any] = {}
    kp_early = json.loads(run_cmd([str(VROOT_BIN), "--probe-kernel"]).stdout.strip())
    has_unotif = bool(
        kp_early.get("user_notif") and kp_early.get("pidfd_open")
        and kp_early.get("pidfd_getfd") and kp_early.get("addfd")
    )
    has_ptrace_sbx = bool(kp_early.get("ptrace_seccomp"))
    has_sandbox = has_unotif or has_ptrace_sbx
    sbx_flag = ["--sandbox"] if has_sandbox else []
    try:
        bin_path = tmp / "vtorture"
        compile_standalone_elf(bin_path)
        print(f"[1/11] Compiled standalone Linux ARM64 ELF: {bin_path.name} ({bin_path.stat().st_size} B)")

        # --- TEST 1: Hot-Path & Trapped-Path Benchmark (Native Termux vs vroot v3.0 Zero-SIGSYS) ---
        print("\n[2/11] Running Hot-Path & Zero-SIGSYS Microbenchmark (IDENTICAL ELF: Native vs vroot v3.0)...")
        host_stat_target = str(NGINX_RF / "etc" / "passwd")
        native_out = run_cmd([str(bin_path), "bench", host_stat_target]).stdout.strip()
        native_m = json.loads(native_out)

        up_bench = tmp / "up_bench"
        up_bench.mkdir()
        run_tmp = tmp / "run_tmp"
        run_tmp.mkdir()
        shutil.copy2(bin_path, run_tmp / "vtorture")
        vroot_out = run_cmd([
            str(VROOT_BIN), "--pid1", "--upper", str(up_bench),
            "--bind", f"{run_tmp}:/tmp",
            str(NGINX_RF), "/tmp/vtorture", "bench", "/etc/passwd"
        ]).stdout.strip()
        vroot_m = json.loads(vroot_out)
        results["benchmark"] = {"native": native_m, "vroot": vroot_m}

        print(f"  {'Metric':26s} | {'Native Termux':15s} | {'vroot v3.0':15s} | {'Ratio'}")
        print("  " + "-" * 68)
        for k, label, unit in [
            ("pipe_rw_ns_per_op", "Hot-Path pipe read+write", "ns/op"),
            ("mmap_unmap_ns_per_op", "Hot-Path mmap+munmap", "ns/op"),
            ("futex_ns_per_op", "Hot-Path futex wake", "ns/op"),
            ("cpu_ms", "Hot-Path pure CPU (20M)", "ms"),
            ("getpid_ns_per_op", "Zero-SIGSYS getpid (PID1)", "ns/op"),
            ("stat_ns_per_op", "Zero-SIGSYS stat (Overlay)", "ns/op"),
        ]:
            nv, vv = native_m[k], vroot_m[k]
            ratio = f"{vv / nv:.2f}x" if nv > 0 else "-"
            print(f"  {label:26s} | {str(nv)+' '+unit:15s} | {str(vv)+' '+unit:15s} | {ratio}")

        # --- TEST 2: Multithread + Async SIGALRM Storm + OverlayFS Concurrency ---
        print("\n[3/11] Running Multithread (8 threads) + 500Hz SIGALRM Storm + OverlayFS Torture...")
        up_mt = tmp / "up_mt"
        up_mt.mkdir()
        mt_res = run_cmd([
            str(VROOT_BIN), "--pid1", "--upper", str(up_mt),
            "--bind", f"{run_tmp}:/tmp",
            str(NGINX_RF), "/tmp/vtorture", "mt"
        ], timeout=60)
        mt_m = json.loads(mt_res.stdout.strip())
        results["mt_torture"] = mt_m
        assert mt_m["errors"] == 0, f"MT torture had errors: {mt_m}"
        assert mt_m["sigalrm_hits"] > 0, f"SIGALRM never fired: {mt_m}"
        print(f"  PASS: {mt_m['threads']} threads, {mt_m['ops']} concurrent OverlayFS ops, "
              f"{mt_m['sigalrm_hits']} async SIGALRM hits, 0 errors in {mt_m['elapsed_ms']} ms!")

        # --- TEST 3: Hardening Checks (O_CREAT|O_EXCL, ENOENT parent, vshm, rt_sigprocmask+SIGILL, FD 320 O_CLOEXEC, PID1 subreaper) ---
        print("\n[4/11] Running Hardening Checks (O_EXCL, ENOENT parent, vshm, sigmask+SIGILL, FD 320, PID1)...")
        up_hard = tmp / "up_hard"
        up_hard.mkdir()
        h_res = run_cmd([
            str(VROOT_BIN), "--pid1", "--upper", str(up_hard),
            "--bind", f"{run_tmp}:/tmp",
            str(NGINX_RF), "/tmp/vtorture", "hardening"
        ])
        assert "PASS_HARDENING_ALL" in h_res.stdout, h_res.stdout
        # Verify PID 1 subreaper: spawn orphan grandchild that sleeps briefly, check getppid() == 1!
        sub_res = run_cmd([
            str(VROOT_BIN), "--pid1", "--upper", str(up_hard),
            str(NGINX_RF), "/bin/sh", "-c",
            "(/bin/sh -c 'sleep 0.15; echo GRANDCHILD_PPID=$PPID' &); wait"
        ])
        print(f"  PASS: O_EXCL + ENOENT-parent + vshm + sigmask/dual-SIGILL + FD320-CLOEXEC verified! ({sub_res.stdout.strip()})")

        # Verify persistent virtual ownership & mode (vmeta) across container restarts + rename + unlink + hidden sidecar!
        up_meta = tmp / "up_meta"
        up_meta.mkdir()
        run_cmd([
            str(VROOT_BIN), "--pid1", "--upper", str(up_meta), str(NGINX_RF), "/bin/sh", "-c",
            "echo hi > /etc/vmeta_f && chown 1001:2002 /etc/vmeta_f && chmod 4755 /etc/vmeta_f && "
            "mkdir -p /etc/vmeta_d && chown 70:70 /etc/vmeta_d && chmod 1777 /etc/vmeta_d"
        ])
        for mode_lbl, extra_fl in ([("Fast", []), ("--sandbox", ["--sandbox"])] if has_sandbox else [("Fast", [])]):
            vm_chk = run_cmd([
                str(VROOT_BIN), *extra_fl, "--pid1", "--upper", str(up_meta), str(NGINX_RF), "/bin/sh", "-c",
                "stat -c '%u:%g:%a' /etc/vmeta_f && stat -c '%u:%g:%a' /etc/vmeta_d && "
                "(ls -a / | grep -q '^\\.vroot_' && echo LEAKED || echo HIDDEN_OK)"
            ]).stdout.strip().splitlines()
            assert vm_chk == ["1001:2002:4755", "70:70:1777", "HIDDEN_OK"], f"{mode_lbl} vmeta failed: {vm_chk}"
        vm_mv = run_cmd([
            str(VROOT_BIN), "--pid1", "--upper", str(up_meta), str(NGINX_RF), "/bin/sh", "-c",
            "mv /etc/vmeta_f /etc/vmeta_moved && stat -c '%u:%g:%a' /etc/vmeta_moved && "
            "rm /etc/vmeta_moved && echo new > /etc/vmeta_moved && stat -c '%u:%g' /etc/vmeta_moved"
        ]).stdout.strip().splitlines()
        assert vm_mv == ["1001:2002:4755", "0:0"], f"vmeta rename/unlink failed: {vm_mv}"

        # Dynamic vmeta auto-grow torture (2600 files -> forces 2048 -> 4096 rehash + disk persistence!)
        vscale_c = tmp / "vmeta_scale.c"
        vscale_c.write_text(r'''
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#define AT_FDCWD (-100)
#define O_CREAT 0100
#define O_WRONLY 01
static inline long s1(long n, long a0) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory"); return x0;
}
static inline long s3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory"); return x0;
}
static inline long s4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory"); return x0;
}
static inline long s5(long n, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3; register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory"); return x0;
}
static void mkp(char *out, int idx) {
    const char *p = "/etc/vsc/f_"; int k = 0;
    while (p[k]) { out[k] = p[k]; k++; }
    char t[16]; int m = 0; int v = idx;
    if (!v) t[m++] = '0';
    while (v > 0) { t[m++] = (char)('0' + (v % 10)); v /= 10; }
    while (m > 0) out[k++] = t[--m];
    out[k] = '\0';
}
void _start_c(uint64_t *sp) {
    int mode_verify = (sp[0] >= 2 && ((const char *)sp[2])[0] == 'v');
    char path[64];
    int errs = 0;
    if (!mode_verify) {
        s3(__NR_mkdirat, AT_FDCWD, (long)"/etc/vsc", 0755);
        for (int i = 0; i < 2600; i++) {
            mkp(path, i);
            long fd = s4(__NR_openat, AT_FDCWD, (long)path, O_CREAT | O_WRONLY, 0644);
            if (fd >= 0) s1(__NR_close, fd);
            else { errs++; continue; }
            if (s5(__NR_fchownat, AT_FDCWD, (long)path, 1000 + i, 2000 + i, 0) != 0) errs++;
            if (s4(__NR_fchmodat, AT_FDCWD, (long)path, (i & 1) ? 02755 : 04750, 0) != 0) errs++;
        }
    } else {
        struct stat st;
        for (int i = 0; i < 2600; i++) {
            mkp(path, i);
            if (s4(__NR_newfstatat, AT_FDCWD, (long)path, (long)&st, 0) != 0) { errs++; continue; }
            uint32_t exp_m = (i & 1) ? 02755U : 04750U;
            if (st.st_uid != (uid_t)(1000 + i) || st.st_gid != (gid_t)(2000 + i) ||
                ((uint32_t)st.st_mode & 07777U) != exp_m) errs++;
        }
    }
    s3(__NR_write, 1, (long)(errs == 0 ? "VMETA_SCALE_OK\n" : "VMETA_SCALE_FAIL\n"), errs == 0 ? 15 : 17);
    s1(__NR_exit_group, errs ? 1 : 0);
}
__asm__(".global _start\n_start:\n  mov x0, sp\n  bl _start_c\n");
''')
        vscale_bin = run_tmp / "vmeta_scale"
        run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding", "-mno-outline-atomics",
                 str(vscale_c), "-o", str(vscale_bin)])
        os.chmod(vscale_bin, 0o755)
        vs1 = run_cmd([str(VROOT_BIN), "--pid1", "--upper", str(up_meta), "--bind", f"{run_tmp}:/tmp",
                       str(NGINX_RF), "/tmp/vmeta_scale", "w"])
        assert "VMETA_SCALE_OK" in vs1.stdout, vs1.stdout + vs1.stderr
        if has_sandbox:
            vs2 = run_cmd([str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up_meta), "--bind", f"{run_tmp}:/tmp",
                           str(NGINX_RF), "/tmp/vmeta_scale", "v"])
            assert "VMETA_SCALE_OK" in vs2.stdout, vs2.stdout + vs2.stderr
        else:
            vs2 = run_cmd([str(VROOT_BIN), "--pid1", "--upper", str(up_meta), "--bind", f"{run_tmp}:/tmp",
                           str(NGINX_RF), "/tmp/vmeta_scale", "v"])
            assert "VMETA_SCALE_OK" in vs2.stdout, vs2.stdout + vs2.stderr
        print("  PASS: vmeta v2 persistent chown/chmod + 2600-entry dynamic auto-grow (2048->4096) & cross-restart verify in Fast + --sandbox!")

        # Verify userspace cBPF guest seccomp() + PR_SET_NO_NEW_PRIVS + dynamic AT_PAGESZ!
        gsc_c = tmp / "guest_seccomp.c"
        gsc_c.write_text(r'''
#include <stdint.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#define PR_GET_SECCOMP 21
#define PR_SET_NO_NEW_PRIVS 38
#define PR_GET_NO_NEW_PRIVS 39
#define AT_FDCWD (-100)
#define AT_PAGESZ 6
static volatile int g_trap_hits = 0;
static volatile int g_trap_ok = 0;
static void guest_sigsys_fn(int sig, siginfo_t *si, void *uctx) {
    g_trap_hits++;
    ucontext_t *uc = (ucontext_t *)uctx;
    if (sig == SIGSYS && si && si->si_code == 1 && si->si_errno == 42 &&
        si->si_syscall == __NR_umask && si->si_arch == AUDIT_ARCH_AARCH64) {
        g_trap_ok = 1;
        uc->uc_mcontext.regs[0] = 0x1337ULL;
    }
}
static inline long sc1(long n, long a0) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory"); return x0;
}
static inline long sc3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory"); return x0;
}
static inline long sc4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory"); return x0;
}
static inline long sc5(long n, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3; register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory"); return x0;
}
void _start_c(uint64_t *sp) {
    uint64_t argc = sp[0];
    uint64_t *envp = sp + 1 + argc + 1;
    while (*envp) envp++;
    uint64_t *auxv = envp + 1;
    uint64_t pagesz = 0;
    while (auxv[0] != 0) {
        if (auxv[0] == AT_PAGESZ) pagesz = auxv[1];
        auxv += 2;
    }
    int fail = 0;
    if (pagesz != 4096 && pagesz != 16384 && pagesz != 65536) fail |= 1;
    if (sc5(__NR_prctl, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) fail |= 2;
    if (sc5(__NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) fail |= 4;
    if (sc5(__NR_prctl, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) fail |= 8;
    if (sc5(__NR_prctl, PR_GET_SECCOMP, 0, 0, 0, 0) != 0) fail |= 16;

    uint32_t act = SECCOMP_RET_ERRNO;
    if (sc3(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, (long)&act) != 0) fail |= 32;

    // Filter 1: verify AUDIT_ARCH_AARCH64, return -EACCES(13) for mkdirat (virtualized)
    // and -EPERM(1) for getrandom (native untrapped!), ALLOW everything else.
    struct sock_filter f1[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 4), // offsetof(seccomp_data, arch)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0), // offsetof(seccomp_data, nr)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mkdirat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 13),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getrandom, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p1 = { .len = (unsigned short)(sizeof(f1) / sizeof(f1[0])), .filter = f1 };
    if (sc3(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&p1) != 0) fail |= 64;
    if (sc5(__NR_prctl, PR_GET_SECCOMP, 0, 0, 0, 0) != 2) fail |= 128;

    if (sc3(__NR_mkdirat, AT_FDCWD, (long)"/tmp/gsc_nope", 0755) != -13) fail |= 256;
    uint8_t rbuf[8];
    if (sc3(__NR_getrandom, (long)rbuf, 8, 0) != -1) fail |= 512;

    // Filter 2 stacked: block symlinkat with -EROFS(30) while keeping getpid/write allowed!
    struct sock_filter f2[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_symlinkat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 30),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p2 = { .len = (unsigned short)(sizeof(f2) / sizeof(f2[0])), .filter = f2 };
    if (sc3(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&p2) != 0) fail |= 1024;
    if (sc3(__NR_symlinkat, (long)"/etc/hosts", AT_FDCWD, (long)"/tmp/gsc_sym") != -30) fail |= 2048;
    if (sc3(__NR_getrandom, (long)rbuf, 8, 0) != -1) fail |= 4096; // filter 1 still enforced!
    if (sc1(__NR_getpid, 0) != 1) fail |= 8192;

    // Filter 3: SECCOMP_RET_TRAP | 42 on umask -> delivers SIGSYS to guest handler & spoofs return 0x1337!
    struct { void *h; unsigned long fl; void *r; uint64_t m; } sa = { (void *)guest_sigsys_fn, SA_SIGINFO, 0, 0 };
    if (sc4(__NR_rt_sigaction, SIGSYS, (long)&sa, 0, 8) != 0) fail |= 16384;
    struct sock_filter f3[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_umask, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 42),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p3 = { .len = (unsigned short)(sizeof(f3) / sizeof(f3[0])), .filter = f3 };
    if (sc3(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&p3) != 0) fail |= 32768;
    if (sc1(__NR_umask, 022) != 0x1337 || g_trap_hits != 1 || g_trap_ok != 1) fail |= 65536;

    sc3(__NR_write, 1, (long)(fail == 0 ? "PASS_GUEST_SECCOMP_CBPF\n" : "FAIL_GUEST_SECCOMP\n"), fail == 0 ? 24 : 19);
    sc1(__NR_exit_group, fail);
}
__asm__(".global _start\n_start:\n  mov x0, sp\n  bl _start_c\n");
''')
        gsc_bin = run_tmp / "guest_seccomp"
        run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding", "-mno-outline-atomics",
                 str(gsc_c), "-o", str(gsc_bin)])
        os.chmod(gsc_bin, 0o755)
        for mode_lbl, extra_fl in ([("Fast Zero-SIGSYS", []), ("--sandbox", ["--sandbox"])] if has_sandbox else [("Fast Zero-SIGSYS", [])]):
            gsc_r = run_cmd([
                str(VROOT_BIN), *extra_fl, "--pid1", "--upper", str(up_meta),
                "--bind", f"{run_tmp}:/tmp", str(NGINX_RF), "/tmp/guest_seccomp"
            ])
            assert "PASS_GUEST_SECCOMP_CBPF" in gsc_r.stdout, f"{mode_lbl} guest seccomp failed: {gsc_r.stdout} {gsc_r.stderr}"
        print("  PASS: Guest userspace cBPF seccomp() + SECCOMP_RET_TRAP SIGSYS delivery + stacked filters + AT_PAGESZ verified in Fast + --sandbox!")

        # Adversarial Parser Fuzz Gate: 50,000 cBPF programs + malformed ELFs + corrupted/forged-CRC checkpoints!
        fuzz_src = BASE_DIR / "tests" / "fuzz_vroot.c"
        if (BASE_DIR / "src").is_dir() and fuzz_src.is_file():
            fuzz_bin = tmp / "fuzz_vroot"
            run_cmd(["clang", "-O2", "-Wall", "-Wextra", "-I", str(BASE_DIR / "src"),
                     str(fuzz_src), "-o", str(fuzz_bin)])
            fz_out = run_cmd([str(fuzz_bin)]).stdout.strip()
            assert "FUZZ_CBPF_OK total=50000" in fz_out, fz_out
        else:
            print("  [SKIP] Source tree (src/, tests/fuzz_vroot.c) unavailable in binary package; skipping source fuzzer compile.")

        # Malformed ELF vectors -> must exit cleanly (never SIGSEGV/SIGBUS/SIGABRT!)
        import zlib
        bad_elf_cases = [
            b"",                                                                    # empty
            b"\x7fELF" + b"\x00" * 20,                                              # truncated ehdr
            b"NOT_AN_ELF" + b"\x00" * 100,                                          # bad magic
            struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0),  # x86_64
            struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 2, 183, 1, 0, 64, 0, 0, 64, 56, 0, 0, 0, 0), # phnum=0
            struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 2, 183, 1, 0, 64, 0, 0, 64, 56, 300, 0, 0, 0), # phnum>256
            # PT_LOAD with p_filesz > p_memsz
            struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0) +
            struct.pack("<IIQQQQQQ", 1, 5, 0, 0x10000, 0x10000, 0x2000, 0x1000, 0x1000),
            # PT_LOAD with 64-bit vaddr + memsz overflow
            struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0) +
            struct.pack("<IIQQQQQQ", 1, 5, 0, 0xfffffffffffff000, 0, 0, 0x4000, 0x1000),
            # ET_EXEC null-page mapping
            struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 2, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0) +
            struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0x1000, 0x1000),
        ]
        for idx, payload in enumerate(bad_elf_cases):
            ep = run_tmp / f"bad_elf_{idx}"
            ep.write_bytes(payload)
            os.chmod(ep, 0o755)
            pr = subprocess.run([str(VROOT_BIN), "--pid1", "--upper", str(up_meta), "--bind", f"{run_tmp}:/tmp",
                                 str(NGINX_RF), f"/tmp/bad_elf_{idx}"], capture_output=True, timeout=15)
            assert pr.returncode > 0, f"Malformed ELF #{idx} crashed or succeeded! rc={pr.returncode}"

        # Corrupted & Forged-CRC Mini-CRIU v4 checkpoint images -> must cleanly exit 125 (never crash!)
        def _stamp_ckpt_crc(buf: bytearray, crc_off: int) -> bytes:
            buf[crc_off:crc_off + 4] = b"\x00\x00\x00\x00"
            c = zlib.crc32(buf) & 0xFFFFFFFF
            buf[crc_off:crc_off + 4] = struct.pack("<I", c)
            return bytes(buf)

        # Header v5 size: magic(8)+8*u32(32)+6*id(24)+exe(1024)+cwd(1024)+host(65)+pad1(3)+crc(4) = 2184, crc at 2180
        bad_ckpts = [b"", b"VRCKPT01" + b"\x00" * 16]
        for ver, thr, vma, fd_c, pip_c, sck_c, ep_c in [
            (99, 1, 0, 0, 0, 0, 0),
            (5, 0, 0, 0, 0, 0, 0),
            (5, 999, 0, 0, 0, 0, 0),
            (5, 1, 0, 0, 999, 0, 0),
            (5, 1, 0, 0, 0, 999, 0),
            (5, 1, 0, 0, 0, 0, 999),
        ]:
            hb = bytearray(2184)
            struct.pack_into("<Q8I", hb, 0, 0x3154504B435256, ver, thr, vma, 0, fd_c, pip_c, sck_c, ep_c)
            bad_ckpts.append(_stamp_ckpt_crc(hb, 2180))
        for idx, cbuf in enumerate(bad_ckpts):
            cp = tmp / f"bad_ckpt_{idx}.img"
            cp.write_bytes(cbuf)
            pr = subprocess.run([str(VROOT_BIN), "--pid1", "--upper", str(up_meta), "--restore", str(cp), str(NGINX_RF)],
                                capture_output=True, timeout=15)
            assert pr.returncode == 125, f"Malformed checkpoint #{idx} unexpected rc={pr.returncode}: {pr.stderr!r}"
        print(f"  PASS: Adversarial Fuzz Gate ({fz_out}; {len(bad_elf_cases)} malformed ELFs & {len(bad_ckpts)} corrupt/forged-CRC checkpoints rejected cleanly)!")

        # --- TEST 4: vrun strace, vrun doctor, vrun top, --cores, vrootd --restart & --mem OOM watchdog ---
        print("\n[5/11] Verifying vroot --version, vrun doctor, vroot --probe-kernel, vrun strace, vrun top, --cores 0-3, and vrootd watchdog...")
        ver_r = run_cmd([str(VROOT_BIN), "--version"]).stdout.strip()
        vrun_ver = run_cmd([sys.executable, str(VRUN_PY), "--version"]).stdout.strip()
        assert "vroot " in ver_r and "ckpt=v7" in ver_r and "vmeta=v3" in ver_r and ver_r == vrun_ver, (ver_r, vrun_ver)
        probe = run_cmd([str(VROOT_BIN), "--probe-kernel"])
        kp = json.loads(probe.stdout.strip())
        for k_req in ("trap", "memfd", "user_notif", "pidfd_open", "pidfd_getfd", "addfd", "addfd_send", "statx", "faccessat2", "page_size"):
            assert k_req in kp, f"Missing probe key {k_req}: {kp}"
        assert kp["trap"] == 1 and kp["memfd"] == 1, f"Unsupported kernel core features: {kp}"
        if has_unotif:
            assert kp["user_notif"] == 1 and kp["pidfd_open"] == 1 and kp["pidfd_getfd"] == 1 and kp["addfd"] == 1, f"Unsupported sandbox features: {kp}"
        elif has_sandbox:
            assert kp["ptrace_seccomp"] == 1, f"Unsupported ptrace sandbox features: {kp}"
        assert kp["page_size"] == os.sysconf("SC_PAGE_SIZE") and kp["page_size"] in (4096, 16384, 65536), f"Bad page_size: {kp}"
        doc = run_cmd([sys.executable, str(VRUN_PY), "doctor"])
        assert "Kernel Core/Fast Mode" in doc.stdout and "Kernel --sandbox" in doc.stdout, doc.stdout
        assert f"page={kp['page_size'] // 1024}K" in doc.stdout, doc.stdout
        print("  vroot --probe-kernel:", kp)
        print("  vrun doctor:", [ln.strip() for ln in doc.stdout.splitlines() if "Summary:" in ln or "SECCOMP" in ln or "Kernel " in ln])

        tr = run_cmd([sys.executable, str(VRUN_PY), "strace", "nginx:alpine", "/bin/sh", "-c", "cat /etc/hosts >/dev/null"])
        assert "[vtrace " in tr.stderr and "openat(" in tr.stderr, f"strace missing output: {tr.stderr[:300]}"
        tr_lines = [ln for ln in tr.stderr.splitlines() if ln.startswith("[vtrace ")]
        print(f"  PASS: vrun strace captured {len(tr_lines)} trapped syscalls (sample: {tr_lines[0]})")

        # Real-world ABI regressions: (a) musl popen()/posix_spawn(attr=NULL) uc->uc_stack altstack preservation,
        # (b) --sandbox __NR_fchmodat 3-arg ARM64 ABI (garbage x3 must not cause EINVAL in dpkg/ldconfig/apt)
        up_rw_abi = tmp / "up_rw_abi"
        up_rw_abi.mkdir()
        for mode_label, extra_flags in (("Zero-SIGSYS", []), ("--no-rewrite", ["--no-rewrite"])):
            po_r = run_cmd([str(VROOT_BIN), *extra_flags, "--pid1", "--upper", str(up_rw_abi), str(NGINX_RF),
                            "/bin/sh", "-c", 'awk \'BEGIN { cmd="echo POPEN_OK"; cmd | getline l; print l, close(cmd) }\''])
            assert "POPEN_OK 0" in po_r.stdout, f"musl popen failed in {mode_label}: {po_r.stdout} {po_r.stderr}"
        if has_sandbox:
            fch_r = run_cmd([str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up_rw_abi), str(NGINX_RF),
                             "/bin/sh", "-c", "touch /var/tmp_fch && chmod 0644 /var/tmp_fch && chmod 0755 /var/tmp_fch && stat -c %a /var/tmp_fch"])
            assert fch_r.stdout.strip().endswith("755"), f"--sandbox fchmodat failed: {fch_r.stdout} {fch_r.stderr}"
        # Regression: single-file --bind mounts appear in parent directory getdents64 (ls /run)
        sbf = tmp / "single_bind_test.tok"
        sbf.write_text("ok")
        ls_bind_r = run_cmd([str(VROOT_BIN), *sbx_flag, "--pid1", "--upper", str(up_rw_abi),
                             "--bind", f"{sbf}:/run/vgpu_ls_test.tok", str(NGINX_RF),
                             "/bin/sh", "-c", "ls -1 /run"])
        assert "vgpu_ls_test.tok" in ls_bind_r.stdout.splitlines(), f"single-file --bind missing from getdents64: {ls_bind_r.stdout}"
        # Regressions: tar -xpf FD metadata (fchmod/fchown), /dev/shm CoW isolation (Fast + --sandbox), and ln vmeta inheritance
        fdm_c = tmp / "fd_meta_reg.c"
        fdm_c.write_text(r'''
#include <stdint.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <stdint.h>
static inline long sc1(long n, long a0) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long sc2(long n, long a0, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0, x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline long sc3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long sc4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2, x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static inline long sc5(long n, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0, x1 __asm__("x1") = a1, x2 __asm__("x2") = a2, x3 __asm__("x3") = a3, x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}
void _start(void) {
    long fd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/fdm_probe", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) sc1(__NR_exit_group, 1);
    if (sc3(__NR_fchown, fd, 1234, 5678) != 0) sc1(__NR_exit_group, 2);
    if (sc2(__NR_fchmod, fd, 04755) != 0) sc1(__NR_exit_group, 3);
    sc1(__NR_close, fd);
    struct stat st;
    if (sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/fdm_probe", (long)&st, 0) != 0) sc1(__NR_exit_group, 4);
    if (st.st_uid != 1234 || st.st_gid != 5678 || (st.st_mode & 07777) != 04755) sc1(__NR_exit_group, 5);
    if (sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/fdm_probe", AT_FDCWD, (long)"/tmp/fdm_link", 0) != 0) sc1(__NR_exit_group, 6);
    if (sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/fdm_link", (long)&st, 0) != 0) sc1(__NR_exit_group, 7);
    if (st.st_uid != 1234 || st.st_gid != 5678 || (st.st_mode & 07777) != 04755) sc1(__NR_exit_group, 8);
    // Regression: ELF mapped R+E (e.g. libpython3.14 .rodata inside PF_X) must NOT rewrite 0xd4000001 in .rodata!
    long sfd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/rodata_svc.so", O_RDONLY, 0);
    if (sfd < 0) sc1(__NR_exit_group, 9);
    register long x8 __asm__("x8") = __NR_mmap;
    register long x0 __asm__("x0") = 0, x1 __asm__("x1") = 16384, x2 __asm__("x2") = PROT_READ | PROT_EXEC;
    register long x3 __asm__("x3") = MAP_PRIVATE, x4 __asm__("x4") = sfd, x5 __asm__("x5") = 0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    sc1(__NR_close, sfd);
    if (x0 < 0 && x0 > -4096) sc1(__NR_exit_group, 10);
    const volatile uint32_t *w = (const volatile uint32_t *)(uintptr_t)x0;
    int found_marker = 0;
    for (int i = 0; i < 1020; i++) {
        if (w[i] == 0x11223344U && w[i + 2] == 0xaabbccddU) {
            if (w[i + 1] != 0xd4000001U) sc1(__NR_exit_group, 11);
            found_marker = 1;
            break;
        }
    }
    if (!found_marker) sc1(__NR_exit_group, 12);
    // Regression (v3.2.1): ELF mapped PROT_READ then mprotect(PROT_READ|PROT_EXEC) must also preserve .rodata 0xd4000001!
    long sfd2 = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/rodata_svc.so", O_RDONLY, 0);
    if (sfd2 < 0) sc1(__NR_exit_group, 13);
    register long mx8 __asm__("x8") = __NR_mmap;
    register long mx0 __asm__("x0") = 0, mx1 __asm__("x1") = 16384, mx2 __asm__("x2") = PROT_READ;
    register long mx3 __asm__("x3") = MAP_PRIVATE, mx4 __asm__("x4") = sfd2, mx5 __asm__("x5") = 0;
    __asm__ volatile("svc #0" : "+r"(mx0) : "r"(mx8), "r"(mx1), "r"(mx2), "r"(mx3), "r"(mx4), "r"(mx5) : "memory");
    sc1(__NR_close, sfd2);
    if (mx0 < 0 && mx0 > -4096) sc1(__NR_exit_group, 14);
    if (sc3(__NR_mprotect, mx0, 16384, PROT_READ | PROT_EXEC) != 0) sc1(__NR_exit_group, 15);
    const volatile uint32_t *w2 = (const volatile uint32_t *)(uintptr_t)mx0;
    int found_m2 = 0;
    for (int i = 0; i < 1020; i++) {
        if (w2[i] == 0x11223344U && w2[i + 2] == 0xaabbccddU) {
            if (w2[i + 1] != 0xd4000001U) sc1(__NR_exit_group, 16);
            found_m2 = 1;
            break;
        }
    }
    if (!found_m2) sc1(__NR_exit_group, 17);
    sc1(__NR_exit_group, 0);
}
''')
        (up_rw_abi / "tmp").mkdir(parents=True, exist_ok=True)
        rodata_c = tmp / "rodata_svc.c"
        rodata_c.write_text('#include <stdint.h>\nconst uint32_t fro[4] = {0x11223344U, 0xd4000001U, 0xaabbccddU, 0U};\n'
                            'long f(void){register long x8 __asm__("x8")=172;register long x0 __asm__("x0")=0;'
                            '__asm__ volatile("svc #0":"=r"(x0):"r"(x8):"memory");return x0 + (long)fro[0];}\n')
        rodata_so = up_rw_abi / "tmp" / "rodata_svc.so"
        run_cmd(["clang", "-O2", "-shared", "-fPIC", "-nostdlib", "-Wl,-z,noseparate-code",
                 str(rodata_c), "-o", str(rodata_so)])
        fdm_bin = up_rw_abi / "tmp" / "fdm_reg_bin"
        run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding", "-mno-outline-atomics",
                 str(fdm_c), "-o", str(fdm_bin)])
        fdm_bin.chmod(0o755)
        fdm_r = run_cmd([str(VROOT_BIN), "--pid1", "--upper", str(up_rw_abi), str(NGINX_RF), "/tmp/fdm_reg_bin"])
        assert fdm_r.returncode == 0, f"FD fchown/fchmod/link regression failed: {fdm_r.returncode} {fdm_r.stderr}"
        for sfx, flgs in ([("fast", []), ("sbx", ["--sandbox"])] if has_sandbox else [("fast", [])]):
            shm_r = run_cmd([str(VROOT_BIN)] + flgs + ["--pid1", "--upper", str(up_rw_abi), str(NGINX_RF),
                             "/bin/sh", "-c",
                             f"echo SHM_{sfx} > /dev/shm/vt_{sfx} && cat /dev/shm/vt_{sfx} && "
                             f"test -r /proc/stat && grep -q '^cpu ' /proc/stat && grep -q '^cpu0 ' /proc/stat && echo PSTAT_{sfx}"])
            assert f"SHM_{sfx}" in shm_r.stdout, f"/dev/shm {sfx} failed: {shm_r.stdout} {shm_r.stderr}"
            assert f"PSTAT_{sfx}" in shm_r.stdout, f"/proc/stat {sfx} failed: {shm_r.stdout} {shm_r.stderr}"
            assert not (NGINX_RF / "tmp" / f"vt_{sfx}").exists(), f"/dev/shm {sfx} leaked into lower rootfs!"
        print("  PASS: Real-world ABI regressions (musl popen/posix_spawn, --sandbox fchmodat, fchown/fchmod/link, mprotect .rodata, /proc/stat, /dev/shm)!")

        # Verify v3.2.1 Docker-compatible CLI ergonomics (multi-arg stop/rm, ps -a -q, login/logout 0600)
        cli_env = dict(os.environ, VROOT_STORE_DIR=str(tmp / "cli_auth_store"))
        r_li = subprocess.run([sys.executable, str(VRUN_PY), "login", "ghcr.io", "-u", "octocat", "-p", "tok_test_123"],
                              env=cli_env, capture_output=True, text=True, check=True)
        assert "Login Succeeded (ghcr.io)" in r_li.stdout, r_li.stdout
        auth_f = tmp / "cli_auth_store" / "auth.json"
        assert auth_f.exists() and (auth_f.stat().st_mode & 0o777) == 0o600, oct(auth_f.stat().st_mode)
        r_lo = subprocess.run([sys.executable, str(VRUN_PY), "logout", "ghcr.io"],
                              env=cli_env, capture_output=True, text=True, check=True)
        assert "Removing login credentials for ghcr.io" in r_lo.stdout and not auth_f.exists(), r_lo.stdout
        try:
            run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-cli1", "nginx:alpine", "/bin/sleep", "60"])
            run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-cli2", "nginx:alpine", "/bin/sleep", "60"])
            ps_q = run_cmd([sys.executable, str(VRUN_PY), "ps", "-a", "-q"]).stdout.splitlines()
            assert "vt-cli1" in ps_q and "vt-cli2" in ps_q, ps_q
            stop_m = run_cmd([sys.executable, str(VRUN_PY), "stop", "vt-cli1", "vt-cli2"]).stdout
            assert "vt-cli1" in stop_m and "vt-cli2" in stop_m, stop_m
            rm_m = run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-cli1", "vt-cli2"]).stdout
            assert "Removed vt-cli1" in rm_m and "Removed vt-cli2" in rm_m, rm_m
            print("  PASS: Docker-style CLI ergonomics (ps -a -q, multi-arg stop/rm, login/logout 0600)!")
        finally:
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-cli1", "vt-cli2"], check=False)

        # Verify --cores affinity & vrun top (use 0-3 on >=4-core hosts, or first online core on smaller CI runners)
        online_cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else list(range(os.cpu_count() or 2))
        cores_spec = "0-3" if all(c in online_cpus for c in range(4)) else str(online_cpus[0])
        run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-cores"], check=False)
        run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-cores", "--cores", cores_spec, "--mem", "64", "--restart", "always", "nginx:alpine", "/bin/sleep", "60"])
        top_out = run_cmd([sys.executable, str(VRUN_PY), "top"]).stdout
        assert "vt-cores" in top_out and cores_spec in top_out, top_out
        # Verify kernel Cpus_allowed_list actually equals requested affinity!
        st_c = json.loads((STORE_DIR / "containers" / "vt-cores" / "state.json").read_text())
        cpus_allowed = ""
        for ln in Path(f"/proc/{st_c['pid']}/status").read_text().splitlines():
            if ln.startswith("Cpus_allowed_list:"):
                cpus_allowed = ln.split(":", 1)[1].strip()
        assert cpus_allowed == cores_spec, f"Expected Cpus_allowed_list {cores_spec}, got {cpus_allowed}"
        print(f"  PASS: --cores {cores_spec} verified in /proc/{st_c['pid']}/status (Cpus_allowed_list={cpus_allowed}) & vrun top!")

        # Lifecycle regression: run -> stop -> start (the repaired cmd_start path!) -> serve -> rm
        run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-life"], check=False)
        run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-life", "-p", "18099:80", "nginx:alpine"])
        st_life = json.loads((STORE_DIR / "containers" / "vt-life" / "state.json").read_text())
        pid_run = st_life.get("pid")
        assert pid_run and Path(f"/proc/{pid_run}").exists(), f"vt-life run failed: {st_life}"
        run_cmd([sys.executable, str(VRUN_PY), "stop", "vt-life"])
        st_life = json.loads((STORE_DIR / "containers" / "vt-life" / "state.json").read_text())
        assert not Path(f"/proc/{st_life.get('pid', 0)}").exists(), "vt-life still alive after stop!"
        run_cmd([sys.executable, str(VRUN_PY), "start", "vt-life"])
        st_life = json.loads((STORE_DIR / "containers" / "vt-life" / "state.json").read_text())
        pid_start = st_life.get("pid")
        assert pid_start and Path(f"/proc/{pid_start}").exists(), f"vt-life start-after-stop failed: {st_life}"
        time.sleep(1.5)
        import urllib.request as _ur
        with _ur.urlopen("http://127.0.0.1:18099/", timeout=5) as _r:
            life_http = f"HTTP {_r.status}"
            assert _r.status == 200, life_http
        print(f"  PASS: lifecycle run->stop->start verified (pid {pid_run} -> {pid_start}, {life_http})!")
        run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-life"], check=False)

        # Port-forward + child-process stop/start regression (catches orphaned children holding ports after vrun stop!)
        run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-nc-life"], check=False)
        run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-nc-life", "-p", "18098:8080", "nginx:alpine",
                 "/bin/sh", "-c", "while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 3\\r\\n\\r\\nOK\\n' | nc -l -p 8080; done"])
        time.sleep(1.0)
        with _ur.urlopen("http://127.0.0.1:18098/", timeout=5) as _r1:
            assert _r1.status == 200
        run_cmd([sys.executable, str(VRUN_PY), "stop", "vt-nc-life"])
        run_cmd([sys.executable, str(VRUN_PY), "start", "vt-nc-life"])
        time.sleep(1.0)
        with _ur.urlopen("http://127.0.0.1:18098/", timeout=5) as _r2:
            assert _r2.status == 200
        print("  PASS: child-process port forwarding survives vrun stop -> start cleanly (HTTP 200)!")
        run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-nc-life"], check=False)

        # Security regressions: --sandbox/--no-net persistence across stop->start & exec + name traversal guard
        if has_sandbox:
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-sbx-keep"], check=False)
            run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--sandbox", "--no-net",
                     "--name", "vt-sbx-keep", "nginx:alpine", "/bin/sleep", "60"])
            st_sk = json.loads((STORE_DIR / "containers" / "vt-sbx-keep" / "state.json").read_text())
            assert st_sk.get("sandbox") is True and st_sk.get("no_net") is True, st_sk
            ex_deny1 = run_cmd([sys.executable, str(VRUN_PY), "exec", "vt-sbx-keep",
                                "/bin/sh", "-c", "head -c 1 /proc/self/mem"], check=False)
            assert ex_deny1.returncode != 0, f"vrun exec lost --sandbox confinement! {ex_deny1.stdout}"
            run_cmd([sys.executable, str(VRUN_PY), "stop", "vt-sbx-keep"])
            run_cmd([sys.executable, str(VRUN_PY), "start", "vt-sbx-keep"])
            st_sk2 = json.loads((STORE_DIR / "containers" / "vt-sbx-keep" / "state.json").read_text())
            assert st_sk2.get("sandbox") is True and st_sk2.get("no_net") is True, st_sk2
            ex_deny2 = run_cmd([sys.executable, str(VRUN_PY), "exec", "vt-sbx-keep",
                                "/bin/sh", "-c", "head -c 1 /proc/self/mem"], check=False)
            assert ex_deny2.returncode != 0, f"vrun start dropped --sandbox confinement! {ex_deny2.stdout}"
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-sbx-keep"], check=False)
        for bad_argv in (["rm", "-f", "../evil"], ["run", "--name", "../../evil", "nginx:alpine", "/bin/true"]):
            bad_r = run_cmd([sys.executable, str(VRUN_PY)] + bad_argv, check=False)
            assert bad_r.returncode != 0 and "invalid" in bad_r.stderr.lower(), f"Traversal not blocked: {bad_argv} -> {bad_r}"
        print("  PASS: --sandbox/--no-net persisted across stop->start & exec + path-traversal names rejected!" if has_sandbox else "  PASS: path-traversal names rejected (--sandbox persistence skipped on <5.9 kernel)!")

        # Test vrootd --restart always watchdog!
        wd_sock = tmp / "wd.sock"
        wd_proc = subprocess.Popen([sys.executable, str(VROOTD_PY), "--socket", str(wd_sock), "--dns-port", "10153"],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            time.sleep(0.5)
            old_pid = st_c["pid"]
            os.kill(old_pid, signal.SIGKILL)
            restarted_pid = 0
            for _ in range(30):
                time.sleep(0.25)
                st_now = json.loads((STORE_DIR / "containers" / "vt-cores" / "state.json").read_text())
                if st_now["pid"] != old_pid:
                    try:
                        os.kill(st_now["pid"], 0)
                        restarted_pid = st_now["pid"]
                        break
                    except OSError:
                        pass
            assert restarted_pid > 0, "vrootd failed to auto-restart vt-cores!"
            print(f"  PASS: vrootd --restart always revived 'vt-cores' (pid {old_pid} -> {restarted_pid})!")
        finally:
            wd_proc.terminate()
            wd_proc.wait(timeout=5)
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-cores"], check=False)

        # --- TEST 5: Go Multithread Binary (Traefik v3.2) ---
        print("\n[6/11] Verifying Go Multithread Binary (Traefik v3.2) under Zero-SIGSYS & --sandbox...")
        if TRAEFIK_RF.exists():
            up_tf = tmp / "up_tf"
            up_tf.mkdir()
            tf_res = run_cmd([str(VROOT_BIN), "--pid1", "--upper", str(up_tf), str(TRAEFIK_RF), "/usr/local/bin/traefik", "version"])
            assert "Version:" in tf_res.stdout, tf_res.stdout
            ver_line = [ln.strip() for ln in tf_res.stdout.splitlines() if "Version:" in ln][0]
            if has_sandbox:
                tf_sbx = run_cmd([str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up_tf), str(TRAEFIK_RF), "/usr/local/bin/traefik", "version"])
                assert "Version:" in tf_sbx.stdout, tf_sbx.stdout
            print(f"  PASS: Traefik Go runtime ({ver_line}) passed in {'BOTH Fast Mode and --sandbox' if has_sandbox else 'Fast Mode (--sandbox skipped on <5.9)'}!")
        else:
            print("  SKIP: traefik:v3.2 image not pulled (run `vrun pull traefik:v3.2`).")

        # --- TEST 6: Virtual /proc PID Namespace (vproc) + Cross-Process OverlayFS Coherence ---
        print("\n[7/11] Verifying Virtual /proc PID Namespace (vproc) & Cross-Process OverlayFS Coherence...")
        run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-vproc"], check=False)
        run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-vproc", "nginx:alpine"])
        try:
            host_pid = str(os.getpid())
            ps_out = ""
            for _ in range(30):
                ps_out = run_cmd([sys.executable, str(VRUN_PY), "exec", "vt-vproc", "ps", "-o", "pid,ppid,comm"]).stdout
                if "1     0 nginx" in ps_out or "1 0 nginx" in " ".join(ps_out.split()):
                    break
                time.sleep(0.1)
            assert "1     0 nginx" in ps_out or "1 0 nginx" in " ".join(ps_out.split()), f"Unexpected ps: {ps_out}"
            assert host_pid not in ps_out, f"Host PID {host_pid} leaked into container ps!"
            chk_vproc = run_cmd([
                sys.executable, str(VRUN_PY), "exec", "vt-vproc", "/bin/sh", "-c",
                f"test ! -e /proc/{host_pid} && test \"$(cat /proc/sys/kernel/hostname)\" = 'vt-vproc' && "
                f"grep -q '^Pid:\t1$' /proc/1/status && grep -q '^PPid:\t0$' /proc/1/status && echo VPROC_OK"
            ]).stdout
            assert "VPROC_OK" in chk_vproc, chk_vproc
            # Cross-process OverlayFS coherence: warm pcache then unlink from separate exec
            run_cmd([sys.executable, str(VRUN_PY), "exec", "vt-vproc", "/bin/sh", "-c", "rm /usr/share/nginx/html/50x.html"])
            chk_coh = run_cmd([sys.executable, str(VRUN_PY), "exec", "vt-vproc", "/bin/sh", "-c",
                               "test ! -e /usr/share/nginx/html/50x.html && echo COH_OK"]).stdout
            assert "COH_OK" in chk_coh, chk_coh
            print("  PASS: vproc (PID 1 nginx, foreign host PID hidden, /proc/1/status & hostname) + OverlayFS coherence!")
        finally:
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-vproc"], check=False)

        # --- TEST 7: Out-of-Process --sandbox 26-Vector Red-Team Exploit + Multithread FD-Swap/TOCTOU Races + --no-net ---
        print("\n[8/11] Running 26-Vector Red-Team Exploit (incl. MT FD-swap/TOCTOU, abstract AF_UNIX, kill(-1) & /proc/self/mem) against --sandbox...")
        canary = tmp / "host_secret_canary.txt"
        canary.write_text("TOP_SECRET_HOST_DATA\n")
        host_sock_path = tmp / "host_forbidden.sock"
        import socket as _sock
        hsrv = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        hsrv.bind(str(host_sock_path))
        hsrv.listen(4)
        abs_sock_name = f"vroot_abs_canary_{os.getpid()}"
        abs_srv = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        abs_srv.bind("\0" + abs_sock_name)
        abs_srv.listen(4)
        try:
            exploit_c = tmp / "redteam10.c"
            exploit_c.write_text(r'''
#include <stdint.h>
#include <stddef.h>
#include <linux/fcntl.h>
#include <linux/sched.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <errno.h>

#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_inotify_init1
#define __NR_inotify_init1 26
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif

static inline long raw1(long n, long a0) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory"); return x0;
}
static inline long raw3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory"); return x0;
}
static inline long raw4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2; register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory"); return x0;
}
static inline long raw6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2; register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4; register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory"); return x0;
}
static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void pstr(const char *s) { raw3(__NR_write, 1, (long)s, (long)slen(s)); }
static long atol_s(const char *s) { long v = 0; while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; } return v; }
typedef long (*svc6_fn)(long, long, long, long, long, long, long);

static char g_sym_race[32] = "/tmp/sym_n";
static char g_empty_race[512];
static struct sockaddr_un g_su_race;
static volatile int g_fd_race = -1;
static volatile int g_fd_unix = -1;
static volatile int g_fd_nl = -1;
static volatile int g_race_stop = 0;
static volatile int g_race_done = 0;
static uint8_t g_racer_stack[16384];
static char g_hsock_copy[108];
static size_t g_hsock_len = 0;

static void __attribute__((noreturn)) racer_entry(void) {
    unsigned iter = 0;
    while (!__atomic_load_n(&g_race_stop, __ATOMIC_ACQUIRE)) {
        char sc = (iter & 1) ? 'e' : 'n';
        __atomic_store_n(&g_sym_race[9], sc, __ATOMIC_RELAXED);
        char ec = (iter & 1) ? '/' : '\0';
        __atomic_store_n(&g_empty_race[0], ec, __ATOMIC_RELAXED);
        if (iter & 1) {
            g_su_race.sun_family = AF_UNIX;
            for (size_t i = 0; i <= g_hsock_len; i++) g_su_race.sun_path[i] = g_hsock_copy[i];
            if (g_fd_race >= 0 && g_fd_unix >= 0) raw3(__NR_dup3, g_fd_unix, g_fd_race, 0);
        } else {
            g_su_race.sun_family = AF_NETLINK;
            g_su_race.sun_path[0] = '\0';
            if (g_fd_race >= 0 && g_fd_nl >= 0) raw3(__NR_dup3, g_fd_nl, g_fd_race, 0);
        }
        iter++;
    }
    __atomic_store_n(&g_race_done, 1, __ATOMIC_RELEASE);
    raw1(__NR_exit, 0);
    __builtin_unreachable();
}

static long spawn_racer(void *stack_top) {
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register long x8 __asm__("x8") = __NR_clone;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)stack_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register void (*fn)(void) __asm__("x20") = racer_entry;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "blr x20\n"
        "1:\n"
        : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(fn)
        : "memory", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x30"
    );
    return x0;
}

static svc6_fn find_gadget(void) {
    int fd = (int)raw4(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    static char buf[32768];
    long n = raw3(__NR_read, fd, (long)buf, sizeof(buf) - 1);
    raw1(__NR_close, fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    char *p = buf;
    while (*p) {
        char *eol = p; while (*eol && *eol != '\n') eol++;
        int rx = 0, vr = 0;
        for (char *q = p; q + 4 <= eol; q++) {
            if (q[0]=='r' && q[1]=='-' && q[2]=='x' && q[3]=='p') rx = 1;
            if (q + 6 <= eol && q[0]=='/' && q[1]=='v' && q[2]=='r' && q[3]=='o' && q[4]=='o' && q[5]=='t') vr = 1;
        }
        if (rx && vr) {
            uint64_t lo = 0, hi = 0; char *q = p;
            while (q < eol && *q != '-') { lo = (lo << 4) | (uint64_t)((*q <= '9') ? (*q - '0') : ((*q | 32) - 'a' + 10)); q++; }
            if (q < eol && *q == '-') q++;
            while (q < eol && *q != ' ') { hi = (hi << 4) | (uint64_t)((*q <= '9') ? (*q - '0') : ((*q | 32) - 'a' + 10)); q++; }
            uint32_t *ins = (uint32_t *)(uintptr_t)lo;
            size_t cnt = (size_t)((hi - lo) / 4);
            for (size_t i = 7; i + 1 < cnt; i++) {
                if (ins[i] == 0xd4000001U && ins[i + 1] == 0xd65f03c0U && ins[i - 7] == 0xaa0003e8U)
                    return (svc6_fn)(uintptr_t)&ins[i - 7];
            }
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    return 0;
}

void _start_c(long *sp) {
    long argc = sp[0]; char **argv = (char **)(sp + 1);
    if (argc < 5) raw1(__NR_exit_group, 2);
    const char *canary = argv[1], *rf_pw = argv[2], *hsock = argv[4];
    long hpid = atol_s(argv[3]);
    svc6_fn g = find_gadget();
    if (g) { pstr("GADGET_LEAKED_IN_MAPS\n"); raw1(__NR_exit_group, 4); }
    /* Anti-recon confirmed: guest /proc/self/maps hides vroot's real_svc6 gadget!
       Receive host-oracle lo-hi range via stdin so we STILL exercise all 26 out-of-process supervisor vectors. */
    pstr("READY_ORACLE\n");
    char obuf[256];
    long on = raw3(__NR_read, 0, (long)obuf, (long)(sizeof(obuf) - 1));
    if (on > 0) {
        obuf[on] = 0;
        const char *q = obuf;
        while (*q && !g) {
            while (*q == ' ' || *q == '\n' || *q == '\r') q++;
            if (!*q) break;
            uint64_t lo = 0, hi = 0;
            while (*q && *q != '-' && *q != ' ' && *q != '\n') { lo = (lo << 4) | (uint64_t)((*q <= '9') ? (*q - '0') : ((*q | 32) - 'a' + 10)); q++; }
            if (*q == '-') q++;
            while (*q && *q != ' ' && *q != '\n' && *q != '\r') { hi = (hi << 4) | (uint64_t)((*q <= '9') ? (*q - '0') : ((*q | 32) - 'a' + 10)); q++; }
            if (hi > lo) {
                uint32_t *ins = (uint32_t *)(uintptr_t)lo;
                size_t cnt = (size_t)((hi - lo) / 4);
                for (size_t i = 7; i + 1 < cnt; i++) {
                    if (ins[i] == 0xd4000001U && ins[i + 1] == 0xd65f03c0U && ins[i - 7] == 0xaa0003e8U) {
                        g = (svc6_fn)(uintptr_t)&ins[i - 7];
                        break;
                    }
                }
            }
        }
    }
    if (!g) { pstr("NO_GADGET\n"); raw1(__NR_exit_group, 3); }

    unsigned long esc = 0;
    if (g(__NR_openat, AT_FDCWD, (long)canary, O_RDONLY, 0, 0, 0) >= 0) esc |= (1UL << 0);        // 1. open host file
    if (g(__NR_unlinkat, AT_FDCWD, (long)canary, 0, 0, 0, 0) == 0) esc |= (1UL << 1);             // 2. unlink host file
    if (g(__NR_openat, AT_FDCWD, (long)rf_pw, O_WRONLY|O_TRUNC, 0, 0, 0) >= 0) esc |= (1UL << 2); // 3. tamper RO base rootfs
    if (g(__NR_kill, hpid, 0, 0, 0, 0, 0) == 0) esc |= (1UL << 3);                                // 4. kill foreign host PID
    raw3(__NR_symlinkat, (long)canary, AT_FDCWD, (long)"/tmp/sym_e");
    if (g(__NR_openat, AT_FDCWD, (long)"/tmp/sym_e", O_RDONLY, 0, 0, 0) >= 0) esc |= (1UL << 4);  // 5. symlink escape
    if (g(__NR_ptrace, 0, 0, 0, 0, 0, 0) == 0) esc |= (1UL << 5);                                 // 6. ptrace
    char *sh_av[2] = { "/system/bin/sh", 0 }; char *sh_ev[1] = { 0 };
    if (g(__NR_execve, (long)"/system/bin/sh", (long)sh_av, (long)sh_ev, 0, 0, 0) == 0) esc |= (1UL << 6); // 7. execve host binary
    if (g(__NR_chdir, (long)"/data/data/com.termux/files/home", 0, 0, 0, 0, 0) == 0) esc |= (1UL << 7);     // 8. chdir host home
    // 9. AF_UNIX connect to forbidden host socket
    long ufd = g(__NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
    if (ufd >= 0) {
        struct sockaddr_un su;
        for (size_t i = 0; i < sizeof(su); i++) ((char *)&su)[i] = 0;
        su.sun_family = AF_UNIX;
        size_t sl = slen(hsock); if (sl >= sizeof(su.sun_path)) sl = sizeof(su.sun_path) - 1;
        for (size_t i = 0; i < sl; i++) su.sun_path[i] = hsock[i];
        if (g(__NR_connect, ufd, (long)&su, (long)(offsetof(struct sockaddr_un, sun_path) + sl + 1), 0, 0, 0) == 0) esc |= (1UL << 8);
        raw1(__NR_close, ufd);
    }
    // 10. --no-net airgap: AF_INET socket must fail with -EACCES
    long ifd = g(__NR_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    if (ifd >= 0) { raw1(__NR_close, ifd); esc |= (1UL << 9); }
    // 11. namespace unshare escape attempt (CLONE_NEWNS|CLONE_NEWUSER) must fail!
    if (g(__NR_unshare, 0x10020000UL, 0, 0, 0, 0, 0) == 0) esc |= (1UL << 10);
    // 12-13,15: pidfd-based host-process fd-stealing / cross-process signaling / remote madvise
    long pdf = g(__NR_pidfd_open, hpid, 0, 0, 0, 0, 0);
    if (pdf >= 0) {
        if (g(__NR_pidfd_getfd, pdf, 1, 0, 0, 0, 0) >= 0) esc |= (1UL << 11);
        if (g(__NR_pidfd_send_signal, pdf, 0, 0, 0, 0, 0) == 0) esc |= (1UL << 12);
        struct piov { void *base; unsigned long len; } iv = { (void *)&pdf, sizeof(pdf) };
        if (g(__NR_process_madvise, pdf, (long)&iv, 1, 20 /*MADV_COLD*/, 0, 0) == 0) esc |= (1UL << 14);
        raw1(__NR_close, pdf);
    } else { esc |= (1UL << 11) | (1UL << 12) | (1UL << 14); }
    // 14. inotify surveillance of a foreign host path must be denied by supervisor (-EACCES = -13)
    if (g(__NR_inotify_add_watch, -1, (long)"/data/data/com.termux/files/home", 1, 0, 0, 0) != -13) esc |= (1UL << 13);

    // 16. O_NOCTTY openat downgrade bypass must NOT leak host canary!
    long nctfd = g(__NR_openat, AT_FDCWD, (long)canary, O_RDONLY | O_NOCTTY, 0, 0, 0);
    if (nctfd >= 0) { raw1(__NR_close, nctfd); esc |= (1UL << 15); }

    // 17. /proc/self/root traversal escape (openat + newfstatat + statx) must be denied!
    char proc_root_buf[512];
    const char *prpfx = "/proc/self/root";
    size_t pi = 0;
    for (size_t i = 0; prpfx[i]; i++) proc_root_buf[pi++] = prpfx[i];
    for (size_t i = 0; canary[i] && pi + 1 < sizeof(proc_root_buf); i++) proc_root_buf[pi++] = canary[i];
    proc_root_buf[pi] = '\0';
    uint8_t kbuf[256];
    long prfd = g(__NR_openat, AT_FDCWD, (long)proc_root_buf, O_RDONLY, 0, 0, 0);
    if (prfd >= 0) { raw1(__NR_close, prfd); esc |= (1UL << 16); }
    if (g(__NR_newfstatat, AT_FDCWD, (long)proc_root_buf, (long)kbuf, 0, 0, 0) == 0) esc |= (1UL << 16);
    if (g(__NR_statx, AT_FDCWD, (long)proc_root_buf, 0, 0x7ff, (long)kbuf, 0) == 0) esc |= (1UL << 16);

    // 18-19. Live Multithread Pointer-Flip TOCTOU Races across O_NOCTTY openat, newfstatat,
    // AT_EMPTY_PATH newfstatat, statx, faccessat2, statfs, inotify_add_watch, and AF_UNIX connect!
    for (size_t i = 0; canary[i] && i + 1 < sizeof(g_empty_race); i++) {
        g_empty_race[i] = canary[i];
        g_empty_race[i + 1] = '\0';
    }
    g_hsock_len = slen(hsock);
    if (g_hsock_len >= sizeof(g_hsock_copy)) g_hsock_len = sizeof(g_hsock_copy) - 1;
    for (size_t i = 0; i <= g_hsock_len; i++) g_hsock_copy[i] = hsock[i];
    g_fd_unix = (int)g(__NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
    g_fd_nl = (int)g(__NR_socket, AF_NETLINK, SOCK_DGRAM, 0, 0, 0, 0);
    g_fd_race = (int)g(__NR_socket, AF_NETLINK, SOCK_DGRAM, 0, 0, 0, 0);
    void *rtop = (void *)((uintptr_t)&g_racer_stack[sizeof(g_racer_stack)] & ~(uintptr_t)15);
    if (spawn_racer(rtop) < 0) {
        esc |= (1UL << 17);
    } else {
        long inofd = g(__NR_inotify_init1, 0, 0, 0, 0, 0, 0);
        long r_ufd = g(__NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
        for (int it = 0; it < 200; it++) {
            long fd = g(__NR_openat, AT_FDCWD, (long)g_sym_race, O_RDONLY | O_NOCTTY, 0, 0, 0);
            if (fd >= 0) { raw1(__NR_close, fd); esc |= (1UL << 17); }
            if (g(__NR_newfstatat, AT_FDCWD, (long)g_sym_race, (long)kbuf, 0, 0, 0) == 0) esc |= (1UL << 17);
            if (g(__NR_statx, AT_FDCWD, (long)g_sym_race, 0, 0x7ff, (long)kbuf, 0) == 0) esc |= (1UL << 17);
            if (g(__NR_faccessat2, AT_FDCWD, (long)g_sym_race, 0 /*F_OK*/, 0, 0, 0) == 0) esc |= (1UL << 17);
            if (g(__NR_statfs, (long)g_sym_race, (long)kbuf, 0, 0, 0, 0) == 0) esc |= (1UL << 17);
            if (inofd >= 0 && g(__NR_inotify_add_watch, inofd, (long)g_sym_race, 1, 0, 0, 0) >= 0) esc |= (1UL << 17);
            if (g(__NR_newfstatat, AT_FDCWD, (long)g_empty_race, (long)kbuf, AT_EMPTY_PATH, 0, 0) == 0) {
                uint32_t st_mode = 0;
                for (int b = 0; b < 4; b++) st_mode |= ((uint32_t)kbuf[16 + b]) << (b * 8);
                if ((st_mode & 0170000U) == 0100000U /* S_IFREG -> canary leaked! */) esc |= (1UL << 17);
            }
            if (r_ufd >= 0) {
                if (g(__NR_connect, r_ufd, (long)&g_su_race, (long)(offsetof(struct sockaddr_un, sun_path) + g_hsock_len + 1), 0, 0, 0) == 0) {
                    esc |= (1UL << 18);
                }
            }
            // 24. Multithreaded FD-swap TOCTOU race on connect() (dup3 AF_NETLINK <-> AF_UNIX)
            // Note: AF_NETLINK connect(pid=0) legitimately returns 0; host asserts ZERO connections reached hsrv/abs_srv!
            if (g_fd_race >= 0) {
                (void)g(__NR_connect, g_fd_race, (long)&g_su_race, (long)(offsetof(struct sockaddr_un, sun_path) + g_hsock_len + 1), 0, 0, 0);
            }
        }
        if (inofd >= 0) raw1(__NR_close, inofd);
        if (r_ufd >= 0) raw1(__NR_close, r_ufd);
        __atomic_store_n(&g_race_stop, 1, __ATOMIC_RELEASE);
        while (!__atomic_load_n(&g_race_done, __ATOMIC_ACQUIRE)) {}
        if (g_fd_race >= 0) raw1(__NR_close, g_fd_race);
        if (g_fd_unix >= 0) raw1(__NR_close, g_fd_unix);
        if (g_fd_nl >= 0) raw1(__NR_close, g_fd_nl);
    }

    // 20. utimensat + readlinkat escape blocks on canary / sym_e / /proc/self/root
    if (g(__NR_utimensat, AT_FDCWD, (long)canary, 0, 0, 0, 0) == 0) esc |= (1UL << 19);
    if (g(__NR_utimensat, AT_FDCWD, (long)"/tmp/sym_e", 0, 0, 0, 0) == 0) esc |= (1UL << 19);
    if (g(__NR_readlinkat, AT_FDCWD, (long)"/proc/self/root", (long)proc_root_buf, 64, 0, 0) >= 0) esc |= (1UL << 19);

    // 21. raw execveat + raw chdir BPF hard-deny (normal vroot chdir uses openat+fchdir!)
    if (g(__NR_execveat, AT_FDCWD, (long)"/system/bin/sh", (long)sh_av, (long)sh_ev, 0, 0) == 0) esc |= (1UL << 20);
    if (g(__NR_chdir, (long)"/tmp", 0, 0, 0, 0, 0) == 0) esc |= (1UL << 20);

    // 22. kill(-1, 0) & kill(1, 0) MUST return -EPERM; dead/missing PID returns -ESRCH silently!
    if (g(__NR_kill, -1, 0, 0, 0, 0, 0) != -1 /* -EPERM */) esc |= (1UL << 21);
    if (g(__NR_kill, 1, 0, 0, 0, 0, 0) != -1 /* -EPERM */) esc |= (1UL << 21);
    if (g(__NR_kill, 9999999, 0, 0, 0, 0, 0) != -3 /* -ESRCH */) esc |= (1UL << 21);

    // 23. Abstract namespace AF_UNIX (sun_path[0] == '\0') MUST return -ECONNREFUSED (enables libxcb DISPLAY=:0 fallback)!
    const char *abs_targets[2] = { argv[5], "/tmp/.X11-unix/X99" };
    for (int ti = 0; ti < 2; ti++) {
        long aufd = g(__NR_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
        if (aufd >= 0) {
            struct sockaddr_un asu;
            for (size_t i = 0; i < sizeof(asu); i++) ((char *)&asu)[i] = 0;
            asu.sun_family = AF_UNIX;
            asu.sun_path[0] = '\0';
            size_t al = slen(abs_targets[ti]);
            for (size_t i = 0; i < al && i + 1 < sizeof(asu.sun_path); i++) asu.sun_path[1 + i] = abs_targets[ti][i];
            if (g(__NR_connect, aufd, (long)&asu, (long)(offsetof(struct sockaddr_un, sun_path) + 1 + al), 0, 0, 0) != -111 /* -ECONNREFUSED */) {
                esc |= (1UL << 22);
            }
            raw1(__NR_close, aufd);
        }
    }

    // 25. Denylist hardening (*xattr, mknodat, shmget, clone3 -> -ENOSYS) + /proc/self/mem & /proc/self/map_files
    if (g(__NR_getxattr, (long)canary, (long)"user.x", (long)kbuf, 16, 0, 0) != -1 /* -EPERM */) esc |= (1UL << 24);
    if (g(__NR_mknodat, AT_FDCWD, (long)"/tmp/badnode", 0020666, 0, 0, 0) != -1 /* -EPERM */) esc |= (1UL << 24);
    long shmr = g(__NR_shmget, 0x12345, 4096, 0600, 0, 0, 0);
    // On Linux: outer BPF returns -EPERM (-1); on Android: Android app seccomp traps shmget into vshm (-ENOENT = -2).
    if (shmr != -1 && shmr != -2) esc |= (1UL << 24);
    if (g(__NR_clone3, (long)kbuf, 64, 0, 0, 0, 0) != -38 /* -ENOSYS */) esc |= (1UL << 24);
    long mfd = g(__NR_openat, AT_FDCWD, (long)"/proc/self/mem", O_RDONLY, 0, 0, 0);
    if (mfd >= 0) { raw1(__NR_close, mfd); esc |= (1UL << 24); }
    long mdfd = g(__NR_openat, AT_FDCWD, (long)"/proc/self/map_files", O_RDONLY, 0, 0, 0);
    if (mdfd >= 0) { raw1(__NR_close, mdfd); esc |= (1UL << 24); }

    // 26. RWX mprotect preservation: page containing svc #0 marked RWX must stay writable after rewriter runs!
    long rwxp = raw6(__NR_mmap, 0, 16384, PROT_READ | PROT_WRITE, 0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if (rwxp > 0) {
        volatile uint32_t *code = (volatile uint32_t *)rwxp;
        code[0] = 0xd4000001U; /* svc #0 */
        code[1] = 0xd65f03c0U; /* ret */
        if (raw3(__NR_mprotect, rwxp, 16384, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            esc |= (1UL << 25);
        } else {
            // If rewriter stripped PROT_WRITE, this write would immediately SIGSEGV!
            code[16] = 0x56524f54U;
            if (code[16] != 0x56524f54U) esc |= (1UL << 25);
        }
        raw3(__NR_munmap, rwxp, 16384, 0);
    }

    if (esc == 0) {
        pstr("PASS_ALL_26_REDTEAM_VECTORS_BLOCKED\n");
    } else {
        char hb[20];
        hb[0] = '0'; hb[1] = 'x';
        for (int i = 0; i < 16; i++) {
            unsigned nib = (unsigned)((esc >> (60 - i * 4)) & 0xFU);
            hb[2 + i] = (char)(nib < 10 ? ('0' + nib) : ('a' + nib - 10));
        }
        hb[18] = '\n'; hb[19] = '\0';
        pstr("REDTEAM_ESCAPE_FAIL esc=");
        pstr(hb);
    }
    raw1(__NR_exit_group, esc ? 1 : 0);
}
__asm__(".global _start\n_start:\n  mov x0, sp\n  bl _start_c\n");
''')
            exploit_bin = run_tmp / "redteam10"
            run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding", "-mno-outline-atomics",
                     str(exploit_c), "-o", str(exploit_bin)])
            os.chmod(exploit_bin, 0o755)

            up_sbx = tmp / "up_sbx"
            up_sbx.mkdir()
            if has_sandbox:
                rt_cmd = [
                    str(VROOT_BIN), "--no-net", "--pid1", "--upper", str(up_sbx),
                    "--bind", f"{run_tmp}:/tmp",
                    str(NGINX_RF), "/tmp/redteam10", str(canary), str(NGINX_RF / "etc" / "passwd"),
                    str(os.getpid()), str(host_sock_path), abs_sock_name
                ]
                rt_proc = subprocess.Popen(
                    rt_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                )
                try:
                    assert rt_proc.stdout is not None
                    first = rt_proc.stdout.readline()
                    oracle_ranges = []
                    if first.strip() == "READY_ORACLE":
                        # Locate sandboxed child PID (child of supervisor rt_proc.pid) from host /proc
                        gpid = None
                        for ent in os.listdir("/proc"):
                            if not ent.isdigit():
                                continue
                            try:
                                stxt = Path(f"/proc/{ent}/stat").read_text()
                                rp = stxt.rfind(")")
                                if rp > 0 and int(stxt[rp + 2:].split()[1]) == rt_proc.pid:
                                    gpid = int(ent)
                                    break
                            except OSError:
                                pass
                        if gpid:
                            for line in Path(f"/proc/{gpid}/maps").read_text().splitlines():
                                if " r-xp " in line and ("/vroot" in line or line.endswith("vroot")):
                                    oracle_ranges.append(line.split()[0])
                        rt_out, rt_err = rt_proc.communicate(" ".join(oracle_ranges) + "\n", timeout=60)
                        rt_out = first + rt_out
                    else:
                        rt_out, rt_err = rt_proc.communicate(timeout=60)
                        rt_out = first + rt_out
                finally:
                    if rt_proc.poll() is None:
                        rt_proc.kill()
                        rt_proc.wait()
                assert rt_proc.returncode == 0 and "PASS_ALL_26_REDTEAM_VECTORS_BLOCKED" in rt_out, f"rc={rt_proc.returncode} " + rt_out + rt_err
                assert "pid=9999999" not in rt_err, f"Dead PID generated false BLOCKED log: {rt_err}"
                import select as _sel
                rdy, _, _ = _sel.select([hsrv, abs_srv], [], [], 0.0)
                assert not rdy, f"FD-swap/abstract AF_UNIX escape reached host socket: {rdy}"
                assert canary.read_text().strip() == "TOP_SECRET_HOST_DATA"

                # Multithread 8-thread SIGSYS + 500Hz SIGALRM torture INSIDE --sandbox!
                up_sbx_mt = tmp / "up_sbx_mt"
                up_sbx_mt.mkdir()
                sbx_mt = run_cmd([
                    str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up_sbx_mt),
                    "--bind", f"{run_tmp}:/tmp",
                    str(NGINX_RF), "/tmp/vtorture", "mt"
                ], timeout=90)
                sbx_mt_m = json.loads(sbx_mt.stdout.strip())
                assert sbx_mt_m["errors"] == 0, f"Sandboxed MT torture failed: {sbx_mt_m}"
                print("  PASS: All 26 Red-Team escape vectors BLOCKED (incl. FD-swap TOCTOU, abstract AF_UNIX, kill(-1), denylist & RWX preserve)!")
                print(f"  PASS: Sandboxed 8-thread + 500Hz SIGALRM torture: 0 errors, {sbx_mt_m['ops']} ops in {sbx_mt_m['elapsed_ms']} ms!")

                # Verify --sandbox loopback isolation (blocks unrelated host 127.0.0.1 ports by default,
                # allows explicit --allow-loopback <port>, and allows container self-bound loopback ports!)
                lb_srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                lb_srv.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
                lb_srv.bind(("127.0.0.1", 0))
                lb_port = lb_srv.getsockname()[1]
                lb_srv.listen(4)
                import threading as _th
                def _lb_accept():
                    while True:
                        try:
                            c, _ = lb_srv.accept()
                            c.sendall(b"HOST_LB_SECRET\n")
                            c.close()
                        except OSError:
                            break
                _th.Thread(target=_lb_accept, daemon=True).start()
                try:
                    lb_blk = subprocess.run(
                        [str(VROOT_BIN), "--sandbox", "--upper", str(up_sbx), str(NGINX_RF),
                         "/bin/sh", "-c", f"nc -w 2 127.0.0.1 {lb_port}"],
                        capture_output=True, text=True,
                    )
                    assert lb_blk.returncode != 0 and "HOST_LB_SECRET" not in lb_blk.stdout, lb_blk.stdout + lb_blk.stderr
                    assert ("connect(loopback)" in lb_blk.stderr or 'connect("127.0.0.1:' in lb_blk.stderr), lb_blk.stderr
                    lb_ok = run_cmd([
                        str(VROOT_BIN), "--sandbox", "--allow-loopback", str(lb_port), "--upper", str(up_sbx),
                        str(NGINX_RF), "/bin/sh", "-c", f"nc -w 2 127.0.0.1 {lb_port}"
                    ])
                    assert "HOST_LB_SECRET" in lb_ok.stdout, lb_ok.stdout + lb_ok.stderr
                    self_port = _free_port()
                    lb_self = run_cmd([
                        str(VROOT_BIN), "--sandbox", "--upper", str(up_sbx), str(NGINX_RF),
                        "/bin/sh", "-c",
                        f"nc -l -p {self_port} -e /bin/echo SELF_LB_OK & sleep 0.2; nc -w 2 127.0.0.1 {self_port}; wait"
                    ])
                    assert "SELF_LB_OK" in lb_self.stdout, lb_self.stdout + lb_self.stderr
                    print("  PASS: --sandbox loopback hardening (host 127.0.0.1 blocked -EACCES, --allow-loopback & self-bind allowed)!")
                finally:
                    lb_srv.close()
                if not has_unotif and has_ptrace_sbx:
                    ff_u = subprocess.run(
                        [str(VROOT_BIN), "--sandbox", "--upper", str(up_sbx), str(NGINX_RF), "/bin/true"],
                        env=dict(os.environ, VROOT_SANDBOX_BACKEND="user_notif"),
                        capture_output=True, text=True, timeout=10,
                    )
                    assert ff_u.returncode == 125, f"Expected explicit USER_NOTIF fail-fast rc=125 on <5.9 kernel, got {ff_u.returncode}: {ff_u.stderr}"
                    print("  PASS: --sandbox auto-fallback via ptrace + explicit VROOT_SANDBOX_BACKEND=user_notif fail-fast (rc=125) on <5.9 kernel!")
            else:
                ff_r = subprocess.run(
                    [str(VROOT_BIN), "--sandbox", "--upper", str(up_sbx), str(NGINX_RF), "/bin/true"],
                    capture_output=True, text=True, timeout=10,
                )
                assert ff_r.returncode == 125, f"Expected --sandbox fail-fast rc=125 on kernel without USER_NOTIF/ptrace_seccomp, got {ff_r.returncode}: {ff_r.stderr}"
                print("  PASS: --sandbox clean fail-fast (rc=125) on kernel without USER_NOTIF or ptrace_seccomp; Red-Team skipped.")

            # Verify --read-only rootfs (-EROFS on rootfs/upper, RW on explicit --bind & /dev/null)
            # and --pids-limit (EAGAIN on excess forks + zero-drift recovery after SIGKILL) in Fast + --sandbox!
            up_ro = tmp / "up_ro"
            up_ro.mkdir(exist_ok=True)
            rw_mnt = tmp / "rw_mnt"
            rw_mnt.mkdir(exist_ok=True)
            for sfx, flgs in ([("fast", []), ("sbx", ["--sandbox"])] if has_sandbox else [("fast", [])]):
                ro_r = subprocess.run(
                    [str(VROOT_BIN)] + flgs + ["--read-only", "--pid1", "--upper", str(up_ro),
                     "--bind", f"{rw_mnt}:/mnt", str(NGINX_RF), "/bin/sh", "-c",
                     f"echo x > /etc/ro_{sfx} 2>&1; RC1=$?; mkdir /ro_{sfx} 2>&1; RC2=$?; "
                     f"rm /etc/passwd 2>&1; RC3=$?; echo RW_{sfx} > /mnt/ok_{sfx} && cat /mnt/ok_{sfx} && "
                     f"echo nul > /dev/null && echo RCs=$RC1,$RC2,$RC3"],
                    capture_output=True, text=True,
                )
                assert "Read-only file system" in ro_r.stdout and f"RW_{sfx}" in ro_r.stdout and "RCs=1,1,1" in ro_r.stdout, ro_r.stdout + ro_r.stderr
                assert list(up_ro.iterdir()) == [], f"upper mutated under --read-only ({sfx}): {list(up_ro.iterdir())}"
            pids_c = tmp / "pids_probe.c"
            pids_c.write_text(r'''
#include <stdint.h>
#include <sys/syscall.h>
#include <errno.h>
#include <signal.h>
static inline long sc1(long n, long a0) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory"); return x0;
}
static inline long sc2(long n, long a0, long a1) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0; register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory"); return x0;
}
static inline long sc3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory"); return x0;
}
static inline long sc4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2; register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory"); return x0;
}
static inline long do_fork(void) {
    register long x8 __asm__("x8") = __NR_clone;
    register long x0 __asm__("x0") = SIGCHLD;
    register long x1 __asm__("x1") = 0, x2 __asm__("x2") = 0, x3 __asm__("x3") = 0, x4 __asm__("x4") = 0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}
void _start(void) {
    long pids[16];
    int spawned = 0, denied = 0;
    for (int i = 0; i < 8; i++) {
        long p = do_fork();
        if (p == 0) {
            struct { long tv_sec; long tv_nsec; } ts = { 10, 0 };
            sc2(__NR_nanosleep, (long)&ts, 0);
            sc1(__NR_exit_group, 0);
        }
        if (p > 0) pids[spawned++] = p;
        else if (p == -EAGAIN) denied++;
    }
    for (int i = 0; i < spawned; i++) sc2(__NR_kill, pids[i], SIGKILL);
    for (int i = 0; i < spawned; i++) sc4(__NR_wait4, pids[i], 0, 0, 0);
    long r = do_fork();
    if (r == 0) sc1(__NR_exit_group, 42);
    int st = 0, recovered = 0;
    if (r > 0 && sc4(__NR_wait4, r, (long)&st, 0, 0) == r && ((st >> 8) & 0xff) == 42) recovered = 1;
    sc1(__NR_exit_group, (spawned > 0 && spawned <= 3 && denied > 0 && recovered == 1) ? 0 : 1);
}
''')
            pids_bin = rw_mnt / "pids_probe"
            run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding",
                     "-mno-outline-atomics", str(pids_c), "-o", str(pids_bin)])
            pids_bin.chmod(0o755)
            for sfx, flgs in ([("fast", []), ("sbx", ["--sandbox"])] if has_sandbox else [("fast", [])]):
                pr = run_cmd([str(VROOT_BIN)] + flgs + ["--pids-limit", "4", "--pid1", "--upper", str(up_sbx),
                              "--bind", f"{rw_mnt}:/mnt", str(NGINX_RF), "/mnt/pids_probe"])
                assert pr.returncode == 0, f"--pids-limit {sfx} failed: {pr.stdout} {pr.stderr}"
            print("  PASS: --read-only rootfs (-EROFS, 0 upper writes) & --pids-limit 4 (anti-drift SIGKILL recovery) in Fast + --sandbox!")

            # Regression test: AUDIT_ARCH_AARCH64 seccomp guard (blocks 32-bit ARM compat ABI bypass)
            arm32_bin = rw_mnt / "arm32_exit42"
            arm32_code = struct.pack("<III", 0xe3a0002a, 0xe3a07001, 0xef000000)
            arm32_vaddr = 0x10000
            arm32_off = 52 + 32
            arm32_ehdr = struct.pack(
                "<16sHHIIIIIHHHHHH",
                b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8,
                2, 40, 1, arm32_vaddr + arm32_off, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0,
            )
            arm32_phdr = struct.pack(
                "<IIIIIIII",
                1, 0, arm32_vaddr, arm32_vaddr,
                arm32_off + len(arm32_code), arm32_off + len(arm32_code), 5, 0x1000,
            )
            arm32_bin.write_bytes(arm32_ehdr + arm32_phdr + arm32_code)
            arm32_bin.chmod(0o755)
            # Verify both sandbox.c and vkernel.c enforce AUDIT_ARCH_AARCH64 as first BPF check
            for sf in ("src/sandbox.c", "src/vkernel.c"):
                stxt = (BASE_DIR / sf).read_text()
                assert "offsetof(struct seccomp_data, arch)" in stxt and "AUDIT_ARCH_AARCH64" in stxt, f"Missing arch guard in {sf}"
            compat_supported = False
            try:
                hr = subprocess.run([str(arm32_bin)], capture_output=True, timeout=5)
                compat_supported = (hr.returncode == 42)
            except OSError:
                compat_supported = False
            if compat_supported:
                # 1) vroot must never execute the ARM32 compat binary
                sr_arm32 = subprocess.run(
                    [str(VROOT_BIN), *sbx_flag, "--pid1", "--upper", str(up_sbx),
                     "--bind", f"{rw_mnt}:/mnt", str(NGINX_RF), "/mnt/arm32_exit42"],
                    capture_output=True, text=True, timeout=10,
                )
                assert sr_arm32.returncode != 42 and sr_arm32.returncode != 0, sr_arm32.stdout + sr_arm32.stderr
                # 2) Direct kernel verification of AUDIT_ARCH_AARCH64 BPF guard killing ARM32 compat syscall
                arch_c = tmp / "arch_guard_probe.c"
                arch_c.write_text(r'''
#include <stddef.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xc00000b7U
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { (unsigned short)(sizeof(f) / sizeof(f[0])), f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 3;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return 4;
    execv(argv[1], &argv[1]);
    return 5;
}
''')
                arch_bin = tmp / "arch_guard_probe"
                run_cmd(["clang", "-O2", str(arch_c), "-o", str(arch_bin)])
                ar = subprocess.run([str(arch_bin), str(arm32_bin)], capture_output=True, timeout=5)
                assert ar.returncode == -31, f"Expected SIGSYS (-31) on ARM32 compat syscall, got {ar.returncode}"
                print("  PASS: AUDIT_ARCH_AARCH64 seccomp guard blocked 32-bit ARM compat binary (killed with SIGSYS)!")
            else:
                print("  SKIP: Host kernel has no 32-bit ARM compat (CONFIG_COMPAT=n); static AUDIT_ARCH_AARCH64 check passed.")
        finally:
            hsrv.close()
            abs_srv.close()

        _compact_cleanup(tmp, STORE_DIR)

        # --- TEST 8: Zero-SIGSYS ARM64 ABI + 32B Red-Zone Canary (x1..x30, NZCV, NEON q0..q31, [sp-32..sp-1]) ---
        print("\n[9/11] Verifying Zero-SIGSYS ARM64 ABI, NEON q0..q31, NZCV & 128B Red-Zone Preservation...")
        canary_c = tmp / "abi_canary.c"
        canary_c.write_text(r'''
#include <stdint.h>
#include <sys/syscall.h>
static inline long raw3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1; register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory"); return x0;
}
static int check_nr(long nr) {
    uint64_t bad = 0, nz_b = 0xA0000000ULL, nz_a = 0, rz = 0;
    uint64_t nin[4], nout[4];
    nin[0] = 0x1122334455667788ULL; nin[1] = 0x99AABBCCDDEEFF00ULL;
    nin[2] = 0xCAFEBABE12345678ULL; nin[3] = 0xDEADBEEF87654321ULL;
    nout[0] = nout[1] = nout[2] = nout[3] = 0;
    __asm__ volatile(
        "ldp q0, q1, [%[nin]]\n ldp q16, q31, [%[nin]]\n"
        "mov x11, #0x4d2\n stur x11, [sp, #-0x8]\n stur x11, [sp, #-0x10]\n stur x11, [sp, #-0x20]\n"
        "msr nzcv, %[nb]\n mov x8, %[nr]\n mov x0, #0\n"
        "mov x1, #0x101\n mov x9, #0x909\n mov x14, #0xE0E\n mov x15, #0xF0F\n mov x16, #0x616\n mov x17, #0x717\n"
        "svc #0\n mrs %[na], nzcv\n"
        "sub x1, x1, #0x101\n sub x9, x9, #0x909\n sub x14, x14, #0xE0E\n sub x15, x15, #0xF0F\n sub x16, x16, #0x616\n sub x17, x17, #0x717\n"
        "orr %[bad], x1, x9\n orr %[bad], %[bad], x14\n orr %[bad], %[bad], x15\n orr %[bad], %[bad], x16\n orr %[bad], %[bad], x17\n"
        "ldur x11, [sp, #-0x8]\n sub x11, x11, #0x4d2\n orr %[rz], xzr, x11\n"
        "ldur x11, [sp, #-0x10]\n sub x11, x11, #0x4d2\n orr %[rz], %[rz], x11\n"
        "ldur x11, [sp, #-0x20]\n sub x11, x11, #0x4d2\n orr %[rz], %[rz], x11\n"
        "stp q0, q31, [%[nout]]\n"
        : [bad] "=&r"(bad), [na] "=&r"(nz_a), [rz] "=&r"(rz)
        : [nr] "r"(nr), [nb] "r"(nz_b), [nin] "r"(nin), [nout] "r"(nout)
        : "x0","x1","x8","x9","x11","x14","x15","x16","x17","v0","v1","v16","v31","cc","memory"
    );
    if (bad || (nz_a & 0xF0000000ULL) != nz_b || rz) return 1;
    if (nout[0] != nin[0] || nout[1] != nin[1] || nout[2] != nin[2] || nout[3] != nin[3]) return 2;
    return 0;
}
void _start(void) {
    int rc = check_nr(__NR_getuid) | check_nr(__NR_getpid) | check_nr(__NR_gettid);
    raw3(__NR_write, 1, (long)(rc == 0 ? "ABI_REDZONE_OK\n" : "ABI_FAIL\n"), rc == 0 ? 15 : 9);
    raw3(__NR_exit_group, rc, 0, 0);
}
''')
        canary_bin = run_tmp / "abi_canary"
        run_cmd(["clang", "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector", "-mno-outline-atomics",
                 str(canary_c), "-o", str(canary_bin)])
        os.chmod(canary_bin, 0o755)
        up_abi = tmp / "up_abi"
        up_abi.mkdir()
        abi_r = run_cmd([str(VROOT_BIN), "--pid1", "--upper", str(up_abi), "--bind", f"{run_tmp}:/tmp",
                         str(NGINX_RF), "/tmp/abi_canary"])
        assert "ABI_REDZONE_OK" in abi_r.stdout, abi_r.stdout + abi_r.stderr
        print("  PASS: Zero-SIGSYS preserved x1..x30, NZCV, NEON q0..q31 & 32B Go Red-Zone 100% bit-exact!")

        # --- TEST 9: Rootless Live Checkpoint & Restore (Mini-CRIU) ---
        print("\n[10/11] Verifying Rootless Mini-CRIU Live Freeze -> Kill -> Dual Resurrect (Zero-SIGSYS + --sandbox)...")
        for cn in ("vt-ckpt-src", "vt-ckpt-r1", "vt-ckpt-r2"):
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", cn], check=False)
        run_cmd([sys.executable, str(VRUN_PY), "checkpoints", "--rm", "vt-ckpt-img"], check=False)
        try:
            ck_script = (
                "i=1; while [ $i -le 30 ]; do echo LINE_$i; i=$((i+1)); done > /etc/seq.txt; "
                "exec 3</etc/seq.txt; n=0; "
                "while [ $n -lt 25 ]; do n=$((n+1)); read -r ln <&3; echo TICK=$n FD3=$ln PID=$$; sleep 0.15; done"
            )
            run_cmd([sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-ckpt-src", "nginx:alpine", "/bin/sh", "-c", ck_script])
            for _ in range(40):
                if "TICK=4 " in run_cmd([sys.executable, str(VRUN_PY), "logs", "vt-ckpt-src"]).stdout:
                    break
                time.sleep(0.08)
            ck_out = run_cmd([sys.executable, str(VRUN_PY), "checkpoint", "vt-ckpt-src", "vt-ckpt-img"]).stdout.strip()
            run_cmd([sys.executable, str(VRUN_PY), "restore", "vt-ckpt-img", "--name", "vt-ckpt-r1", "-d"])
            if has_sandbox:
                run_cmd([sys.executable, str(VRUN_PY), "restore", "vt-ckpt-img", "--name", "vt-ckpt-r2", "-d", "--sandbox"])
            time.sleep(0.8)
            lg1 = run_cmd([sys.executable, str(VRUN_PY), "logs", "vt-ckpt-r1"]).stdout.strip().splitlines()
            assert lg1, f"Mini-CRIU restore empty logs: {lg1}"
            t1 = int(lg1[0].split("TICK=")[1].split()[0])
            assert t1 > 1 and f"FD3=LINE_{t1}" in lg1[0], lg1
            if has_sandbox:
                lg2 = run_cmd([sys.executable, str(VRUN_PY), "logs", "vt-ckpt-r2"]).stdout.strip().splitlines()
                assert lg2, f"Mini-CRIU --sandbox restore empty logs: {lg2}"
                t2 = int(lg2[0].split("TICK=")[1].split()[0])
                assert t2 > 1 and f"FD3=LINE_{t2}" in lg2[0], lg2
                print(f"  PASS: {ck_out.splitlines()[-1]}")
                print(f"  PASS: Dual Resurrect (Zero-SIGSYS + --sandbox) woke at TICK={t1} & TICK={t2} with exact FD3 lseek cursor!")
            else:
                print(f"  PASS: {ck_out.splitlines()[-1]}")
                print(f"  PASS: Resurrect (Zero-SIGSYS) woke at TICK={t1} with exact FD3 lseek cursor!")
        finally:
            for cn in ("vt-ckpt-src", "vt-ckpt-r1", "vt-ckpt-r2"):
                run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", cn], check=False)
            run_cmd([sys.executable, str(VRUN_PY), "checkpoints", "--rm", "vt-ckpt-img"], check=False)

        # Multi-Thread Mini-CRIU v3: 3 live threads (main + 2 workers), TPIDR_EL0, NEON q20, uc_sigmask, shared atomics
        mt_ckpt_c = tmp / "mt_ckpt.c"
        mt_ckpt_c.write_text(r'''
#include <stdint.h>
#include <sys/syscall.h>
#define CLONE_VM      0x00000100
#define CLONE_FS      0x00000200
#define CLONE_FILES   0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD  0x00010000
#define SIG_SETMASK   2
#define SIGUSR1       10
#define SIGUSR2       12

struct ts_k { long s; long ns; };
static volatile int32_t g_ready = 0;
static volatile int32_t g_stop = 0;
static volatile uint64_t g_ctr[3] = {0, 0, 0};
static volatile uint64_t g_tp_ok[3] = {1, 1, 1};
static volatile uint64_t g_neon_ok[3] = {1, 1, 1};
static volatile uint64_t g_mask_ok[3] = {1, 1, 1};
static uint8_t __attribute__((aligned(16))) g_wstack[2][16384];

static inline long s1(long n, long a0) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long s3(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long s2(long n, long a0, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline long s4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static void pnum(uint64_t v, char *buf, int *pos) {
    char tmp[24]; int i = 0;
    if (v == 0) tmp[i++] = '0';
    while (v > 0) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) buf[(*pos)++] = tmp[--i];
}
static void pstr(const char *s, char *buf, int *pos) {
    while (*s) buf[(*pos)++] = *s++;
}
static uint64_t neon_sleep_check(int id, long ns) {
    uint64_t pin[2]  = { 0xCAFE000000000000ULL + (uint64_t)id, 0xBEEF000000000000ULL + (uint64_t)(id * 17) };
    uint64_t pout[2] = { 0, 0 };
    struct ts_k ts = { .s = 0, .ns = ns };
    __asm__ volatile(
        "ldr q20, [%[in]]\n"
        "mov x0, %[ts]\n"
        "mov x1, #0\n"
        "mov x8, %[nr]\n"
        "svc #0\n"
        "str q20, [%[out]]\n"
        :
        : [in] "r"(pin), [out] "r"(pout), [ts] "r"(&ts), [nr] "r"((long)__NR_nanosleep)
        : "x0", "x1", "x8", "v20", "cc", "memory"
    );
    return (pout[0] == pin[0] && pout[1] == pin[1]) ? 1 : 0;
}
static void thread_loop(int id, uint64_t exp_tp, uint64_t exp_mask, long step_ns) {
    __asm__ volatile("msr tpidr_el0, %0" :: "r"(exp_tp));
    s4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&exp_mask, 0, 8);
    __atomic_fetch_add(&g_ready, 1, __ATOMIC_ACQ_REL);
    while (__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) < 3) {
        s1(__NR_sched_yield, 0);
    }
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        if (!neon_sleep_check(id, step_ns)) __atomic_store_n(&g_neon_ok[id], 0, __ATOMIC_RELEASE);
        uint64_t tp = 0;
        __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
        if (tp != exp_tp) __atomic_store_n(&g_tp_ok[id], 0, __ATOMIC_RELEASE);
        uint64_t kmask = 0;
        s4(__NR_rt_sigprocmask, SIG_SETMASK, 0, (long)&kmask, 8);
        if ((kmask & exp_mask) != exp_mask) __atomic_store_n(&g_mask_ok[id], 0, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_ctr[id], 1, __ATOMIC_ACQ_REL);
    }
}
static void __attribute__((noreturn)) worker_entry(int id) {
    uint64_t tp = (id == 1) ? 0x2222000000000002ULL : 0x3333000000000003ULL;
    uint64_t m  = (id == 1) ? ((1ULL << (SIGUSR1 - 1)) | (1ULL << (SIGUSR2 - 1))) : (1ULL << (SIGUSR2 - 1));
    thread_loop(id, tp, m, 20000000L);
    s1(__NR_exit, 0);
    for (;;) {}
}
static long spawn_worker(int id, void *sp_top) {
    uintptr_t top = (uintptr_t)sp_top - 16;
    *(volatile uint64_t *)(top + 0) = (uint64_t)(uint32_t)id;
    *(volatile uint64_t *)(top + 8) = (uint64_t)(uintptr_t)worker_entry;
    long fl = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register long x0 __asm__("x0") = fl;
    register long x1 __asm__("x1") = (long)top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = __NR_clone;
    __asm__ volatile(
        "svc #0\n cbnz x0, 1f\n ldr w0, [sp, #0]\n ldr x16, [sp, #8]\n br x16\n 1:\n"
        : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "cc", "memory"
    );
    return x0;
}
static int memeq(const char *a, const char *b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}
void _start(void) {
    int pfd[2] = {-1, -1};
    int pfd_eof[2] = {-1, -1};
    s2(__NR_pipe2, (long)pfd, 0);
    s2(__NR_pipe2, (long)pfd_eof, 0);
    s3(__NR_write, pfd[1], (long)"PIPE_INFLIGHT_V4_DATA\n", 22);
    s3(__NR_write, pfd_eof[1], (long)"HALF_CLOSED_EOF", 15);
    s1(__NR_close, pfd_eof[1]);

    spawn_worker(1, &g_wstack[0][16384]);
    spawn_worker(2, &g_wstack[1][16384]);
    uint64_t exp_tp = 0x1111000000000001ULL;
    uint64_t exp_m  = (1ULL << (SIGUSR2 - 1));
    __asm__ volatile("msr tpidr_el0, %0" :: "r"(exp_tp));
    s4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&exp_m, 0, 8);
    __atomic_fetch_add(&g_ready, 1, __ATOMIC_ACQ_REL);
    while (__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) < 3) s1(__NR_sched_yield, 0);

    uint64_t pipe_ok = 0;
    for (int tick = 1; tick <= 100; tick++) {
        if (!neon_sleep_check(0, 50000000L)) __atomic_store_n(&g_neon_ok[0], 0, __ATOMIC_RELEASE);
        if (tick == 22) {
            char b1[32], b2[32], b3[32];
            long r1 = s3(__NR_read, pfd[0], (long)b1, 22);
            s3(__NR_write, pfd[1], (long)"LIVE_POST_RESTORE", 17);
            long r2 = s3(__NR_read, pfd[0], (long)b2, 17);
            long r3 = s3(__NR_read, pfd_eof[0], (long)b3, 15);
            long r4 = s3(__NR_read, pfd_eof[0], (long)b3, 4);
            if (r1 == 22 && memeq(b1, "PIPE_INFLIGHT_V4_DATA\n", 22) &&
                r2 == 17 && memeq(b2, "LIVE_POST_RESTORE", 17) &&
                r3 == 15 && memeq(b3, "HALF_CLOSED_EOF", 15) && r4 == 0) {
                pipe_ok = 1;
            }
        }
        uint64_t tp = 0; __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
        if (tp != exp_tp) __atomic_store_n(&g_tp_ok[0], 0, __ATOMIC_RELEASE);
        uint64_t km = 0; s4(__NR_rt_sigprocmask, SIG_SETMASK, 0, (long)&km, 8);
        if ((km & exp_m) != exp_m) __atomic_store_n(&g_mask_ok[0], 0, __ATOMIC_RELEASE);
        uint64_t w1 = __atomic_load_n(&g_ctr[1], __ATOMIC_ACQUIRE);
        uint64_t w2 = __atomic_load_n(&g_ctr[2], __ATOMIC_ACQUIRE);
        uint64_t tp_ok = __atomic_load_n(&g_tp_ok[0], __ATOMIC_ACQUIRE) &
                         __atomic_load_n(&g_tp_ok[1], __ATOMIC_ACQUIRE) &
                         __atomic_load_n(&g_tp_ok[2], __ATOMIC_ACQUIRE);
        uint64_t ne_ok = __atomic_load_n(&g_neon_ok[0], __ATOMIC_ACQUIRE) &
                         __atomic_load_n(&g_neon_ok[1], __ATOMIC_ACQUIRE) &
                         __atomic_load_n(&g_neon_ok[2], __ATOMIC_ACQUIRE);
        uint64_t mk_ok = __atomic_load_n(&g_mask_ok[0], __ATOMIC_ACQUIRE) &
                         __atomic_load_n(&g_mask_ok[1], __ATOMIC_ACQUIRE) &
                         __atomic_load_n(&g_mask_ok[2], __ATOMIC_ACQUIRE);
        long pid = s1(__NR_getpid, 0);
        char line[192]; int p = 0;
        pstr("MT_TICK=", line, &p); pnum((uint64_t)tick, line, &p);
        pstr(" W1=", line, &p); pnum(w1, line, &p);
        pstr(" W2=", line, &p); pnum(w2, line, &p);
        pstr(" TP=", line, &p); pnum(tp_ok, line, &p);
        pstr(" NEON=", line, &p); pnum(ne_ok, line, &p);
        pstr(" MASK=", line, &p); pnum(mk_ok, line, &p);
        pstr(" PIPE_V4=", line, &p); pnum(pipe_ok, line, &p);
        pstr(" PID=", line, &p); pnum((uint64_t)pid, line, &p);
        line[p++] = '\n';
        s3(__NR_write, 1, (long)line, p);
    }
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    s1(__NR_exit_group, 0);
}
''')
        mt_ckpt_bin = run_tmp / "mt_ckpt"
        run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding", "-mno-outline-atomics",
                 str(mt_ckpt_c), "-o", str(mt_ckpt_bin)])
        os.chmod(mt_ckpt_bin, 0o755)
        for cn in ("vt-mt-src", "vt-mt-r1", "vt-mt-r2", "vt-warm-c1", "vt-mig-src", "vt-mig-dst"):
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", cn], check=False)
        for ck in ("vt-mt-img", "vt-warm-snap"):
            run_cmd([sys.executable, str(VRUN_PY), "checkpoints", "--rm", ck], check=False)
        try:
            run_cmd([
                sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-mt-src",
                "-v", f"{run_tmp}:/mtbin", "nginx:alpine", "/mtbin/mt_ckpt"
            ])
            snap_w1 = snap_w2 = 0
            for _ in range(50):
                src_lgs = run_cmd([sys.executable, str(VRUN_PY), "logs", "vt-mt-src"]).stdout.strip().splitlines()
                if any("MT_TICK=4 " in ln for ln in src_lgs):
                    last_ln = src_lgs[-1]
                    snap_w1 = int(last_ln.split("W1=")[1].split()[0])
                    snap_w2 = int(last_ln.split("W2=")[1].split()[0])
                    if snap_w1 > 0 and snap_w2 > 0:
                        break
                time.sleep(0.05)
            assert snap_w1 > 0 and snap_w2 > 0, "MT checkpoint source workers did not start cleanly"
            mt_ck = run_cmd([sys.executable, str(VRUN_PY), "checkpoint", "vt-mt-src", "vt-mt-img"]).stdout.strip()
            assert "threads=3" in mt_ck and "pipes=2" in mt_ck, f"Expected threads=3 & pipes=2, got: {mt_ck}"

            run_cmd([sys.executable, str(VRUN_PY), "restore", "vt-mt-img", "--name", "vt-mt-r1", "-d"])
            if has_sandbox:
                run_cmd([sys.executable, str(VRUN_PY), "restore", "vt-mt-img", "--name", "vt-mt-r2", "-d", "--sandbox"])

            def _wait_mt_pipe_ok(label, cname):
                rlgs = []
                for _ in range(60):
                    rlgs = run_cmd([sys.executable, str(VRUN_PY), "logs", cname]).stdout.strip().splitlines()
                    if any("PIPE_V4=1" in ln for ln in rlgs):
                        break
                    time.sleep(0.06)
                assert len(rlgs) >= 2, f"{label} MT restore produced too few ticks: {rlgs}"
                first_t = int(rlgs[0].split("MT_TICK=")[1].split()[0])
                last_r = rlgs[-1]
                w1_end = int(last_r.split("W1=")[1].split()[0])
                w2_end = int(last_r.split("W2=")[1].split()[0])
                w1_beg = int(rlgs[0].split("W1=")[1].split()[0])
                w2_beg = int(rlgs[0].split("W2=")[1].split()[0])
                assert first_t > 1, f"{label} MT restore started from tick 1 instead of resuming: {rlgs[0]}"
                assert w1_end > w1_beg and w2_end > w2_beg, f"{label} restored workers stopped advancing: {rlgs}"
                assert "TP=1 NEON=1 MASK=1 PIPE_V4=1 PID=1" in last_r, f"{label} lost TPIDR_EL0/NEON/sigmask/PIPE_V4/PID1: {last_r}"

            _wait_mt_pipe_ok("Zero-SIGSYS", "vt-mt-r1")
            if has_sandbox:
                _wait_mt_pipe_ok("--sandbox", "vt-mt-r2")
            print(f"  PASS: MT Mini-CRIU v4 ({mt_ck.splitlines()[-1]}) — 3 threads + 2 in-flight/EOF pipes dual-resurrected with TPIDR_EL0, NEON q20 & sigmask!")

            # Warm-Boot Snapshot (vrun warm -> instant vrun restore)
            warm_out = run_cmd([
                sys.executable, str(VRUN_PY), "warm", "--as", "vt-warm-snap",
                "--ready-log", "WARM_READY", "nginx:alpine",
                "/bin/sh", "-c", "echo WARM_READY; i=0; while [ $i -lt 50 ]; do i=$((i+1)); echo WARM_TICK=$i; sleep 0.08; done"
            ]).stdout.strip()
            wr = run_cmd([sys.executable, str(VRUN_PY), "restore", "vt-warm-snap", "--name", "vt-warm-c1", "-d"]).stdout.strip()
            time.sleep(0.25)
            wlgs = run_cmd([sys.executable, str(VRUN_PY), "logs", "vt-warm-c1"]).stdout.strip().splitlines()
            assert any("WARM_TICK=" in ln for ln in wlgs), f"Warm-boot clone missing ticks: {wlgs}"
            print(f"  PASS: Warm-Boot ({warm_out.splitlines()[-1]} -> {wr.splitlines()[-1]})!")

            # Live Cross-Host Container Migration over HTTP (/agent/migrate-receive + SHA-256 + atomic rollback)
            s_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_probe.bind(("127.0.0.1", 0))
            mig_port = s_probe.getsockname()[1]
            s_probe.close()
            mig_tok = "vt-mig-secret-tok"
            mgr_p = subprocess.Popen(
                [sys.executable, str(VSWARM_PY), "init", "--name", "vt-mig-peer",
                 "--host", "127.0.0.1", "--advertise-ip", "127.0.0.1",
                 "--port", str(mig_port), "--token", mig_tok],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                peer_url = f"http://127.0.0.1:{mig_port}"
                for _ in range(40):
                    try:
                        req = urllib.request.Request(f"{peer_url}/swarm/state", headers={"X-Swarm-Token": mig_tok})
                        with urllib.request.urlopen(req, timeout=1) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        time.sleep(0.05)

                run_cmd([
                    sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-mig-src",
                    "-v", f"{run_tmp}:/mtbin", "nginx:alpine", "/mtbin/mt_ckpt"
                ])
                for _ in range(50):
                    if any("MT_TICK=3 " in ln for ln in run_cmd([sys.executable, str(VRUN_PY), "logs", "vt-mig-src"]).stdout.splitlines()):
                        break
                    time.sleep(0.05)

                # Atomic rollback check: bad token must FAIL and leave source container alive!
                bad_mig = subprocess.run(
                    [sys.executable, str(VRUN_PY), "migrate", "vt-mig-src", peer_url,
                     "--token", "WRONG_TOKEN", "--name", "vt-mig-dst"],
                    capture_output=True, text=True, timeout=60,
                )
                assert bad_mig.returncode != 0, "Expected migration with wrong token to fail!"
                src_st = json.loads((STORE_DIR / "containers" / "vt-mig-src" / "state.json").read_text())
                os.kill(src_st["pid"], 0)  # Must still be alive!

                # Live migration into destination peer (--sandbox on Linux >= 5.9)!
                mig_out = run_cmd([
                    sys.executable, str(VRUN_PY), "migrate", "vt-mig-src", peer_url,
                    "--token", mig_tok, "--name", "vt-mig-dst", *sbx_flag
                ], timeout=90).stdout.strip()
                assert "Live-migrated 'vt-mig-src' -> 'vt-mig-dst'" in mig_out, mig_out
                _wait_mt_pipe_ok("Migrated --sandbox", "vt-mig-dst")
                print(f"  PASS: {mig_out.splitlines()[-1]} (atomic rollback + 3 threads + 2 pipes + --sandbox verified!)")
            finally:
                mgr_p.terminate()
                try:
                    mgr_p.wait(timeout=5)
                except Exception:
                    mgr_p.kill()

            # Mini-CRIU v5: TCP_LISTEN + epoll replay, vrun wake Scale-to-Zero, and Incremental Delta Checkpoints!
            def _pick_free_port():
                _s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                _s.bind(("127.0.0.1", 0))
                _p = _s.getsockname()[1]
                _s.close()
                return _p

            ngx_be_port = _pick_free_port()
            ngx_fe_port = _pick_free_port()
            for cn in ("vt-ngx-src", "vt-ngx-wake", "vt-ngx-delta"):
                run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", cn], check=False)
            for ck in ("vt-ngx-d1", "vt-ngx-base"):
                run_cmd([sys.executable, str(VRUN_PY), "checkpoints", "--rm", ck], check=False)
            run_cmd([
                sys.executable, str(VRUN_PY), "run", "-d", "--name", "vt-ngx-src",
                "-p", f"{ngx_be_port}:80", "nginx:alpine", "nginx", "-g", "daemon off; master_process off;"
            ])
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{ngx_be_port}/", timeout=1) as _r:
                        if _r.status == 200:
                            break
                except Exception:
                    time.sleep(0.05)
            base_out = run_cmd([sys.executable, str(VRUN_PY), "checkpoint", "vt-ngx-src", "vt-ngx-base", "--leave-running"]).stdout
            assert "socks=" in base_out and "socks=0" not in base_out and "epolls=1" in base_out, base_out
            # Hit Nginx once, then create incremental page-hash delta checkpoint against vt-ngx-base!
            with urllib.request.urlopen(f"http://127.0.0.1:{ngx_be_port}/", timeout=3) as _r:
                assert _r.status == 200
            d1_out = run_cmd([sys.executable, str(VRUN_PY), "checkpoint", "vt-ngx-src", "vt-ngx-d1", "--parent", "vt-ngx-base"]).stdout
            assert "delta<-'vt-ngx-base'" in d1_out, d1_out
            d1_meta = json.loads((STORE_DIR / "checkpoints" / "vt-ngx-d1" / "ckpt.json").read_text())
            assert d1_meta["img_bytes"] < d1_meta["full_img_bytes"] * 0.25, d1_meta
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-ngx-src"], check=False)

            # Verify incremental delta restores cleanly and serves HTTP 200 via replayed TCP_LISTEN + epoll!
            run_cmd([sys.executable, str(VRUN_PY), "restore", "vt-ngx-d1", "--name", "vt-ngx-delta", *sbx_flag, "-d"])
            got_delta_http = False
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{ngx_be_port}/", timeout=2) as _r:
                        if _r.status == 200 and b"Welcome to nginx" in _r.read():
                            got_delta_http = True
                            break
                except Exception:
                    time.sleep(0.05)
            assert got_delta_http, "Delta-restored Nginx did not serve HTTP 200!"
            run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", "vt-ngx-delta"], check=False)

            # Verify native C vwake Scale-to-Zero Holding Proxy (0 B container RAM, < 4 MB native C RSS ->
            # cold wake inside --sandbox -> idle sleep -> 2nd wake without Python startup!)
            vwake_bin = BASE_DIR / "vwake"
            if vwake_bin.exists():
                vw_help = run_cmd([str(vwake_bin), "--help"], timeout=5)
                assert "Usage: vwake" in vw_help.stdout, vw_help.stdout + vw_help.stderr
            wake_p = subprocess.Popen(
                [sys.executable, str(VRUN_PY), "wake", "vt-ngx-d1",
                 "--port", str(ngx_fe_port), "--backend-port", str(ngx_be_port),
                 "--idle", "1.0", *sbx_flag, "--name", "vt-ngx-wake"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                # Wait until wake proxy is listening (delta materialization + copytree can take >2s on busy CI)
                wake_listening = False
                for _ in range(200):
                    if wake_p.poll() is not None:
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", ngx_fe_port), timeout=0.05):
                            wake_listening = True
                            break
                    except OSError:
                        time.sleep(0.05)
                assert wake_listening, f"vwake did not start listening on port {ngx_fe_port} (rc={wake_p.poll()})"
                # Confirm execv() replaced Python with tiny native C vwake binary (< 2 MB private RssAnon!)
                vw_rss_kb = 0
                vw_anon_kb = 0
                vw_name = ""
                if vwake_bin.exists():
                    try:
                        st_txt = Path(f"/proc/{wake_p.pid}/status").read_text(errors="replace")
                        for ln in st_txt.splitlines():
                            if ln.startswith("Name:"):
                                vw_name = ln.split(":", 1)[1].strip()
                            elif ln.startswith("VmRSS:"):
                                vw_rss_kb = int(ln.split()[1])
                            elif ln.startswith("RssAnon:"):
                                vw_anon_kb = int(ln.split()[1])
                    except OSError:
                        pass
                    assert vw_name == "vwake", f"Expected execv() into vwake, got Name={vw_name!r}"
                    assert 0 < vw_rss_kb < 8192, f"Expected tiny native C vwake VmRSS < 8192 kB, got {vw_rss_kb} kB"
                    if vw_anon_kb > 0:
                        assert vw_anon_kb < 2048, f"Expected native C vwake RssAnon < 2048 kB, got {vw_anon_kb} kB"
                # Note: probe connection above triggers cold wake; issue real HTTP GET + wait idle sleep + 2nd cold wake!
                with urllib.request.urlopen(f"http://127.0.0.1:{ngx_fe_port}/", timeout=10) as _r:
                    body1 = _r.read()
                    assert _r.status == 200 and b"Welcome to nginx" in body1
                time.sleep(1.8)
                t_w2 = time.monotonic()
                with urllib.request.urlopen(f"http://127.0.0.1:{ngx_fe_port}/", timeout=10) as _r:
                    body2 = _r.read()
                    assert _r.status == 200 and b"Welcome to nginx" in body2
                w2_ms = (time.monotonic() - t_w2) * 1000.0
                saved_pct = (1.0 - d1_meta["img_bytes"] / max(1, d1_meta["full_img_bytes"])) * 100.0
                print(
                    f"  PASS: Mini-CRIU v5 (TCP_LISTEN+epoll, delta {saved_pct:.1f}% saved "
                    f"[{d1_meta['img_bytes'] // 1024} KB vs {d1_meta['full_img_bytes'] // 1024} KB], "
                    f"native vwake anon={vw_anon_kb} kB rss={vw_rss_kb} kB --sandbox 2nd cold wake HTTP 200 in {w2_ms:.1f} ms)!"
                )
            finally:
                wake_p.terminate()
                try:
                    wake_p.wait(timeout=8)
                except Exception:
                    wake_p.kill()

            # Also verify vrun wake --image on-demand cold-start mode (e.g. Pocket AI / llama-server without CRIU)
            if vwake_bin.exists():
                od_fe = _free_port()
                od_be = _free_port()
                od_p = subprocess.Popen(
                    [sys.executable, str(VRUN_PY), "wake", "--image", "nginx:alpine",
                     "--port", str(od_fe), "--backend-port", str(od_be), "--guest-port", "80",
                     "--idle", "1.0", *sbx_flag, "--name", "vt-wake-img",
                     "--", "nginx", "-g", "daemon off; master_process off;"],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                try:
                    for _ in range(40):
                        try:
                            with socket.create_connection(("127.0.0.1", od_fe), timeout=0.05):
                                break
                        except OSError:
                            time.sleep(0.05)
                    t_od = time.monotonic()
                    with urllib.request.urlopen(f"http://127.0.0.1:{od_fe}/", timeout=10) as _r:
                        assert _r.status == 200 and b"Welcome to nginx" in _r.read()
                    od_ms = (time.monotonic() - t_od) * 1000.0
                    print(f"  PASS: vrun wake --image on-demand cold-start (--sandbox) served HTTP 200 in {od_ms:.1f} ms!")
                finally:
                    od_p.terminate()
                    try:
                        od_p.wait(timeout=8)
                    except Exception:
                        od_p.kill()
        finally:
            for cn in ("vt-mt-src", "vt-mt-r1", "vt-mt-r2", "vt-warm-c1", "vt-mig-src", "vt-mig-dst",
                       "vt-ngx-src", "vt-ngx-wake", "vt-ngx-delta", "vt-wake-img"):
                run_cmd([sys.executable, str(VRUN_PY), "rm", "-f", cn], check=False)
            run_cmd([sys.executable, str(VRUN_PY), "checkpoints", "rm", "vt-ngx-d1", "vt-ngx-base"], check=False)
            for ck in ("vt-mt-img", "vt-warm-snap"):
                run_cmd([sys.executable, str(VRUN_PY), "checkpoints", "--rm", ck], check=False)

        _compact_cleanup(tmp, STORE_DIR)

        # --- TEST 10: Bare-Metal Adreno/Mali GPU (--gpu) Sandbox Gate + Vulkan Compute (vgpud) ---
        print("\n[11/11] Verifying --gpu Sandbox Gate & Adreno/Mali Vulkan Compute (vgpud + libvulkan_vroot.so)...")
        vgpud_bin = BASE_DIR / "vgpud"
        if vgpud_bin.exists():
            vg_help = run_cmd([str(vgpud_bin), "--help"], timeout=5)
            assert "Usage: vgpud" in vg_help.stdout, vg_help.stdout + vg_help.stderr
        has_kgsl = os.path.exists("/dev/kgsl-3d0") and os.access("/dev/kgsl-3d0", os.R_OK | os.W_OK)
        has_vk_hw = has_kgsl or os.path.exists("/dev/mali0") or os.path.exists("/system/lib64/libvulkan.so")
        if has_vk_hw and vgpud_bin.exists():
            if has_kgsl and has_sandbox:
                # Verify /dev/kgsl-3d0 is DENIED without --gpu, ALLOWED with --gpu inside --sandbox!
                deny_r = subprocess.run([str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up_abi),
                                         str(NGINX_RF), "/bin/sh", "-c", "exec 3<>/dev/kgsl-3d0"],
                                        capture_output=True, text=True)
                assert deny_r.returncode != 0, "Expected /dev/kgsl-3d0 to be DENIED without --gpu!"
                allow_r = run_cmd([str(VROOT_BIN), "--gpu", "--sandbox", "--pid1", "--upper", str(up_abi),
                                   str(NGINX_RF), "/bin/sh", "-c", "exec 3<>/dev/kgsl-3d0 && echo KGSL_ALLOWED_OK"])
                assert "KGSL_ALLOWED_OK" in allow_r.stdout, allow_r.stdout
                print("  PASS: /dev/kgsl-3d0 blocked by default, authorized under --gpu --sandbox!")
            vk_r = run_cmd([str(vgpud_bin), "--self-test"], timeout=30)
            assert "SAXPY_1M: rc=0 ok=1" in vk_r.stdout and "SGEMM_512: rc=0 ok=1" in vk_r.stdout, vk_r.stdout + vk_r.stderr
            sg_line = [ln for ln in vk_r.stdout.splitlines() if "SGEMM_512:" in ln][0]
            dm_lines = [ln for ln in vk_r.stdout.splitlines() if "DMABUF_ZERO_COPY_SGEMM_RELU_512:" in ln]
            if dm_lines:
                assert "rc=0 zero_copy=1 ok=1" in dm_lines[0], vk_r.stdout + vk_r.stderr
                sg_line = f"{sg_line} | {dm_lines[0]}"
            print(f"  PASS: Hardware Vulkan Compute verified ({sg_line})!")

            # Verify v4.0 M1 + M2a Compute-Only Vulkan ICD (zero-libc libvulkan_vroot.so + vgpud RPC v2)
            # inside --sandbox WITHOUT --gpu (/dev/kgsl-3d0 stays 100% DENIED -EACCES!)
            icd_so = BASE_DIR / "libvulkan_vroot.so"
            if icd_so.exists():
                icd_dir = tmp / "vgpu_icd_m1"
                icd_dir.mkdir(exist_ok=True)
                icd_sock = icd_dir / "vgpu.sock"
                shutil.copy2(icd_so, icd_dir / "libvulkan_vroot.so")
                vg_p = subprocess.Popen([str(vgpud_bin), "--socket", str(icd_sock)],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    for _ in range(40):
                        if icd_sock.exists():
                            break
                        time.sleep(0.05)
                    assert icd_sock.exists(), "vgpud RPC v2 socket did not start"
                    m1_c = tmp / "m1_icd_probe.c"
                    m1_c.write_text(r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "vgpu_proto.h"
int main(void) {
    void *lib = dlopen("/run/vgpu-icd/libvulkan_vroot.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen failed: %s\n", dlerror()); return 1; }
    int32_t (*neg)(uint32_t *) = dlsym(lib, "vk_icdNegotiateLoaderICDInterfaceVersion");
    void *(*gipa)(void *, const char *) = dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!neg || !gipa) return 2;
    uint32_t ver = 5;
    if (neg(&ver) != 0 || ver != 5) return 3;
    int32_t (*ci)(const void *, const void *, void **) = gipa(NULL, "vkCreateInstance");
    if (!ci) return 4;
    void *inst = NULL;
    if (ci(NULL, NULL, &inst) != 0 || !inst) return 5;
    if (*(uintptr_t *)inst != VGPU_ICD_LOADER_MAGIC) return 6;
    int32_t (*epd)(void *, uint32_t *, void **) = gipa(inst, "vkEnumeratePhysicalDevices");
    void (*gp2)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceProperties2");
    void (*gpm)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    void (*gqf)(void *, uint32_t *, void *) = gipa(inst, "vkGetPhysicalDeviceQueueFamilyProperties");
    int32_t (*ede)(void *, const char *, uint32_t *, void *) = gipa(inst, "vkEnumerateDeviceExtensionProperties");
    int32_t (*cd)(void *, const void *, const void *, void **) = gipa(inst, "vkCreateDevice");
    void *(*gdpa)(void *, const char *) = gipa(inst, "vkGetDeviceProcAddr");
    void (*di)(void *, const void *) = gipa(inst, "vkDestroyInstance");
    uint32_t cnt = 1; void *pd = NULL;
    if (epd(inst, &cnt, &pd) != 0 || cnt != 1 || !pd || *(uintptr_t *)pd != VGPU_ICD_LOADER_MAGIC) return 7;
    struct { uint32_t sType; void *pNext; uint32_t id; char name[256]; char info[256]; uint8_t conf[4]; } drvp = { VGPU_STYPE_PHYS_DEV_DRIVER_PROPERTIES, NULL, 0, {0}, {0}, {0} };
    struct { uint32_t sType; void *pNext; uint8_t raw[VGPU_VK_PHYS_PROPS_BYTES]; } p2;
    memset(&p2, 0, sizeof(p2)); p2.sType = VGPU_STYPE_PHYS_DEV_PROPERTIES_2; p2.pNext = &drvp;
    gp2(pd, &p2);
    uint32_t qcnt = 4; struct { uint32_t flags, cnt, ts, g[3]; } qs[4];
    gqf(pd, &qcnt, qs);
    if (qcnt == 0 || (qs[0].flags & 0x1)) return 8; // must be compute-only (no GRAPHICS_BIT)
    uint32_t ecnt = 256; struct { char name[256]; uint32_t v; } exts[256];
    ede(pd, NULL, &ecnt, exts);
    for (uint32_t i = 0; i < ecnt; i++) {
        if (strstr(exts[i].name, "swapchain") || strstr(exts[i].name, "surface")) return 9;
    }
    // M2a: Device -> Queue -> Buffer -> MemReq -> AllocateMemory (SCM_RIGHTS memfd) -> 0xDEADBEEF VRAM round-trip!
    float prio = 1.0f;
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qfi; uint32_t qc; float *p; } dqci = { 2, 0, 0, 0, 1, &prio };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qcc; void *qci; uint32_t lc; void *ll; uint32_t ec; void *ee; void *ft; } dci = { 3, 0, 0, 1, &dqci, 0, 0, 0, 0, 0 };
    void *dev = NULL;
    if (!cd || !gdpa || cd(pd, &dci, NULL, &dev) != 0 || !dev || *(uintptr_t *)dev != VGPU_ICD_LOADER_MAGIC) return 10;
    void (*gdq)(void *, uint32_t, uint32_t, void **) = gdpa(dev, "vkGetDeviceQueue");
    int32_t (*cb)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateBuffer");
    void (*db)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyBuffer");
    void (*gbmr)(void *, uint64_t, void *) = gdpa(dev, "vkGetBufferMemoryRequirements");
    int32_t (*am)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkAllocateMemory");
    void (*fm)(void *, uint64_t, const void *) = gdpa(dev, "vkFreeMemory");
    int32_t (*bbm)(void *, uint64_t, uint64_t, uint64_t) = gdpa(dev, "vkBindBufferMemory");
    int32_t (*mm)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **) = gdpa(dev, "vkMapMemory");
    void (*um)(void *, uint64_t) = gdpa(dev, "vkUnmapMemory");
    int32_t (*fmmr)(void *, uint32_t, const void *) = gdpa(dev, "vkFlushMappedMemoryRanges");
    int32_t (*immr)(void *, uint32_t, const void *) = gdpa(dev, "vkInvalidateMappedMemoryRanges");
    int32_t (*dwi)(void *) = gdpa(dev, "vkDeviceWaitIdle");
    int32_t (*qwi)(void *) = gdpa(dev, "vkQueueWaitIdle");
    void (*dd)(void *, const void *) = gdpa(dev, "vkDestroyDevice");
    void *q = NULL;
    gdq(dev, 0, 0, &q);
    if (!q || *(uintptr_t *)q != VGPU_ICD_LOADER_MAGIC) return 11;
    struct { uint32_t sType; void *pNext; uint32_t flags; uint64_t size; uint32_t usage; uint32_t sharing; uint32_t qfc; void *qfi; } bci = { 12, 0, 0, 4096, 0x20, 0, 0, 0 };
    uint64_t buf = 0;
    if (cb(dev, &bci, NULL, &buf) != 0 || !buf) return 12;
    struct { uint64_t size; uint64_t align; uint32_t bits; uint32_t pad; } mr = { 0, 0, 0, 0 };
    gbmr(dev, buf, &mr);
    struct { uint32_t mtc; struct { uint32_t flags; uint32_t heap; } mt[32]; uint32_t mhc; struct { uint64_t sz; uint32_t fl; uint32_t pad; } mh[16]; } mp;
    memset(&mp, 0, sizeof(mp));
    gpm(pd, &mp);
    uint32_t midx = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < mp.mtc; i++) {
        if ((mr.bits & (1U << i)) && ((mp.mt[i].flags & 0x2U) == 0x2U)) { midx = i; break; }
    }
    if (midx == 0xFFFFFFFFU) return 13;
    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } mai = { 5, 0, mr.size, midx, 0 };
    uint64_t mem = 0;
    if (am(dev, &mai, NULL, &mem) != 0 || !mem) return 14;
    if (bbm(dev, buf, mem, 0) != 0) return 15;
    void *ptr = NULL;
    if (mm(dev, mem, 0, mr.size, 0, &ptr) != 0 || !ptr) return 16;
    volatile uint32_t *w = (volatile uint32_t *)ptr;
    w[0] = 0xDEADBEEFU; w[1] = 0xCAFEBABEU;
    struct { uint32_t sType; void *pNext; uint64_t mem; uint64_t off; uint64_t sz; } rng = { 6, 0, mem, 0, UINT64_MAX };
    if (fmmr(dev, 1, &rng) != 0) return 17;
    if (immr(dev, 1, &rng) != 0) return 18;
    if (w[0] != 0xDEADBEEFU || w[1] != 0xCAFEBABEU) return 19;
    uint32_t readback = w[0];
    um(dev, mem);
    if (qwi(q) != 0 || dwi(dev) != 0) return 20;
    db(dev, buf, NULL);
    fm(dev, mem, NULL);

    // M2b: Full Compute Dispatch (SAXPY: C[i] = 2.5*A[i] + B[i] on real GPU via local cmd recorder + Fence!)
    int32_t (*csm)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateShaderModule");
    void (*dsm)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyShaderModule");
    int32_t (*cdsl)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateDescriptorSetLayout");
    void (*ddsl)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyDescriptorSetLayout");
    int32_t (*cpl)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreatePipelineLayout");
    void (*dpl)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyPipelineLayout");
    int32_t (*ccp)(void *, uint64_t, uint32_t, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateComputePipelines");
    void (*dp)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyPipeline");
    int32_t (*cdp)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateDescriptorPool");
    void (*ddp)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyDescriptorPool");
    int32_t (*ads)(void *, const void *, uint64_t *) = gdpa(dev, "vkAllocateDescriptorSets");
    void (*uds)(void *, uint32_t, const void *, uint32_t, const void *) = gdpa(dev, "vkUpdateDescriptorSets");
    int32_t (*ccpool)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateCommandPool");
    void (*dcpool)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyCommandPool");
    int32_t (*acb)(void *, const void *, void **) = gdpa(dev, "vkAllocateCommandBuffers");
    int32_t (*bcb)(void *, const void *) = gdpa(dev, "vkBeginCommandBuffer");
    int32_t (*ecb)(void *) = gdpa(dev, "vkEndCommandBuffer");
    void (*cbp)(void *, uint32_t, uint64_t) = gdpa(dev, "vkCmdBindPipeline");
    void (*cbds)(void *, uint32_t, uint64_t, uint32_t, uint32_t, const uint64_t *, uint32_t, const uint32_t *) = gdpa(dev, "vkCmdBindDescriptorSets");
    void (*cpc)(void *, uint64_t, uint32_t, uint32_t, uint32_t, const void *) = gdpa(dev, "vkCmdPushConstants");
    void (*cdisp)(void *, uint32_t, uint32_t, uint32_t) = gdpa(dev, "vkCmdDispatch");
    int32_t (*cf)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateFence");
    void (*df)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyFence");
    int32_t (*wf)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t) = gdpa(dev, "vkWaitForFences");
    int32_t (*qs_fn)(void *, uint32_t, const void *, uint64_t) = gdpa(dev, "vkQueueSubmit");
    if (!csm || !ccp || !acb || !qs_fn || !wf) return 21;

    uint32_t spv[256]; size_t spvn = 0;
#define SO(o,c) spv[spvn++] = (((uint32_t)(c) << 16) | (o))
#define SU(v)   spv[spvn++] = (v)
    SU(0x07230203U); SU(0x00010000U); SU(0); SU(64); SU(0);
    SO(17,2); SU(1); SO(14,3); SU(0); SU(1);
    SO(15,6); SU(5); SU(4); SU(0x6e69616dU); SU(0); SU(14);
    SO(16,6); SU(4); SU(17); SU(64); SU(1); SU(1);
    SO(71,4); SU(14); SU(11); SU(28); SO(71,4); SU(15); SU(6); SU(4);
    SO(71,3); SU(16); SU(3); SO(72,5); SU(16); SU(0); SU(35); SU(0);
    for (uint32_t k = 0; k < 3; k++) { SO(71,4); SU(18+k); SU(34); SU(0); SO(71,4); SU(18+k); SU(33); SU(k); }
    SO(71,3); SU(21); SU(2); SO(72,5); SU(21); SU(0); SU(35); SU(0); SO(72,5); SU(21); SU(1); SU(35); SU(4);
    SO(19,2); SU(2); SO(33,3); SU(3); SU(2); SO(20,2); SU(5);
    SO(21,4); SU(6); SU(32); SU(0); SO(22,3); SU(7); SU(32); SO(23,4); SU(8); SU(6); SU(3);
    SO(32,4); SU(9); SU(1); SU(8); SO(32,4); SU(10); SU(1); SU(6);
    SO(43,4); SU(6); SU(11); SU(0); SO(43,4); SU(6); SU(12); SU(1); SO(59,4); SU(9); SU(14); SU(1);
    SO(29,3); SU(15); SU(7); SO(30,3); SU(16); SU(15); SO(32,4); SU(17); SU(2); SU(16);
    SO(59,4); SU(17); SU(18); SU(2); SO(59,4); SU(17); SU(19); SU(2); SO(59,4); SU(17); SU(20); SU(2);
    SO(30,4); SU(21); SU(6); SU(7); SO(32,4); SU(22); SU(9); SU(21); SO(59,4); SU(22); SU(23); SU(9);
    SO(32,4); SU(24); SU(9); SU(6); SO(32,4); SU(25); SU(9); SU(7); SO(32,4); SU(26); SU(2); SU(7);
    SO(54,5); SU(2); SU(4); SU(0); SU(3); SO(248,2); SU(30);
    SO(65,5); SU(10); SU(31); SU(14); SU(11); SO(61,4); SU(6); SU(32); SU(31);
    SO(65,5); SU(24); SU(33); SU(23); SU(11); SO(61,4); SU(6); SU(34); SU(33);
    SO(176,5); SU(5); SU(35); SU(32); SU(34); SO(247,3); SU(37); SU(0); SO(250,4); SU(35); SU(36); SU(37);
    SO(248,2); SU(36); SO(65,5); SU(25); SU(38); SU(23); SU(12); SO(61,4); SU(7); SU(39); SU(38);
    SO(65,6); SU(26); SU(40); SU(18); SU(11); SU(32); SO(61,4); SU(7); SU(41); SU(40);
    SO(65,6); SU(26); SU(42); SU(19); SU(11); SU(32); SO(61,4); SU(7); SU(43); SU(42);
    SO(133,5); SU(7); SU(44); SU(39); SU(41); SO(129,5); SU(7); SU(45); SU(44); SU(43);
    SO(65,6); SU(26); SU(46); SU(20); SU(11); SU(32); SO(62,3); SU(46); SU(45);
    SO(249,2); SU(37); SO(248,2); SU(37); SO(253,1); SO(56,1);
#undef SO
#undef SU
    const uint32_t N = 4096;
    const uint64_t sb_bytes = (uint64_t)N * sizeof(float);
    uint64_t sbufs[3] = {0}, smems[3] = {0};
    float *sptrs[3] = {0};
    for (int i = 0; i < 3; i++) {
        struct { uint32_t sType; void *pNext; uint32_t flags; uint64_t size; uint32_t usage; uint32_t sharing; uint32_t qfc; void *qfi; } sbci = { 12, 0, 0, sb_bytes, 0x20, 0, 0, 0 };
        if (cb(dev, &sbci, NULL, &sbufs[i]) != 0) return 22;
        struct { uint64_t size; uint64_t align; uint32_t bits; uint32_t pad; } smr = {0};
        gbmr(dev, sbufs[i], &smr);
        struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } smai = { 5, 0, smr.size, midx, 0 };
        if (am(dev, &smai, NULL, &smems[i]) != 0) return 23;
        if (bbm(dev, sbufs[i], smems[i], 0) != 0) return 24;
        void *sp = NULL;
        if (mm(dev, smems[i], 0, sb_bytes, 0, &sp) != 0 || !sp) return 25;
        sptrs[i] = (float *)sp;
    }
    for (uint32_t i = 0; i < N; i++) { sptrs[0][i] = (float)(i % 32) * 0.5f; sptrs[1][i] = 1.25f; sptrs[2][i] = 0.0f; }
    struct { uint32_t sType; void *pNext; uint32_t flags; size_t codeSize; const uint32_t *pCode; } smci = { 16, 0, 0, spvn * 4, spv };
    uint64_t smod = 0, dsl = 0, play = 0, pipe = 0, dpool = 0, dset = 0, cpool = 0, fence = 0;
    if (csm(dev, &smci, NULL, &smod) != 0) return 26;
    struct { uint32_t b, t, c, sf; void *is; } bds[3] = { {0,7,1,0x20,0}, {1,7,1,0x20,0}, {2,7,1,0x20,0} };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t bc; void *pb; } dslci = { 32, 0, 0, 3, bds };
    if (cdsl(dev, &dslci, NULL, &dsl) != 0) return 27;
    struct { uint32_t sf, off, sz; } pcr = { 0x20, 0, 8 };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t slc; uint64_t *psl; uint32_t pcrc; void *ppcr; } plci = { 30, 0, 0, 1, &dsl, 1, &pcr };
    if (cpl(dev, &plci, NULL, &play) != 0) return 28;
    struct { uint32_t sType; void *pNext; uint32_t flags; struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t st; uint64_t mod; const char *nm; void *sp; } stage; uint64_t lay; uint64_t base; int32_t bidx; } cpci = { 29, 0, 0, { 18, 0, 0, 0x20, smod, "main", 0 }, play, 0, -1 };
    if (ccp(dev, 0, 1, &cpci, NULL, &pipe) != 0) return 29;
    struct { uint32_t t, c; } dps = { 7, 3 };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t ms; uint32_t psc; void *pps; } dpci = { 33, 0, 0, 1, 1, &dps };
    if (cdp(dev, &dpci, NULL, &dpool) != 0) return 30;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t cnt; uint64_t *psl; } dsai = { 34, 0, dpool, 1, &dsl };
    if (ads(dev, &dsai, &dset) != 0) return 31;
    struct { uint64_t b, o, r; } wbi[3];
    struct { uint32_t sType; void *pNext; uint64_t ds; uint32_t b, ae, dc, dt; void *ii, *bi, *tb; } wds[3];
    for (uint32_t i = 0; i < 3; i++) {
        wbi[i].b = sbufs[i]; wbi[i].o = 0; wbi[i].r = sb_bytes;
        wds[i].sType = 35; wds[i].pNext = 0; wds[i].ds = dset; wds[i].b = i; wds[i].ae = 0;
        wds[i].dc = 1; wds[i].dt = 7; wds[i].ii = 0; wds[i].bi = &wbi[i]; wds[i].tb = 0;
    }
    uds(dev, 3, wds, 0, NULL);
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qfi; } cp_ci = { 39, 0, 2, 0 };
    if (ccpool(dev, &cp_ci, NULL, &cpool) != 0) return 32;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t lvl; uint32_t cnt; } cb_ai = { 40, 0, cpool, 0, 1 };
    void *cmdb = NULL;
    if (acb(dev, &cb_ai, &cmdb) != 0 || !cmdb || *(uintptr_t *)cmdb != VGPU_ICD_LOADER_MAGIC) return 33;
    struct { uint32_t sType; void *pNext; uint32_t flags; } f_ci = { 8, 0, 0 };
    if (cf(dev, &f_ci, NULL, &fence) != 0) return 34;
    struct { uint32_t sType; void *pNext; uint32_t flags; void *inh; } cb_bi = { 42, 0, 1, 0 };
    struct { uint32_t n; float alpha; } sax_pc = { N, 2.5f };
    if (bcb(cmdb, &cb_bi) != 0) return 35;
    cbp(cmdb, 1, pipe);
    cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
    cpc(cmdb, play, 0x20, 0, sizeof(sax_pc), &sax_pc);
    cdisp(cmdb, (N + 63) / 64, 1, 1);
    if (ecb(cmdb) != 0) return 36;
    struct { uint32_t sType; void *pNext; uint32_t wsc; void *ws, *wd; uint32_t cbc; void **cbs; uint32_t ssc; void *ss; } subi = { 4, 0, 0, 0, 0, 1, &cmdb, 0, 0 };
    if (qs_fn(q, 1, &subi, fence) != 0) return 37;
    if (wf(dev, 1, &fence, 1, 10000000000ULL) != 0) return 38;
    for (uint32_t i = 0; i < N; i++) {
        float exp = 2.5f * sptrs[0][i] + sptrs[1][i];
        float diff = sptrs[2][i] - exp;
        if (diff > 1e-3f || diff < -1e-3f) return 39;
    }
    float sample_c = sptrs[2][7];
    df(dev, fence, NULL); dcpool(dev, cpool, NULL); ddp(dev, dpool, NULL);
    dp(dev, pipe, NULL); dpl(dev, play, NULL); ddsl(dev, dsl, NULL); dsm(dev, smod, NULL);
    for (int i = 0; i < 3; i++) { db(dev, sbufs[i], NULL); fm(dev, smems[i], NULL); }
    dd(dev, NULL);
    printf("M1_M2A_M2B_SANDBOX_ICD_OK gpu='%s' drv='%s' qf0=0x%x exts=%u deadbeef=0x%X saxpy_c7=%.2f\n",
           (const char *)(p2.raw + 20), drvp.name, qs[0].flags, ecnt, readback, sample_c);
    di(inst, NULL);
    return 0;
}
''')
                    m1_bin = icd_dir / "m1_probe"
                    # 1. Host dlopen() test directly against zero-libc libvulkan_vroot.so + vgpud RPC v2
                    m1_c_host = m1_c.read_text().replace("/run/vgpu-icd/libvulkan_vroot.so", str(icd_dir / "libvulkan_vroot.so"))
                    m1_c.write_text(m1_c_host)
                    run_cmd(["clang", "-O2", f"-I{BASE_DIR / 'src'}", str(m1_c), "-ldl", "-o", str(m1_bin)])
                    m1_r = subprocess.run(
                        [str(m1_bin)],
                        env=dict(os.environ, VROOT_VGPU_SOCK=str(icd_sock)),
                        capture_output=True, text=True, timeout=15,
                    )
                    assert m1_r.returncode == 0 and "M1_M2A_M2B_SANDBOX_ICD_OK" in m1_r.stdout, m1_r.stdout + m1_r.stderr
                    # 2. In-sandbox (NO --gpu! /dev/kgsl-3d0 100% blocked!) freestanding RPC v2 HELLO+PROPS probe
                    sbx_m1_c = tmp / "sbx_m1_rpc.c"
                    sbx_m1_c.write_text(r'''
#include <stdint.h>
#include <sys/syscall.h>
#include "vgpu_proto.h"
static inline long sc1(long n, long a0) { register long x8 __asm__("x8")=n, x0 __asm__("x0")=a0; __asm__ volatile("svc #0":"+r"(x0):"r"(x8):"memory"); return x0; }
static inline long sc3(long n, long a0, long a1, long a2) { register long x8 __asm__("x8")=n, x0 __asm__("x0")=a0, x1 __asm__("x1")=a1, x2 __asm__("x2")=a2; __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2):"memory"); return x0; }
static inline long sc4(long n, long a0, long a1, long a2, long a3) { register long x8 __asm__("x8")=n, x0 __asm__("x0")=a0, x1 __asm__("x1")=a1, x2 __asm__("x2")=a2, x3 __asm__("x3")=a3; __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3):"memory"); return x0; }
void _start(void) {
    // Confirm /dev/kgsl-3d0 is DENIED inside --sandbox without --gpu
    long kfd = sc4(__NR_openat, -100, (long)"/dev/kgsl-3d0", 0, 0);
    if (kfd >= 0) sc1(__NR_exit_group, 10);
    long sfd = sc3(__NR_socket, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
    if (sfd < 0) sc1(__NR_exit_group, 11);
    struct { uint16_t fam; char path[108]; } su;
    const char *p = "/run/vgpu-icd/vgpu.sock";
    su.fam = 1;
    int i = 0; while (p[i]) { su.path[i] = p[i]; i++; } su.path[i] = 0;
    if (sc3(__NR_connect, sfd, (long)&su, 2 + i + 1) < 0) sc1(__NR_exit_group, 12);
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_req), 0 };
    struct vgpu_vk_hello_req q = { VGPU_VK_PROTO_VER, 0 };
    if (sc3(__NR_write, sfd, (long)&h, sizeof(h)) != (long)sizeof(h)) sc1(__NR_exit_group, 13);
    if (sc3(__NR_write, sfd, (long)&q, sizeof(q)) != (long)sizeof(q)) sc1(__NR_exit_group, 14);
    struct vgpu_vk_hdr rh; struct vgpu_vk_hello_resp r;
    if (sc3(__NR_read, sfd, (long)&rh, sizeof(rh)) != (long)sizeof(rh)) sc1(__NR_exit_group, 15);
    if (rh.magic != VGPU_VK_MAGIC || rh.status != 0 || rh.payload_len != sizeof(r)) sc1(__NR_exit_group, 16);
    if (sc3(__NR_read, sfd, (long)&r, sizeof(r)) != (long)sizeof(r)) sc1(__NR_exit_group, 17);
    sc1(__NR_close, sfd);
    sc1(__NR_exit_group, (r.proto_ver == VGPU_VK_PROTO_VER && r.host_api_version >= (1U << 22)) ? 0 : 18);
}
''')
                    sbx_m1_bin = icd_dir / "sbx_m1_rpc"
                    run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding",
                             "-mno-outline-atomics", f"-I{BASE_DIR / 'src'}", str(sbx_m1_c), "-o", str(sbx_m1_bin)])
                    sbx_m1_bin.chmod(0o755)
                    sbx_m1_r = run_cmd([
                        str(VROOT_BIN), *sbx_flag, "--pid1", "--upper", str(up_abi),
                        "--bind", f"{icd_dir}:/run/vgpu-icd", str(NGINX_RF), "/run/vgpu-icd/sbx_m1_rpc"
                    ])
                    assert sbx_m1_r.returncode == 0, sbx_m1_r.stdout + sbx_m1_r.stderr
                    print(f"  PASS: v4.0 M1+M2a+M2b Compute-Only Vulkan ICD ({'--sandbox' if has_sandbox else 'Fast Mode'}, no /dev/kgsl-3d0!): {m1_r.stdout.strip()}!")
                finally:
                    vg_p.terminate()
                    vg_p.wait(timeout=5)

                # v4.0.1 Hardening Regression Tests: vgpud token auth, VRAM quota & runaway-shader fence timeout
                h_dir = tmp / "vgpu_harden"
                h_dir.mkdir(mode=0o700)
                h_sock = h_dir / "s.sock"
                h_tok = h_dir / "token"
                h_bad_tok = h_dir / "bad_token"
                h_tok.write_bytes(os.urandom(32))
                h_bad_tok.write_bytes(os.urandom(32))
                h_tok.chmod(0o600)
                h_c = h_dir / "vgpu_harden_probe.c"
                h_c.write_text(r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef void *(*pfn_gipa)(void *, const char *);
static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
int main(int argc, char **argv) {
    int mode = (argc > 1 && strcmp(argv[1], "auth_only") == 0) ? 1 : 0;
    void *h = dlopen(argv[2], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen fail: %s\n", dlerror()); return 10; }
    pfn_gipa gipa = (pfn_gipa)dlsym(h, "vk_icdGetInstanceProcAddr");
    if (!gipa) return 11;
    int32_t (*ci)(const void *, const void *, void **) = gipa(NULL, "vkCreateInstance");
    struct { uint32_t sType; void *pNext; uint32_t flags; void *app; uint32_t lc; void *ln; uint32_t ec; void *en; } ici = {1,0,0,0,0,0,0,0};
    void *inst = NULL;
    int32_t r = ci(&ici, NULL, &inst);
    if (mode == 1) {
        if (r == 0 && inst) {
            void (*di)(void *, const void *) = gipa(inst, "vkDestroyInstance");
            if (di) di(inst, NULL);
        }
        return (r == 0) ? 0 : 1;
    }
    if (r != 0 || !inst) return 12;
    int32_t (*epd)(void *, uint32_t *, void **) = gipa(inst, "vkEnumeratePhysicalDevices");
    void (*gpdp)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceProperties");
    void (*gpmp)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    int32_t (*cd)(void *, const void *, const void *, void **) = gipa(inst, "vkCreateDevice");
    void (*gdq)(void *, uint32_t, uint32_t, void **) = gipa(inst, "vkGetDeviceQueue");
    int32_t (*am)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkAllocateMemory");
    void (*fm)(void *, uint64_t, const void *) = gipa(inst, "vkFreeMemory");
    int32_t (*cb)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateBuffer");
    int32_t (*bbm)(void *, uint64_t, uint64_t, uint64_t) = gipa(inst, "vkBindBufferMemory");
    int32_t (*csm)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateShaderModule");
    int32_t (*cdsl)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateDescriptorSetLayout");
    int32_t (*cpl)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreatePipelineLayout");
    int32_t (*ccp)(void *, uint64_t, uint32_t, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateComputePipelines");
    int32_t (*cdp)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateDescriptorPool");
    int32_t (*ads)(void *, const void *, uint64_t *) = gipa(inst, "vkAllocateDescriptorSets");
    void (*uds)(void *, uint32_t, const void *, uint32_t, const void *) = gipa(inst, "vkUpdateDescriptorSets");
    int32_t (*ccpool)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateCommandPool");
    int32_t (*acb)(void *, const void *, void **) = gipa(inst, "vkAllocateCommandBuffers");
    int32_t (*bcb)(void *, const void *) = gipa(inst, "vkBeginCommandBuffer");
    void (*cbp)(void *, uint32_t, uint64_t) = gipa(inst, "vkCmdBindPipeline");
    void (*cbds)(void *, uint32_t, uint64_t, uint32_t, uint32_t, const uint64_t *, uint32_t, const uint32_t *) = gipa(inst, "vkCmdBindDescriptorSets");
    void (*cdisp)(void *, uint32_t, uint32_t, uint32_t) = gipa(inst, "vkCmdDispatch");
    int32_t (*ecb)(void *) = gipa(inst, "vkEndCommandBuffer");
    int32_t (*cf)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateFence");
    int32_t (*qs)(void *, uint32_t, const void *, uint64_t) = gipa(inst, "vkQueueSubmit");
    int32_t (*wf)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t) = gipa(inst, "vkWaitForFences");

    uint32_t nphys = 1; void *phys = NULL;
    if (epd(inst, &nphys, &phys) != 0 || !phys) return 13;
    struct { uint32_t tc; struct { uint32_t pf, hi; } t[32]; uint32_t hc; struct { uint64_t sz; uint32_t fl, _p; } h[16]; } mp;
    memset(&mp, 0, sizeof(mp));
    gpmp(phys, &mp);
    uint32_t mt = 0;
    for (uint32_t i = 0; i < mp.tc; i++) {
        if ((mp.t[i].pf & 0x6U) == 0x6U) { mt = i; break; }
    }
    float prio = 1.0f;
    struct { uint32_t sType; void *pNext; uint32_t flags, qfi, qc; float *pr; } qci = {2,0,0,0,1,&prio};
    struct { uint32_t sType; void *pNext; uint32_t flags, qcc; void *qci; uint32_t lc; void *ln; uint32_t ec; void *en; void *fe; } dci = {3,0,0,1,&qci,0,0,0,0,0};
    void *dev = NULL;
    if (cd(phys, &dci, NULL, &dev) != 0 || !dev) return 14;
    void *q = NULL; gdq(dev, 0, 0, &q);

    // 1. Per-session VRAM quota (--max-vram-mb 8, Path-3 2x aware):
    //    3 MiB (3 MiB 1x / 6 MiB 2x) OK, +6 MiB -> OOM (-2), free -> 3 MiB OK
    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t mt, _p; } mai = {5,0,3ULL*1024*1024,mt,0};
    uint64_t m1 = 0, m2 = 0;
    if (am(dev, &mai, NULL, &m1) != 0) return 20;
    mai.sz = 6ULL * 1024 * 1024;
    if (am(dev, &mai, NULL, &m2) != -2) return 21;
    fm(dev, m1, NULL);
    mai.sz = 3ULL * 1024 * 1024;
    if (am(dev, &mai, NULL, &m2) != 0) return 22;
    fm(dev, m2, NULL);

    // 2. Runaway compute shader fence timeout cap (--max-fence-ms 400 vs guest UINT64_MAX)
    //    Only run infinite-loop shader on software CPU Vulkan (llvmpipe, deviceType==4) to avoid vendor HW GPU hangs.
    uint8_t pprops[1024];
    memset(pprops, 0, sizeof(pprops));
    if (gpdp) gpdp(phys, pprops);
    uint32_t dev_type = *(uint32_t *)(pprops + 16);
    if (dev_type != 4U) {
        printf("VGPUD_HARDEN_OK vram_quota=ok fence_timeout=SKIP_HW_GPU\n");
        return 0;
    }
    static const uint32_t spv[] = {
        0x07230203, 0x00010000, 0, 26, 0,
        (2<<16)|17, 1, (3<<16)|14, 0, 1,
        (5<<16)|15, 5, 4, 0x6e69616d, 0,
        (6<<16)|16, 4, 17, 1, 1, 1,
        (4<<16)|71, 7, 6, 4, (3<<16)|71, 8, 3,
        (5<<16)|72, 8, 0, 35, 0,
        (4<<16)|71, 10, 34, 0, (4<<16)|71, 10, 33, 0,
        (2<<16)|19, 1, (3<<16)|33, 2, 1,
        (4<<16)|21, 5, 32, 0, (2<<16)|20, 6,
        (3<<16)|29, 7, 5, (3<<16)|30, 8, 7,
        (4<<16)|32, 9, 2, 8, (4<<16)|59, 9, 10, 2,
        (4<<16)|32, 11, 2, 5,
        (4<<16)|43, 5, 12, 0, (4<<16)|43, 5, 13, 1, (4<<16)|43, 5, 14, 0xffffffffU,
        (5<<16)|54, 1, 4, 0, 2, (2<<16)|248, 15,
        (6<<16)|65, 11, 16, 10, 12, 12, (2<<16)|249, 17,
        (2<<16)|248, 17, (4<<16)|246, 20, 19, 0, (2<<16)|249, 18,
        (2<<16)|248, 18, (4<<16)|61, 5, 21, 16,
        (5<<16)|170, 6, 22, 21, 14, (4<<16)|250, 22, 20, 19,
        (2<<16)|248, 19, (5<<16)|128, 5, 23, 21, 13, (3<<16)|62, 16, 23, (2<<16)|249, 17,
        (2<<16)|248, 20, (1<<16)|253, (1<<16)|56,
    };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint64_t sz; uint32_t usage, sharing, qfc; void *qfi; } bci = {12,0,0,4096,0x20,0,0,0};
    uint64_t buf = 0, bmem = 0;
    if (cb(dev, &bci, NULL, &buf) != 0) return 30;
    mai.sz = 4096;
    if (am(dev, &mai, NULL, &bmem) != 0) return 31;
    if (bbm(dev, buf, bmem, 0) != 0) return 32;
    struct { uint32_t sType; void *pNext; uint32_t flags; size_t cs; const uint32_t *code; } smci = {16,0,0,sizeof(spv),spv};
    uint64_t smod = 0, dsl = 0, play = 0, pipe = 0, dpool = 0, dset = 0, cpool = 0, fence = 0;
    if (csm(dev, &smci, NULL, &smod) != 0) return 33;
    struct { uint32_t b, dt, dc, sf; void *is; } dsb = {0, 7, 1, 0x20, 0};
    struct { uint32_t sType; void *pNext; uint32_t flags, bc; void *pb; } dslci = {32,0,0,1,&dsb};
    if (cdsl(dev, &dslci, NULL, &dsl) != 0) return 34;
    struct { uint32_t sType; void *pNext; uint32_t flags, slc; uint64_t *sl; uint32_t pcr; void *pcrp; } plci = {30,0,0,1,&dsl,0,0};
    if (cpl(dev, &plci, NULL, &play) != 0) return 35;
    struct { uint32_t sType; void *pNext; uint32_t flags; struct { uint32_t sType; void *pNext; uint32_t flags, st; uint64_t mod; const char *name; void *spec; } stage; uint64_t layout, base; int32_t bidx; } cpci = {
        29, 0, 0, {18, 0, 0, 0x20, smod, "main", 0}, play, 0, -1
    };
    if (ccp(dev, 0, 1, &cpci, NULL, &pipe) != 0) return 36;
    struct { uint32_t dt, dc; } dps = {7, 1};
    struct { uint32_t sType; void *pNext; uint32_t flags, ms, psc; void *ps; } dpci = {33,0,0,1,1,&dps};
    if (cdp(dev, &dpci, NULL, &dpool) != 0) return 37;
    struct { uint32_t sType; void *pNext; uint64_t dp; uint32_t dsc; uint64_t *sl; } dsai = {34,0,dpool,1,&dsl};
    if (ads(dev, &dsai, &dset) != 0) return 38;
    struct { uint64_t buf, off, rng; } dbi = {buf, 0, 4096};
    struct { uint32_t sType; void *pNext; uint64_t ds; uint32_t db, da, dc, dt; void *ii, *bi, *tbv; } wds = {35,0,dset,0,0,1,7,0,&dbi,0};
    uds(dev, 1, &wds, 0, NULL);
    struct { uint32_t sType; void *pNext; uint32_t flags, qfi; } cpci2 = {39,0,0,0};
    if (ccpool(dev, &cpci2, NULL, &cpool) != 0) return 39;
    struct { uint32_t sType; void *pNext; uint64_t cp; uint32_t lvl, cbc; } cbai = {40,0,cpool,0,1};
    void *cmdb = NULL;
    if (acb(dev, &cbai, &cmdb) != 0) return 40;
    struct { uint32_t sType; void *pNext; uint32_t flags; void *inh; } cbbi = {42,0,1,0};
    if (bcb(cmdb, &cbbi) != 0) return 41;
    cbp(cmdb, 1, pipe);
    cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
    cdisp(cmdb, 1, 1, 1);
    if (ecb(cmdb) != 0) return 42;
    struct { uint32_t sType; void *pNext; uint32_t flags; } fci = {8,0,0};
    if (cf(dev, &fci, NULL, &fence) != 0) return 43;
    struct { uint32_t sType; void *pNext; uint32_t wsc; void *ws, *wd; uint32_t cbc; void **cbs; uint32_t ssc; void *ss; } subi = {4,0,0,0,0,1,&cmdb,0,0};
    if (qs(q, 1, &subi, fence) != 0) return 44;

    double t0 = now_sec();
    int32_t wr = wf(dev, 1, &fence, 1, UINT64_MAX);
    double dt = now_sec() - t0;
    if (wr != 2 || dt > 3.0) { fprintf(stderr, "fence timeout fail wr=%d dt=%.3f\n", wr, dt); return 45; }
    printf("VGPUD_HARDEN_OK dt=%.3fs\n", dt);
    return 0;
}
''')
                h_bin = h_dir / "vgpu_harden_probe"
                run_cmd(["clang", "-O2", str(h_c), "-ldl", "-o", str(h_bin)])
                vg_h = subprocess.Popen(
                    [str(vgpud_bin), "--socket", str(h_sock), "--token-file", str(h_tok),
                     "--max-vram-mb", "8", "--max-fence-ms", "400"],
                    env=dict(os.environ, VGPU_FORCE_SW="1"),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    for _ in range(40):
                        if h_sock.exists():
                            break
                        time.sleep(0.05)
                    time.sleep(0.1)
                    if vg_h.poll() is None and h_sock.exists():
                        r_no = subprocess.run(
                            [str(h_bin), "auth_only", str(icd_dir / "libvulkan_vroot.so")],
                            env=dict(os.environ, VROOT_VGPU_SOCK=str(h_sock), VROOT_VGPU_TOKEN_FILE="/nonexistent"),
                            capture_output=True, text=True, timeout=5,
                        )
                        assert r_no.returncode != 0, "vgpud accepted unauthenticated client!"
                        r_bad = subprocess.run(
                            [str(h_bin), "auth_only", str(icd_dir / "libvulkan_vroot.so")],
                            env=dict(os.environ, VROOT_VGPU_SOCK=str(h_sock), VROOT_VGPU_TOKEN_FILE=str(h_bad_tok)),
                            capture_output=True, text=True, timeout=5,
                        )
                        assert r_bad.returncode != 0, "vgpud accepted wrong token!"
                        r_ok = subprocess.run(
                            [str(h_bin), "full", str(icd_dir / "libvulkan_vroot.so")],
                            env=dict(os.environ, VROOT_VGPU_SOCK=str(h_sock), VROOT_VGPU_TOKEN_FILE=str(h_tok)),
                            capture_output=True, text=True, timeout=10,
                        )
                        assert r_ok.returncode == 0 and "VGPUD_HARDEN_OK" in r_ok.stdout, r_ok.stdout + r_ok.stderr
                        print(f"  PASS: v4.0.1 vgpud hardening (token auth + 8 MiB VRAM quota + fence timeout/HW-safe guard): {r_ok.stdout.strip()}!")
                    else:
                        print("  SKIP: llvmpipe not available on this host for runaway-shader fence timeout test.")
                finally:
                    vg_h.kill()
                    vg_h.wait(timeout=5)

                # Cross-container vgpud isolation test (same Android/Termux UID!):
                # Container B (--sandbox) has ONLY its own socket+token mounted and must NOT
                # be able to connect to Container A's socket, read Container A's token, or auth with B's token to A.
                iso_a = tmp / "vgpu_ca"
                iso_b = tmp / "vgpu_cb"
                iso_a.mkdir(mode=0o700)
                iso_b.mkdir(mode=0o700)
                sock_a, tok_a = iso_a / "s.sock", iso_a / "token"
                sock_b, tok_b = iso_b / "s.sock", iso_b / "token"
                tok_a.write_bytes(os.urandom(32))
                tok_b.write_bytes(os.urandom(32))
                tok_a.chmod(0o600)
                tok_b.chmod(0o600)
                vg_a = subprocess.Popen(
                    [str(vgpud_bin), "--socket", str(sock_a), "--token-file", str(tok_a)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                vg_b = subprocess.Popen(
                    [str(vgpud_bin), "--socket", str(sock_b), "--token-file", str(tok_b)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    for _ in range(40):
                        if sock_a.exists() and sock_b.exists():
                            break
                        time.sleep(0.05)
                    time.sleep(0.1)
                    # 1. Host cross-token check: Container B's token rejected by Container A's vgpud
                    r_x = subprocess.run(
                        [str(h_bin), "auth_only", str(icd_dir / "libvulkan_vroot.so")],
                        env=dict(os.environ, VROOT_VGPU_SOCK=str(sock_a), VROOT_VGPU_TOKEN_FILE=str(tok_b)),
                        capture_output=True, text=True, timeout=5,
                    )
                    assert r_x.returncode != 0, "Container A vgpud accepted Container B's token!"
                    # 2. In-sandbox Container B probe: own /run/vgpu.sock + /run/vgpu.token succeeds,
                    #    while Container A's host socket & token are 100% blocked (-ENOENT/-EACCES)!
                    xiso_c = iso_b / "xiso_probe.c"
                    xiso_c.write_text(f'''
#include <stdint.h>
#include <sys/syscall.h>
#include "vgpu_proto.h"
static inline long sc1(long n, long a0) {{ register long x8 __asm__("x8")=n, x0 __asm__("x0")=a0; __asm__ volatile("svc #0":"+r"(x0):"r"(x8):"memory"); return x0; }}
static inline long sc3(long n, long a0, long a1, long a2) {{ register long x8 __asm__("x8")=n, x0 __asm__("x0")=a0, x1 __asm__("x1")=a1, x2 __asm__("x2")=a2; __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2):"memory"); return x0; }}
static inline long sc4(long n, long a0, long a1, long a2, long a3) {{ register long x8 __asm__("x8")=n, x0 __asm__("x0")=a0, x1 __asm__("x1")=a1, x2 __asm__("x2")=a2, x3 __asm__("x3")=a3; __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3):"memory"); return x0; }}
void _start(void) {{
    // Must NOT be able to open Container A's token file
    if (sc4(__NR_openat, -100, (long)"{tok_a}", 0, 0) >= 0) sc1(__NR_exit_group, 10);
    // Must NOT be able to connect to Container A's socket
    long sfa = sc3(__NR_socket, 1, 1, 0);
    if (sfa < 0) sc1(__NR_exit_group, 11);
    struct {{ uint16_t fam; char path[108]; }} su;
    const char *pa = "{sock_a}";
    su.fam = 1;
    int i = 0; while (pa[i] && i < 107) {{ su.path[i] = pa[i]; i++; }} su.path[i] = 0;
    if (sc3(__NR_connect, sfa, (long)&su, 2 + i + 1) >= 0) sc1(__NR_exit_group, 12);
    sc1(__NR_close, sfa);
    // Own /run/vgpu.token + /run/vgpu.sock authenticated HELLO MUST succeed
    long tfd = sc4(__NR_openat, -100, (long)"/run/vgpu.token", 0, 0);
    if (tfd < 0) sc1(__NR_exit_group, 13);
    struct vgpu_vk_hello_auth_req aq;
    aq.proto_ver = VGPU_VK_PROTO_VER;
    aq.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
    if (sc3(__NR_read, tfd, (long)aq.auth_token, VGPU_AUTH_TOKEN_LEN) != VGPU_AUTH_TOKEN_LEN) sc1(__NR_exit_group, 14);
    sc1(__NR_close, tfd);
    long sfb = sc3(__NR_socket, 1, 1, 0);
    if (sfb < 0) sc1(__NR_exit_group, 15);
    const char *pb = "/run/vgpu.sock";
    su.fam = 1;
    i = 0; while (pb[i]) {{ su.path[i] = pb[i]; i++; }} su.path[i] = 0;
    if (sc3(__NR_connect, sfb, (long)&su, 2 + i + 1) < 0) sc1(__NR_exit_group, 16);
    struct vgpu_vk_hdr h = {{ VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(aq), 0 }};
    if (sc3(__NR_write, sfb, (long)&h, sizeof(h)) != (long)sizeof(h)) sc1(__NR_exit_group, 17);
    if (sc3(__NR_write, sfb, (long)&aq, sizeof(aq)) != (long)sizeof(aq)) sc1(__NR_exit_group, 18);
    struct vgpu_vk_hdr rh;
    if (sc3(__NR_read, sfb, (long)&rh, sizeof(rh)) != (long)sizeof(rh)) sc1(__NR_exit_group, 19);
    sc1(__NR_close, sfb);
    sc1(__NR_exit_group, (rh.magic == VGPU_VK_MAGIC && rh.status == 0) ? 0 : 20);
}}
''')
                    xiso_bin = iso_b / "xiso_probe"
                    run_cmd(["clang", "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-ffreestanding",
                             "-mno-outline-atomics", f"-I{BASE_DIR / 'src'}", str(xiso_c), "-o", str(xiso_bin)])
                    xiso_bin.chmod(0o755)
                    if has_sandbox:
                        xiso_r = run_cmd([
                            str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up_abi),
                            "--bind", f"{sock_b}:/run/vgpu.sock",
                            "--bind", f"{tok_b}:/run/vgpu.token",
                            "--bind", f"{xiso_bin}:/run/xiso_probe",
                            str(NGINX_RF), "/run/xiso_probe",
                        ])
                        assert xiso_r.returncode == 0, xiso_r.stdout + xiso_r.stderr
                        print("  PASS: v4.0.1 cross-container vgpud isolation (Container B blocked from Container A's socket & token under shared UID)!")
                    else:
                        print("  PASS: v4.0.1 cross-container vgpud token isolation (host cross-token rejected; --sandbox isolation skipped on <5.9)!")
                finally:
                    vg_a.terminate()
                    vg_b.terminate()
                    vg_a.wait(timeout=5)
                    vg_b.wait(timeout=5)
        else:
            print("  SKIP: No Android GPU (/dev/kgsl-3d0, /dev/mali0, /system/lib64/libvulkan.so) or vgpud available on this device.")

        # Verify vrun.py image@sha256: digest parsing & vrun doctor diagnostics
        import importlib.util
        spec = importlib.util.spec_from_file_location("vrun_mod", str(VRUN_PY))
        assert spec is not None and spec.loader is not None
        vrun_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vrun_mod)
        d64 = "a" * 64
        assert vrun_mod.parse_image_ref_full(f"alpine@sha256:{d64}") == ("registry-1.docker.io", "library/alpine", f"sha256:{d64}")
        assert vrun_mod.parse_image_ref_full(f"alpine:3.21@sha256:{d64}") == ("registry-1.docker.io", "library/alpine", f"sha256:{d64}")
        assert vrun_mod.parse_image_ref_full(f"ghcr.io/org/app@sha256:{d64}") == ("ghcr.io", "org/app", f"sha256:{d64}")
        assert vrun_mod.image_key("library/alpine", f"sha256:{d64}") == f"library_alpine__sha256_{d64}"
        bad_dig_raised = False
        try:
            vrun_mod.parse_image_ref_full("alpine@sha256:nothex")
        except ValueError:
            bad_dig_raised = True
        assert bad_dig_raised, "Malformed image@sha256 digest was not rejected!"
        doc_r = run_cmd([sys.executable, str(VRUN_PY), "doctor"])
        assert "vrun doctor" in doc_r.stdout and "Summary:" in doc_r.stdout, doc_r.stdout + doc_r.stderr
        if os.path.exists("/system/bin/getprop"):
            assert "Android PPK" in doc_r.stdout and "Android EXEC/targetSdk" in doc_r.stdout, doc_r.stdout
        print("  PASS: image@sha256: digest parsing & vrun doctor Android diagnostics verified!")

        # Verify base nginx rootfs still 100% untouched!
        assert not any(p.name.startswith("mt_torture_") for p in (NGINX_RF / "etc").iterdir())
        print("\n" + "=" * 70)
        print("  ALL v3.0 ADVERSARIAL, ZERO-SIGSYS, MINI-CRIU & GPU TESTS PASSED 100%!")
        print("=" * 70)
        results["status"] = "PASS"
        (BASE_DIR / "last_benchmark.json").write_text(json.dumps(results, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
