#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Phase 2 regression tests for SECCOMP_RET_TRACE + PTRACE_SEIZE + 64 KiB PROT_READ
# multi-slot scratch region + BPF guards + x1..x5 preservation + >16-task contention & barrier.
# Run with: python3 -m unittest tests/test_ptrace_sandbox.py -v
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"


def _ptrace_seccomp_supported():
    if not VROOT_BIN.exists():
        return False
    try:
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
        info = json.loads(out.strip())
        return bool(info.get("ptrace_seccomp"))
    except Exception:
        return False


def _find_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


PROBE_C = r"""
#include <stdint.h>

#define NR_mknodat      33
#define NR_mkdirat      34
#define NR_unlinkat     35
#define NR_symlinkat    36
#define NR_linkat       37
#define NR_openat       56
#define NR_close        57
#define NR_read         63
#define NR_write        64
#define NR_exit_group   94
#define NR_nanosleep    101
#define NR_setitimer    103
#define NR_kill         129
#define NR_rt_sigaction 134
#define NR_socket       198
#define NR_bind         200
#define NR_connect      203
#define NR_munmap       215
#define NR_mremap       216
#define NR_clone        220
#define NR_mmap         222
#define NR_mprotect     226
#define NR_wait4        260
#define NR_renameat2    276

#define AT_FDCWD            (-100L)
#define O_RDONLY            0L
#define O_WRONLY            1L
#define O_RDWR              2L
#define O_CREAT             0100L
#define O_TRUNC             01000L
#define S_IFIFO             0010000L
#define PROT_READ           1L
#define PROT_WRITE          2L
#define MAP_PRIVATE         0x02L
#define MAP_FIXED           0x10L
#define MAP_ANONYMOUS       0x20L
#define EPERM               1L
#define EINTR               4L
#define EACCES              13L
#define EEXIST              17L
#define SIGALRM             14L
#define SIGCHLD             17L
#define ITIMER_REAL         0L
#define AF_UNIX             1L
#define SOCK_DGRAM          2L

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
        : "memory");
    return x0;
}

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void put_str(const char *s) { (void)sc6(NR_write, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char buf[32]; int i = 0;
    unsigned long u;
    if (v < 0) { put_str("-"); u = 0UL - (unsigned long)v; }
    else u = (unsigned long)v;
    if (u == 0) { put_str("0"); return; }
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) (void)sc6(NR_write, 1, (long)&buf[--i], 1, 0, 0, 0);
}
static void put_hex(uint64_t v) {
    static const char hx[] = "0123456789abcdef";
    char b[18]; b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 16; i++) b[2 + i] = hx[(v >> (60 - i * 4)) & 0xf];
    (void)sc6(NR_write, 1, (long)b, 18, 0, 0, 0);
}

static uint64_t parse_hex(const char *s, const char **endp) {
    uint64_t v = 0;
    while (*s) {
        char c = *s;
        if (c >= '0' && c <= '9') v = (v << 4) | (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (uint64_t)(c - 'A' + 10);
        else break;
        s++;
    }
    if (endp) *endp = s;
    return v;
}

/* Locate all 64 KiB anonymous r--p VMAs from /proc/self/maps and find the protected scratch region. */
static int find_scratch_candidates(uint64_t *out_lo, int max_n) {
    long fd = sc6(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) return 0;
    static char buf[65536];
    long total = 0;
    while (total < (long)sizeof(buf) - 1) {
        long n = sc6(NR_read, fd, (long)(buf + total), (long)sizeof(buf) - 1 - total, 0, 0, 0);
        if (n <= 0) break;
        total += n;
    }
    (void)sc6(NR_close, fd, 0, 0, 0, 0, 0);
    buf[total] = '\0';

    int cnt = 0;
    const char *p = buf;
    while (*p && cnt < max_n) {
        const char *eol = p;
        while (*eol && *eol != '\n') eol++;
        const char *q = p;
        uint64_t lo = parse_hex(q, &q);
        if (*q == '-') {
            q++;
            uint64_t hi = parse_hex(q, &q);
            if ((hi - lo) == 65536ULL && q + 5 < eol &&
                q[0] == ' ' && q[1] == 'r' && q[2] == '-' && q[3] == '-' && q[4] == 'p') {
                /* Check anonymous (no path starting with '/' on line) */
                int has_slash = 0;
                for (const char *r = q + 5; r < eol; r++) {
                    if (*r == '/' || *r == '[') { has_slash = 1; break; }
                }
                if (!has_slash) out_lo[cnt++] = lo;
            }
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    return cnt;
}

struct k_sigaction {
    void (*sa_handler)(int);
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    uint64_t sa_mask;
};
struct k_timeval { long tv_sec; long tv_usec; };
struct k_itimerval { struct k_timeval it_interval; struct k_timeval it_value; };

static volatile long g_alrm = 0;
static void on_alrm(int s) { (void)s; g_alrm++; }

struct k_sockaddr_un {
    uint16_t sun_family;
    char sun_path[108];
};

static void fmt_name(char *dst, const char *pfx, int id, const char *sfx) {
    int p = 0;
    while (pfx[p]) { dst[p] = pfx[p]; p++; }
    char num[16]; int ni = 0;
    int v = id;
    if (v == 0) num[ni++] = '0';
    else while (v > 0) { num[ni++] = (char)('0' + (v % 10)); v /= 10; }
    while (ni > 0) dst[p++] = num[--ni];
    int s = 0;
    while (sfx[s]) dst[p++] = sfx[s++];
    dst[p] = '\0';
}

int probe_main(long argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    /* Test 1: Scratch page tamper protection (mprotect, munmap, mremap, mmap(MAP_FIXED), /proc/self/mem) */
    if (streq(mode, "scratch_tamper")) {
        uint64_t cands[16];
        int nc = find_scratch_candidates(cands, 16);
        /* Anti-recon check: guest /proc/self/maps hides the 64 KiB scratch VMA (nc == 0),
           so ask host test oracle via stdin for candidate 64 KiB r--p addresses to verify cBPF enforcement too! */
        int hidden_in_maps = (nc == 0) ? 1 : 0;
        if (nc == 0) {
            put_str("READY "); put_i64(sc6(172 /* getpid */, 0, 0, 0, 0, 0, 0)); put_str("\n");
            char ibuf[512];
            long nr = sc6(NR_read, 0, (long)ibuf, (long)(sizeof(ibuf) - 1), 0, 0, 0);
            if (nr > 0) {
                ibuf[nr] = '\0';
                const char *q = ibuf;
                while (*q && nc < 16) {
                    while (*q == ' ' || *q == '\n' || *q == '\r') q++;
                    if (!*q) break;
                    const char *nq = q;
                    uint64_t addr = parse_hex(q, &nq);
                    if (nq > q && addr != 0) cands[nc++] = addr;
                    q = (nq > q) ? nq : (q + 1);
                }
            }
        }
        uint64_t slo = 0;
        for (int i = 0; i < nc; i++) {
            long r = sc6(NR_mprotect, (long)cands[i], 4096, PROT_READ | PROT_WRITE, 0, 0, 0);
            if (r == -EPERM) {
                slo = cands[i];
                break;
            }
        }
        if (!slo) {
            put_str("FAIL no protected 64K scratch VMA found cands="); put_i64(nc); put_str("\n");
            return 10;
        }

        long r_mp1 = sc6(NR_mprotect, (long)slo, 4096, PROT_READ | PROT_WRITE, 0, 0, 0);
        long r_mp2 = sc6(NR_mprotect, (long)(slo - 4096), 8192, PROT_READ | PROT_WRITE, 0, 0, 0);
        long r_unm = sc6(NR_munmap, (long)slo, 4096, 0, 0, 0, 0);
        long r_mrm = sc6(NR_mremap, (long)slo, 4096, 8192, 0, 0, 0);
        long r_fix = sc6(NR_mmap, (long)slo, 4096, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        long r_fix2 = sc6(NR_mmap, (long)(slo - 4096), 8192, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        long r_mem = sc6(NR_openat, AT_FDCWD, (long)"/proc/self/mem", O_RDWR, 0, 0, 0);

        /* Verify normal guest mmap + mprotect + munmap still succeeds */
        long gm = sc6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        long gmp = (gm > 0) ? sc6(NR_mprotect, gm, 4096, PROT_READ, 0, 0, 0) : -1;
        long gun = (gm > 0) ? sc6(NR_munmap, gm, 4096, 0, 0, 0, 0) : -1;
        put_str("hidden="); put_i64(hidden_in_maps); put_str(" ");

        put_str("slo="); put_hex(slo);
        put_str(" mp1="); put_i64(r_mp1);
        put_str(" mp2="); put_i64(r_mp2);
        put_str(" unm="); put_i64(r_unm);
        put_str(" mrm="); put_i64(r_mrm);
        put_str(" fix="); put_i64(r_fix);
        put_str(" fix2="); put_i64(r_fix2);
        put_str(" pmem="); put_i64(r_mem);
        put_str(" normal="); put_i64((gm > 0 && gmp == 0 && gun == 0) ? 1 : 0);
        put_str("\n");

        int ok = (r_mp1 == -EPERM && r_mp2 == -EPERM && r_unm == -EPERM &&
                  r_mrm == -EPERM && r_fix == -EPERM && r_fix2 == -EPERM &&
                  r_mem == -EACCES && gm > 0 && gmp == 0 && gun == 0);
        return ok ? 0 : 1;
    }

    /* Test 2: AArch64 ABI x1..x5 preservation across rewritten openat() and connect() */
    if (streq(mode, "abi_x1_x5")) {
        const char *fpath = "/tmp/abi_check.txt";
        long cfd = sc6(NR_openat, AT_FDCWD, (long)fpath, O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
        if (cfd < 0) return 10;
        (void)sc6(NR_close, cfd, 0, 0, 0, 0, 0);

        /* Raw svc #0 openat with sentinel values in x1..x5 */
        uint64_t exp1 = (uint64_t)(uintptr_t)fpath;
        uint64_t exp2 = (uint64_t)O_RDONLY;
        uint64_t exp3 = 0x0000000000000644ULL;
        uint64_t exp4 = 0x1122334455667788ULL;
        uint64_t exp5 = 0x99aabbccddeeff00ULL;

        register uint64_t x8 __asm__("x8") = NR_openat;
        register uint64_t x0 __asm__("x0") = (uint64_t)AT_FDCWD;
        register uint64_t x1 __asm__("x1") = exp1;
        register uint64_t x2 __asm__("x2") = exp2;
        register uint64_t x3 __asm__("x3") = exp3;
        register uint64_t x4 __asm__("x4") = exp4;
        register uint64_t x5 __asm__("x5") = exp5;
        __asm__ volatile("svc #0"
            : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5)
            : "r"(x8)
            : "memory");
        long ofd = (long)x0;
        int open_ok = (ofd >= 0 && x1 == exp1 && x2 == exp2 && x3 == exp3 && x4 == exp4 && x5 == exp5);
        if (ofd >= 0) (void)sc6(NR_close, ofd, 0, 0, 0, 0, 0);

        /* Bind an AF_UNIX DGRAM socket, then raw svc #0 connect() with sentinel values in x1..x5 */
        long srv = sc6(NR_socket, AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0);
        long cli = sc6(NR_socket, AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0);
        if (srv < 0 || cli < 0) return 11;
        struct k_sockaddr_un su;
        for (unsigned i = 0; i < sizeof(su); i++) ((char *)&su)[i] = 0;
        su.sun_family = AF_UNIX;
        const char *sp = "/tmp/abi_unix.sock";
        for (int i = 0; sp[i]; i++) su.sun_path[i] = sp[i];
        long slen_u = 2 + slen(sp) + 1;
        if (sc6(NR_bind, srv, (long)&su, slen_u, 0, 0, 0) != 0) return 12;

        uint64_t cexp1 = (uint64_t)(uintptr_t)&su;
        uint64_t cexp2 = (uint64_t)slen_u;
        uint64_t cexp3 = 0xabcdef0123456789ULL;
        uint64_t cexp4 = 0x0102030405060708ULL;
        uint64_t cexp5 = 0xf0e0d0c0b0a09080ULL;

        x8 = NR_connect;
        x0 = (uint64_t)cli;
        x1 = cexp1;
        x2 = cexp2;
        x3 = cexp3;
        x4 = cexp4;
        x5 = cexp5;
        __asm__ volatile("svc #0"
            : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5)
            : "r"(x8)
            : "memory");
        long crc = (long)x0;
        int conn_ok = (crc == 0 && x1 == cexp1 && x2 == cexp2 && x3 == cexp3 && x4 == cexp4 && x5 == cexp5);
        (void)sc6(NR_close, cli, 0, 0, 0, 0, 0);
        (void)sc6(NR_close, srv, 0, 0, 0, 0, 0);

        put_str("open_ok="); put_i64(open_ok);
        put_str(" conn_ok="); put_i64(conn_ok);
        put_str("\n");
        return (open_ok && conn_ok) ? 0 : 1;
    }

    /* Test 3: >16 concurrent tasks (24 workers) + TOCTOU barrier (link/symlink/rename/unlink) + non-blocking FIFO */
    if (streq(mode, "contention_barrier_fifo")) {
        /* Seed file for linkat/symlinkat */
        long sfd = sc6(NR_openat, AT_FDCWD, (long)"/tmp/seed_bar", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
        if (sfd < 0) return 10;
        (void)sc6(NR_write, sfd, (long)"SEED", 4, 0, 0, 0);
        (void)sc6(NR_close, sfd, 0, 0, 0, 0, 0);

        /* Create two FIFOs: one paired reader/writer, one SIGALRM-interrupted blocking reader */
        if (sc6(NR_mknodat, AT_FDCWD, (long)"/tmp/pt_pair.fifo", S_IFIFO | 0600, 0, 0, 0) != 0) return 11;
        if (sc6(NR_mknodat, AT_FDCWD, (long)"/tmp/pt_alrm.fifo", S_IFIFO | 0600, 0, 0, 0) != 0) return 12;

        long pids[24];
        for (int i = 0; i < 24; i++) pids[i] = 0;

        /* 1) 16 openat-hammer workers (exceeds 16 scratch slots together with the other 8 workers!) */
        for (int w = 0; w < 16; w++) {
            long p = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (p == 0) {
                char fn[64];
                fmt_name(fn, "/tmp/ow_", w, ".dat");
                for (int it = 0; it < 30; it++) {
                    long fd = sc6(NR_openat, AT_FDCWD, (long)fn, O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
                    if (fd < 0) sc6(NR_exit_group, 20, 0, 0, 0, 0, 0);
                    (void)sc6(NR_write, fd, (long)"OK", 2, 0, 0, 0);
                    (void)sc6(NR_close, fd, 0, 0, 0, 0, 0);
                    fd = sc6(NR_openat, AT_FDCWD, (long)fn, O_RDONLY, 0, 0, 0);
                    if (fd < 0) sc6(NR_exit_group, 21, 0, 0, 0, 0, 0);
                    char b[4];
                    long nr = sc6(NR_read, fd, (long)b, 2, 0, 0, 0);
                    (void)sc6(NR_close, fd, 0, 0, 0, 0, 0);
                    if (nr != 2 || b[0] != 'O' || b[1] != 'K') sc6(NR_exit_group, 22, 0, 0, 0, 0, 0);
                }
                sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
            }
            pids[w] = p;
        }

        /* 2) 5 barrier-mutator workers exercising linkat/symlinkat/renameat2/unlinkat concurrently */
        for (int w = 0; w < 5; w++) {
            long p = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (p == 0) {
                char a1[64], a2[64], sl[64], hl[64];
                fmt_name(a1, "/tmp/bm_a_", w, "");
                fmt_name(a2, "/tmp/bm_b_", w, "");
                fmt_name(sl, "/tmp/bm_s_", w, "");
                fmt_name(hl, "/tmp/bm_h_", w, "");
                for (int it = 0; it < 20; it++) {
                    if (sc6(NR_symlinkat, (long)"/tmp/seed_bar", AT_FDCWD, (long)sl, 0, 0, 0) != 0)
                        sc6(NR_exit_group, 30, 0, 0, 0, 0, 0);
                    if (sc6(NR_renameat2, AT_FDCWD, (long)sl, AT_FDCWD, (long)a1, 0, 0) != 0)
                        sc6(NR_exit_group, 31, 0, 0, 0, 0, 0);
                    if (sc6(NR_renameat2, AT_FDCWD, (long)a1, AT_FDCWD, (long)a2, 0, 0) != 0)
                        sc6(NR_exit_group, 32, 0, 0, 0, 0, 0);
                    if (sc6(NR_unlinkat, AT_FDCWD, (long)a2, 0, 0, 0, 0) != 0)
                        sc6(NR_exit_group, 33, 0, 0, 0, 0, 0);
                    if (sc6(NR_linkat, AT_FDCWD, (long)"/tmp/seed_bar", AT_FDCWD, (long)hl, 0, 0) != 0)
                        sc6(NR_exit_group, 34, 0, 0, 0, 0, 0);
                    if (sc6(NR_unlinkat, AT_FDCWD, (long)hl, 0, 0, 0, 0) != 0)
                        sc6(NR_exit_group, 35, 0, 0, 0, 0, 0);
                }
                sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
            }
            pids[16 + w] = p;
        }

        /* 3) Paired blocking FIFO reader + writer (proves FIFO does not deadlock supervisor or barrier) */
        pids[21] = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pids[21] == 0) {
            long rfd = sc6(NR_openat, AT_FDCWD, (long)"/tmp/pt_pair.fifo", O_RDONLY, 0, 0, 0);
            if (rfd < 0) sc6(NR_exit_group, 40, 0, 0, 0, 0, 0);
            char b[8];
            long n = sc6(NR_read, rfd, (long)b, 4, 0, 0, 0);
            (void)sc6(NR_close, rfd, 0, 0, 0, 0, 0);
            sc6(NR_exit_group, (n == 4 && b[0] == 'F' && b[3] == 'O') ? 0 : 41, 0, 0, 0, 0, 0);
        }
        pids[22] = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pids[22] == 0) {
            long wfd = sc6(NR_openat, AT_FDCWD, (long)"/tmp/pt_pair.fifo", O_WRONLY, 0, 0, 0);
            if (wfd < 0) sc6(NR_exit_group, 42, 0, 0, 0, 0, 0);
            (void)sc6(NR_write, wfd, (long)"FIFO", 4, 0, 0, 0);
            (void)sc6(NR_close, wfd, 0, 0, 0, 0, 0);
            sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
        }

        /* 4) Blocking FIFO open interrupted by SIGALRM while all other 23 workers run */
        pids[23] = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pids[23] == 0) {
            struct k_sigaction sa;
            sa.sa_handler = on_alrm;
            sa.sa_flags = 0;
            sa.sa_restorer = 0;
            sa.sa_mask = 0;
            (void)sc6(NR_rt_sigaction, SIGALRM, (long)&sa, 0, 8, 0, 0);
            struct k_itimerval it;
            it.it_interval.tv_sec = 0; it.it_interval.tv_usec = 0;
            it.it_value.tv_sec = 0; it.it_value.tv_usec = 120000;
            (void)sc6(NR_setitimer, ITIMER_REAL, (long)&it, 0, 0, 0, 0);
            long fd = sc6(NR_openat, AT_FDCWD, (long)"/tmp/pt_alrm.fifo", O_RDONLY, 0, 0, 0);
            if (fd >= 0) (void)sc6(NR_close, fd, 0, 0, 0, 0, 0);
            sc6(NR_exit_group, (fd == -EINTR && g_alrm >= 1) ? 0 : 45, 0, 0, 0, 0, 0);
        }

        int failed = 0;
        for (int i = 0; i < 24; i++) {
            int st = 0;
            while (sc6(NR_wait4, pids[i], (long)&st, 0, 0, 0, 0) == -EINTR) {}
            if ((st & 0xff) != 0 || ((st >> 8) & 0xff) != 0) {
                put_str("worker_fail idx="); put_i64(i); put_str(" st="); put_i64(st); put_str("\n");
                failed++;
            }
        }
        put_str("workers=24 failed="); put_i64(failed); put_str("\n");
        return (failed == 0) ? 0 : 1;
    }

    return 99;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #94\n"
    "  svc #0\n"
);
"""


class TestPtraceSandboxPhase2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _find_cc()
        if not cls.cc or not VROOT_BIN.exists():
            raise unittest.SkipTest("clang/cc or vroot binary unavailable")
        if not _ptrace_seccomp_supported():
            raise unittest.SkipTest("Host kernel/SELinux lacks PTRACE_SEIZE + SECCOMP_RET_TRACE")
        cls.td_obj = tempfile.TemporaryDirectory(prefix="vroot_pt2_")
        cls.td = Path(cls.td_obj.name)
        cls.rootfs = cls.td / "rootfs"
        cls.rootfs.mkdir()
        (cls.rootfs / "tmp").mkdir()

        probe_c = cls.td / "probe.c"
        probe_c.write_text(PROBE_C)
        cls.probe_bin = cls.rootfs / "probe"
        subprocess.check_call(
            [
                cls.cc, "-O2", "-nostdlib", "-static",
                "-fno-stack-protector", "-fno-builtin", "-mno-outline-atomics",
                "-Wl,-e,_start", str(probe_c), "-o", str(cls.probe_bin),
            ]
        )
        cls.probe_bin.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "td_obj"):
            cls.td_obj.cleanup()

    def _run_ptrace_probe(self, mode, extra_args=None, timeout=30):
        upper = self.td / f"upper_{mode}"
        if upper.exists():
            shutil.rmtree(upper)
        upper.mkdir()
        env = os.environ.copy()
        env["VROOT_SANDBOX_BACKEND"] = "ptrace"
        cmd = [str(VROOT_BIN), "--upper", str(upper), "--sandbox-strict"]
        if extra_args:
            cmd.extend(extra_args)
        cmd.extend([str(self.rootfs), "/probe", mode])
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)

    def test_ptrace_scratch_tamper_rejected(self):
        """mprotect/munmap/mremap/mmap(MAP_FIXED) overlapping 64 KiB PROT_READ scratch return -EPERM and /proc/self/mem returns -EACCES."""
        upper = self.td / "upper_scratch_tamper"
        if upper.exists():
            shutil.rmtree(upper)
        upper.mkdir()
        env = os.environ.copy()
        env["VROOT_SANDBOX_BACKEND"] = "ptrace"
        cmd = [str(VROOT_BIN), "--upper", str(upper), "--sandbox-strict", str(self.rootfs), "/probe", "scratch_tamper"]
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            first = proc.stdout.readline()
            cands = []
            if first.startswith("READY "):
                gpid = int(first.split()[1])
                with open(f"/proc/{gpid}/maps", "r") as mf:
                    for line in mf:
                        parts = line.split()
                        if len(parts) == 5 and parts[1] == "r--p":
                            lo_s, hi_s = parts[0].split("-")
                            if int(hi_s, 16) - int(lo_s, 16) == 65536:
                                cands.append(lo_s)
                out, err = proc.communicate(" ".join(cands) + "\n", timeout=20)
                out = first + out
            else:
                out_rest, err = proc.communicate(timeout=20)
                out = first + out_rest
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(proc.returncode, 0, f"rc={proc.returncode} out={out!r} err={err!r}")
        self.assertIn("hidden=1", out)
        self.assertIn("mp1=-1", out)
        self.assertIn("mp2=-1", out)
        self.assertIn("unm=-1", out)
        self.assertIn("mrm=-1", out)
        self.assertIn("fix=-1", out)
        self.assertIn("fix2=-1", out)
        self.assertIn("pmem=-13", out)
        self.assertIn("normal=1", out)

    def test_ptrace_abi_x1_x5_preserved_openat_and_connect(self):
        """AArch64 x1..x5 registers are preserved verbatim across rewritten openat() and connect()."""
        for extra in ([], ["--no-rewrite"]):
            r = self._run_ptrace_probe("abi_x1_x5", extra_args=extra)
            self.assertEqual(r.returncode, 0, f"extra={extra} rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            self.assertIn("open_ok=1", r.stdout)
            self.assertIn("conn_ok=1", r.stdout)

    def test_ptrace_gt16_contention_barrier_and_fifo(self):
        """24 concurrent tasks (>16 scratch slots) + linkat/symlinkat/renameat2/unlinkat barrier + blocking FIFOs complete without deadlock."""
        r = self._run_ptrace_probe("contention_barrier_fifo", timeout=45)
        self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        self.assertIn("workers=24 failed=0", r.stdout)


if __name__ == "__main__":
    unittest.main()
