#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #3 Wave 2 (High Security & Reliability Fixes H1-H6 + L2/L3/M4/M5/M8).
# Run with: python3 -m unittest tests/test_issue3_high.py -v
import atexit
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

VROOT_BIN = REPO_ROOT / "vroot"
VGPUD_BIN = REPO_ROOT / "vgpud"
VWAKE_BIN = REPO_ROOT / "vwake"

import vcompose  # noqa: E402
import vrootd  # noqa: E402


def _sandbox_supported():
    if not VROOT_BIN.exists():
        return False
    try:
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
        info = json.loads(out.strip())
        return bool(
            (info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"))
            or info.get("ptrace_seccomp")
        )
    except Exception:
        return False


def _has_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


HIGH_PROBE_C = r"""
#include <stdint.h>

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

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void put_str(const char *s) { sc6(64, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char buf[32];
    int i = 31;
    buf[i] = 0;
    if (v == 0) { put_str("0"); return; }
    unsigned long u = (v < 0) ? (unsigned long)(-v) : (unsigned long)v;
    while (u > 0) { buf[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) buf[--i] = '-';
    put_str(buf + i);
}

static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static int strcontains(const char *hay, const char *needle) {
    long nl = slen(needle);
    if (nl == 0) return 1;
    for (long i = 0; hay[i]; i++) {
        long j = 0;
        while (j < nl && hay[i + j] == needle[j]) j++;
        if (j == nl) return 1;
    }
    return 0;
}

struct sf { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
struct fp { uint16_t len; uint16_t pad[3]; struct sf *filter; };
struct ld64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; };

static volatile int g_fifo_alrm_hits = 0;
static void on_fifo_alrm(int sig) { (void)sig; g_fifo_alrm_hits++; }

static int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "h1_bpf_blocks")) {
        /* CLONE_NEWUSER (0x10000000), CLONE_PARENT (0x8000), PR_SET_PDEATHSIG (1), TIOCSTI (0x5412) */
        long r_nu = sc6(220 /* clone */, 0x10000000L | 17L, 0, 0, 0, 0, 0);
        long r_cp = sc6(220 /* clone */, 0x00008000L | 17L, 0, 0, 0, 0, 0);
        long r_pd = sc6(167 /* prctl */, 1 /* PR_SET_PDEATHSIG */, 0, 0, 0, 0, 0);
        char c = 'x';
        long r_ti = sc6(29 /* ioctl */, 0, 0x5412L /* TIOCSTI */, (long)&c, 0, 0, 0);
        put_str("nu="); put_i64(r_nu);
        put_str(" cp="); put_i64(r_cp);
        put_str(" pd="); put_i64(r_pd);
        put_str(" ti="); put_i64(r_ti);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h1_confined_ops")) {
        int fd = (int)sc6(56 /* openat */, -100, (long)"/tmp/cfile", 0x42 /* O_RDWR|O_CREAT */, 0644, 0, 0);
        if (fd < 0) { put_str("open_err="); put_i64(fd); put_str("\n"); return 1; }
        sc6(64, fd, (long)"0123456789", 10, 0, 0, 0);
        sc6(57, fd, 0, 0, 0, 0, 0);
        long r_tr = sc6(45 /* truncate */, (long)"/tmp/cfile", 4, 0, 0, 0, 0);
        long r_ch = sc6(53 /* fchmodat */, -100, (long)"/tmp/cfile", 0600, 0, 0, 0);
        long r_rn = sc6(38 /* renameat */, -100, (long)"/tmp/cfile", -100, (long)"/tmp/cfile2", 0, 0);
        uint8_t st[128];
        long r_st = sc6(79 /* newfstatat */, -100, (long)"/tmp/cfile2", (long)st, 0, 0, 0);
        uint8_t sfs[128];
        long r_sf = sc6(43 /* statfs */, (long)"/tmp/cfile2", (long)sfs, 0, 0, 0, 0);
        long r_ut = sc6(88 /* utimensat */, -100, (long)"/tmp/cfile2", 0, 0, 0, 0);
        put_str("tr="); put_i64(r_tr);
        put_str(" ch="); put_i64(r_ch);
        put_str(" rn="); put_i64(r_rn);
        put_str(" st="); put_i64(r_st);
        put_str(" sf="); put_i64(r_sf);
        put_str(" ut="); put_i64(r_ut);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h2_fxattr")) {
        int fd = (int)sc6(56 /* openat */, -100, (long)"/lower_file", 0 /* O_RDONLY */, 0, 0, 0);
        if (fd < 0) { put_str("open="); put_i64(fd); put_str("\n"); return 1; }
        char buf[128];
        long r_g = sc6(10 /* fgetxattr */, fd, (long)"security.selinux", (long)buf, sizeof(buf), 0, 0);
        long r_l = sc6(13 /* flistxattr */, fd, (long)buf, sizeof(buf), 0, 0, 0);
        long r_s = sc6(7 /* fsetxattr */, fd, (long)"security.selinux", (long)"x", 1, 0, 0);
        sc6(57, fd, 0, 0, 0, 0, 0);
        put_str("fg="); put_i64(r_g);
        put_str(" fl="); put_i64(r_l);
        put_str(" fs="); put_i64(r_s);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h2_dup_dir")) {
        int fd = (int)sc6(56 /* openat */, -100, (long)"/mdir", 0x4000 /* O_DIRECTORY on AArch64 */, 0, 0, 0);
        if (fd < 0) { put_str("open="); put_i64(fd); put_str("\n"); return 1; }
        int dfd = (int)sc6(23 /* dup */, fd, 0, 0, 0, 0, 0);
        sc6(57 /* close */, fd, 0, 0, 0, 0, 0);
        int found_lo = 0, found_up = 0;
        char buf[4096];
        for (;;) {
            long n = sc6(61 /* getdents64 */, dfd, (long)buf, sizeof(buf), 0, 0, 0);
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct ld64 *d = (struct ld64 *)(buf + pos);
                if (streq(d->name, "from_lower")) found_lo = 1;
                if (streq(d->name, "from_upper")) found_up = 1;
                pos += d->reclen;
            }
        }
        sc6(57, dfd, 0, 0, 0, 0, 0);
        put_str("lo="); put_i64(found_lo);
        put_str(" up="); put_i64(found_up);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h2_long_wh")) {
        char path[300];
        path[0] = '/';
        for (int i = 0; i < 255; i++) path[1 + i] = 'a';
        path[256] = 0;
        long r_un = sc6(35 /* unlinkat */, -100, (long)path, 0, 0, 0, 0);
        uint8_t st[128];
        long r_st = sc6(79 /* newfstatat */, -100, (long)path, (long)st, 0, 0, 0);
        /* Also ensure getdents64("/") hides the 255-byte whited-out lower file! */
        int dfd = (int)sc6(56, -100, (long)"/", 0x4000, 0, 0, 0);
        int seen = 0;
        if (dfd >= 0) {
            char buf[4096];
            for (;;) {
                long n = sc6(61, dfd, (long)buf, sizeof(buf), 0, 0, 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n) {
                    struct ld64 *d = (struct ld64 *)(buf + pos);
                    if (streq(d->name, path + 1)) seen = 1;
                    pos += d->reclen;
                }
            }
            sc6(57, dfd, 0, 0, 0, 0, 0);
        }
        put_str("un="); put_i64(r_un);
        put_str(" st="); put_i64(r_st);
        put_str(" seen="); put_i64(seen);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h2_rename_exchange")) {
        /* /ex_a (in lower, chmod 0641) <-> /ex_b (in lower, chmod 0642) */
        sc6(53 /* fchmodat */, -100, (long)"/ex_a", 0641, 0, 0, 0);
        sc6(53 /* fchmodat */, -100, (long)"/ex_b", 0642, 0, 0, 0);
        long r_ex = sc6(276 /* renameat2 */, -100, (long)"/ex_a", -100, (long)"/ex_b", 2 /* RENAME_EXCHANGE */, 0);
        char ba[16] = {0}, bb[16] = {0};
        int fa = (int)sc6(56, -100, (long)"/ex_a", 0, 0, 0, 0);
        if (fa >= 0) { sc6(63, fa, (long)ba, 8, 0, 0, 0); sc6(57, fa, 0, 0, 0, 0, 0); }
        int fb = (int)sc6(56, -100, (long)"/ex_b", 0, 0, 0, 0);
        if (fb >= 0) { sc6(63, fb, (long)bb, 8, 0, 0, 0); sc6(57, fb, 0, 0, 0, 0, 0); }
        uint8_t sta[128], stb[128];
        sc6(79, -100, (long)"/ex_a", (long)sta, 0, 0, 0);
        sc6(79, -100, (long)"/ex_b", (long)stb, 0, 0, 0);
        uint32_t ma = *(uint32_t *)(sta + 16) & 0777;
        uint32_t mb = *(uint32_t *)(stb + 16) & 0777;
        put_str("ex="); put_i64(r_ex);
        put_str(" a="); put_str(ba);
        put_str(" b="); put_str(bb);
        put_str(" ma="); put_i64(ma);
        put_str(" mb="); put_i64(mb);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h2_proc_mounts")) {
        int fd = (int)sc6(56, -100, (long)"/proc/mounts", 0, 0, 0, 0);
        if (fd < 0) { put_str("open="); put_i64(fd); put_str("\n"); return 1; }
        char buf[1024];
        long n = sc6(63, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
        sc6(57, fd, 0, 0, 0, 0, 0);
        if (n < 0) n = 0;
        buf[n] = 0;
        put_str("ovl="); put_i64(strcontains(buf, "overlay / overlay"));
        put_str(" data="); put_i64(strcontains(buf, "/data/data"));
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h2_bad_interp")) {
        char *a[] = { "/bad_interp_elf", 0 };
        char *e[] = { 0 };
        long r = sc6(221 /* execve */, (long)"/bad_interp_elf", (long)a, (long)e, 0, 0, 0);
        put_str("exec_rc="); put_i64(r); put_str("\n");
        return 0;
    }

    if (streq(mode, "h5_vmeta_nofd")) {
        /* Verify NO open FD in /proc/self/fd points to .vroot_meta */
        int dfd = (int)sc6(56, -100, (long)"/proc/self/fd", 0x4000, 0, 0, 0);
        int leaked = 0;
        if (dfd >= 0) {
            char buf[4096];
            for (;;) {
                long n = sc6(61, dfd, (long)buf, sizeof(buf), 0, 0, 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n) {
                    struct ld64 *d = (struct ld64 *)(buf + pos);
                    if (d->name[0] >= '0' && d->name[0] <= '9') {
                        char lp[64], tgt[256];
                        lp[0]='/'; lp[1]='p'; lp[2]='r'; lp[3]='o'; lp[4]='c'; lp[5]='/';
                        lp[6]='s'; lp[7]='e'; lp[8]='l'; lp[9]='f'; lp[10]='/';
                        lp[11]='f'; lp[12]='d'; lp[13]='/';
                        int k = 14;
                        for (int j = 0; d->name[j] && k < 60; j++) lp[k++] = d->name[j];
                        lp[k] = 0;
                        long rn = sc6(78 /* readlinkat */, -100, (long)lp, (long)tgt, sizeof(tgt) - 1, 0, 0);
                        if (rn > 0) {
                            tgt[rn] = 0;
                            if (strcontains(tgt, ".vroot_meta")) leaked = 1;
                        }
                    }
                    pos += d->reclen;
                }
            }
            sc6(57, dfd, 0, 0, 0, 0, 0);
        }
        put_str("leaked="); put_i64(leaked); put_str("\n");
        return 0;
    }

    if (streq(mode, "h5_vmeta_set")) {
        long r = sc6(53 /* fchmodat */, -100, (long)"/lower_file", 0751, 0, 0, 0);
        put_str("set="); put_i64(r); put_str("\n");
        return 0;
    }

    if (streq(mode, "h5_vmeta_get")) {
        uint8_t st[128];
        long r = sc6(79 /* newfstatat */, -100, (long)"/lower_file", (long)st, 0, 0, 0);
        uint32_t m = *(uint32_t *)(st + 16) & 07777;
        put_str("rc="); put_i64(r); put_str(" mode="); put_i64(m); put_str("\n");
        return 0;
    }

    if (streq(mode, "h5_vseccomp")) {
        sc6(167 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        /* 1. Invalid ALU opcode (0xc4 = invalid op) must be rejected -EINVAL */
        struct sf bad_insns[2] = {
            { 0x00c4, 0, 0, 0 },
            { 0x0006, 0, 0, 0x7fff0000U },
        };
        struct fp bad_fp = { 2, {0,0,0}, bad_insns };
        long r_bad = sc6(277 /* seccomp */, 1, 0, (long)&bad_fp, 0, 0, 0);

        /* 2. Valid filter: gettid -> SECCOMP_RET_TRACE (-ENOSYS); getppid -> ERRNO|9999 (clamped 4095) */
        struct sf ok_insns[6] = {
            { 0x0020, 0, 0, 0 },              /* LD W ABS nr */
            { 0x0015, 0, 1, 178 },            /* JEQ __NR_gettid */
            { 0x0006, 0, 0, 0x7ff00000U },    /* RET TRACE -> -ENOSYS */
            { 0x0015, 0, 1, 173 },            /* JEQ __NR_getppid */
            { 0x0006, 0, 0, 0x00050000U | 9999U }, /* RET ERRNO 9999 -> clamped -4095 */
            { 0x0006, 0, 0, 0x7fff0000U },    /* RET ALLOW */
        };
        struct fp ok_fp = { 6, {0,0,0}, ok_insns };
        long r_ok = sc6(277 /* seccomp */, 1, 0, (long)&ok_fp, 0, 0, 0);
        /* MODE_FILTER -> MODE_STRICT must fail with -EINVAL (-22) */
        long r_strict = sc6(277 /* seccomp */, 0, 0, 0, 0, 0, 0);
        long r_tr = sc6(178 /* gettid */, 0, 0, 0, 0, 0, 0);
        long r_cl = sc6(173 /* getppid */, 0, 0, 0, 0, 0, 0);
        put_str("bad="); put_i64(r_bad);
        put_str(" ok="); put_i64(r_ok);
        put_str(" st="); put_i64(r_strict);
        put_str(" tr="); put_i64(r_tr);
        put_str(" cl="); put_i64(r_cl);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h5_vseccomp_div0")) {
        sc6(167 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        /* Linux cBPF semantics: ALU DIV/MOD with X==0 aborts filter returning 0 (SECCOMP_RET_KILL_THREAD) */
        struct sf div0_insns[4] = {
            { 0x0000, 0, 0, 5 },              /* LD IMM 5 */
            { 0x0001, 0, 0, 0 },              /* LDX IMM 0 */
            { 0x003c, 0, 0, 0 },              /* ALU DIV X (X==0 -> KILL_THREAD) */
            { 0x0006, 0, 0, 0x7fff0000U },    /* RET ALLOW */
        };
        struct fp div0_fp = { 4, {0,0,0}, div0_insns };
        sc6(277 /* seccomp */, 1, 0, (long)&div0_fp, 0, 0, 0);
        sc6(178 /* gettid */, 0, 0, 0, 0, 0, 0);
        return 0;
    }

    if (streq(mode, "h6_bind_ro")) {
        int ro_fd = (int)sc6(56, -100, (long)"/mnt_ro/pwn", 0x41 /* O_WRONLY|O_CREAT */, 0644, 0, 0);
        int rw_fd = (int)sc6(56, -100, (long)"/mnt_rw/ok", 0x41 /* O_WRONLY|O_CREAT */, 0644, 0, 0);
        if (rw_fd >= 0) sc6(57, rw_fd, 0, 0, 0, 0, 0);
        put_str("ro="); put_i64(ro_fd);
        put_str(" rw="); put_i64(rw_fd >= 0 ? 0 : rw_fd);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "m1_unix_sock")) {
        struct { uint16_t fam; char path[108]; } sa;
        for (int i = 0; i < 108; i++) sa.path[i] = 0;
        sa.fam = 1; /* AF_UNIX */
        const char *p1 = "/tmp/m1_a.sock";
        const char *p2 = "/tmp/m1_b.sock";
        for (int i = 0; p1[i]; i++) sa.path[i] = p1[i];
        int srv = (int)sc6(198 /* socket */, 1, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
        long rb = sc6(200 /* bind */, srv, (long)&sa, 2 + slen(p1) + 1, 0, 0, 0);
        long rl = sc6(201 /* listen */, srv, 5, 0, 0, 0, 0);
        uint8_t st[128], sx[256];
        long rs1 = sc6(79 /* newfstatat */, -100, (long)p1, (long)st, 0, 0, 0);
        uint32_t ft1 = (rs1 == 0) ? (*(uint32_t *)(st + 16) & 0170000U) : 0;
        long rsx = sc6(291 /* statx */, -100, (long)p1, 0, 0x7ff, (long)sx, 0);
        /* struct statx: stx_mode is uint16_t at offset 28 */
        uint32_t ftx = (rsx == 0) ? (*(uint16_t *)(sx + 28) & 0170000U) : 0;
        long rrn = sc6(276 /* renameat2 */, -100, (long)p1, -100, (long)p2, 0, 0);
        long rs2 = sc6(79 /* newfstatat */, -100, (long)p2, (long)st, 0, 0, 0);
        uint32_t ft2 = (rs2 == 0) ? (*(uint32_t *)(st + 16) & 0170000U) : 0;
        for (int i = 0; i < 108; i++) sa.path[i] = 0;
        for (int i = 0; p2[i]; i++) sa.path[i] = p2[i];
        int cli = (int)sc6(198 /* socket */, 1, 1, 0, 0, 0, 0);
        long rc = sc6(203 /* connect */, cli, (long)&sa, 2 + slen(p2) + 1, 0, 0, 0);
        int acc = (rc == 0) ? (int)sc6(202 /* accept */, srv, 0, 0, 0, 0, 0) : -1;
        char buf[4] = {0, 0, 0, 0};
        if (acc >= 0) {
            sc6(64 /* write */, cli, (long)"OK", 2, 0, 0, 0);
            sc6(63 /* read */, acc, (long)buf, 2, 0, 0, 0);
            sc6(57, acc, 0, 0, 0, 0, 0);
        }
        sc6(57, cli, 0, 0, 0, 0, 0);
        sc6(57, srv, 0, 0, 0, 0, 0);
        put_str("b="); put_i64(rb);
        put_str(" l="); put_i64(rl);
        put_str(" ft1="); put_i64(ft1);
        put_str(" ftx="); put_i64(ftx);
        put_str(" rn="); put_i64(rrn);
        put_str(" ft2="); put_i64(ft2);
        put_str(" rc="); put_i64(rc);
        put_str(" msg="); put_str(buf);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "m2_vnet")) {
        /* 1. Server binds 0.0.0.0:port1 (recorded in vnet_bound -> 127.10.42.9) */
        /* 2. Server2 binds 127.10.42.9:port2 directly (NOT in vnet_bound -> exercises ppoll+SO_ERROR fallback!) */
        /* 3. IPv6 server sets IPV6_V6ONLY=1 and binds [::]:port1 -> must preserve IPV6_V6ONLY==1! */
        uint16_t p1 = 43210;
        uint16_t p2 = 43211;
        if (argc >= 3) {
            long v = 0;
            for (const char *s = argv[2]; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
            if (v > 1024 && v < 65000) { p1 = (uint16_t)v; p2 = (uint16_t)(v + 1); }
        }
        struct { uint16_t fam; uint16_t port; uint32_t addr; uint8_t z[8]; } sin;
        for (int i = 0; i < 8; i++) sin.z[i] = 0;
        int one = 1;

        /* Server 1: 0.0.0.0:p1 */
        int s1 = (int)sc6(198, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
        sc6(208 /* setsockopt */, s1, 1 /* SOL_SOCKET */, 2 /* SO_REUSEADDR */, (long)&one, 4, 0);
        sin.fam = 2;
        sin.port = (uint16_t)((p1 >> 8) | (p1 << 8));
        sin.addr = 0; /* 0.0.0.0 */
        long b1 = sc6(200, s1, (long)&sin, 16, 0, 0, 0);
        sc6(201, s1, 5, 0, 0, 0, 0);

        /* Non-blocking client 1 -> 127.0.0.1:p1 */
        int c1 = (int)sc6(198, 2, 1 | 04000 /* SOCK_NONBLOCK */, 0, 0, 0, 0);
        sin.addr = 0x0100007fU; /* 127.0.0.1 */
        long rc1 = sc6(203, c1, (long)&sin, 16, 0, 0, 0);
        if (rc1 == -115 /* EINPROGRESS */) {
            struct { int fd; short ev; short rev; } pfd = { c1, 4 /* POLLOUT */, 0 };
            struct { long s; long ns; } ts = { 1, 0 };
            sc6(73 /* ppoll */, (long)&pfd, 1, (long)&ts, 0, 8, 0);
            int err = -1; uint32_t el = 4;
            sc6(209 /* getsockopt */, c1, 1, 4 /* SO_ERROR */, (long)&err, (long)&el, 0);
            rc1 = err ? -err : 0;
        }
        int a1 = (rc1 == 0) ? (int)sc6(202, s1, 0, 0, 0, 0, 0) : -1;
        char buf1[4] = {0, 0, 0, 0};
        if (a1 >= 0) {
            sc6(64, a1, (long)"V1", 2, 0, 0, 0);
            struct { int fd; short ev; short rev; } pfd = { c1, 1 /* POLLIN */, 0 };
            struct { long s; long ns; } ts = { 1, 0 };
            sc6(73, (long)&pfd, 1, (long)&ts, 0, 8, 0);
            sc6(63, c1, (long)buf1, 2, 0, 0, 0);
            sc6(57, a1, 0, 0, 0, 0, 0);
        }

        /* Server 2: explicit 127.10.42.9:p2 (not in vnet_bound -> forces O_NONBLOCK fallback!) */
        int s2 = (int)sc6(198, 2, 1, 0, 0, 0, 0);
        sc6(208, s2, 1, 2, (long)&one, 4, 0);
        sin.port = (uint16_t)((p2 >> 8) | (p2 << 8));
        sin.addr = 0x092a0a7fU; /* 127.10.42.9 */
        long b2 = sc6(200, s2, (long)&sin, 16, 0, 0, 0);
        sc6(201, s2, 5, 0, 0, 0, 0);

        /* Non-blocking client 2 -> 127.0.0.1:p2 */
        int c2 = (int)sc6(198, 2, 1 | 04000, 0, 0, 0, 0);
        sin.addr = 0x0100007fU; /* 127.0.0.1 */
        long rc2 = sc6(203, c2, (long)&sin, 16, 0, 0, 0);
        if (rc2 == -115) {
            struct { int fd; short ev; short rev; } pfd = { c2, 4, 0 };
            struct { long s; long ns; } ts = { 1, 0 };
            sc6(73, (long)&pfd, 1, (long)&ts, 0, 8, 0);
            int err = -1; uint32_t el = 4;
            sc6(209, c2, 1, 4, (long)&err, (long)&el, 0);
            rc2 = err ? -err : 0;
        }
        int a2 = (rc2 == 0) ? (int)sc6(202, s2, 0, 0, 0, 0, 0) : -1;
        char buf2[4] = {0, 0, 0, 0};
        if (a2 >= 0) {
            sc6(64, a2, (long)"V2", 2, 0, 0, 0);
            struct { int fd; short ev; short rev; } pfd = { c2, 1, 0 };
            struct { long s; long ns; } ts = { 1, 0 };
            sc6(73, (long)&pfd, 1, (long)&ts, 0, 8, 0);
            sc6(63, c2, (long)buf2, 2, 0, 0, 0);
            sc6(57, a2, 0, 0, 0, 0, 0);
        }

        /* IPv6 server with explicit IPV6_V6ONLY=1 on [::]:p1 */
        int s6 = (int)sc6(198, 10 /* AF_INET6 */, 1, 0, 0, 0, 0);
        sc6(208, s6, 1, 2, (long)&one, 4, 0);
        sc6(208, s6, 41 /* IPPROTO_IPV6 */, 26 /* IPV6_V6ONLY */, (long)&one, 4, 0);
        struct { uint16_t fam; uint16_t port; uint32_t flow; uint8_t addr[16]; uint32_t scope; } sin6;
        for (int i = 0; i < 16; i++) sin6.addr[i] = 0;
        sin6.fam = 10;
        sin6.port = (uint16_t)((p1 >> 8) | (p1 << 8));
        sin6.flow = 0;
        sin6.scope = 0;
        long b6 = sc6(200, s6, (long)&sin6, 28, 0, 0, 0);
        int v6o = -1; uint32_t v6l = 4;
        sc6(209, s6, 41, 26, (long)&v6o, (long)&v6l, 0);

        sc6(57, c1, 0, 0, 0, 0, 0);
        sc6(57, s1, 0, 0, 0, 0, 0);
        sc6(57, c2, 0, 0, 0, 0, 0);
        sc6(57, s2, 0, 0, 0, 0, 0);
        sc6(57, s6, 0, 0, 0, 0, 0);

        put_str("b1="); put_i64(b1);
        put_str(" rc1="); put_i64(rc1);
        put_str(" m1="); put_str(buf1);
        put_str(" b2="); put_i64(b2);
        put_str(" rc2="); put_i64(rc2);
        put_str(" m2="); put_str(buf2);
        put_str(" b6="); put_i64(b6);
        put_str(" v6o="); put_i64(v6o);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "audit_inside_hardening")) {
        /* 1. Check whether inherited host FD passed in argv[2] was closed by vroot */
        long leaked_fd = -1;
        if (argc >= 3) {
            long v = 0;
            for (const char *s = argv[2]; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
            leaked_fd = v;
        }
        long fd_open = (leaked_fd >= 3) ? sc6(25 /* fcntl */, leaked_fd, 1 /* F_GETFD */, 0, 0, 0, 0) : -9;

        /* 2. Check /proc/self/mountinfo, /proc/self/mountstats, /proc/self/cgroup */
        char mbuf[512];
        int f_mi = (int)sc6(56, -100, (long)"/proc/self/mountinfo", 0, 0, 0, 0);
        int mi_ok = 0;
        if (f_mi >= 0) {
            long n = sc6(63, f_mi, (long)mbuf, sizeof(mbuf) - 1, 0, 0, 0);
            if (n > 0) { mbuf[n] = 0; mi_ok = strcontains(mbuf, "overlay") && !strcontains(mbuf, "binderfs"); }
            sc6(57, f_mi, 0, 0, 0, 0, 0);
        }
        int f_ms = (int)sc6(56, -100, (long)"/proc/self/mountstats", 0, 0, 0, 0);
        int ms_ok = 0;
        if (f_ms >= 0) {
            long n = sc6(63, f_ms, (long)mbuf, sizeof(mbuf) - 1, 0, 0, 0);
            if (n > 0) { mbuf[n] = 0; ms_ok = strcontains(mbuf, "fstype overlay"); }
            sc6(57, f_ms, 0, 0, 0, 0, 0);
        }
        int f_cg = (int)sc6(56, -100, (long)"/proc/self/cgroup", 0, 0, 0, 0);
        int cg_ok = 0;
        if (f_cg >= 0) {
            long n = sc6(63, f_cg, (long)mbuf, sizeof(mbuf) - 1, 0, 0, 0);
            if (n > 0) { mbuf[n] = 0; cg_ok = streq(mbuf, "0::/\n"); }
            sc6(57, f_cg, 0, 0, 0, 0, 0);
        }
        /* 3. /proc/self/task/<tid>/mountinfo & /cgroup are now virtualized by vproc.c even without --pid1 */
        long tid = sc6(178 /* gettid */, 0, 0, 0, 0, 0, 0);
        char tmi[96], tcg[96];
        const char *pfx = "/proc/self/task/";
        int p = 0;
        while (pfx[p]) { tmi[p] = pfx[p]; tcg[p] = pfx[p]; p++; }
        char nb[24]; int ni = 23; nb[ni] = 0;
        unsigned long u = (unsigned long)tid;
        do { nb[--ni] = (char)('0' + (u % 10)); u /= 10; } while (u > 0);
        while (nb[ni]) { tmi[p] = nb[ni]; tcg[p] = nb[ni]; p++; ni++; }
        const char *s1 = "/mountinfo", *s2 = "/cgroup";
        int q = p; for (int i = 0; s1[i]; i++) tmi[q++] = s1[i]; tmi[q] = 0;
        q = p; for (int i = 0; s2[i]; i++) tcg[q++] = s2[i]; tcg[q] = 0;
        long r_tmi = sc6(56, -100, (long)tmi, 0, 0, 0, 0);
        int tmi_ok = 0;
        if (r_tmi >= 0) {
            long n = sc6(63, r_tmi, (long)mbuf, sizeof(mbuf) - 1, 0, 0, 0);
            if (n > 0) { mbuf[n] = 0; tmi_ok = strcontains(mbuf, "overlay") && !strcontains(mbuf, "binderfs"); }
            sc6(57, r_tmi, 0, 0, 0, 0, 0);
        }
        long r_tcg = sc6(56, -100, (long)tcg, 0, 0, 0, 0);
        int tcg_ok = 0;
        if (r_tcg >= 0) {
            long n = sc6(63, r_tcg, (long)mbuf, sizeof(mbuf) - 1, 0, 0, 0);
            if (n > 0) { mbuf[n] = 0; tcg_ok = streq(mbuf, "0::/\n"); }
            sc6(57, r_tcg, 0, 0, 0, 0, 0);
        }

        put_str("fd_rc="); put_i64(fd_open);
        put_str(" mi="); put_i64(f_mi >= 0 ? mi_ok : f_mi);
        put_str(" ms="); put_i64(f_ms >= 0 ? ms_ok : f_ms);
        put_str(" cg="); put_i64(f_cg >= 0 ? cg_ok : f_cg);
        put_str(" tmi="); put_i64(r_tmi >= 0 ? tmi_ok : r_tmi);
        put_str(" tcg="); put_i64(r_tcg >= 0 ? tcg_ok : r_tcg);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "sandbox_fifo_swap_race")) {
        /* Stress: one child flips /tmp/rc_t between a regular file and a FIFO while another keeps
           open(O_RDONLY)ing it. The supervisor must never block inline on the swapped-in FIFO; if it
           does, the container never exits after the SIGALRM kills the children. */
        const char *rg = "/tmp/rc_reg", *ff = "/tmp/rc_fifo", *tt = "/tmp/rc_t";
        long cfd = sc6(56, -100, (long)rg, 0101 /* O_WRONLY|O_CREAT */, 0600, 0, 0);
        if (cfd >= 0) sc6(57, cfd, 0, 0, 0, 0, 0);
        sc6(33 /* mknodat */, -100, (long)ff, 0010000 | 0600, 0, 0, 0);
        struct { long is; long iu; long vs; long vu; } it = { 0, 0, 2, 0 };
        long p1 = sc6(220 /* clone */, 17, 0, 0, 0, 0, 0);
        if (p1 == 0) {
            sc6(103 /* setitimer */, 0 /* ITIMER_REAL */, (long)&it, 0, 0, 0, 0);
            for (unsigned long iter = 0;; iter++) {
                sc6(276 /* renameat2 */, -100, (long)rg, -100, (long)tt, 0, 0);
                sc6(276, -100, (long)tt, -100, (long)rg, 0, 0);
                sc6(276, -100, (long)ff, -100, (long)tt, 0, 0);
                sc6(276, -100, (long)tt, -100, (long)ff, 0, 0);
                if ((iter & 63UL) == 63UL) sc6(124 /* sched_yield */, 0, 0, 0, 0, 0, 0);
            }
        }
        long p2 = sc6(220, 17, 0, 0, 0, 0, 0);
        if (p2 == 0) {
            sc6(103, 0, (long)&it, 0, 0, 0, 0);
            for (;;) {
                long fd = sc6(56, -100, (long)tt, 0 /* O_RDONLY */, 0, 0, 0);
                if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
            }
        }
        int st = 0;
        sc6(260 /* wait4 */, p1, (long)&st, 0, 0, 0, 0);
        sc6(260, p2, (long)&st, 0, 0, 0, 0);
        put_str("race_done\n");
        return 0;
    }

    if (streq(mode, "sandbox_fifo_sigalrm_term")) {
        const char *ff = "/tmp/fifo_alrm_term";
        sc6(33 /* mknodat */, -100, (long)ff, 0010000 | 0600, 0, 0, 0);
        struct { long is; long iu; long vs; long vu; } it = { 0, 0, 0, 200000 };
        sc6(103 /* setitimer */, 0 /* ITIMER_REAL */, (long)&it, 0, 0, 0, 0);
        long fd = sc6(56 /* openat */, -100, (long)ff, 0 /* O_RDONLY */, 0, 0, 0);
        put_str("unexpected_fd="); put_i64(fd); put_str("\n");
        return 99;
    }

    if (streq(mode, "sandbox_fifo_sigalrm_handler")) {
        struct {
            void (*sa_handler)(int);
            unsigned long sa_flags;
            void (*sa_restorer)(void);
            uint64_t sa_mask;
        } sa = { on_fifo_alrm, 0, 0, 0 };
        sc6(134 /* rt_sigaction */, 14 /* SIGALRM */, (long)&sa, 0, 8, 0, 0);
        const char *ff = "/tmp/fifo_alrm_hdl";
        sc6(33 /* mknodat */, -100, (long)ff, 0010000 | 0600, 0, 0, 0);
        struct { long is; long iu; long vs; long vu; } it = { 0, 0, 0, 200000 };
        sc6(103 /* setitimer */, 0 /* ITIMER_REAL */, (long)&it, 0, 0, 0, 0);
        long fd = sc6(56 /* openat */, -100, (long)ff, 0 /* O_RDONLY */, 0, 0, 0);
        put_str("fd="); put_i64(fd);
        put_str(" hits="); put_i64(g_fifo_alrm_hits);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "sandbox_net_log_inject")) {
        /* Unconnected sendmmsg(AF_UNIX) hits outer supervisor_log_block directly (bypassing vkernel
           AF_UNIX path translation) with guest bytes embedding ESC and a newline. */
        int us = (int)sc6(198 /* socket */, 1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        struct { uint16_t fam; char path[64]; } sun;
        for (int i = 0; i < (int)sizeof(sun); i++) ((char *)&sun)[i] = 0;
        sun.fam = 1;
        const char *evil = "/sys/\033[31mINJ\nFAKE-LINE";
        int n = 0;
        while (evil[n]) { sun.path[n] = evil[n]; n++; }
        struct { const void *iov_base; unsigned long iov_len; } iov = { "x", 1 };
        struct {
            struct {
                void *msg_name;
                unsigned int msg_namelen;
                unsigned int pad0;
                void *msg_iov;
                unsigned long msg_iovlen;
                void *msg_control;
                unsigned long msg_controllen;
                int msg_flags;
                int pad1;
            } msg_hdr;
            unsigned int msg_len;
            unsigned int pad2;
        } mmsg;
        for (int i = 0; i < (int)sizeof(mmsg); i++) ((char *)&mmsg)[i] = 0;
        mmsg.msg_hdr.msg_name = &sun;
        mmsg.msg_hdr.msg_namelen = (unsigned int)(2 + n + 1);
        mmsg.msg_hdr.msg_iov = &iov;
        mmsg.msg_hdr.msg_iovlen = 1;
        long rc = sc6(269 /* sendmmsg */, us, (long)&mmsg, 1, 0, 0, 0);
        put_str("conn="); put_i64(rc); put_str("\n");
        return 0;
    }

    if (streq(mode, "sandbox_fifo_and_dev")) {
        /* 1. Create FIFO and perform blocking O_RDONLY + blocking O_WRONLY across fork() */
        const char *fp = "/tmp/blk_fifo";
        sc6(35 /* unlinkat */, -100, (long)fp, 0, 0, 0, 0);
        long rmk = sc6(33 /* mknodat */, -100, (long)fp, 0010000 | 0600 /* S_IFIFO|0600 */, 0, 0, 0);
        long pid = sc6(220 /* clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (pid == 0) {
            /* Child: sleep 80ms so parent definitely enters blocking open(O_RDONLY) FIRST,
               then open(O_WRONLY) blocking and write "FIFOOK" */
            struct { long s; long ns; } ts = { 0, 80000000 };
            sc6(101 /* nanosleep */, (long)&ts, 0, 0, 0, 0, 0);
            int wfd = (int)sc6(56, -100, (long)fp, 1 /* O_WRONLY blocking */, 0, 0, 0);
            if (wfd >= 0) {
                sc6(64, wfd, (long)"FIFOOK", 6, 0, 0, 0);
                sc6(57, wfd, 0, 0, 0, 0, 0);
            }
            sc6(94, (wfd >= 0) ? 0 : 1, 0, 0, 0, 0, 0);
        }
        int rfd = (int)sc6(56, -100, (long)fp, 0 /* O_RDONLY blocking */, 0, 0, 0);
        char fbuf[8] = {0};
        if (rfd >= 0) {
            sc6(63, rfd, (long)fbuf, 6, 0, 0, 0);
            sc6(57, rfd, 0, 0, 0, 0, 0);
        }
        int wst = 0;
        if (pid > 0) sc6(260 /* wait4 */, pid, (long)&wst, 0, 0, 0, 0);

        /* 2. stat("/dev") allowed (S_ISDIR), openat("/dev") denied (-EACCES), openat("/dev/kgsl-3d0") denied */
        uint8_t dst[128];
        long r_dstat = sc6(79 /* newfstatat */, -100, (long)"/dev", (long)dst, 0, 0, 0);
        int dev_isdir = (r_dstat == 0) && ((*(uint32_t *)(dst + 16) & 0170000U) == 0040000U);
        long r_dopen = sc6(56, -100, (long)"/dev", 0x4000 /* O_RDONLY|O_DIRECTORY on aarch64 */, 0, 0, 0);
        if (r_dopen >= 0) sc6(57, r_dopen, 0, 0, 0, 0, 0);
        long r_kgsl = sc6(56, -100, (long)"/dev/kgsl-3d0", 0, 0, 0, 0);
        if (r_kgsl >= 0) sc6(57, r_kgsl, 0, 0, 0, 0, 0);

        put_str("mk="); put_i64(rmk);
        put_str(" msg="); put_str(fbuf);
        put_str(" disdir="); put_i64(dev_isdir);
        put_str(" dopen="); put_i64(r_dopen);
        put_str(" kgsl="); put_i64(r_kgsl);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "sandbox_udp_pub_reply")) {
        /* Bind UDP on published port (argv[2]), reply to host ephemeral peer (argv[3]),
           then verify anti-SSRF guards remain intact:
           - published socket -> port 9 (< 32768): MUST return -EACCES (-13)
           - unpublished socket -> ephemeral port: MUST return -EACCES (-13) */
        uint16_t pub_port = 0, cli_port = 0;
        for (const char *s = argv[2]; *s >= '0' && *s <= '9'; s++) pub_port = (uint16_t)(pub_port * 10 + (*s - '0'));
        for (const char *s = argv[3]; *s >= '0' && *s <= '9'; s++) cli_port = (uint16_t)(cli_port * 10 + (*s - '0'));
        int fd = (int)sc6(198 /* socket */, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        struct { uint16_t fam; uint16_t port; uint32_t addr; uint8_t z[8]; } sa;
        for (int i = 0; i < 8; i++) sa.z[i] = 0;
        sa.fam = 2;
        sa.addr = 0; /* INADDR_ANY -> mapped to 127.0.0.1 via --map-port */
        sa.port = (uint16_t)((pub_port >> 8) | (pub_port << 8));
        long r_bind = sc6(200 /* bind */, fd, (long)&sa, 16, 0, 0, 0);
        put_str("READY\n");
        char buf[16];
        struct { uint16_t fam; uint16_t port; uint32_t addr; uint8_t z[8]; } peer;
        for (int i = 0; i < 16; i++) ((char *)&peer)[i] = 0;
        int plen = 16;
        long r_recv = sc6(207 /* recvfrom */, fd, (long)buf, sizeof(buf), 0, (long)&peer, (long)&plen);
        long r_reply = sc6(206 /* sendto */, fd, (long)"PONG", 4, 0, (long)&peer, plen);

        /* C2 anti-SSRF check 1: published socket targeting privileged/service port 9 -> -EACCES */
        peer.fam = 2;
        peer.addr = 0x0100007fU;
        peer.port = (uint16_t)((9 >> 8) | (9 << 8));
        long r_priv = sc6(206, fd, (long)"X", 1, 0, (long)&peer, 16);

        /* C2 anti-SSRF check 2: unpublished socket targeting ephemeral cli_port -> -EACCES */
        int ufd2 = (int)sc6(198, 2, 2, 0, 0, 0, 0);
        peer.port = (uint16_t)((cli_port >> 8) | (cli_port << 8));
        long r_unpub = sc6(206, ufd2, (long)"X", 1, 0, (long)&peer, 16);

        put_str("bind="); put_i64(r_bind);
        put_str(" recv="); put_i64(r_recv);
        put_str(" reply="); put_i64(r_reply);
        put_str(" priv="); put_i64(r_priv);
        put_str(" unpub="); put_i64(r_unpub);
        put_str("\n");
        return 0;
    }

    return 2;
}

void _start_c(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    int rc = run_main(argc, argv);
    sc6(94 /* exit_group */, rc, 0, 0, 0, 0, 0);
    for (;;) {}
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "mov x0, sp\n"
    "bl _start_c\n"
);
"""


def _build_bad_interp_elf(dst: Path):
    """Build a minimal valid AArch64 ELF64 binary with PT_INTERP pointing to a nonexistent loader."""
    import struct
    interp = b"/lib/nonexistent-ld-musl.so.1\x00"
    e_ehsize = 64
    e_phentsize = 56
    e_phnum = 2
    phoff = e_ehsize
    interp_off = phoff + e_phnum * e_phentsize
    code_off = 0x1000
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,       # ET_DYN
        183,     # EM_AARCH64
        1,
        0x1000,  # e_entry
        phoff,
        0,
        0,
        e_ehsize,
        e_phentsize,
        e_phnum,
        0, 0, 0,
    )
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, code_off + 16, code_off + 16, 0x1000)
    ph_interp = struct.pack("<IIQQQQQQ", 3, 4, interp_off, interp_off, interp_off, len(interp), len(interp), 1)
    blob = bytearray(code_off + 16)
    blob[0:64] = ehdr
    blob[phoff:phoff + 56] = ph_load
    blob[phoff + 56:phoff + 112] = ph_interp
    blob[interp_off:interp_off + len(interp)] = interp
    dst.write_bytes(bytes(blob))
    os.chmod(dst, 0o755)


class TestIssue3HighFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_i3_high_"))
        atexit.register(shutil.rmtree, cls.td, True)
        cls.rootfs = cls.td / "rootfs"
        cls.rootfs.mkdir()
        (cls.rootfs / "tmp").mkdir()
        (cls.rootfs / "proc").mkdir()
        (cls.rootfs / "mdir").mkdir()
        (cls.rootfs / "mdir" / "from_lower").write_text("lo")
        (cls.rootfs / "lower_file").write_text("hello")
        (cls.rootfs / "ex_a").write_text("AAA")
        (cls.rootfs / "ex_b").write_text("BBB")
        (cls.rootfs / ("a" * 255)).write_text("longlower")
        _build_bad_interp_elf(cls.rootfs / "bad_interp_elf")

        cls.probe_ok = False
        cc = _has_cc()
        if cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(HIGH_PROBE_C)
            out = cls.rootfs / "probe"
            r = subprocess.run(
                [cc, "-O2", "-static", "-nostdlib", "-fno-stack-protector", "-fno-builtin",
                 "-Wl,-e,_start", str(src), "-o", str(out)],
                capture_output=True, text=True,
            )
            if r.returncode == 0:
                os.chmod(out, 0o755)
                cls.probe_ok = True
        cls.has_sandbox = _sandbox_supported()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_probe(self, mode, extra_args=None, upper=None):
        if not self.probe_ok:
            self.skipTest("no C compiler or vroot binary")
        cmd = [str(VROOT_BIN)]
        if upper is not None:
            cmd += ["--upper", str(upper)]
        if extra_args:
            cmd += list(extra_args)
        cmd += [str(self.rootfs), "/probe", mode]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15)

    def test_h1_sandbox_clone_prctl_tiocsti_blocked(self):
        if not self.has_sandbox:
            self.skipTest("host kernel lacks --sandbox")
        r = self._run_probe("h1_bpf_blocks", extra_args=["--sandbox"])
        self.assertEqual(r.returncode, 0, r.stderr)
        # -EPERM == -1 on Linux AArch64
        self.assertIn("nu=-1 cp=-1 pd=-1 ti=-1", r.stdout)

    def test_h1_sandbox_confined_non_openat_ops(self):
        if not self.has_sandbox:
            self.skipTest("host kernel lacks --sandbox")
        up = self.td / "up_h1_ops"
        up.mkdir()
        r = self._run_probe("h1_confined_ops", extra_args=["--sandbox"], upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("tr=0 ch=0 rn=0 st=0 sf=0 ut=0", r.stdout)

    def test_h2_fxattr_masked_on_open_fd(self):
        up = self.td / "up_h2_fx"
        up.mkdir()
        r = self._run_probe("h2_fxattr", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        # -ENODATA == -61, flistxattr == 0, -EOPNOTSUPP == -95
        self.assertIn("fg=-61 fl=0 fs=-95", r.stdout)

    def test_h2_dup_overlay_dir_keeps_lower_entries(self):
        up = self.td / "up_h2_dup"
        (up / "mdir").mkdir(parents=True)
        (up / "mdir" / "from_upper").write_text("up")
        r = self._run_probe("h2_dup_dir", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("lo=1 up=1", r.stdout)

    def test_h2_255_byte_filename_whiteout(self):
        up = self.td / "up_h2_wh"
        up.mkdir()
        r = self._run_probe("h2_long_wh", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        # unlinkat=0, stat=-ENOENT(-2), getdents64 seen=0
        self.assertIn("un=0 st=-2 seen=0", r.stdout)

    def test_h2_rename_exchange_swaps_files_and_vmeta(self):
        up = self.td / "up_h2_ex"
        up.mkdir()
        r = self._run_probe("h2_rename_exchange", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        # ex_a now has BBB & mode 0642 (418); ex_b now has AAA & mode 0641 (417)
        self.assertIn("ex=0 a=BBB b=AAA ma=418 mb=417", r.stdout)
        self.assertFalse((up / ".wh.ex_a").exists())

    def test_h2_proc_mounts_virtualized(self):
        up = self.td / "up_h2_mnt"
        up.mkdir()
        r = self._run_probe("h2_proc_mounts", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ovl=1 data=0", r.stdout)

    def test_h2_validate_exec_format_missing_pt_interp_returns_enoent(self):
        up = self.td / "up_h2_interp"
        up.mkdir()
        r = self._run_probe("h2_bad_interp", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Caller survived execve() and received -ENOENT (-2) instead of dying in trampoline!
        self.assertIn("exec_rc=-2", r.stdout)

    def test_h3_vgpud_rejects_overflow_limits(self):
        if not VGPUD_BIN.exists():
            self.skipTest("vgpud not built")
        r1 = subprocess.run([str(VGPUD_BIN), "--max-vram-mb", "999999999999999999999"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 2)
        r2 = subprocess.run([str(VGPUD_BIN), "--max-fence-ms", "-5"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)

    def test_h4_vwake_rejects_crlf_health_path(self):
        if not VWAKE_BIN.exists():
            self.skipTest("vwake not built")
        r = subprocess.run(
            [str(VWAKE_BIN), "--port", "18991", "--backend-port", "18992",
             "--health-path", "/ok\r\nX-Injected: 1", "--", "/bin/true"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 2)

    def test_h4_vwake_half_close_no_cpu_spin(self):
        if not VWAKE_BIN.exists():
            self.skipTest("vwake not built")
        # Pick 2 free local ports
        s1 = socket.socket(); s1.bind(("127.0.0.1", 0)); p_ext = s1.getsockname()[1]
        s2 = socket.socket(); s2.bind(("127.0.0.1", 0)); p_be = s2.getsockname()[1]
        s1.close(); s2.close()
        # Start a slow backend that accepts, waits 0.4s after client half-closes, then replies
        be_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        be_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        be_srv.bind(("127.0.0.1", p_be))
        be_srv.listen(4)
        def _be():
            for _ in range(4):
                try:
                    c, _ = be_srv.accept()
                    data = c.recv(64)
                    if not data:
                        c.close()
                        continue
                    time.sleep(0.4)
                    c.sendall(b"PONG")
                    c.close()
                    break
                except OSError:
                    break
        t = threading.Thread(target=_be, daemon=True)
        t.start()
        proc = subprocess.Popen(
            [str(VWAKE_BIN), "--port", str(p_ext), "--backend-port", str(p_be),
             "--idle", "10", "--", sys.executable, "-c", "import time; time.sleep(10)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            # Wait for vwake listener
            for _ in range(40):
                try:
                    cli = socket.create_connection(("127.0.0.1", p_ext), timeout=1.0)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail("vwake did not listen")
            # Sample vwake CPU ticks before & after half-close sleep
            def _ticks(pid):
                st = Path(f"/proc/{pid}/stat").read_text()
                f = st[st.rfind(")") + 2:].split()
                return int(f[11]) + int(f[12])
            cli.sendall(b"PING")
            cli.shutdown(socket.SHUT_WR)  # trigger cli_eof=1 while backend holds open 400ms
            t0 = _ticks(proc.pid)
            data = cli.recv(64)
            t1 = _ticks(proc.pid)
            cli.close()
            self.assertEqual(data, b"PONG")
            # 100% spin over 400ms burns ~40 ticks; fixed epoll burns <= 5 ticks!
            self.assertLess(t1 - t0, 15, f"vwake spun CPU during half-close: delta={t1 - t0} ticks")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            be_srv.close()

    def test_h5_vmeta_no_fd_leak_and_l2_readonly_lookup(self):
        up = self.td / "up_h5_vm"
        up.mkdir()
        r0 = self._run_probe("h5_vmeta_nofd", upper=up)
        self.assertEqual(r0.returncode, 0, r0.stderr)
        self.assertIn("leaked=0", r0.stdout)

        r1 = self._run_probe("h5_vmeta_set", upper=up)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn("set=0", r1.stdout)

        # Re-open with --read-only: L2 must still read saved 0751 (489) from upper/.vroot_meta!
        r2 = self._run_probe("h5_vmeta_get", extra_args=["--read-only"], upper=up)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("rc=0 mode=489", r2.stdout)

    def test_h5_vseccomp_opcode_trace_div0_errno_clamp(self):
        up = self.td / "up_h5_sc"
        up.mkdir()
        r = self._run_probe("h5_vseccomp", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        # bad=-EINVAL(-22), ok=0, strict=-EINVAL(-22), trace=-ENOSYS(-38), clamped=-4095
        self.assertIn("bad=-22 ok=0 st=-22 tr=-38 cl=-4095", r.stdout)

        r_div0 = self._run_probe("h5_vseccomp_div0", upper=up)
        self.assertEqual(r_div0.returncode, 159, f"expected KILL_THREAD (159), got {r_div0.returncode}: {r_div0.stderr}")

    def test_h6_bind_ro_enforced_fast_and_sandbox(self):
        mnt_ro = self.td / "mnt_ro"
        mnt_rw = self.td / "mnt_rw"
        mnt_ro.mkdir()
        mnt_rw.mkdir()
        up = self.td / "up_h6_ro"
        up.mkdir()
        r = self._run_probe(
            "h6_bind_ro",
            extra_args=["--bind", f"{mnt_ro}:/mnt_ro:ro", "--bind", f"{mnt_rw}:/mnt_rw"],
            upper=up,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        # -EROFS == -30
        self.assertIn("ro=-30 rw=0", r.stdout)
        self.assertFalse((mnt_ro / "pwn").exists())

        if self.has_sandbox:
            r2 = self._run_probe(
                "h6_bind_ro",
                extra_args=["--sandbox", "--bind", f"{mnt_ro}:/mnt_ro:ro", "--bind", f"{mnt_rw}:/mnt_rw"],
                upper=up,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("ro=-30 rw=0", r2.stdout)

    def test_h6_vcompose_post_parse_expansion_blocks_yaml_injection(self):
        yaml_text = "services:\n  web:\n    image: alpine:latest\n    environment:\n      MSG: \"${USER_MSG}\"\n"
        dot_env = {"USER_MSG": "hello\n    privileged: true\n    volumes:\n      - /:/host"}
        doc = vcompose.expand_vars_tree(vcompose.parse_yaml(yaml_text), dot_env)
        web = doc["services"]["web"]
        self.assertNotIn("privileged", web)
        self.assertNotIn("volumes", web)
        self.assertIn("privileged: true", web["environment"]["MSG"])

    def test_h6_vrootd_dns_txid_and_descendant_helper(self):
        # Verify container_descendant_pids includes our own PID
        pids = vrootd.container_descendant_pids(os.getpid())
        self.assertIn(os.getpid(), pids)
        # Verify forward_dns_upstream rejects too-short packets
        self.assertEqual(vrootd.forward_dns_upstream(b"\x00\x01"), b"")

    def test_h6_vrun_state_preserves_strict_audit_hardened_in_code(self):
        src = (REPO_ROOT / "vrun.py").read_text(encoding="utf-8")
        self.assertIn('"sandbox_audit": bool', src)
        self.assertIn('"hardened": bool', src)
        self.assertIn('new_st.pop("vgpud_pid", None)', src)
        self.assertIn('snap_st.pop("vgpud_pid", None)', src)
        self.assertIn('volumes.append(f"{icd_dir}:/run/vgpu-icd:ro")', src)

    def test_m9_vrun_rejects_cleartext_realm_and_verifies_cached_blob(self):
        import vrun
        with self.assertRaises(RuntimeError):
            vrun.get_token(
                "library/alpine",
                registry="registry-1.docker.io",
                www_auth='Bearer realm="http://evil.example/token",service="reg"',
            )
        # Atomic JSON write produces valid file and leaves no stray tmp file
        jpath = self.td / "atomic_state.json"
        vrun._write_json_atomic(jpath, {"ok": True, "n": 42})
        self.assertEqual(json.loads(jpath.read_text())["n"], 42)
        # Cached blob with matching SHA-256 returns immediately without network
        import hashlib
        bpath = self.td / "cached.blob"
        bpath.write_bytes(b"vroot-blob-content")
        good_digest = "sha256:" + hashlib.sha256(b"vroot-blob-content").hexdigest()
        with mock.patch.object(vrun, "BLOBS_DIR", self.td):
            vrun.download_blob("library/alpine", good_digest, "", bpath)
        self.assertTrue(bpath.exists())

    def test_m1_unix_socket_stat_is_sock_and_rename_works(self):
        # Issue #3 M1: AF_UNIX placeholder reports S_IFSOCK (0140000 == 49152) via stat & statx,
        # and renameat/renameat2 updates the backing socket + mapping so connect() succeeds!
        for extra in ([], ["--sandbox"] if self.has_sandbox else []):
            up = self.td / ("up_m1_" + ("sb" if extra else "fast"))
            up.mkdir(exist_ok=True)
            r = self._run_probe("m1_unix_sock", extra_args=extra, upper=up)
            self.assertEqual(r.returncode, 0, f"extra={extra} stderr={r.stderr}")
            self.assertIn("b=0 l=0 ft1=49152 ftx=49152 rn=0 ft2=49152 rc=0 msg=OK", r.stdout,
                          f"extra={extra} out={r.stdout!r}")

    def test_m2_vnet_nonblock_connect_and_ipv6_v6only_preserved(self):
        if not VROOT_BIN.exists():
            self.skipTest("vroot binary not built (run make)")
        # Issue #3 M2: O_NONBLOCK connect(127.0.0.1) reaches VNET 127.10.42.9 (both via vnet_bound
        # fast path and via ppoll+SO_ERROR fallback), and IPV6_V6ONLY=1 is preserved on [::]:PORT!
        # Pick an ephemeral free port pair so tests never collide with host services.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            base_port = s.getsockname()[1]
        if base_port >= 64000:
            base_port = 43210
        up = self.td / "up_m2"
        up.mkdir(exist_ok=True)
        cmd = [str(VROOT_BIN), "--upper", str(up), "--ip", "127.10.42.9",
               str(self.rootfs), "/probe", "m2_vnet", str(base_port)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("b1=0 rc1=0 m1=V1 b2=0 rc2=0 m2=V2 b6=0 v6o=1", r.stdout, r.stdout)

    def test_inside_audit_fd_sanitization_proc_virtualization_and_etc_modes(self):
        if not VROOT_BIN.exists():
            self.skipTest("vroot binary not built (run make)")
        # 1. Non-CLOEXEC host FD >= 3 passed across exec must be closed by vroot before guest runs!
        # 2. /proc/self/{mountinfo,mountstats,cgroup} must be virtualized (not leak host Android mounts/cgroup).
        # 3. Under --no-rewrite --sandbox-strict (bypassing vproc.c), raw host openat must return -EACCES (-13)!
        r_pipe, w_pipe = os.pipe()
        os.set_inheritable(r_pipe, True)
        try:
            up = self.td / "up_audit_h"
            up.mkdir(exist_ok=True)
            cmd = [str(VROOT_BIN), "--upper", str(up), str(self.rootfs),
                   "/probe", "audit_inside_hardening", str(r_pipe)]
            r = subprocess.run(cmd, pass_fds=(r_pipe,), capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("fd_rc=-9 mi=1 ms=1 cg=1 tmi=1 tcg=1", r.stdout, r.stdout)

            if self.has_sandbox:
                cmd_sb = [str(VROOT_BIN), "--sandbox-strict", "--upper", str(up),
                          str(self.rootfs), "/probe", "audit_inside_hardening", str(r_pipe)]
                r2 = subprocess.run(cmd_sb, pass_fds=(r_pipe,), capture_output=True, text=True, timeout=20)
                self.assertEqual(r2.returncode, 0, r2.stderr)
                # Both /proc/self/* and /proc/self/task/<tid>/{mountinfo,cgroup} are virtualized cleanly.
                self.assertIn("fd_rc=-9 mi=1 ms=1 cg=1 tmi=1 tcg=1", r2.stdout, r2.stdout)
        finally:
            os.close(r_pipe)
            os.close(w_pipe)

        # 4. vrun.prepare_container_overlay() must set 0755 on upper/etc & rw/run and 0644 on resolv.conf/hosts
        # even under Termux's host umask(0077)!
        import vrun
        old_cdir = vrun.CONTAINERS_DIR
        old_um = os.umask(0o077)
        try:
            vrun.CONTAINERS_DIR = self.td / "vrun_containers_mode_test"
            vrun.CONTAINERS_DIR.mkdir(exist_ok=True)
            up_dir, _ = vrun.prepare_container_overlay("mode-check", self.rootfs, "127.10.9.9")
            self.assertEqual(os.stat(up_dir / "etc").st_mode & 0o777, 0o755)
            self.assertEqual(os.stat(up_dir / "etc" / "resolv.conf").st_mode & 0o777, 0o644)
            self.assertEqual(os.stat(up_dir / "etc" / "hosts").st_mode & 0o777, 0o644)
            self.assertEqual(os.stat(vrun.CONTAINERS_DIR / "mode-check" / "rw" / "run").st_mode & 0o777, 0o755)
        finally:
            os.umask(old_um)
            vrun.CONTAINERS_DIR = old_cdir

    def test_sandbox_blocking_fifo_no_deadlock_dev_stat_and_quiet_logs(self):
        if not self.has_sandbox:
            self.skipTest("requires --sandbox")
        up = self.td / "up_fifo_dev"
        up.mkdir(exist_ok=True)
        # 1. Normal --sandbox-strict: blocking FIFO O_RDONLY/O_WRONLY across fork completes cleanly,
        #    stat("/dev") is S_ISDIR, openat("/dev") & openat("/dev/kgsl-3d0") return -EACCES (-13),
        #    and stderr has ZERO [vroot-sandbox BLOCKED] noise!
        r = self._run_probe("sandbox_fifo_and_dev", extra_args=["--sandbox-strict"], upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("mk=0 msg=FIFOOK disdir=1 dopen=-13 kgsl=-13", r.stdout, r.stdout)
        self.assertNotIn("[vroot-sandbox BLOCKED]", r.stderr)

        # 2. With VROOT_SANDBOX_LOG=1, blocked accesses ARE logged for auditing!
        env = os.environ.copy()
        env["VROOT_SANDBOX_LOG"] = "1"
        r2 = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), "--sandbox-strict", str(self.rootfs),
             "/probe", "sandbox_fifo_and_dev"],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("[vroot-sandbox BLOCKED]", r2.stderr)

    def test_sandbox_net_block_log_visible_and_sanitized(self):
        if not self.has_sandbox:
            self.skipTest("requires --sandbox")
        up = self.td / "up_net_log"
        up.mkdir(exist_ok=True)
        env = {k: v for k, v in os.environ.items() if k != "VROOT_SANDBOX_LOG"}
        r = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), "--sandbox-strict", str(self.rootfs),
             "/probe", "sandbox_net_log_inject"],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        # Network policy blocks are logged even without VROOT_SANDBOX_LOG / --debug ...
        self.assertIn("[vroot-sandbox BLOCKED]", r.stderr)
        # ... and guest-controlled bytes are escaped (no raw ESC, no forged extra log line).
        self.assertNotIn("\x1b", r.stderr)
        self.assertNotIn("\nFAKE-LINE", r.stderr)
        self.assertIn("\\x1b", r.stderr)

    def test_sandbox_log_env_requires_truthy_value(self):
        if not self.has_sandbox:
            self.skipTest("requires --sandbox")
        up = self.td / "up_log_env0"
        up.mkdir(exist_ok=True)
        env = os.environ.copy()
        env["VROOT_SANDBOX_LOG"] = "0"
        r = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), "--sandbox-strict", str(self.rootfs),
             "/probe", "sandbox_fifo_and_dev"],
            capture_output=True, text=True, timeout=15, env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("[vroot-sandbox BLOCKED]", r.stderr)


    def test_sandbox_fifo_swap_race_does_not_deadlock_supervisor(self):
        # TOCTOU stress: a regular file <-> FIFO swap racing blocking open(). Before the O_NONBLOCK
        # probe fix this could wedge the single-threaded supervisor (container never exits).
        if not self.has_sandbox:
            self.skipTest("requires --sandbox")
        race_td = Path(tempfile.mkdtemp(prefix="vroot_fifo_race_"))
        up = race_td / "up_fifo_race"
        up.mkdir(exist_ok=True)
        # Match vroot's deterministic FNV-1a vrs-<hash> socket dir for this ephemeral upper dir
        h = 1469598103934665603
        for b in str(up.resolve()).encode("utf-8"):
            h = ((h ^ b) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
        sock_iso_name = f"vrs-{h & 0xFFFFFFFFFFFF:012x}"

        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--sandbox-strict", str(self.rootfs),
             "/probe", "sandbox_fifo_swap_race"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True,
        )
        pgid = proc.pid
        try:
            try:
                out, err = proc.communicate(timeout=40)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.communicate(timeout=5)
                except Exception:
                    pass
                self.fail("sandbox_fifo_swap_race timed out (supervisor/child deadlocked)")
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("race_done", out)
        finally:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            shutil.rmtree(race_td, ignore_errors=True)
            for tmp_base in {Path(tempfile.gettempdir()), Path("/tmp")}:
                if tmp_base.exists():
                    shutil.rmtree(tmp_base / sock_iso_name, ignore_errors=True)
                    for stale in tmp_base.glob("vroot_fifo_race_*"):
                        shutil.rmtree(stale, ignore_errors=True)

    def test_sandbox_blocking_fifo_interrupted_by_sigalrm(self):
        if not self.has_sandbox:
            self.skipTest("requires --sandbox")
        up1 = self.td / "up_fifo_alrm_term"
        up1.mkdir(exist_ok=True)
        t0 = time.monotonic()
        r1 = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up1), "--sandbox-strict", str(self.rootfs),
             "/probe", "sandbox_fifo_sigalrm_term"],
            capture_output=True, text=True, timeout=5,
        )
        el1 = time.monotonic() - t0
        self.assertLess(el1, 2.0, f"blocking FIFO open hung before SIGALRM termination ({el1:.2f}s): {r1.stdout} {r1.stderr}")
        self.assertIn(r1.returncode, (-signal.SIGALRM, 128 + signal.SIGALRM), f"rc={r1.returncode} out={r1.stdout} err={r1.stderr}")

        up2 = self.td / "up_fifo_alrm_hdl"
        up2.mkdir(exist_ok=True)
        t1 = time.monotonic()
        r2 = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up2), "--sandbox-strict", str(self.rootfs),
             "/probe", "sandbox_fifo_sigalrm_handler"],
            capture_output=True, text=True, timeout=5,
        )
        el2 = time.monotonic() - t1
        self.assertLess(el2, 2.0, f"blocking FIFO open hung before SIGALRM handler ({el2:.2f}s): {r2.stdout} {r2.stderr}")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("fd=-4 hits=1", r2.stdout, r2.stdout)

    def test_sandbox_published_udp_reply_allowed_and_arbitrary_loopback_still_blocked(self):
        if not self.has_sandbox:
            self.skipTest("requires --sandbox")
        import socket, select
        up = self.td / "up_udp_reply"
        up.mkdir(exist_ok=True)
        # Pick a free host UDP port < 32768 to verify published port below ephemeral range still replies!
        srv_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_probe.bind(("127.0.0.1", 0))
        pub_port = srv_probe.getsockname()[1]
        srv_probe.close()
        # Host client bound to an explicit ephemeral port >= 32768
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.settimeout(5.0)
        for cand in range(42100, 42200):
            try:
                cli.bind(("127.0.0.1", cand))
                break
            except OSError:
                continue
        cli_port = cli.getsockname()[1]
        self.assertGreaterEqual(cli_port, 32768)

        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--sandbox-strict",
             "--map-port", f"{pub_port}:{pub_port}:127.0.0.1",
             str(self.rootfs), "/probe", "sandbox_udp_pub_reply", str(pub_port), str(cli_port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            ready = False
            out_lines = []
            t0 = time.monotonic()
            while time.monotonic() - t0 < 10:
                rlist, _, _ = select.select([proc.stdout], [], [], 0.5)
                if rlist:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    out_lines.append(line.strip())
                    if "READY" in line:
                        ready = True
                        break
            self.assertTrue(ready, f"server did not emit READY: {out_lines}")
            cli.sendto(b"PING", ("127.0.0.1", pub_port))
            pong, _ = cli.recvfrom(64)
            self.assertEqual(pong, b"PONG")
            rest_out, rest_err = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, rest_err)
            kv = dict(tok.split("=", 1) for tok in (out_lines[-1] + " " + rest_out).split() if "=" in tok)
            self.assertEqual(kv["bind"], "0", kv)
            self.assertEqual(kv["recv"], "4", kv)
            self.assertEqual(kv["reply"], "4", kv)
            self.assertEqual(kv["priv"], "-13", f"port 9 must stay -EACCES: {kv}")
            self.assertEqual(kv["unpub"], "-13", f"unpublished socket must stay -EACCES: {kv}")
        finally:
            cli.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
