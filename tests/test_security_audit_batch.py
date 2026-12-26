#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for the 7 priority static-audit fixes on fix/security-audit-hardening:
#   - Item 4 (sandbox.c):    cmsg_len == 0 (infinite loop) & OOB cmsg_len in sendmsg()
#   - Item 3 (sandbox.c):    AF_UNIX connect()/bind() TOCTOU symlink race (unotif & ptrace)
#   - Item 5 (checkpoint.c): Socket restore whitelist, --no-net, abstract AF_UNIX, nested /vr-*
#   - Item 6 (sandbox.c):    Raw svc #0 openat("/proc/self/maps", "/proc/<pid>/maps", "/task/<tid>/maps")
#   - Item 2 (vgpud.c):      UPDATE_DESC_SETS > VGPU_DS_TRACK_MAX (16) fail-closed
#   - Item 1 (vgpud.c):      FREE_MEMORY invalidates bound buffers & ds_meta entries
#   - Item 8 (vgpud.c):      COPY/FILL/UPDATE require mem_id != 0; DISPATCH requires pipeline (& ds)
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
VGPUD_BIN = REPO_ROOT / "vgpud"


def _has_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _probe_kernel():
    if not VROOT_BIN.exists():
        return {}
    try:
        r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        return json.loads(r.stdout.strip())
    except Exception:
        return {}


def _can_start_vgpud():
    if not VGPUD_BIN.exists():
        return False
    with tempfile.TemporaryDirectory(prefix="vroot_aud_vgp_") as td:
        sock = Path(td) / "p.sock"
        p = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        ok = False
        try:
            for _ in range(30):
                if sock.exists():
                    ok = True
                    break
                if p.poll() is not None:
                    break
                time.sleep(0.05)
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        return ok


SANDBOX_PROBE_C = r"""
#include <stdint.h>
#include <stddef.h>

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

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void put_str(const char *s) { (void)sc6(64, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char b[32]; int i = 31; b[i] = 0;
    if (v == 0) { put_str("0"); return; }
    int neg = 0; unsigned long u = (unsigned long)v;
    if (v < 0) { neg = 1; u = 0UL - (unsigned long)v; }
    while (u > 0) { b[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (neg) b[--i] = '-';
    put_str(b + i);
}
static void append_str(char *dst, int *pos, const char *s) {
    while (*s) dst[(*pos)++] = *s++;
    dst[*pos] = 0;
}
static void append_u64(char *dst, int *pos, unsigned long v) {
    char t[24]; int n = 0;
    if (v == 0) { dst[(*pos)++] = '0'; dst[*pos] = 0; return; }
    while (v > 0) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0) dst[(*pos)++] = t[--n];
    dst[*pos] = 0;
}
static void zmem(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}
static void cmpy(void *d, const void *s, size_t n) {
    uint8_t *db = (uint8_t *)d;
    const uint8_t *sb = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) db[i] = sb[i];
}

struct k_cmsghdr {
    unsigned long cmsg_len;
    int cmsg_level;
    int cmsg_type;
};
struct k_iovec { void *iov_base; unsigned long iov_len; };
struct k_msghdr {
    void *msg_name;
    unsigned int msg_namelen;
    unsigned int _pad0;
    struct k_iovec *msg_iov;
    unsigned long msg_iovlen;
    void *msg_control;
    unsigned long msg_controllen;
    int msg_flags;
    int _pad1;
};
struct k_sun {
    uint16_t fam;
    char path[108];
};

static long raw_openat(const char *path) {
    long ret;
    __asm__ volatile(
        "mov x8, #56\n"
        "mov x0, #-100\n"
        "mov x1, %1\n"
        "mov x2, #0\n"
        "mov x3, #0\n"
        "svc #0\n"
        "mov %0, x0\n"
        : "=r"(ret)
        : "r"(path)
        : "x0", "x1", "x2", "x3", "x8", "memory"
    );
    return ret;
}

static void sleep_ms(long ms) {
    struct { long s; long ns; } ts = { ms / 1000, (ms % 1000) * 1000000L };
    (void)sc6(101, (long)&ts, 0, 0, 0, 0, 0);
}

static int run_main(int argc, char **argv) __attribute__((used));
int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "cmsg_bounds")) {
        int sv[2] = { -1, -1 };
        if (sc6(199 /* socketpair */, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, (long)sv, 0, 0) != 0) {
            return 10;
        }
        char payload = 'A';
        struct k_iovec iov = { &payload, 1 };
        uint8_t cbuf[64];
        struct k_msghdr mh;

        // 1) cmsg_len = 0 (previously triggered infinite loop in Bionic CMSG_NXTHDR!)
        zmem(cbuf, sizeof(cbuf));
        zmem(&mh, sizeof(mh));
        mh.msg_iov = &iov; mh.msg_iovlen = 1;
        mh.msg_control = cbuf; mh.msg_controllen = 32;
        struct k_cmsghdr *c = (struct k_cmsghdr *)cbuf;
        c->cmsg_len = 0; c->cmsg_level = 1; c->cmsg_type = 1;
        long r_zero = sc6(211 /* sendmsg */, sv[0], (long)&mh, 0, 0, 0, 0);

        // 2) cmsg_len = 1<<20 on first header (OOB beyond msg_controllen)
        zmem(cbuf, sizeof(cbuf));
        c->cmsg_len = (1UL << 20); c->cmsg_level = 1; c->cmsg_type = 1;
        long r_oob1 = sc6(211, sv[0], (long)&mh, 0, 0, 0, 0);

        // 3) Valid first header + second header with huge cmsg_len near buffer end
        zmem(cbuf, sizeof(cbuf));
        mh.msg_controllen = 64;
        struct k_cmsghdr *c1 = (struct k_cmsghdr *)cbuf;
        c1->cmsg_len = 16; c1->cmsg_level = 1; c1->cmsg_type = 99;
        struct k_cmsghdr *c2 = (struct k_cmsghdr *)(cbuf + 16);
        c2->cmsg_len = (1UL << 20); c2->cmsg_level = 1; c2->cmsg_type = 1;
        long r_oob2 = sc6(211, sv[0], (long)&mh, 0, 0, 0, 0);

        // 4) Valid cmsg_len = sizeof(cmsghdr)-1 (8 bytes)
        zmem(cbuf, sizeof(cbuf));
        mh.msg_controllen = 32;
        c->cmsg_len = 8; c->cmsg_level = 1; c->cmsg_type = 1;
        long r_short = sc6(211, sv[0], (long)&mh, 0, 0, 0, 0);

        // 5) Valid SCM_RIGHTS sendmsg MUST still succeed and supervisor must remain alive!
        int pfd[2] = { -1, -1 };
        (void)sc6(59 /* pipe2 */, (long)pfd, 0, 0, 0, 0, 0);
        zmem(cbuf, sizeof(cbuf));
        mh.msg_controllen = 24;
        c->cmsg_len = 20; c->cmsg_level = 1; c->cmsg_type = 1;
        cmpy(cbuf + 16, &pfd[0], sizeof(int));
        long r_valid = sc6(211, sv[0], (long)&mh, 0, 0, 0, 0);

        put_str("r_zero="); put_i64(r_zero);
        put_str(" r_oob1="); put_i64(r_oob1);
        put_str(" r_oob2="); put_i64(r_oob2);
        put_str(" r_short="); put_i64(r_short);
        put_str(" r_valid="); put_i64(r_valid);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "proc_maps_raw")) {
        long pid = sc6(172 /* getpid */, 0, 0, 0, 0, 0, 0);
        long tid = sc6(178 /* gettid */, 0, 0, 0, 0, 0, 0);
        long r_self = raw_openat("/proc/self/maps");
        char p_pid[64], p_tid[96];
        int k = 0;
        append_str(p_pid, &k, "/proc/"); append_u64(p_pid, &k, (unsigned long)pid); append_str(p_pid, &k, "/maps");
        long r_pid = raw_openat(p_pid);
        k = 0;
        append_str(p_tid, &k, "/proc/self/task/"); append_u64(p_tid, &k, (unsigned long)tid); append_str(p_tid, &k, "/maps");
        long r_tid = raw_openat(p_tid);
        long r_virt = sc6(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
        long r_rdwr = sc6(56, -100, (long)"/proc/self/maps", 2 /* O_RDWR */, 0, 0, 0);
        long r_pid1 = sc6(56, -100, (long)"/proc/1/maps", 0 /* O_RDONLY */, 0, 0, 0);

        long fds[4] = { r_self, r_pid, r_tid, r_virt };
        int host_leak = 0;
        int virt_seen = 0;
        for (int fi = 0; fi < 4; fi++) {
            if (fds[fi] < 0) continue;
            char buf[8192];
            long n = sc6(63 /* read */, fds[fi], (long)buf, sizeof(buf) - 1, 0, 0, 0);
            if (n > 0) {
                buf[n] = 0;
                const char *needles[3] = { "/data/data", "com.termux", "vroot-exp" };
                for (int ni = 0; ni < 3; ni++) {
                    size_t nl = slen(needles[ni]);
                    for (long off = 0; off + (long)nl <= n; off++) {
                        int m = 1;
                        for (size_t j = 0; j < nl; j++) {
                            if (buf[off + (long)j] != needles[ni][j]) { m = 0; break; }
                        }
                        if (m) host_leak = 1;
                    }
                }
                const char *prb = "/probe";
                for (long off = 0; off + 6 <= n; off++) {
                    int m = 1;
                    for (int j = 0; j < 6; j++) {
                        if (buf[off + j] != prb[j]) { m = 0; break; }
                    }
                    if (m) virt_seen = 1;
                }
            }
            (void)sc6(57, fds[fi], 0, 0, 0, 0, 0);
        }
        if (r_rdwr >= 0) (void)sc6(57, r_rdwr, 0, 0, 0, 0, 0);
        if (r_pid1 >= 0) (void)sc6(57, r_pid1, 0, 0, 0, 0, 0);
        put_str("host_leak="); put_i64(host_leak);
        put_str(" virt="); put_i64((r_virt >= 0 && virt_seen) ? 1 : 0);
        put_str(" r_rdwr="); put_i64(r_rdwr);
        put_str(" r_pid1="); put_i64(r_pid1);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "unix_toctou") && argc >= 3) {
        const char *host_sock = argv[2];
        const char *sub_dir = "/tmp/ux_d";
        const char *ok_sock = "/tmp/ux_ok/s.sock";
        const char *lnk_sock = "/tmp/ux_lnk.sock";
        (void)sc6(34 /* mkdirat */, -100, (long)"/tmp/ux_ok", 0755, 0, 0, 0);
        (void)sc6(34, -100, (long)sub_dir, 0755, 0, 0, 0);

        // 1) Normal bind + connect inside /tmp must work
        int srv = (int)sc6(198, 1, 1, 0, 0, 0, 0);
        struct k_sun su;
        zmem(&su, sizeof(su));
        su.fam = 1;
        int k = 0; append_str(su.path, &k, ok_sock);
        long r_bind = sc6(200 /* bind */, srv, (long)&su, (long)(2 + k + 1), 0, 0, 0);
        long r_lis = sc6(201 /* listen */, srv, 8, 0, 0, 0, 0);
        int cli = (int)sc6(198, 1, 1, 0, 0, 0, 0);
        long r_conn = sc6(203 /* connect */, cli, (long)&su, (long)(2 + k + 1), 0, 0, 0);
        (void)sc6(57, cli, 0, 0, 0, 0, 0);
        (void)sc6(57, srv, 0, 0, 0, 0, 0);

        // 2) Connect to symlink pointing outside sandbox to host_sock -> MUST fail (-EACCES)
        (void)sc6(36 /* symlinkat */, (long)host_sock, -100, (long)lnk_sock, 0, 0, 0);
        struct k_sun sl;
        zmem(&sl, sizeof(sl));
        sl.fam = 1;
        k = 0; append_str(sl.path, &k, lnk_sock);
        int c2 = (int)sc6(198, 1, 1, 0, 0, 0, 0);
        long r_sym_conn = sc6(203, c2, (long)&sl, (long)(2 + k + 1), 0, 0, 0);
        (void)sc6(57, c2, 0, 0, 0, 0, 0);

        // 3) Bind onto symlink -> MUST fail (never follow symlink to host!)
        int s2 = (int)sc6(198, 1, 1, 0, 0, 0, 0);
        long r_sym_bind = sc6(200, s2, (long)&sl, (long)(2 + k + 1), 0, 0, 0);
        (void)sc6(57, s2, 0, 0, 0, 0, 0);

        // 4) Race loop: child swaps /tmp/ux_swap between real sock dir and symlink to host_sock parent
        const char *swap_lnk = "/tmp/ux_swap";
        const char *target = "/tmp/ux_swap/s.sock";
        (void)sc6(34, -100, (long)"/tmp/ux_real", 0755, 0, 0, 0);
        int sreal = (int)sc6(198, 1, 1 | 2048 /* SOCK_NONBLOCK */, 0, 0, 0, 0);
        struct k_sun sr;
        zmem(&sr, sizeof(sr)); sr.fam = 1;
        k = 0; append_str(sr.path, &k, "/tmp/ux_real/s.sock");
        (void)sc6(200, sreal, (long)&sr, (long)(2 + k + 1), 0, 0, 0);
        (void)sc6(201, sreal, 64, 0, 0, 0, 0);

        // Parent dir of host_sock
        char host_dir[128];
        int hlen = (int)slen(host_sock);
        while (hlen > 0 && host_sock[hlen - 1] != '/') hlen--;
        if (hlen > 1) hlen--;
        for (int i = 0; i < hlen; i++) host_dir[i] = host_sock[i];
        host_dir[hlen] = 0;

        long child = sc6(220 /* clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (child == 0) {
            for (int i = 0; i < 400; i++) {
                (void)sc6(35 /* unlinkat */, -100, (long)swap_lnk, 0, 0, 0, 0);
                (void)sc6(36 /* symlinkat */, (long)"/tmp/ux_real", -100, (long)swap_lnk, 0, 0, 0);
                (void)sc6(35, -100, (long)swap_lnk, 0, 0, 0, 0);
                (void)sc6(36, (long)host_dir, -100, (long)swap_lnk, 0, 0, 0);
            }
            sc6(94, 0, 0, 0, 0, 0, 0);
        }
        struct k_sun st;
        zmem(&st, sizeof(st)); st.fam = 1;
        k = 0; append_str(st.path, &k, target);
        for (int i = 0; i < 300; i++) {
            int cx = (int)sc6(198, 1, 1 | 2048 /* SOCK_NONBLOCK */, 0, 0, 0, 0);
            if (cx >= 0) {
                (void)sc6(203, cx, (long)&st, (long)(2 + k + 1), 0, 0, 0);
                (void)sc6(57, cx, 0, 0, 0, 0, 0);
            }
            int ac;
            while ((ac = (int)sc6(202 /* accept */, sreal, 0, 0, 0, 0, 0)) >= 0)
                (void)sc6(57, ac, 0, 0, 0, 0, 0);
        }
        int wst = 0;
        (void)sc6(260 /* wait4 */, child, (long)&wst, 0, 0, 0, 0);
        int ac;
        while ((ac = (int)sc6(202 /* accept */, sreal, 0, 0, 0, 0, 0)) >= 0)
            (void)sc6(57, ac, 0, 0, 0, 0, 0);
        (void)sc6(57, sreal, 0, 0, 0, 0, 0);

        put_str("bind="); put_i64(r_bind);
        put_str(" lis="); put_i64(r_lis);
        put_str(" conn="); put_i64(r_conn);
        put_str(" sym_conn="); put_i64(r_sym_conn);
        put_str(" sym_bind="); put_i64(r_sym_bind);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "ckpt_socks")) {
        int ts = (int)sc6(198, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
        struct { uint16_t fam; uint16_t port; uint32_t addr; uint8_t z[8]; } sin;
        zmem(&sin, sizeof(sin));
        sin.fam = 2;
        sin.addr = 0x0100007fU;
        sin.port = 0;
        if (sc6(200, ts, (long)&sin, 16, 0, 0, 0) != 0) return 21;
        if (sc6(201, ts, 8, 0, 0, 0, 0) != 0) return 22;

        int us = (int)sc6(198, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
        struct k_sun su;
        zmem(&su, sizeof(su)); su.fam = 1;
        int k = 0; append_str(su.path, &k, "/tmp/ck_ok.sock");
        if (sc6(200, us, (long)&su, (long)(2 + k + 1), 0, 0, 0) != 0) return 23;
        if (sc6(201, us, 8, 0, 0, 0, 0) != 0) return 24;

        long rf = sc6(56, -100, (long)"/tmp/ck_s_ready", 0101 | 01000, 0644, 0, 0);
        if (rf >= 0) { (void)sc6(64, rf, (long)"R\n", 2, 0, 0, 0); (void)sc6(57, rf, 0, 0, 0, 0, 0); }

        for (int i = 0; i < 600; i++) {
            long go = sc6(56, -100, (long)"/tmp/ck_s_go", 0, 0, 0, 0);
            if (go >= 0) {
                (void)sc6(57, go, 0, 0, 0, 0, 0);
                put_str("SOCK_RESTORE_OK\n");
                return 0;
            }
            sleep_ms(15);
        }
        return 29;
    }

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

VGPUD_AUDIT_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "vgpu_proto.h"

struct spv_buf { uint32_t w[1024]; size_t n; };
static void spv_op(struct spv_buf *b, uint16_t op, uint16_t wc) { b->w[b->n++] = ((uint32_t)wc << 16) | op; }
static void spv_u32(struct spv_buf *b, uint32_t v) { b->w[b->n++] = v; }

// Minimal valid compute shader with 0 descriptors (push-constant-only / nop)
static void build_spv_nop(struct spv_buf *b) {
    b->n = 0;
    spv_u32(b, 0x07230203U); spv_u32(b, 0x00010000U); spv_u32(b, 0); spv_u32(b, 8); spv_u32(b, 0);
    spv_op(b, 17, 2); spv_u32(b, 1);              // OpCapability Shader
    spv_op(b, 14, 3); spv_u32(b, 0); spv_u32(b, 1); // OpMemoryModel Logical GLSL450
    spv_op(b, 15, 5); spv_u32(b, 5); spv_u32(b, 4); spv_u32(b, 0x6e69616dU); spv_u32(b, 0); // OpEntryPoint GLCompute %4 "main"
    spv_op(b, 16, 6); spv_u32(b, 4); spv_u32(b, 17); spv_u32(b, 1); spv_u32(b, 1); spv_u32(b, 1); // LocalSize 1,1,1
    spv_op(b, 19, 2); spv_u32(b, 2);              // OpTypeVoid
    spv_op(b, 33, 3); spv_u32(b, 3); spv_u32(b, 2); // OpTypeFunction %3 %2
    spv_op(b, 54, 5); spv_u32(b, 2); spv_u32(b, 4); spv_u32(b, 0); spv_u32(b, 3); // OpFunction
    spv_op(b, 248, 2); spv_u32(b, 5);             // OpLabel
    spv_op(b, 253, 1);                            // OpReturn
    spv_op(b, 56, 1);                             // OpFunctionEnd
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += (size_t)w; n -= (size_t)w;
    }
    return 0;
}
static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += (size_t)r; n -= (size_t)r;
    }
    return 0;
}
static int read_all_fd(int fd, void *buf, size_t n, int *out_fd) {
    if (out_fd) *out_fd = -1;
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        struct iovec iov = { p + got, n - got };
        uint8_t cbuf[64];
        memset(cbuf, 0, sizeof(cbuf));
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = &iov; mh.msg_iovlen = 1;
        mh.msg_control = cbuf; mh.msg_controllen = sizeof(cbuf);
        ssize_t r = recvmsg(fd, &mh, MSG_CMSG_CLOEXEC);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        if (out_fd && *out_fd < 0) {
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    memcpy(out_fd, CMSG_DATA(cm), sizeof(int));
                    break;
                }
            }
        }
        got += (size_t)r;
    }
    return 0;
}
static int rpc_call(int fd, uint32_t op, const void *req, uint32_t rlen,
                    void *resp, uint32_t rcap, int32_t *st_out, int *fd_out) {
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, op, rlen, 0 };
    if (write_all(fd, &h, sizeof(h)) != 0) return -1;
    if (rlen > 0 && write_all(fd, req, rlen) != 0) return -1;
    struct vgpu_vk_hdr rh;
    if (read_all_fd(fd, &rh, sizeof(rh), fd_out) != 0) return -1;
    if (rh.magic != VGPU_VK_MAGIC || rh.opcode != op) return -1;
    if (st_out) *st_out = rh.status;
    if (rh.payload_len > 0) {
        uint32_t rd = (resp && rh.payload_len <= rcap) ? rh.payload_len : 0;
        if (rd > 0 && read_all(fd, resp, rd) != 0) return -1;
        uint32_t rem = rh.payload_len - rd;
        uint8_t sink[256];
        while (rem > 0) {
            uint32_t ch = rem > sizeof(sink) ? sizeof(sink) : rem;
            if (read_all(fd, sink, ch) != 0) return -1;
            rem -= ch;
        }
    }
    return 0;
}
static int submit_stream(int fd, uint64_t dev, uint64_t q, const void *stream, uint32_t slen, int32_t *st) {
    uint8_t buf[4096];
    struct vgpu_vk_queue_submit_req sr = { dev, q, 0, slen, 0 };
    memcpy(buf, &sr, sizeof(sr));
    if (slen > 0) memcpy(buf + sizeof(sr), stream, slen);
    return rpc_call(fd, VGPU_VK_OP_QUEUE_SUBMIT, buf, (uint32_t)sizeof(sr) + slen, NULL, 0, st, NULL);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", argv[1]);
    if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) return 3;

    int32_t st = -1;
    struct vgpu_vk_hello_req hreq = { VGPU_VK_PROTO_VER, 0 };
    struct vgpu_vk_hello_resp hresp;
    if (rpc_call(fd, VGPU_VK_OP_HELLO, &hreq, sizeof(hreq), &hresp, sizeof(hresp), &st, NULL) != 0 || st != 0) return 4;

    struct vgpu_vk_create_inst_req ci = { (1U << 22) | (2U << 12), 0 };
    struct vgpu_vk_create_inst_resp cir;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_INSTANCE, &ci, sizeof(ci), &cir, sizeof(cir), &st, NULL) != 0 || st != 0) return 5;

    struct vgpu_vk_id_req idr = { cir.inst_id };
    struct vgpu_vk_enum_phys_resp epr;
    if (rpc_call(fd, VGPU_VK_OP_ENUM_PHYS_DEVS, &idr, sizeof(idr), &epr, sizeof(epr), &st, NULL) != 0 || st != 0 || epr.count == 0) return 6;
    uint64_t pd = epr.phys_ids[0];

    struct vgpu_vk_id_req pdr = { pd };
    struct vgpu_vk_mem_props_resp mpr;
    if (rpc_call(fd, VGPU_VK_OP_GET_PHYS_MEM_PROPS, &pdr, sizeof(pdr), &mpr, sizeof(mpr), &st, NULL) != 0 || st != 0) return 7;
    uint32_t mt_cnt = *(const uint32_t *)mpr.raw_mem_props;
    uint32_t hv_mt = 0;
    for (uint32_t i = 0; i < mt_cnt && i < 32; i++) {
        uint32_t pf = *(const uint32_t *)(mpr.raw_mem_props + 4 + i * 8);
        if ((pf & 0x6U) == 0x6U) { hv_mt = i; break; }
    }

    struct vgpu_vk_create_dev_req cd = { pd, 0, 1, 0, 0 };
    struct vgpu_vk_create_dev_resp cdr;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_DEVICE, &cd, sizeof(cd), &cdr, sizeof(cdr), &st, NULL) != 0 || st != 0) return 8;
    uint64_t dev = cdr.device_id;

    struct vgpu_vk_get_queue_req gq = { dev, 0, 0 };
    struct vgpu_vk_id_resp gqr;
    if (rpc_call(fd, VGPU_VK_OP_GET_DEVICE_QUEUE, &gq, sizeof(gq), &gqr, sizeof(gqr), &st, NULL) != 0 || st != 0) return 9;
    uint64_t q = gqr.id;

    // Create 18 buffers: 17 bound (0..16), 1 unbound (17)
    uint64_t bufs[18], mems[17];
    for (int i = 0; i < 18; i++) {
        struct vgpu_vk_create_buf_req cb = { dev, 256, 0x20U | 0x3U /* STORAGE|SRC|DST */, 0, 0, 0 };
        struct vgpu_vk_create_buf_resp cbr;
        if (rpc_call(fd, VGPU_VK_OP_CREATE_BUFFER, &cb, sizeof(cb), &cbr, sizeof(cbr), &st, NULL) != 0 || st != 0) return 10;
        bufs[i] = cbr.buffer_id;
        if (i < 17) {
            struct vgpu_vk_handle_req mrr = { dev, bufs[i] };
            struct vgpu_vk_mem_req_resp mr;
            if (rpc_call(fd, VGPU_VK_OP_GET_BUFFER_MEM_REQ, &mrr, sizeof(mrr), &mr, sizeof(mr), &st, NULL) != 0 || st != 0) return 11;
            uint32_t use_mt = (mr.memory_type_bits & (1U << hv_mt)) ? hv_mt : (uint32_t)__builtin_ctz(mr.memory_type_bits);
            struct vgpu_vk_alloc_mem_req am = { dev, mr.size, use_mt, 0 };
            struct vgpu_vk_alloc_mem_resp amr;
            int mfd = -1;
            if (rpc_call(fd, VGPU_VK_OP_ALLOCATE_MEMORY, &am, sizeof(am), &amr, sizeof(amr), &st, &mfd) != 0 || st != 0) return 12;
            if (mfd >= 0) close(mfd);
            mems[i] = amr.mem_id;
            struct vgpu_vk_bind_buf_mem_req bb = { dev, bufs[i], mems[i], 0 };
            if (rpc_call(fd, VGPU_VK_OP_BIND_BUFFER_MEMORY, &bb, sizeof(bb), NULL, 0, &st, NULL) != 0 || st != 0) return 13;
        }
    }

    // Create DSL (17 storage buffer bindings), PipelineLayout (1 set), PipelineLayout (0 sets), Pool, DS, 2 pipelines
    uint8_t dsl_buf[sizeof(struct vgpu_vk_create_dsl_req) + 17 * sizeof(struct vgpu_vk_dsl_binding)];
    struct vgpu_vk_create_dsl_req dslr = { dev, 0, 17 };
    memcpy(dsl_buf, &dslr, sizeof(dslr));
    for (uint32_t i = 0; i < 17; i++) {
        struct vgpu_vk_dsl_binding b = { i, 7, 1, 0x20U };
        memcpy(dsl_buf + sizeof(dslr) + i * sizeof(b), &b, sizeof(b));
    }
    struct vgpu_vk_id_resp dsl_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, dsl_buf, sizeof(dsl_buf), &dsl_id, sizeof(dsl_id), &st, NULL) != 0 || st != 0) return 14;

    uint8_t pl1_buf[sizeof(struct vgpu_vk_create_pipe_layout_req) + sizeof(uint64_t)];
    struct vgpu_vk_create_pipe_layout_req pl1r = { dev, 0, 1, 0, 0 };
    memcpy(pl1_buf, &pl1r, sizeof(pl1r));
    memcpy(pl1_buf + sizeof(pl1r), &dsl_id.id, sizeof(uint64_t));
    struct vgpu_vk_id_resp pl1_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, pl1_buf, sizeof(pl1_buf), &pl1_id, sizeof(pl1_id), &st, NULL) != 0 || st != 0) return 15;

    struct vgpu_vk_create_pipe_layout_req pl0r = { dev, 0, 0, 0, 0 };
    struct vgpu_vk_id_resp pl0_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, &pl0r, sizeof(pl0r), &pl0_id, sizeof(pl0_id), &st, NULL) != 0 || st != 0) return 16;

    struct spv_buf spv;
    build_spv_nop(&spv);
    uint8_t sm_buf[sizeof(struct vgpu_vk_create_shader_req) + sizeof(spv.w)];
    uint32_t spv_bytes = (uint32_t)(spv.n * 4);
    struct vgpu_vk_create_shader_req smr = { dev, spv_bytes, 0 };
    memcpy(sm_buf, &smr, sizeof(smr));
    memcpy(sm_buf + sizeof(smr), spv.w, spv_bytes);
    struct vgpu_vk_id_resp sm_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_SHADER_MODULE, sm_buf, sizeof(smr) + spv_bytes, &sm_id, sizeof(sm_id), &st, NULL) != 0 || st != 0) return 17;

    struct vgpu_vk_create_compute_pipe_req cp1 = { dev, sm_id.id, pl1_id.id, 0, 0, 0, 0, "main" };
    struct vgpu_vk_id_resp pipe1_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_COMPUTE_PIPELINE, &cp1, sizeof(cp1), &pipe1_id, sizeof(pipe1_id), &st, NULL) != 0 || st != 0) return 18;

    struct vgpu_vk_create_compute_pipe_req cp0 = { dev, sm_id.id, pl0_id.id, 0, 0, 0, 0, "main" };
    struct vgpu_vk_id_resp pipe0_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_COMPUTE_PIPELINE, &cp0, sizeof(cp0), &pipe0_id, sizeof(pipe0_id), &st, NULL) != 0 || st != 0) return 19;

    struct { struct vgpu_vk_create_desc_pool_req r; struct vgpu_vk_desc_pool_size ps; } dp = {
        { dev, 0, 2, 1, 0 }, { 7, 34 }
    };
    struct vgpu_vk_id_resp dp_id;
    if (rpc_call(fd, VGPU_VK_OP_CREATE_DESC_POOL, &dp, sizeof(dp), &dp_id, sizeof(dp_id), &st, NULL) != 0 || st != 0) return 20;

    struct { struct vgpu_vk_alloc_desc_sets_req r; uint64_t l; } ads = {
        { dev, dp_id.id, 1, 0 }, dsl_id.id
    };
    uint64_t ds_id = 0;
    if (rpc_call(fd, VGPU_VK_OP_ALLOC_DESC_SETS, &ads, sizeof(ads), &ds_id, sizeof(ds_id), &st, NULL) != 0 || st != 0 || ds_id == 0) return 21;

    // --- ITEM 2: 17 distinct bindings must be REJECTED fail-closed (both 17-batch and 16+1) ---
    uint8_t u17[sizeof(struct vgpu_vk_update_desc_sets_req) + 17 * sizeof(struct vgpu_vk_write_desc_buf)];
    struct vgpu_vk_update_desc_sets_req ur17 = { dev, 17, 0 };
    memcpy(u17, &ur17, sizeof(ur17));
    for (uint32_t i = 0; i < 17; i++) {
        struct vgpu_vk_write_desc_buf w = { ds_id, bufs[i], 0, UINT64_MAX, i, 0, 7, 0 };
        memcpy(u17 + sizeof(ur17) + i * sizeof(w), &w, sizeof(w));
    }
    int32_t st_u17_batch = 0;
    if (rpc_call(fd, VGPU_VK_OP_UPDATE_DESC_SETS, u17, sizeof(u17), NULL, 0, &st_u17_batch, NULL) != 0) return 22;

    // 16 bindings MUST succeed
    struct vgpu_vk_update_desc_sets_req ur16 = { dev, 16, 0 };
    memcpy(u17, &ur16, sizeof(ur16));
    int32_t st_u16 = -1;
    if (rpc_call(fd, VGPU_VK_OP_UPDATE_DESC_SETS, u17, sizeof(ur16) + 16 * sizeof(struct vgpu_vk_write_desc_buf), NULL, 0, &st_u16, NULL) != 0) return 23;

    // Replacing existing binding #0 MUST still succeed
    struct { struct vgpu_vk_update_desc_sets_req r; struct vgpu_vk_write_desc_buf w; } urep = {
        { dev, 1, 0 }, { ds_id, bufs[0], 0, UINT64_MAX, 0, 0, 7, 0 }
    };
    int32_t st_urep = -1;
    if (rpc_call(fd, VGPU_VK_OP_UPDATE_DESC_SETS, &urep, sizeof(urep), NULL, 0, &st_urep, NULL) != 0) return 24;

    // Adding 17th binding MUST fail closed!
    struct { struct vgpu_vk_update_desc_sets_req r; struct vgpu_vk_write_desc_buf w; } u17_one = {
        { dev, 1, 0 }, { ds_id, bufs[16], 0, UINT64_MAX, 16, 0, 7, 0 }
    };
    int32_t st_u17_one = 0;
    if (rpc_call(fd, VGPU_VK_OP_UPDATE_DESC_SETS, &u17_one, sizeof(u17_one), NULL, 0, &st_u17_one, NULL) != 0) return 25;

    // --- ITEM 8: Unbound buffer (mem_id == 0) rejected on COPY/FILL/UPDATE ---
    int32_t st_copy_src = 0, st_copy_dst = 0, st_fill = 0, st_upd = 0;
    {
        struct { struct vgpu_cmd_copy_buffer c; struct vgpu_cmd_copy_region r; } p = {
            { { VGPU_CMD_COPY_BUFFER, sizeof(p) }, bufs[17], bufs[0], 1, 0 }, { 0, 0, 64 }
        };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_copy_src) != 0) return 26;
        p.c.src_buffer_id = bufs[0]; p.c.dst_buffer_id = bufs[17];
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_copy_dst) != 0) return 27;
    }
    {
        struct vgpu_cmd_fill_buffer p = { { VGPU_CMD_FILL_BUFFER, sizeof(p) }, bufs[17], 0, 64, 0x11223344U, 0 };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_fill) != 0) return 28;
    }
    {
        struct { struct vgpu_cmd_update_buffer c; uint32_t d[2]; } p = {
            { { VGPU_CMD_UPDATE_BUFFER, sizeof(p) }, bufs[17], 0, 8, 0 }, { 1, 2 }
        };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_upd) != 0) return 29;
    }

    // --- ITEM 8: DISPATCH without pipeline, and with set-requiring pipeline without desc set ---
    int32_t st_disp_nopipe = 0, st_disp_nods = 0, st_disp_pc_ok = -1, st_disp_ds_ok = -1;
    {
        struct vgpu_cmd_dispatch d = { { VGPU_CMD_DISPATCH, sizeof(d) }, 1, 1, 1, 0 };
        if (submit_stream(fd, dev, q, &d, sizeof(d), &st_disp_nopipe) != 0) return 30;
    }
    {
        struct { struct vgpu_cmd_bind_pipeline bp; struct vgpu_cmd_dispatch d; } p = {
            { { VGPU_CMD_BIND_PIPELINE, sizeof(p.bp) }, pipe1_id.id, 1, 0 },
            { { VGPU_CMD_DISPATCH, sizeof(p.d) }, 1, 1, 1, 0 }
        };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_disp_nods) != 0) return 31;
    }
    {
        struct { struct vgpu_cmd_bind_pipeline bp; struct vgpu_cmd_dispatch d; } p = {
            { { VGPU_CMD_BIND_PIPELINE, sizeof(p.bp) }, pipe0_id.id, 1, 0 },
            { { VGPU_CMD_DISPATCH, sizeof(p.d) }, 1, 1, 1, 0 }
        };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_disp_pc_ok) != 0) return 32;
    }
    {
        struct {
            struct vgpu_cmd_bind_pipeline bp;
            struct vgpu_cmd_bind_desc_sets bd;
            uint64_t sid;
            struct vgpu_cmd_dispatch d;
        } p = {
            { { VGPU_CMD_BIND_PIPELINE, sizeof(p.bp) }, pipe1_id.id, 1, 0 },
            { { VGPU_CMD_BIND_DESC_SETS, sizeof(p.bd) + 8 }, pl1_id.id, 1, 0, 1, 0 },
            ds_id,
            { { VGPU_CMD_DISPATCH, sizeof(p.d) }, 1, 1, 1, 0 }
        };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_disp_ds_ok) != 0) return 33;
    }

    // --- ITEM 1: FREE_MEMORY(mems[0]) invalidates bufs[0] and ds_meta on ds_id ---
    struct vgpu_vk_handle_req fm = { dev, mems[0] };
    int32_t st_fm = -1;
    if (rpc_call(fd, VGPU_VK_OP_FREE_MEMORY, &fm, sizeof(fm), NULL, 0, &st_fm, NULL) != 0) return 34;

    int32_t st_after_free_fill = 0, st_after_free_ds = 0;
    {
        struct vgpu_cmd_fill_buffer p = { { VGPU_CMD_FILL_BUFFER, sizeof(p) }, bufs[0], 0, 64, 0, 0 };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_after_free_fill) != 0) return 35;
    }
    {
        struct {
            struct vgpu_cmd_bind_pipeline bp;
            struct vgpu_cmd_bind_desc_sets bd;
            uint64_t sid;
            struct vgpu_cmd_dispatch d;
        } p = {
            { { VGPU_CMD_BIND_PIPELINE, sizeof(p.bp) }, pipe1_id.id, 1, 0 },
            { { VGPU_CMD_BIND_DESC_SETS, sizeof(p.bd) + 8 }, pl1_id.id, 1, 0, 1, 0 },
            ds_id,
            { { VGPU_CMD_DISPATCH, sizeof(p.d) }, 1, 1, 1, 0 }
        };
        if (submit_stream(fd, dev, q, &p, sizeof(p), &st_after_free_ds) != 0) return 36;
    }

    printf("u17_batch=%d u16=%d urep=%d u17_one=%d "
           "copy_src=%d copy_dst=%d fill_unb=%d upd_unb=%d "
           "disp_nopipe=%d disp_nods=%d disp_pc_ok=%d disp_ds_ok=%d "
           "fm=%d after_free_fill=%d after_free_ds=%d\n",
           st_u17_batch, st_u16, st_urep, st_u17_one,
           st_copy_src, st_copy_dst, st_fill, st_upd,
           st_disp_nopipe, st_disp_nods, st_disp_pc_ok, st_disp_ds_ok,
           st_fm, st_after_free_fill, st_after_free_ds);
    close(fd);
    return 0;
}
"""


def _parse_kv(s: str) -> dict:
    out = {}
    for tok in s.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _recompute_ckpt_crc32(raw: bytearray) -> bytes:
    import vrun  # noqa: E402
    crc_off = vrun.CKPT_V5_HDR_SZ - 4
    struct.pack_into("<I", raw, crc_off, 0)
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    struct.pack_into("<I", raw, crc_off, crc)
    return bytes(raw)


def _find_ckpt_sock_table_offset(raw: bytes):
    hdr_fmt = "<Q8I"
    magic, ver, thr_c, _vma_c, _isl_c, _fd_c, pipe_c, sock_c, _epoll_c = struct.unpack_from(hdr_fmt, raw, 0)
    if magic != 0x3154504B435256 or ver not in (6, 7):
        raise ValueError(f"unexpected ckpt header magic={magic:#x} ver={ver}")
    import vrun  # noqa: E402
    ext_sz = vrun.CKPT_V7_EXT_SZ if ver >= 7 else vrun.CKPT_V6_EXT_SZ
    off = vrun.CKPT_V5_HDR_SZ + ext_sz + thr_c * vrun.CKPT_V5_THREAD_SZ + pipe_c * vrun.CKPT_V5_PIPE_SZ
    return off, sock_c, vrun.CKPT_V5_SOCK_SZ


class TestSecurityAuditBatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _has_cc()
        cls.kprobe = _probe_kernel()
        cls.has_unotif = bool(cls.kprobe.get("user_notif") and cls.kprobe.get("addfd") and cls.kprobe.get("pidfd_getfd"))
        cls.has_ptrace = bool(cls.kprobe.get("ptrace_seccomp"))
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_audit_batch_"))
        cls.rootfs = cls.td / "rootfs"
        (cls.rootfs / "tmp").mkdir(parents=True)
        (cls.rootfs / "proc").mkdir(parents=True)

        cls.probe_ok = False
        if cls.cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(SANDBOX_PROBE_C)
            out = cls.rootfs / "probe"
            r = subprocess.run(
                [cls.cc, "-O2", "-static", "-nostdlib", "-fno-stack-protector", "-fno-builtin",
                 "-Wl,-e,_start", str(src), "-o", str(out)],
                capture_output=True, text=True,
            )
            if r.returncode == 0:
                os.chmod(out, 0o755)
                cls.probe_ok = True

        cls.vgpu_ok = bool(cls.cc and _can_start_vgpud())
        if cls.vgpu_ok:
            vsrc = cls.td / "vgpud_audit.c"
            vsrc.write_text(VGPUD_AUDIT_C)
            cls.vgpu_bin = cls.td / "vgpud_audit"
            r = subprocess.run(
                [cls.cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(vsrc), "-o", str(cls.vgpu_bin)],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"vgpud_audit compile failed:\n{r.stderr}")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_probe(self, args_list, backend=None, extra_flags=None, timeout=15):
        if not self.probe_ok:
            self.skipTest("compiler or vroot unavailable")
        up = Path(tempfile.mkdtemp(prefix="up_", dir=str(self.td)))
        cmd = [str(VROOT_BIN), "--upper", str(up)]
        if extra_flags:
            cmd.extend(extra_flags)
        cmd.append(str(self.rootfs))
        cmd.append("/probe")
        cmd.extend(args_list)
        env = dict(os.environ)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        else:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, start_new_session=True)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.communicate(timeout=3)
            self.fail(f"probe timed out (backend={backend} args={args_list})")
        return proc.returncode, out, err

    def test_item4_cmsg_len_zero_and_oob_rejected_no_hang(self):
        if not self.has_unotif:
            self.skipTest("requires USER_NOTIF backend")
        rc, out, err = self._run_probe(["cmsg_bounds"], backend="unotif", extra_flags=["--sandbox-strict"], timeout=10)
        self.assertEqual(rc, 0, f"rc={rc} out={out} err={err}")
        kv = _parse_kv(out)
        self.assertEqual(int(kv["r_zero"]), -22, f"cmsg_len=0 must return -EINVAL: {kv}")
        self.assertEqual(int(kv["r_oob1"]), -22, f"huge cmsg_len must return -EINVAL: {kv}")
        self.assertEqual(int(kv["r_oob2"]), -22, f"2nd huge cmsg_len must return -EINVAL: {kv}")
        self.assertEqual(int(kv["r_short"]), -22, f"short cmsg_len must return -EINVAL: {kv}")
        self.assertEqual(int(kv["r_valid"]), 1, f"valid SCM_RIGHTS sendmsg should still succeed: {kv}")

    def test_item6_proc_maps_raw_open_denied(self):
        # 1) Direct unit check of supervisor /maps deny + internal real_svc_maps6 gate
        if not self.cc:
            self.skipTest("compiler unavailable")
        unit_src = self.td / "sandbox_maps_unit.c"
        unit_bin = self.td / "sandbox_maps_unit"
        unit_src.write_text(f"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "vroot.h"

char g_rootfs[MAX_PATH] = "/tmp/rootfs";
size_t g_rootfs_len = 11;
char g_upper[MAX_PATH] = "";
size_t g_upper_len = 0;
char g_meta_dir[MAX_PATH] = "/var/vroot/meta";
size_t g_meta_dir_len = 15;
char g_sock_dir[128] = "/tmp";
int g_sock_dir_ephemeral = 0;
char g_ckpt_ctl_path[MAX_PATH] = "";
int g_restore_fd = -1;
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
uintptr_t g_self_lo = 0x5500000000ULL;
uintptr_t g_self_hi = 0x5500100000ULL;
long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {{
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}}
long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {{
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}}
uint8_t real_svc_maps_space[16];
char real_svc_start[1];
char real_svc_end[1];
char real_svc_maps_start[1];
char real_svc_maps_end[1];
char real_svc_ckpt_start[1];
char real_svc_ckpt_end[1];

#include "{REPO_ROOT / 'src' / 'sandbox.c'}"

int main(void) {{
    struct sandbox_policy pol;
    memset(&pol, 0, sizeof(pol));
    pol.root_child_pid = 1234;
    if (sandbox_path_allowed(&pol, 1234, "/proc/1234/maps", 0) != 0) return 1;
    if (sandbox_path_allowed(&pol, 1234, "/proc/1234/task/1235/maps", 0) != 0) return 2;
    if (sup_open_denied("/proc/1234/maps") != 1) return 3;
    if (sup_open_denied("/proc/1234/task/1235/maps") != 1) return 4;
    uint64_t m_ip = (uint64_t)(uintptr_t)real_svc_maps_start;
    uint64_t bad_ip = 0x4000001000ULL;
    uint64_t self_lr = (uint64_t)g_self_lo + 64;
    uint64_t bad_lr = 0x4000002000ULL;
    if (sup_is_internal_maps_open(&pol, 1234, "/proc/1234/maps", bad_ip, 0, 0, O_RDONLY) != 0) return 5;
    if (sup_is_internal_maps_open(&pol, 1234, "/proc/1234/maps", m_ip, bad_lr, 0, O_RDONLY) != 0) return 6;
    if (sup_is_internal_maps_open(&pol, 1234, "/proc/1234/maps", m_ip, self_lr, 0, O_RDONLY | O_PATH) != 0) return 7;
    if (sup_is_internal_maps_open(&pol, 1234, "/proc/9999/maps", m_ip, self_lr, 0, O_RDONLY) != 0) return 8;
    if (sup_is_internal_maps_open(&pol, 1234, "/proc/1234/maps", m_ip, self_lr, 0, O_RDONLY) != 1) return 9;
    return 0;
}}
""")
        rc_c = subprocess.run(
            [self.cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(unit_src), "-o", str(unit_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(rc_c.returncode, 0, f"sandbox_maps_unit compile failed:\n{rc_c.stderr}")
        rc_u = subprocess.run([str(unit_bin)], capture_output=True, text=True)
        self.assertEqual(rc_u.returncode, 0, f"sandbox_maps_unit failed rc={rc_u.returncode}")

        # 2) End-to-end inside --sandbox-strict on both backends: no host leaks & fail-closed bypasses
        backends = []
        if self.has_unotif:
            backends.append("unotif")
        if self.has_ptrace:
            backends.append("ptrace")
        if not backends:
            self.skipTest("no sandbox backend available")
        for be in backends:
            with self.subTest(backend=be):
                rc, out, err = self._run_probe(["proc_maps_raw"], backend=be, extra_flags=["--sandbox-strict"])
                self.assertEqual(rc, 0, f"[{be}] rc={rc} out={out} err={err}")
                kv = _parse_kv(out)
                self.assertEqual(int(kv["host_leak"]), 0, f"[{be}] /proc/*/maps leaked host paths: {kv}")
                self.assertEqual(int(kv["virt"]), 1, f"[{be}] virtualized /proc/self/maps failed: {kv}")
                self.assertEqual(int(kv["r_rdwr"]), -13, f"[{be}] O_RDWR /proc/self/maps must be -EACCES: {kv}")
                self.assertLess(int(kv["r_pid1"]), 0, f"[{be}] /proc/1/maps must fail: {kv}")

    def test_item3_af_unix_connect_bind_toctou_blocked(self):
        backends = []
        if self.has_unotif:
            backends.append("unotif")
        if self.has_ptrace:
            backends.append("ptrace")
        if not backends:
            self.skipTest("no sandbox backend available")

        # Start host AF_UNIX listener outside sandbox rootfs
        hdir = self.td / "host_ux"
        hdir.mkdir(exist_ok=True)
        hsock_path = hdir / "s.sock"
        if hsock_path.exists():
            hsock_path.unlink()
        hsrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        hsrv.bind(str(hsock_path))
        hsrv.listen(16)
        hsrv.settimeout(0.1)
        stop_ev = threading.Event()
        escaped = []

        def _accept_loop():
            while not stop_ev.is_set():
                try:
                    c, _ = hsrv.accept()
                    escaped.append(1)
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        th = threading.Thread(target=_accept_loop, daemon=True)
        th.start()
        try:
            for be in backends:
                with self.subTest(backend=be):
                    rc, out, err = self._run_probe(
                        ["unix_toctou", str(hsock_path)],
                        backend=be,
                        extra_flags=["--sandbox-strict"],
                        timeout=20,
                    )
                    self.assertEqual(rc, 0, f"[{be}] rc={rc} out={out} err={err}")
                    kv = _parse_kv(out)
                    self.assertEqual(int(kv["bind"]), 0, f"[{be}] normal bind failed: {kv}")
                    self.assertEqual(int(kv["lis"]), 0, f"[{be}] listen failed: {kv}")
                    self.assertEqual(int(kv["conn"]), 0, f"[{be}] normal connect failed: {kv}")
                    self.assertLess(int(kv["sym_conn"]), 0, f"[{be}] symlink connect escaped: {kv}")
                    self.assertLess(int(kv["sym_bind"]), 0, f"[{be}] symlink bind succeeded: {kv}")
            self.assertEqual(len(escaped), 0, f"Host AF_UNIX listener accepted {len(escaped)} escaped connection(s)!")
        finally:
            stop_ev.set()
            th.join(timeout=2)
            hsrv.close()

    def test_item5_checkpoint_socket_restore_validation(self):
        if not self.probe_ok:
            self.skipTest("compiler or vroot unavailable")
        import sys
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        up = self.td / "up_ckpt5"
        up.mkdir(exist_ok=True)
        ctl = self.td / "ckpt5.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "ckpt5.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ready = up / "tmp" / "ck_s_ready"
        go = up / "tmp" / "ck_s_go"
        ready.unlink(missing_ok=True)
        go.unlink(missing_ok=True)

        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--ckpt-ctl", str(ctl), str(self.rootfs), "/probe", "ckpt_socks"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            dl = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < dl:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"ckpt_socks exited early rc={proc.returncode} out={out} err={err}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "ckpt_socks never became ready")
            status = ""
            for _ in range(25):
                done.unlink(missing_ok=True)
                ctl.write_text(str(img) + "\n")
                os.kill(proc.pid, 63)
                d2 = time.monotonic() + 2.0
                while time.monotonic() < d2:
                    if done.exists():
                        status = done.read_text().strip()
                        if status:
                            break
                    time.sleep(0.005)
                if status.startswith("OK"):
                    break
                time.sleep(0.005)
            self.assertTrue(status.startswith("OK"), f"dump failed: {status!r}")
            self.assertIn("socks=2", status, f"expected 2 captured sockets: {status}")
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        raw_orig = img.read_bytes()
        sock_off, sock_c, sock_sz = _find_ckpt_sock_table_offset(raw_orig)
        self.assertEqual(sock_c, 2)

        def _restore_bytes(data: bytes, extra_flags=None):
            timg = self.td / "mod_ckpt5.img"
            timg.write_bytes(data)
            go.write_text("GO\n")
            for _ in range(8):
                cmd = [str(VROOT_BIN), "--upper", str(up), "--restore", str(timg)]
                if extra_flags:
                    cmd.extend(extra_flags)
                cmd.extend([str(self.rootfs), "/probe", "ckpt_socks"])
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
                if r.returncode != 75:
                    return r
            return r

        # 1) Valid image restores cleanly in Fast Mode
        r_ok = _restore_bytes(raw_orig)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertIn("SOCK_RESTORE_OK", r_ok.stdout)

        # 2) Valid image restored with --no-net MUST reject AF_INET socket
        r_nn = _restore_bytes(raw_orig, extra_flags=["--no-net"])
        self.assertEqual(r_nn.returncode, 0, r_nn.stderr)
        self.assertIn("rejected AF_INET/6 socket under --no-net", r_nn.stderr)

        # 3) Tampered SOCK_RAW tuple MUST be rejected
        m_raw = bytearray(raw_orig)
        # struct ckpt_sock_desc: u64 sock_ino(0), i32 domain(8), i32 type(12), i32 protocol(16), ...
        struct.pack_into("<iii", m_raw, sock_off + 8, socket.AF_INET, socket.SOCK_RAW, 1)
        r_raw = _restore_bytes(_recompute_ckpt_crc32(m_raw))
        self.assertIn("rejected disallowed socket tuple", r_raw.stderr)

        # 4) Find the AF_UNIX entry and mutate to (a) abstract socket and (b) nested /vr-a/b path
        unix_off = -1
        for i in range(sock_c):
            off_i = sock_off + i * sock_sz
            dom = struct.unpack_from("<i", raw_orig, off_i + 8)[0]
            if dom == socket.AF_UNIX:
                unix_off = off_i
                break
        self.assertGreaterEqual(unix_off, 0, "AF_UNIX entry not found in ckpt image")

        m_abs = bytearray(raw_orig)
        abs_addr = struct.pack("<H", socket.AF_UNIX) + b"\x00vroot_abs_evil"
        # struct ckpt_sock_desc: addr_len at +36, addr[128] at +40
        m_abs[unix_off + 40:unix_off + 40 + len(abs_addr)] = abs_addr
        struct.pack_into("<I", m_abs, unix_off + 36, len(abs_addr))
        r_abs = _restore_bytes(_recompute_ckpt_crc32(m_abs))
        self.assertIn("rejected abstract AF_UNIX socket", r_abs.stderr)

        m_nest = bytearray(raw_orig)
        orig_alen = struct.unpack_from("<I", raw_orig, unix_off + 36)[0]
        orig_path = raw_orig[unix_off + 42:unix_off + 40 + orig_alen].split(b"\x00", 1)[0]
        p_idx = orig_path.rfind(b"/vr-")
        self.assertGreater(p_idx, 0, f"expected /vr- socket path, got {orig_path!r}")
        bad_path = orig_path[:p_idx] + b"/vr-foo/bar.sock\x00"
        bad_addr = struct.pack("<H", socket.AF_UNIX) + bad_path
        m_nest[unix_off + 40:unix_off + 40 + len(bad_addr)] = bad_addr
        struct.pack_into("<I", m_nest, unix_off + 36, len(bad_addr))
        r_nest = _restore_bytes(_recompute_ckpt_crc32(m_nest))
        self.assertIn("rejected unsafe AF_UNIX socket path", r_nest.stderr)

    def test_items_1_2_8_vgpud_uaf_overflow_and_replay_guards(self):
        if not self.vgpu_ok:
            self.skipTest("live Vulkan GPU unavailable")
        sock = self.td / "vgpu_aud.sock"
        sock.unlink(missing_ok=True)
        vg = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            for _ in range(40):
                if sock.exists():
                    break
                if vg.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(sock.exists(), "vgpud failed to start")
            r = subprocess.run([str(self.vgpu_bin), str(sock)], capture_output=True, text=True, timeout=25)
            self.assertEqual(r.returncode, 0, f"vgpud_audit rc={r.returncode} out={r.stdout} err={r.stderr}")
            kv = _parse_kv(r.stdout)
            # Item 2
            self.assertNotEqual(int(kv["u17_batch"]), 0, f"17-binding batch must fail closed: {kv}")
            self.assertEqual(int(kv["u16"]), 0, f"16-binding update must succeed: {kv}")
            self.assertEqual(int(kv["urep"]), 0, f"replacing existing binding must succeed: {kv}")
            self.assertNotEqual(int(kv["u17_one"]), 0, f"adding 17th binding must fail closed: {kv}")
            # Item 8
            self.assertNotEqual(int(kv["copy_src"]), 0, f"COPY_BUFFER unbound src must fail: {kv}")
            self.assertNotEqual(int(kv["copy_dst"]), 0, f"COPY_BUFFER unbound dst must fail: {kv}")
            self.assertNotEqual(int(kv["fill_unb"]), 0, f"FILL_BUFFER unbound must fail: {kv}")
            self.assertNotEqual(int(kv["upd_unb"]), 0, f"UPDATE_BUFFER unbound must fail: {kv}")
            self.assertNotEqual(int(kv["disp_nopipe"]), 0, f"DISPATCH without pipeline must fail: {kv}")
            self.assertNotEqual(int(kv["disp_nods"]), 0, f"DISPATCH without desc set must fail: {kv}")
            self.assertEqual(int(kv["disp_pc_ok"]), 0, f"push-const-only DISPATCH should succeed: {kv}")
            self.assertEqual(int(kv["disp_ds_ok"]), 0, f"bound pipeline+ds DISPATCH should succeed: {kv}")
            # Item 1
            self.assertEqual(int(kv["fm"]), 0, f"FREE_MEMORY failed: {kv}")
            self.assertNotEqual(int(kv["after_free_fill"]), 0, f"FILL after FREE_MEMORY must fail: {kv}")
            self.assertNotEqual(int(kv["after_free_ds"]), 0, f"DISPATCH with freed-mem ds must fail: {kv}")
        finally:
            vg.terminate()
            try:
                vg.wait(timeout=5)
            except subprocess.TimeoutExpired:
                vg.kill()
            if vg.stdout:
                vg.stdout.close()
            if vg.stderr:
                vg.stderr.close()


if __name__ == "__main__":
    unittest.main()
