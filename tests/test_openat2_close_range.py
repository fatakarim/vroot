#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Tests for openat2(437) RESOLVE_* emulation and close_range(436) with internal FD protection."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"

PROBE_C = r"""
typedef unsigned char u8;
typedef unsigned short u16;
typedef int s32;
typedef unsigned int u32;
typedef long long s64;
typedef unsigned long long u64;

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0x40
#define O_EXCL 0x80
#define O_TRUNC 0x200
#define O_DIRECTORY 0x4000
#define O_NOFOLLOW 0x8000
#define O_NONBLOCK 0x800
#define O_CLOEXEC 0x80000
#define O_PATH 0x200000
#define F_GETFD 1
#define F_GETFL 3
#define FD_CLOEXEC 1
#define SIGCHLD 17

#define RESOLVE_NO_XDEV       0x01ULL
#define RESOLVE_NO_MAGICLINKS 0x02ULL
#define RESOLVE_NO_SYMLINKS   0x04ULL
#define RESOLVE_BENEATH       0x08ULL
#define RESOLVE_IN_ROOT       0x10ULL
#define RESOLVE_CACHED        0x20ULL

#define CLOSE_RANGE_UNSHARE   2U
#define CLOSE_RANGE_CLOEXEC   4U

#define __NR_dup 23
#define __NR_dup3 24
#define __NR_fcntl 25
#define __NR_symlinkat 36
#define __NR_openat 56
#define __NR_close 57
#define __NR_getdents64 61
#define __NR_read 63
#define __NR_write 64
#define __NR_newfstatat 79
#define __NR_exit_group 94
#define __NR_nanosleep 101
#define __NR_clone 220
#define __NR_wait4 260
#define __NR_close_range 436
#define __NR_openat2 437

struct k_open_how {
    u64 flags;
    u64 mode;
    u64 resolve;
};

struct k_timespec {
    s64 tv_sec;
    s64 tv_nsec;
};

struct k_dirent64 {
    u64 d_ino;
    s64 d_off;
    u16 d_reclen;
    u8 d_type;
    char d_name[];
};

static inline s64 sc1(s64 nr, s64 a0) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

static inline s64 sc2(s64 nr, s64 a0, s64 a1) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}

static inline s64 sc3(s64 nr, s64 a0, s64 a1, s64 a2) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    register s64 x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static inline s64 sc4(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    register s64 x2 __asm__("x2") = a2;
    register s64 x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

static inline s64 sc5(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3, s64 a4) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    register s64 x2 __asm__("x2") = a2;
    register s64 x3 __asm__("x3") = a3;
    register s64 x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
    return x0;
}

static s64 k_strlen(const char *s) {
    s64 n = 0;
    while (s && s[n]) n++;
    return n;
}

static int k_streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static void k_bzero(void *p, s64 n) {
    u8 *b = (u8 *)p;
    for (s64 i = 0; i < n; i++) b[i] = 0;
}

static void put_str(const char *s) { sc3(__NR_write, 1, (s64)s, k_strlen(s)); }

static void put_i64(s64 v) {
    char buf[32];
    int i = 31;
    buf[i] = 0;
    if (v == 0) { put_str("0"); return; }
    u64 u = (v < 0) ? (u64)(-v) : (u64)v;
    while (u > 0) { buf[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) buf[--i] = '-';
    put_str(buf + i);
}

static void kv(const char *k, s64 v) {
    put_str(k); put_str("="); put_i64(v); put_str(" ");
}

static void kv_str(const char *k, const char *v) {
    put_str(k); put_str("="); put_str(v); put_str(" ");
}

static int mode_how(void) {
    s64 dfd = sc4(__NR_openat, AT_FDCWD, (s64)"/oa2_dir", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) return 11;
    struct k_open_how oh;
    k_bzero(&oh, sizeof(oh));

    kv("sz_lt", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 16));
    kv("sz_gt", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 65537));

    u8 ext[32];
    k_bzero(ext, sizeof(ext));
    ext[24] = 0x55;
    kv("ext_nz", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)ext, 32));
    ext[24] = 0;
    s64 fd0 = sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)ext, 32);
    if (fd0 >= 0) sc1(__NR_close, fd0);
    kv("ext_z", fd0 >= 0 ? 0 : fd0);

    k_bzero(&oh, sizeof(oh)); oh.flags = 0x04ULL;
    kv("bad_fl_low", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.flags = (1ULL << 30);
    kv("bad_fl_hi", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.resolve = 0x40ULL;
    kv("bad_res", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_BENEATH | RESOLVE_IN_ROOT;
    kv("ben_ir", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.flags = O_PATH | O_WRONLY;
    kv("opath_wr", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.mode = 0644;
    kv("mode_nocreat", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.flags = O_CREAT; oh.mode = 0100644;
    kv("mode_badbits", sc4(__NR_openat2, dfd, (s64)"/tmp/nope_cr.txt", (s64)&oh, 24));
    k_bzero(&oh, sizeof(oh)); oh.flags = O_CREAT; oh.mode = 0644; oh.resolve = RESOLVE_CACHED;
    kv("cached_creat", sc4(__NR_openat2, dfd, (s64)"/tmp/nope_cr2.txt", (s64)&oh, 24));

    put_str("\n");
    sc1(__NR_close, dfd);
    return 0;
}

static int mode_resolve(void) {
    s64 dfd = sc4(__NR_openat, AT_FDCWD, (s64)"/oa2_dir", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) return 12;
    struct k_open_how oh;
    char buf[64];

    /* Symlinks */
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_NO_SYMLINKS;
    kv("nosym_sym", sc4(__NR_openat2, dfd, (s64)"sym_rel", (s64)&oh, 24));
    s64 fd_ns_reg = sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24);
    if (fd_ns_reg >= 0) sc1(__NR_close, fd_ns_reg);
    kv("nosym_reg", fd_ns_reg >= 0 ? 0 : fd_ns_reg);
    oh.flags = O_PATH | O_NOFOLLOW;
    s64 fd_sym_nf = sc4(__NR_openat2, dfd, (s64)"sym_rel", (s64)&oh, 24);
    if (fd_sym_nf >= 0) sc1(__NR_close, fd_sym_nf);
    kv("nosym_opath", fd_sym_nf >= 0 ? 0 : fd_sym_nf);

    /* Magiclinks */
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_NO_MAGICLINKS;
    kv("nomag_stdin", sc4(__NR_openat2, AT_FDCWD, (s64)"/dev/stdin", (s64)&oh, 24));
    kv("nomag_pfd", sc4(__NR_openat2, AT_FDCWD, (s64)"/proc/self/fd/0", (s64)&oh, 24));

    /* BENEATH */
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_BENEATH;
    kv("ben_abs", sc4(__NR_openat2, dfd, (s64)"/oa2_dir/sub/ok.txt", (s64)&oh, 24));
    kv("ben_dotdot", sc4(__NR_openat2, dfd, (s64)"../oa2_outside.txt", (s64)&oh, 24));
    kv("ben_abs_sym", sc4(__NR_openat2, dfd, (s64)"sym_abs_out", (s64)&oh, 24));
    kv("ben_rel_sym_esc", sc4(__NR_openat2, dfd, (s64)"sub/sym_esc", (s64)&oh, 24));
    s64 fd_ben_ok = sc4(__NR_openat2, dfd, (s64)"sub/../sub/ok.txt", (s64)&oh, 24);
    k_bzero(buf, sizeof(buf));
    if (fd_ben_ok >= 0) { sc3(__NR_read, fd_ben_ok, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd_ben_ok); }
    kv_str("ben_ok", fd_ben_ok >= 0 ? buf : "ERR");

    /* IN_ROOT */
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_IN_ROOT;
    s64 fd_ir = sc4(__NR_openat2, dfd, (s64)"/../../sub/ok.txt", (s64)&oh, 24);
    k_bzero(buf, sizeof(buf));
    if (fd_ir >= 0) { sc3(__NR_read, fd_ir, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd_ir); }
    kv_str("ir_clamp", fd_ir >= 0 ? buf : "ERR");

    s64 fd_ir_sym = sc4(__NR_openat2, dfd, (s64)"sym_root_sub", (s64)&oh, 24);
    k_bzero(buf, sizeof(buf));
    if (fd_ir_sym >= 0) { sc3(__NR_read, fd_ir_sym, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd_ir_sym); }
    kv_str("ir_abssym", fd_ir_sym >= 0 ? buf : "ERR");

    /* NO_XDEV: crossing into /proc or bind mount from rootfs must fail with -EXDEV (-18) */
    s64 rfd = sc4(__NR_openat, AT_FDCWD, (s64)"/", O_RDONLY | O_DIRECTORY, 0);
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_NO_XDEV;
    kv("xdev_proc", rfd >= 0 ? sc4(__NR_openat2, rfd, (s64)"proc/self/stat", (s64)&oh, 24) : rfd);
    kv("xdev_bind", rfd >= 0 ? sc4(__NR_openat2, rfd, (s64)"mnt_bind/b.txt", (s64)&oh, 24) : rfd);
    if (rfd >= 0) sc1(__NR_close, rfd);

    /* CACHED */
    k_bzero(&oh, sizeof(oh)); oh.resolve = RESOLVE_CACHED;
    kv("cached", sc4(__NR_openat2, dfd, (s64)"sub/ok.txt", (s64)&oh, 24));

    /* OverlayFS CoW write + read via openat2 + host escape block */
    k_bzero(&oh, sizeof(oh));
    oh.flags = O_RDWR | O_CREAT | O_TRUNC;
    oh.mode = 0644;
    s64 fd_cow = sc4(__NR_openat2, dfd, (s64)"sub/cow_oa2.txt", (s64)&oh, 24);
    if (fd_cow >= 0) {
        sc3(__NR_write, fd_cow, (s64)"OA2_COW", 7);
        sc1(__NR_close, fd_cow);
    }
    k_bzero(&oh, sizeof(oh));
    s64 fd_rd = sc4(__NR_openat2, AT_FDCWD, (s64)"/oa2_dir/sub/cow_oa2.txt", (s64)&oh, 24);
    k_bzero(buf, sizeof(buf));
    if (fd_rd >= 0) { sc3(__NR_read, fd_rd, (s64)buf, sizeof(buf) - 1); sc1(__NR_close, fd_rd); }
    kv_str("cow_rd", fd_rd >= 0 ? buf : "ERR");

    k_bzero(&oh, sizeof(oh));
    kv("esc_etc", sc4(__NR_openat2, AT_FDCWD, (s64)"/../../etc/hosts", (s64)&oh, 24));

    put_str("\n");
    sc1(__NR_close, dfd);
    return 0;
}

static int mode_close_range(void) {
    kv("cr_bad_order", sc3(__NR_close_range, 30, 20, 0));
    kv("cr_bad_flags", sc3(__NR_close_range, 30, 40, 0x100));

    s64 f0 = sc4(__NR_openat, AT_FDCWD, (s64)"/oa2_outside.txt", O_RDONLY, 0);
    s64 kfd = sc3(__NR_dup3, f0, 30, 0);
    s64 cfd1 = sc3(__NR_dup3, f0, 31, 0);
    s64 cfd2 = sc3(__NR_dup3, f0, 32, 0);
    s64 cfd_hi = sc3(__NR_dup3, f0, 420, 0);
    sc1(__NR_close, f0);

    s64 r_clo = sc3(__NR_close_range, 31, 32, CLOSE_RANGE_CLOEXEC);
    kv("clo_rc", r_clo);
    kv("clo_30", sc2(__NR_fcntl, kfd, F_GETFD) & FD_CLOEXEC);
    kv("clo_31", sc2(__NR_fcntl, cfd1, F_GETFD) & FD_CLOEXEC);
    kv("clo_32", sc2(__NR_fcntl, cfd2, F_GETFD) & FD_CLOEXEC);

    s64 r_cls = sc3(__NR_close_range, 31, 0xFFFFFFFFU, 0);
    kv("cls_rc", r_cls);
    kv("cls_30", sc2(__NR_fcntl, kfd, F_GETFD) >= 0 ? 1 : 0);
    kv("cls_31", sc2(__NR_fcntl, cfd1, F_GETFD));
    kv("cls_420", sc2(__NR_fcntl, cfd_hi, F_GETFD));

    s64 cfd_u = sc3(__NR_dup3, kfd, 35, 0);
    s64 r_unsh = sc3(__NR_close_range, 35, 0xFFFFFFFFU, CLOSE_RANGE_UNSHARE);
    kv("unsh_rc", r_unsh);
    kv("unsh_35", sc2(__NR_fcntl, cfd_u, F_GETFD));
    kv("unsh_30", sc2(__NR_fcntl, kfd, F_GETFD) >= 0 ? 1 : 0);
    sc1(__NR_close, kfd);
    put_str("\n");
    return 0;
}

static int mode_cr_ovl_dir(void) {
    /* Verify close_range(dfd+1, ~0U, 0) & CLOSE_RANGE_CLOEXEC NEVER closes internal g_ovl_dirs[].lower_fd */
    s64 dfd = sc4(__NR_openat, AT_FDCWD, (s64)"/ovl_cr", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) { kv("open_err", dfd); put_str("\n"); return 14; }
    char dbuf[64];
    int l1 = 0, l2 = 0, l3 = 0, l4 = 0, u1 = 0, u2 = 0;
    int did_cr = 0;
    s64 r_clo = -999, r_cls = -999;
    for (;;) {
        s64 n = sc3(__NR_getdents64, dfd, (s64)dbuf, sizeof(dbuf));
        if (n < 0) { kv("gd_err", n); break; }
        if (n == 0) break;
        s64 pos = 0;
        while (pos < n) {
            struct k_dirent64 *d = (struct k_dirent64 *)(dbuf + pos);
            if (k_streq(d->d_name, "l1.txt")) l1 = 1;
            else if (k_streq(d->d_name, "l2.txt")) l2 = 1;
            else if (k_streq(d->d_name, "l3.txt")) l3 = 1;
            else if (k_streq(d->d_name, "l4.txt")) l4 = 1;
            else if (k_streq(d->d_name, "u1.txt")) u1 = 1;
            else if (k_streq(d->d_name, "u2.txt")) u2 = 1;
            pos += d->d_reclen;
        }
        if (!did_cr) {
            did_cr = 1;
            r_clo = sc3(__NR_close_range, (u32)(dfd + 1), 0xFFFFFFFFU, CLOSE_RANGE_CLOEXEC);
            r_cls = sc3(__NR_close_range, (u32)(dfd + 1), 0xFFFFFFFFU, 0);
        }
    }
    sc1(__NR_close, dfd);
    kv("did_cr", did_cr);
    kv("r_clo", r_clo);
    kv("r_cls", r_cls);
    kv("seen", l1 + l2 + l3 + l4 + u1 + u2);
    put_str("\n");
    return 0;
}

static int mode_magic_scope(void) {
    s64 ps_fd = sc4(__NR_openat, AT_FDCWD, (s64)"/proc/self", O_RDONLY | O_DIRECTORY, 0);
    if (ps_fd < 0) return 15;
    struct k_open_how oh;
    k_bzero(&oh, sizeof(oh));
    oh.resolve = RESOLVE_BENEATH;
    kv("ps_root_ben", sc4(__NR_openat2, ps_fd, (s64)"root", (s64)&oh, 24));
    kv("ps_cwd_ben", sc4(__NR_openat2, ps_fd, (s64)"cwd", (s64)&oh, 24));
    oh.resolve = RESOLVE_IN_ROOT;
    kv("ps_root_ir", sc4(__NR_openat2, ps_fd, (s64)"root", (s64)&oh, 24));
    kv("ps_cwd_ir", sc4(__NR_openat2, ps_fd, (s64)"cwd", (s64)&oh, 24));
    oh.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    kv("ps_root_ben_ml", sc4(__NR_openat2, ps_fd, (s64)"root", (s64)&oh, 24));
    oh.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
    kv("ps_cwd_ir_ml", sc4(__NR_openat2, ps_fd, (s64)"cwd", (s64)&oh, 24));
    sc1(__NR_close, ps_fd);
    put_str("\n");
    return 0;
}

static int mode_direct_fifo(void) {
    u8 stbuf[128];
    k_bzero(stbuf, sizeof(stbuf));
    /* First stat /direct_fifo to confirm sup_ro_cache_store rejects S_ISFIFO */
    s64 st_rc = sc4(__NR_newfstatat, AT_FDCWD, (s64)"/direct_fifo", (s64)stbuf, 0);
    struct k_open_how oh;
    k_bzero(&oh, sizeof(oh));

    s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (cpid < 0) return 16;
    if (cpid == 0) {
        struct k_timespec ts = { 0, 100000000LL };
        sc2(__NR_nanosleep, (s64)&ts, 0);
        oh.flags = O_WRONLY;
        s64 wfd = sc4(__NR_openat2, AT_FDCWD, (s64)"/direct_fifo", (s64)&oh, 24);
        if (wfd >= 0) {
            sc3(__NR_write, wfd, (s64)"FIFO_OK", 7);
            sc1(__NR_close, wfd);
        }
        sc1(__NR_exit_group, wfd >= 0 ? 0 : 1);
    }

    oh.flags = O_RDONLY;
    s64 rfd = sc4(__NR_openat2, AT_FDCWD, (s64)"/direct_fifo", (s64)&oh, 24);
    s64 r_fl = (rfd >= 0) ? sc2(__NR_fcntl, rfd, F_GETFL) : -1;
    char fbuf[16];
    k_bzero(fbuf, sizeof(fbuf));
    if (rfd >= 0) {
        sc3(__NR_read, rfd, (s64)fbuf, sizeof(fbuf) - 1);
        sc1(__NR_close, rfd);
    }
    int wst = -1;
    sc4(__NR_wait4, cpid, (s64)&wst, 0, 0);
    kv("st_rc", st_rc);
    kv("fifo_nb", (rfd >= 0 && r_fl >= 0) ? ((r_fl & O_NONBLOCK) ? 1 : 0) : -1);
    kv_str("fifo_data", (rfd >= 0) ? fbuf : "ERR");
    kv("wst", wst);
    put_str("\n");
    return 0;
}

static void c_main(s64 *sp);
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl c_main\n");
}
__attribute__((used)) static void c_main(s64 *sp) {
    int argc = (int)sp[0];
    const char **argv = (const char **)(sp + 1);
    int rc = 2;
    if (argc >= 2) {
        if (k_streq(argv[1], "how")) rc = mode_how();
        else if (k_streq(argv[1], "resolve")) rc = mode_resolve();
        else if (k_streq(argv[1], "close_range")) rc = mode_close_range();
        else if (k_streq(argv[1], "cr_ovl_dir")) rc = mode_cr_ovl_dir();
        else if (k_streq(argv[1], "magic_scope")) rc = mode_magic_scope();
        else if (k_streq(argv[1], "direct_fifo")) rc = mode_direct_fifo();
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


def _supported_modes() -> list[tuple[str, list[str], str | None]]:
    modes: list[tuple[str, list[str], str | None]] = [
        ("fast", [], None),
        ("sigsys", ["--no-rewrite"], None),
    ]
    kp = _probe_kernel()
    if kp.get("user_notif") and kp.get("addfd") and kp.get("pidfd_getfd"):
        modes.append(("sandbox-strict-unotif", ["--sandbox-strict"], "user_notif"))
    if kp.get("ptrace_seccomp"):
        modes.append(("sandbox-strict-ptrace", ["--sandbox-strict"], "ptrace"))
    return modes


class TestOpenat2CloseRange(unittest.TestCase):
    td: Path
    rootfs: Path
    bind_host: Path
    modes: list[tuple[str, list[str], str | None]]

    @classmethod
    def setUpClass(cls):
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc or not VROOT_BIN.exists():
            raise unittest.SkipTest("C compiler or vroot binary unavailable")
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_oa2_cr_"))
        cls.rootfs = cls.td / "rootfs"
        (cls.rootfs / "bin").mkdir(parents=True)
        (cls.rootfs / "tmp").mkdir()
        (cls.rootfs / "proc").mkdir()
        (cls.rootfs / "dev").mkdir()
        (cls.rootfs / "mnt_bind").mkdir()
        (cls.rootfs / "oa2_dir" / "sub").mkdir(parents=True)
        (cls.rootfs / "ovl_cr").mkdir()
        (cls.rootfs / "oa2_outside.txt").write_text("OUTSIDE", encoding="utf-8")
        (cls.rootfs / "oa2_dir" / "sub" / "ok.txt").write_text("OK_DATA", encoding="utf-8")
        os.symlink("sub/ok.txt", cls.rootfs / "oa2_dir" / "sym_rel")
        os.symlink("/oa2_outside.txt", cls.rootfs / "oa2_dir" / "sym_abs_out")
        os.symlink("/sub/ok.txt", cls.rootfs / "oa2_dir" / "sym_root_sub")
        os.symlink("../../oa2_outside.txt", cls.rootfs / "oa2_dir" / "sub" / "sym_esc")
        for idx in range(1, 5):
            (cls.rootfs / "ovl_cr" / f"l{idx}.txt").write_text(f"L{idx}", encoding="utf-8")

        cls.bind_host = cls.td / "bind_host"
        cls.bind_host.mkdir()
        (cls.bind_host / "b.txt").write_text("BIND", encoding="utf-8")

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
        cls.modes = _supported_modes()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_case(self, submode: str, flags: list[str], backend: str | None) -> dict[str, str]:
        up = Path(tempfile.mkdtemp(dir=str(self.td), prefix="up_"))
        meta = Path(tempfile.mkdtemp(dir=str(self.td), prefix="md_"))
        os.chmod(meta, 0o700)
        if submode == "cr_ovl_dir":
            (up / "ovl_cr").mkdir(parents=True, exist_ok=True)
            (up / "ovl_cr" / "u1.txt").write_text("U1", encoding="utf-8")
            (up / "ovl_cr" / "u2.txt").write_text("U2", encoding="utf-8")
        env = dict(os.environ)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        else:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        cmd = [
            str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
            "--bind", f"{self.bind_host}:/mnt_bind",
            *flags, str(self.rootfs), "/bin/probe", submode,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0, f"submode={submode} flags={flags} be={backend} stderr={r.stderr!r}")
            return _parse_kv(r.stdout)
        finally:
            shutil.rmtree(up, ignore_errors=True)
            shutil.rmtree(meta, ignore_errors=True)

    def test_openat2_open_how_validation(self):
        for name, flags, be in self.modes:
            with self.subTest(mode=name):
                kv = self._run_case("how", flags, be)
                self.assertEqual(kv["sz_lt"], "-22", kv)
                self.assertEqual(kv["sz_gt"], "-7", kv)
                self.assertEqual(kv["ext_nz"], "-7", kv)
                self.assertEqual(kv["ext_z"], "0", kv)
                self.assertEqual(kv["bad_fl_low"], "-22", kv)
                self.assertEqual(kv["bad_fl_hi"], "-22", kv)
                self.assertEqual(kv["bad_res"], "-22", kv)
                self.assertEqual(kv["ben_ir"], "-22", kv)
                self.assertEqual(kv["opath_wr"], "-22", kv)
                self.assertEqual(kv["mode_nocreat"], "-22", kv)
                self.assertEqual(kv["mode_badbits"], "-22", kv)
                self.assertEqual(kv["cached_creat"], "-22", kv)

    def test_openat2_resolve_semantics_and_overlay(self):
        for name, flags, be in self.modes:
            with self.subTest(mode=name):
                kv = self._run_case("resolve", flags, be)
                self.assertEqual(kv["nosym_sym"], "-40", kv)
                self.assertEqual(kv["nosym_reg"], "0", kv)
                if name == "sandbox-strict-unotif":
                    # Linux 5.15 SECCOMP_IOCTL_NOTIF_ADDFD fget() rejects O_PATH symlink FDs with -EBADF (-9)
                    self.assertIn(kv["nosym_opath"], ("0", "-9"), kv)
                else:
                    self.assertEqual(kv["nosym_opath"], "0", kv)
                self.assertEqual(kv["nomag_stdin"], "-40", kv)
                self.assertEqual(kv["nomag_pfd"], "-40", kv)
                self.assertEqual(kv["ben_abs"], "-18", kv)
                self.assertEqual(kv["ben_dotdot"], "-18", kv)
                self.assertEqual(kv["ben_abs_sym"], "-18", kv)
                self.assertEqual(kv["ben_rel_sym_esc"], "-18", kv)
                self.assertEqual(kv["ben_ok"], "OK_DATA", kv)
                self.assertEqual(kv["ir_clamp"], "OK_DATA", kv)
                self.assertEqual(kv["ir_abssym"], "OK_DATA", kv)
                self.assertEqual(kv["xdev_proc"], "-18", kv)
                self.assertEqual(kv["xdev_bind"], "-18", kv)
                self.assertEqual(kv["cached"], "-11", kv)
                self.assertEqual(kv["cow_rd"], "OA2_COW", kv)
                self.assertNotEqual(kv["esc_etc"], "0", kv)
                self.assertLess(int(kv["esc_etc"]), 0, kv)

    def test_close_range_semantics_and_unshare(self):
        for name, flags, be in self.modes:
            with self.subTest(mode=name):
                kv = self._run_case("close_range", flags, be)
                self.assertEqual(kv["cr_bad_order"], "-22", kv)
                self.assertEqual(kv["cr_bad_flags"], "-22", kv)
                self.assertEqual(kv["clo_rc"], "0", kv)
                self.assertEqual(kv["clo_30"], "0", kv)
                self.assertEqual(kv["clo_31"], "1", kv)
                self.assertEqual(kv["clo_32"], "1", kv)
                self.assertEqual(kv["cls_rc"], "0", kv)
                self.assertEqual(kv["cls_30"], "1", kv)
                self.assertEqual(kv["cls_31"], "-9", kv)
                self.assertEqual(kv["cls_420"], "-9", kv)
                self.assertEqual(kv["unsh_rc"], "0", kv)
                self.assertEqual(kv["unsh_35"], "-9", kv)
                self.assertEqual(kv["unsh_30"], "1", kv)

    def test_close_range_preserves_vroot_internal_fds(self):
        for name, flags, be in self.modes:
            with self.subTest(mode=name):
                kv = self._run_case("cr_ovl_dir", flags, be)
                self.assertEqual(kv["did_cr"], "1", kv)
                self.assertEqual(kv["r_clo"], "0", kv)
                self.assertEqual(kv["r_cls"], "0", kv)
                self.assertEqual(kv["seen"], "6", kv)

    def test_openat2_magiclink_scoping_and_direct_fifo_no_ro_cache_deadlock(self):
        for name, flags, be in self.modes:
            with self.subTest(magic_mode=name):
                kv = self._run_case("magic_scope", flags, be)
                self.assertEqual(kv["ps_root_ben"], "-18", kv)
                self.assertEqual(kv["ps_cwd_ben"], "-18", kv)
                self.assertEqual(kv["ps_root_ir"], "-18", kv)
                self.assertEqual(kv["ps_cwd_ir"], "-18", kv)
                self.assertEqual(kv["ps_root_ben_ml"], "-40", kv)
                self.assertEqual(kv["ps_cwd_ir_ml"], "-40", kv)

        # Direct-mode FIFO inside rootfs (no --upper): stat + blocking openat2(O_RDONLY)
        # must not deadlock supervisor or leak O_NONBLOCK via sup_ro_cache!
        dir_rf = Path(tempfile.mkdtemp(dir=str(self.td), prefix="direct_rf_"))
        try:
            (dir_rf / "bin").mkdir()
            (dir_rf / "tmp").mkdir()
            shutil.copy2(self.rootfs / "bin" / "probe", dir_rf / "bin" / "probe")
            os.mkfifo(dir_rf / "direct_fifo", 0o600)
            for name, flags, be in self.modes:
                with self.subTest(fifo_mode=name):
                    env = dict(os.environ)
                    if be:
                        env["VROOT_SANDBOX_BACKEND"] = be
                    else:
                        env.pop("VROOT_SANDBOX_BACKEND", None)
                    cmd = [str(VROOT_BIN), *flags, str(dir_rf), "/bin/probe", "direct_fifo"]
                    r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=10)
                    self.assertEqual(r.returncode, 0, f"fifo_mode={name} stderr={r.stderr!r}")
                    kv = _parse_kv(r.stdout)
                    self.assertEqual(kv["st_rc"], "0", kv)
                    self.assertEqual(kv["fifo_nb"], "0", kv)
                    self.assertEqual(kv["fifo_data"], "FIFO_OK", kv)
                    self.assertEqual(kv["wst"], "0", kv)
        finally:
            shutil.rmtree(dir_rf, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
