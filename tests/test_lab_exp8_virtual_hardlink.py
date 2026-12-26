#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Lab Exp #8: Virtual Hardlink (link/linkat SELinux bypass via vmeta v3) E2E tests.
# Run with: python3 -m unittest tests/test_lab_exp8_virtual_hardlink.py -v
import errno
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"


def _find_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _probe_kernel():
    if not VROOT_BIN.exists():
        return {}
    try:
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
        return json.loads(out.strip())
    except Exception:
        return {}


def _sandbox_backends():
    info = _probe_kernel()
    out = []
    if info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"):
        out.append("unotif")
    if info.get("ptrace_seccomp"):
        out.append("ptrace")
    return out


def _host_blocks_native_hardlink(td: Path) -> bool:
    """Return True if the host blocks hardlinks (e.g. Android SELinux), False on Linux ext4."""
    link_fn = getattr(os, "link", None)
    if link_fn is None:
        return True
    src = td / "_hl_probe_src"
    dst = td / "_hl_probe_dst"
    try:
        src.write_bytes(b"x")
        try:
            link_fn(src, dst)
            return False
        except PermissionError:
            return True
    finally:
        dst.unlink(missing_ok=True)
        src.unlink(missing_ok=True)


PROBE_C = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/stat.h>
#include <stdint.h>
#include <sys/stat.h>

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

#ifndef __NR_clone
#define __NR_clone 220
#endif
#ifndef __NR_wait4
#define __NR_wait4 260
#endif
#ifndef __NR_linkat
#define __NR_linkat 37
#endif
#ifndef __NR_unlinkat
#define __NR_unlinkat 35
#endif
#ifndef __NR_renameat
#define __NR_renameat 38
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_openat
#define __NR_openat 56
#endif
#ifndef __NR_close
#define __NR_close 57
#endif
#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif
#ifndef __NR_lseek
#define __NR_lseek 62
#endif
#ifndef __NR_read
#define __NR_read 63
#endif
#ifndef __NR_write
#define __NR_write 64
#endif
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif
#ifndef __NR_fstat
#define __NR_fstat 80
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_fchmodat
#define __NR_fchmodat 53
#endif
#ifndef __NR_fchmod
#define __NR_fchmod 52
#endif
#ifndef __NR_fchownat
#define __NR_fchownat 54
#endif
#ifndef __NR_fchown
#define __NR_fchown 55
#endif
#ifndef __NR_truncate
#define __NR_truncate 45
#endif
#ifndef __NR_faccessat
#define __NR_faccessat 48
#endif
#ifndef __NR_mkdirat
#define __NR_mkdirat 34
#endif
#ifndef __NR_mknodat
#define __NR_mknodat 33
#endif
#ifndef __NR_symlinkat
#define __NR_symlinkat 36
#endif
#ifndef __NR_exit
#define __NR_exit 93
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

struct k_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

static int slen(const char *s) { int n = 0; while (s && s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void k_bzero(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}
static void put_str(const char *s) { sc6(__NR_write, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char buf[32]; int i = 0;
    unsigned long u;
    if (v < 0) { put_str("-"); u = 0UL - (unsigned long)v; }
    else u = (unsigned long)v;
    if (u == 0) { put_str("0"); return; }
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) sc6(__NR_write, 1, (long)&buf[--i], 1, 0, 0, 0);
}
static void put_u64(uint64_t u) {
    char buf[32]; int i = 0;
    if (u == 0) { put_str("0"); return; }
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) sc6(__NR_write, 1, (long)&buf[--i], 1, 0, 0, 0);
}
static void put_kv_i64(const char *k, long v) {
    put_str(k); put_str("="); put_i64(v); put_str(" ");
}
static void put_kv_u64(const char *k, uint64_t v) {
    put_str(k); put_str("="); put_u64(v); put_str(" ");
}
static void fmt_num(char *dst, const char *pref, int n, const char *suf) {
    int p = 0;
    while (pref[p]) { dst[p] = pref[p]; p++; }
    char nb[16]; int k = 0;
    if (n == 0) nb[k++] = '0';
    else { while (n > 0) { nb[k++] = (char)('0' + (n % 10)); n /= 10; } }
    while (k > 0) dst[p++] = nb[--k];
    int s = 0;
    while (suf[s]) { dst[p++] = suf[s++]; }
    dst[p] = '\0';
}

static long write_all(const char *path, const char *data, int flags, mode_t mode) {
    long fd = sc6(__NR_openat, AT_FDCWD, (long)path, flags, (long)mode, 0, 0);
    if (fd < 0) return fd;
    long n = sc6(__NR_write, fd, (long)data, slen(data), 0, 0, 0);
    sc6(__NR_close, fd, 0, 0, 0, 0, 0);
    return n;
}

static long read_str(const char *path, char *buf, size_t bsz) {
    k_bzero(buf, bsz);
    long fd = sc6(__NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd < 0) return fd;
    long n = sc6(__NR_read, fd, (long)buf, (long)(bsz - 1), 0, 0, 0);
    sc6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static long stat_path(const char *path, struct stat *st) {
    k_bzero(st, sizeof(*st));
    return sc6(__NR_newfstatat, AT_FDCWD, (long)path, (long)st, 0, 0, 0);
}

static long stat_fd(int fd, struct stat *st) {
    k_bzero(st, sizeof(*st));
    return sc6(__NR_fstat, fd, (long)st, 0, 0, 0, 0);
}

static long statx_path(const char *path, struct statx *sx) {
    k_bzero(sx, sizeof(*sx));
    return sc6(__NR_statx, AT_FDCWD, (long)path, 0, STATX_BASIC_STATS, (long)sx, 0);
}

int probe_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *cmd = argv[1];

    if (streq(cmd, "basic")) {
        if (write_all("/tmp/hl_a", "ALPHA_", O_WRONLY | O_CREAT | O_TRUNC, 0644) < 0) return 10;
        long lr1 = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/hl_a", AT_FDCWD, (long)"/tmp/hl_b", 0, 0);
        long lr2 = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/hl_b", AT_FDCWD, (long)"/tmp/hl_c", 0, 0);
        // Append via C
        long cfd = sc6(__NR_openat, AT_FDCWD, (long)"/tmp/hl_c", O_WRONLY | O_APPEND, 0, 0, 0);
        if (cfd >= 0) {
            sc6(__NR_write, cfd, (long)"OMEGA_EXTRA", 11, 0, 0, 0);
            sc6(__NR_close, cfd, 0, 0, 0, 0, 0);
        }
        // Truncate via B to 11 bytes ("ALPHA_OMEGA")
        long tr = sc6(__NR_truncate, (long)"/tmp/hl_b", 11, 0, 0, 0, 0);
        char rb_a[64], rb_b[64];
        long ra = read_str("/tmp/hl_a", rb_a, sizeof(rb_a));
        long rb = read_str("/tmp/hl_b", rb_b, sizeof(rb_b));
        // Metadata propagation via B -> visible on A, C, and open fstat(afd)
        long cm = sc6(__NR_fchmodat, AT_FDCWD, (long)"/tmp/hl_b", 0751, 0, 0, 0);
        long co = sc6(__NR_fchownat, AT_FDCWD, (long)"/tmp/hl_b", 1000, 2000, 0, 0);
        long afd = sc6(__NR_openat, AT_FDCWD, (long)"/tmp/hl_a", O_RDONLY, 0, 0, 0);
        struct stat sta, stb, stc, stfd;
        struct statx sxa, sxb;
        stat_path("/tmp/hl_a", &sta);
        stat_path("/tmp/hl_b", &stb);
        stat_path("/tmp/hl_c", &stc);
        k_bzero(&stfd, sizeof(stfd));
        if (afd >= 0) { stat_fd((int)afd, &stfd); sc6(__NR_close, afd, 0, 0, 0, 0, 0); }
        statx_path("/tmp/hl_a", &sxa);
        statx_path("/tmp/hl_b", &sxb);
        // Second O_CREAT|O_EXCL check must return -EEXIST
        long excl_r = sc6(__NR_openat, AT_FDCWD, (long)"/tmp/hl_b", O_WRONLY | O_CREAT | O_EXCL, 0600, 0, 0);
        // Linking to existing dest must return -EEXIST
        long dup_lr = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/hl_a", AT_FDCWD, (long)"/tmp/hl_c", 0, 0);

        put_kv_i64("lr1", lr1);
        put_kv_i64("lr2", lr2);
        put_kv_i64("tr", tr);
        put_kv_i64("cm", cm);
        put_kv_i64("co", co);
        put_kv_i64("ra", ra);
        put_kv_i64("rb", rb);
        put_kv_i64("eq_ab", streq(rb_a, "ALPHA_OMEGA") && streq(rb_b, "ALPHA_OMEGA"));
        put_kv_u64("ino_a", sta.st_ino);
        put_kv_u64("ino_b", stb.st_ino);
        put_kv_u64("ino_c", stc.st_ino);
        put_kv_u64("ino_fd", stfd.st_ino);
        put_kv_u64("sx_ino_a", sxa.stx_ino);
        put_kv_u64("sx_ino_b", sxb.stx_ino);
        put_kv_u64("nl_a", sta.st_nlink);
        put_kv_u64("nl_b", stb.st_nlink);
        put_kv_u64("nl_c", stc.st_nlink);
        put_kv_u64("nl_fd", stfd.st_nlink);
        put_kv_u64("sx_nl_a", sxa.stx_nlink);
        put_kv_u64("mode_a", sta.st_mode & 07777);
        put_kv_u64("mode_c", stc.st_mode & 07777);
        put_kv_u64("mode_fd", stfd.st_mode & 07777);
        put_kv_u64("uid_a", sta.st_uid);
        put_kv_u64("gid_c", stc.st_gid);
        put_kv_u64("uid_fd", stfd.st_uid);
        put_kv_u64("gid_fd", stfd.st_gid);
        put_kv_i64("excl_r", excl_r);
        put_kv_i64("dup_lr", dup_lr);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "fd_unlink")) {
        if (write_all("/tmp/fd_a", "INIT_", O_WRONLY | O_CREAT | O_TRUNC, 0644) < 0) return 10;
        long fd = sc6(__NR_openat, AT_FDCWD, (long)"/tmp/fd_a", O_RDWR, 0, 0, 0);
        if (fd < 0) return 11;
        long lr = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/fd_a", AT_FDCWD, (long)"/tmp/fd_b", 0, 0);
        // Write AFTER promotion using pre-opened FD!
        sc6(__NR_lseek, fd, 5, SEEK_SET, 0, 0, 0);
        sc6(__NR_write, fd, (long)"LIVE_FD", 7, 0, 0, 0);
        char rb[64];
        read_str("/tmp/fd_b", rb, sizeof(rb));
        struct stat stf1, stb1;
        stat_fd((int)fd, &stf1);
        // Mutate owner & mode via open FD -> visible via path B!
        sc6(__NR_fchmod, fd, 0640, 0, 0, 0, 0);
        sc6(__NR_fchown, fd, 1234, 5678, 0, 0, 0);
        stat_path("/tmp/fd_b", &stb1);

        // Unlink link A -> nlink drops 2 -> 1
        long ua = sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/fd_a", 0, 0, 0, 0);
        struct stat stb2, stf2;
        stat_path("/tmp/fd_b", &stb2);
        stat_fd((int)fd, &stf2);

        // Unlink last link B while fd still open -> fd still readable, nlink == 0, same ino!
        long ub = sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/fd_b", 0, 0, 0, 0);
        struct stat stb_gone, stf3, st_empty;
        struct statx sx_empty;
        long sb_r = stat_path("/tmp/fd_b", &stb_gone);
        stat_fd((int)fd, &stf3);
        k_bzero(&st_empty, sizeof(st_empty));
        long ae_r = sc6(__NR_newfstatat, fd, (long)"", (long)&st_empty, AT_EMPTY_PATH, 0, 0);
        k_bzero(&sx_empty, sizeof(sx_empty));
        long se_r = sc6(__NR_statx, fd, (long)"", AT_EMPTY_PATH, STATX_BASIC_STATS, (long)&sx_empty, 0);
        char rfd[64];
        k_bzero(rfd, sizeof(rfd));
        sc6(__NR_lseek, fd, 0, SEEK_SET, 0, 0, 0);
        long nr = sc6(__NR_read, fd, (long)rfd, sizeof(rfd) - 1, 0, 0, 0);
        sc6(__NR_close, fd, 0, 0, 0, 0, 0);

        put_kv_i64("lr", lr);
        put_kv_i64("eq_b", streq(rb, "INIT_LIVE_FD"));
        put_kv_u64("ino_f1", stf1.st_ino);
        put_kv_u64("ino_b1", stb1.st_ino);
        put_kv_u64("mode_b1", stb1.st_mode & 07777);
        put_kv_u64("uid_b1", stb1.st_uid);
        put_kv_u64("gid_b1", stb1.st_gid);
        put_kv_i64("ua", ua);
        put_kv_u64("nl_b2", stb2.st_nlink);
        put_kv_u64("nl_f2", stf2.st_nlink);
        put_kv_i64("ub", ub);
        put_kv_i64("sb_r", sb_r);
        put_kv_u64("nl_f3", stf3.st_nlink);
        put_kv_u64("ino_f3", stf3.st_ino);
        put_kv_i64("sz_f3", stf3.st_size);
        put_kv_i64("reg_f3", S_ISREG(stf3.st_mode) && ((stf3.st_mode & 0777) != 0));
        put_kv_i64("ae_r", ae_r);
        put_kv_u64("nl_ae", st_empty.st_nlink);
        put_kv_u64("ino_ae", st_empty.st_ino);
        put_kv_i64("sz_ae", st_empty.st_size);
        put_kv_i64("se_r", se_r);
        put_kv_u64("nl_se", sx_empty.stx_nlink);
        put_kv_u64("ino_se", sx_empty.stx_ino);
        put_kv_u64("sz_se", sx_empty.stx_size);
        put_kv_i64("nr", nr);
        put_kv_i64("eq_fd", streq(rfd, "INIT_LIVE_FD"));
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "rename_and_lower")) {
        // 1. Same-inode rename no-op
        write_all("/tmp/rn_a", "SAME_INO", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/rn_a", AT_FDCWD, (long)"/tmp/rn_b", 0, 0);
        long noop_r = sc6(__NR_renameat, AT_FDCWD, (long)"/tmp/rn_a", AT_FDCWD, (long)"/tmp/rn_b", 0, 0);
        struct stat st_rn_a, st_rn_b;
        long sa = stat_path("/tmp/rn_a", &st_rn_a);
        long sb = stat_path("/tmp/rn_b", &st_rn_b);

        // 2. Rename normal file OVER rn_b -> rn_a stays SAME_INO with nlink==1, rn_b gets NORMAL
        write_all("/tmp/norm", "NEW_DATA", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        long ovr_r = sc6(__NR_renameat, AT_FDCWD, (long)"/tmp/norm", AT_FDCWD, (long)"/tmp/rn_b", 0, 0);
        char ra_buf[32], rb_buf[32];
        read_str("/tmp/rn_a", ra_buf, sizeof(ra_buf));
        read_str("/tmp/rn_b", rb_buf, sizeof(rb_buf));
        stat_path("/tmp/rn_a", &st_rn_a);
        stat_path("/tmp/rn_b", &st_rn_b);

        // 3. Overwrite last link (rn_a) -> backing blob dropped (verified on host!)
        write_all("/tmp/norm2", "REPLACED", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        long ovr_last = sc6(__NR_renameat, AT_FDCWD, (long)"/tmp/norm2", AT_FDCWD, (long)"/tmp/rn_a", 0, 0);

        // 4. RENAME_EXCHANGE between VHL (/tmp/ex_a) and normal file (/tmp/ex_norm)
        write_all("/tmp/ex_a", "EX_HL", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/ex_a", AT_FDCWD, (long)"/tmp/ex_b", 0, 0);
        write_all("/tmp/ex_norm", "EX_NORM", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        struct stat st_ex_a0;
        stat_path("/tmp/ex_a", &st_ex_a0);
        long ex_r = sc6(__NR_renameat2, AT_FDCWD, (long)"/tmp/ex_a", AT_FDCWD, (long)"/tmp/ex_norm", 2 /* RENAME_EXCHANGE */, 0);
        char reb[32], ren[32];
        read_str("/tmp/ex_b", reb, sizeof(reb));
        read_str("/tmp/ex_norm", ren, sizeof(ren));
        struct stat st_ex_norm;
        stat_path("/tmp/ex_norm", &st_ex_norm);
        // Cleanup exchange test files so blob count check focuses cleanly
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/ex_a", 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/ex_b", 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/ex_norm", 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/rn_a", 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/rn_b", 0, 0, 0, 0);

        // 5. Directory rename preserving child hardlinks
        sc6(__NR_mkdirat, AT_FDCWD, (long)"/tmp/dir1", 0755, 0, 0, 0);
        write_all("/tmp/dir1/f1", "DIR_HL", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/dir1/f1", AT_FDCWD, (long)"/tmp/dir1/f2", 0, 0);
        long dir_rn = sc6(__NR_renameat, AT_FDCWD, (long)"/tmp/dir1", AT_FDCWD, (long)"/tmp/dir2", 0, 0);
        write_all("/tmp/dir2/f2", "UPDATED_DIR", O_WRONLY | O_TRUNC, 0644);
        char df1[32];
        read_str("/tmp/dir2/f1", df1, sizeof(df1));
        struct stat sdf1, sdf2;
        stat_path("/tmp/dir2/f1", &sdf1);
        stat_path("/tmp/dir2/f2", &sdf2);
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/dir2/f1", 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/dir2/f2", 0, 0, 0, 0);

        // 6. Lower-layer file hardlink -> CoW copy-up into VHL, lower stays intact, guest sees update!
        long low_lr = sc6(__NR_linkat, AT_FDCWD, (long)"/lower_base.txt", AT_FDCWD, (long)"/tmp/upper_link", 0, 0);
        write_all("/tmp/upper_link", "UPPER_MUTATED", O_WRONLY | O_TRUNC, 0644);
        char lbuf[32];
        read_str("/lower_base.txt", lbuf, sizeof(lbuf));

        put_kv_i64("noop_r", noop_r);
        put_kv_i64("sa", sa);
        put_kv_i64("sb", sb);
        put_kv_i64("ovr_r", ovr_r);
        put_kv_i64("eq_ra", streq(ra_buf, "SAME_INO"));
        put_kv_i64("eq_rb", streq(rb_buf, "NEW_DATA"));
        put_kv_u64("nl_rna", st_rn_a.st_nlink);
        put_kv_u64("nl_rnb", st_rn_b.st_nlink);
        put_kv_i64("ovr_last", ovr_last);
        put_kv_i64("ex_r", ex_r);
        put_kv_i64("eq_ex_norm", streq(ren, "EX_HL"));
        put_kv_i64("eq_ex_ino", st_ex_a0.st_ino == st_ex_norm.st_ino);
        put_kv_i64("dir_rn", dir_rn);
        put_kv_i64("eq_df1", streq(df1, "UPDATED_DIR"));
        put_kv_i64("eq_dino", sdf1.st_ino == sdf2.st_ino && sdf1.st_nlink == 2);
        put_kv_i64("low_lr", low_lr);
        put_kv_i64("eq_low", streq(lbuf, "UPPER_MUTATED"));
        put_kv_i64("eq_ex_b", streq(reb, "EX_HL"));
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "race")) {
        int total_wins = 0;
        int total_eexist = 0;
        int total_unexpected = 0;
        int post_excl_eexist = 0;
        const int rounds = 10;
        const int nworkers = 8;

        for (int rnd = 0; rnd < rounds; rnd++) {
            sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/race.lock", 0, 0, 0, 0);
            int pids[8];
            for (int i = 0; i < nworkers; i++) {
                long p = sc6(__NR_clone, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
                if (p == 0) {
                    char tp[64];
                    fmt_num(tp, "/tmp/race_tmp_", i, "");
                    sc6(__NR_unlinkat, AT_FDCWD, (long)tp, 0, 0, 0, 0);
                    write_all(tp, "LOCKED", O_WRONLY | O_CREAT | O_EXCL, 0600);
                    long lr = sc6(__NR_linkat, AT_FDCWD, (long)tp, AT_FDCWD, (long)"/tmp/race.lock", 0, 0);
                    sc6(__NR_unlinkat, AT_FDCWD, (long)tp, 0, 0, 0, 0);
                    if (lr == 0) sc6(__NR_exit, 0, 0, 0, 0, 0, 0);
                    if (lr == -17 /* -EEXIST */) sc6(__NR_exit, 1, 0, 0, 0, 0, 0);
                    sc6(__NR_exit, 2, 0, 0, 0, 0, 0);
                }
                pids[i] = (int)p;
            }
            int wins = 0, eexist = 0;
            for (int i = 0; i < nworkers; i++) {
                int st = 0;
                sc6(__NR_wait4, pids[i], (long)&st, 0, 0, 0, 0);
                int code = (st >> 8) & 0xff;
                if (code == 0) wins++;
                else if (code == 1) eexist++;
                else total_unexpected++;
            }
            if (wins == 1) total_wins++;
            if (eexist == nworkers - 1) total_eexist++;
            long ex_fd = sc6(__NR_openat, AT_FDCWD, (long)"/tmp/race.lock", O_WRONLY | O_CREAT | O_EXCL, 0600, 0, 0);
            if (ex_fd == -17) post_excl_eexist++;
            else if (ex_fd >= 0) sc6(__NR_close, ex_fd, 0, 0, 0, 0, 0);
            sc6(__NR_unlinkat, AT_FDCWD, (long)"/tmp/race.lock", 0, 0, 0, 0);
        }

        put_kv_i64("wins_ok", total_wins);
        put_kv_i64("eexist_ok", total_eexist);
        put_kv_i64("unexpected", total_unexpected);
        put_kv_i64("post_excl", post_excl_eexist);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "sec_ro")) {
        write_all("/tmp/vis_a", "VIS", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/vis_a", AT_FDCWD, (long)"/tmp/vis_b", 0, 0);

        // Verify "/" getdents64 hides ".vroot_hl"
        int saw_hl_dir = 0;
        long rfd = sc6(__NR_openat, AT_FDCWD, (long)"/", O_RDONLY | O_DIRECTORY, 0, 0, 0);
        if (rfd >= 0) {
            char dbuf[2048];
            for (;;) {
                long n = sc6(__NR_getdents64, rfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n) {
                    struct k_dirent64 *d = (struct k_dirent64 *)(dbuf + pos);
                    if (streq(d->d_name, ".vroot_hl") || streq(d->d_name, ".vroot_meta")) saw_hl_dir = 1;
                    pos += d->d_reclen;
                }
            }
            sc6(__NR_close, rfd, 0, 0, 0, 0, 0);
        }

        // Verify dirent d_ino in /tmp matches stat.st_ino for hardlinked file!
        struct stat st_va;
        stat_path("/tmp/vis_a", &st_va);
        uint64_t gd_ino_a = 0, gd_ino_b = 0;
        long tfd = sc6(__NR_openat, AT_FDCWD, (long)"/tmp", O_RDONLY | O_DIRECTORY, 0, 0, 0);
        if (tfd >= 0) {
            char dbuf[2048];
            for (;;) {
                long n = sc6(__NR_getdents64, tfd, (long)dbuf, sizeof(dbuf), 0, 0, 0);
                if (n <= 0) break;
                long pos = 0;
                while (pos < n) {
                    struct k_dirent64 *d = (struct k_dirent64 *)(dbuf + pos);
                    if (streq(d->d_name, "vis_a")) gd_ino_a = d->d_ino;
                    if (streq(d->d_name, "vis_b")) gd_ino_b = d->d_ino;
                    pos += d->d_reclen;
                }
            }
            sc6(__NR_close, tfd, 0, 0, 0, 0, 0);
        }

        struct stat st_blk;
        long op_hl = sc6(__NR_openat, AT_FDCWD, (long)"/.vroot_hl", O_RDONLY, 0, 0, 0);
        long st_hl = stat_path("/.vroot_hl", &st_blk);
        long ul_hl = sc6(__NR_unlinkat, AT_FDCWD, (long)"/.vroot_hl/0000800000000001", 0, 0, 0, 0);
        long ac_hl = sc6(__NR_faccessat, AT_FDCWD, (long)"/.vroot_hl", 0, 0, 0, 0);

        put_kv_i64("saw_hl", saw_hl_dir);
        put_kv_i64("dino_ok", (gd_ino_a == st_va.st_ino && gd_ino_b == st_va.st_ino && st_va.st_ino != 0));
        put_kv_i64("op_hl", op_hl);
        put_kv_i64("st_hl", st_hl);
        put_kv_i64("ul_hl", ul_hl);
        put_kv_i64("ac_hl", ac_hl);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "ro_check")) {
        char rb[32];
        long r = read_str("/tmp/vis_b", rb, sizeof(rb));
        long lr = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/vis_b", AT_FDCWD, (long)"/tmp/vis_c", 0, 0);
        put_kv_i64("r", r);
        put_kv_i64("eq_vis", streq(rb, "VIS"));
        put_kv_i64("lr", lr);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "long_path")) {
        // 1. Two >125-char paths with identical 119-char tail must NOT collide via VHL!
        sc6(__NR_mkdirat, AT_FDCWD, (long)"/tmp/pA", 0755, 0, 0, 0);
        sc6(__NR_mkdirat, AT_FDCWD, (long)"/tmp/pB", 0755, 0, 0, 0);
        char da[256], db[256], fa[256], f2[256], fb[256];
        for (int i = 0; i < 8; i++) da[i] = "/tmp/pA/"[i];
        for (int i = 0; i < 112; i++) da[8 + i] = 'x';
        da[120] = '\0';
        sc6(__NR_mkdirat, AT_FDCWD, (long)da, 0755, 0, 0, 0);
        for (int i = 0; i < 8; i++) db[i] = "/tmp/pB/"[i];
        for (int i = 0; i < 112; i++) db[8 + i] = 'x';
        db[120] = '\0';
        sc6(__NR_mkdirat, AT_FDCWD, (long)db, 0755, 0, 0, 0);
        for (int i = 0; i < 120; i++) { fa[i] = da[i]; fb[i] = db[i]; }
        const char *ta = "/f_a", *t2 = "/f_2", *tb = "/f_b";
        for (int i = 0; i <= 4; i++) { fa[120 + i] = ta[i]; fb[120 + i] = tb[i]; }
        for (int i = 0; i < 120; i++) f2[i] = da[i];
        for (int i = 0; i <= 4; i++) f2[120 + i] = t2[i];

        write_all(fa, "LONG_A", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        write_all(fb, "LONG_B", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        long llr = sc6(__NR_linkat, AT_FDCWD, (long)fa, AT_FDCWD, (long)f2, 0, 0);
        write_all(f2, "COPY_2", O_WRONLY | O_TRUNC, 0644);
        char ba[32], bb[32], b2[32];
        read_str(fa, ba, sizeof(ba));
        read_str(fb, bb, sizeof(bb));
        read_str(f2, b2, sizeof(b2));
        sc6(__NR_unlinkat, AT_FDCWD, (long)fa, 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)f2, 0, 0, 0, 0);
        sc6(__NR_unlinkat, AT_FDCWD, (long)fb, 0, 0, 0, 0);

        // 2. Directory rename pushing VHL child >=120 chars must fail -ENAMETOOLONG (-36) & stay intact!
        sc6(__NR_mkdirat, AT_FDCWD, (long)"/tmp/d1", 0755, 0, 0, 0);
        write_all("/tmp/d1/k", "KEEP_INTACT", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/d1/k", AT_FDCWD, (long)"/tmp/d1/m", 0, 0);
        char ldst[256];
        for (int i = 0; i < 5; i++) ldst[i] = "/tmp/"[i];
        for (int i = 0; i < 114; i++) ldst[5 + i] = 'z';
        ldst[119] = '\0';
        long drn = sc6(__NR_renameat, AT_FDCWD, (long)"/tmp/d1", AT_FDCWD, (long)ldst, 0, 0);
        char dk[32];
        read_str("/tmp/d1/k", dk, sizeof(dk));
        struct stat sdk, sdm;
        stat_path("/tmp/d1/k", &sdk);
        stat_path("/tmp/d1/m", &sdm);

        put_kv_i64("llr", llr);
        put_kv_i64("eq_fa", streq(ba, "LONG_A"));
        put_kv_i64("eq_fb", streq(bb, "LONG_B"));
        put_kv_i64("eq_f2", streq(b2, "COPY_2"));
        put_kv_i64("drn", drn);
        put_kv_i64("eq_dk", streq(dk, "KEEP_INTACT"));
        put_kv_i64("dino_ok", sdk.st_ino == sdm.st_ino && sdk.st_nlink == 2);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "persist_s1")) {
        write_all("/tmp/p_a", "PERSIST_1", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        long lr = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/p_a", AT_FDCWD, (long)"/tmp/p_b", 0, 0);
        sc6(__NR_fchmodat, AT_FDCWD, (long)"/tmp/p_b", 0751, 0, 0, 0);
        sc6(__NR_fchownat, AT_FDCWD, (long)"/tmp/p_b", 1000, 2000, 0, 0);
        struct stat stp;
        stat_path("/tmp/p_a", &stp);
        put_kv_i64("lr", lr);
        put_kv_u64("ino", stp.st_ino);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "persist_s2")) {
        char b1[32], b2[32];
        read_str("/tmp/p_a", b1, sizeof(b1));
        struct stat sta, stb;
        stat_path("/tmp/p_a", &sta);
        stat_path("/tmp/p_b", &stb);
        long fd = sc6(__NR_openat, AT_FDCWD, (long)"/tmp/p_b", O_WRONLY | O_APPEND, 0, 0, 0);
        if (fd >= 0) {
            sc6(__NR_write, fd, (long)"_S2", 3, 0, 0, 0);
            sc6(__NR_close, fd, 0, 0, 0, 0, 0);
        }
        read_str("/tmp/p_a", b2, sizeof(b2));
        long lr3 = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/p_a", AT_FDCWD, (long)"/tmp/p_c", 0, 0);
        struct stat stc;
        stat_path("/tmp/p_c", &stc);
        // Fresh VHL in session 2 must get distinct, monotonic inode!
        write_all("/tmp/q_a", "S2_Q", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        long lq = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/q_a", AT_FDCWD, (long)"/tmp/q_b", 0, 0);
        struct stat stq;
        stat_path("/tmp/q_a", &stq);
        put_kv_i64("eq_1", streq(b1, "PERSIST_1"));
        put_kv_i64("eq_2", streq(b2, "PERSIST_1_S2"));
        put_kv_u64("ino_a", sta.st_ino);
        put_kv_u64("ino_b", stb.st_ino);
        put_kv_u64("ino_c", stc.st_ino);
        put_kv_u64("nl_c", stc.st_nlink);
        put_kv_u64("mode_a", sta.st_mode & 07777);
        put_kv_u64("uid_a", sta.st_uid);
        put_kv_u64("gid_a", sta.st_gid);
        put_kv_i64("lr3", lr3);
        put_kv_i64("lq", lq);
        put_kv_u64("ino_q", stq.st_ino);
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "v2_upgrade")) {
        struct stat stl0, stl1, stl2;
        stat_path("/tmp/leg", &stl0);
        long lr = sc6(__NR_linkat, AT_FDCWD, (long)"/tmp/leg", AT_FDCWD, (long)"/tmp/leg2", 0, 0);
        stat_path("/tmp/leg", &stl1);
        stat_path("/tmp/leg2", &stl2);
        write_all("/tmp/leg2", "UPG_DATA", O_WRONLY | O_TRUNC, 0644);
        char rb[32];
        read_str("/tmp/leg", rb, sizeof(rb));
        put_kv_i64("lr", lr);
        put_kv_u64("uid1", stl0.st_uid);
        put_kv_u64("gid1", stl0.st_gid);
        put_kv_u64("mode1", stl0.st_mode & 07777);
        put_kv_u64("uid2", stl2.st_uid);
        put_kv_u64("gid2", stl2.st_gid);
        put_kv_u64("mode2", stl2.st_mode & 07777);
        put_kv_u64("ino1", stl1.st_ino);
        put_kv_u64("ino2", stl2.st_ino);
        put_kv_u64("nl2", stl2.st_nlink);
        put_kv_i64("eq_u", streq(rb, "UPG_DATA"));
        put_str("\n");
        return 0;
    }

    if (streq(cmd, "vhl_sup_attack") && argc >= 3) {
        // argv[2] = existing blob path under /host_upper/.vroot_hl/<hex> (bound to host <upper>)
        const char *blob_p = argv[2];
        long r_sym_sub = sc6(__NR_symlinkat, (long)"/etc/passwd", AT_FDCWD, (long)"/host_upper/.vroot_hl/evil_sym", 0, 0, 0);
        long r_sym_dir = sc6(__NR_symlinkat, (long)"/etc/passwd", AT_FDCWD, (long)"/host_upper/.vroot_hl", 0, 0, 0);
        long r_mkn = sc6(__NR_mknodat, AT_FDCWD, (long)"/host_upper/.vroot_hl/evil_fifo", S_IFIFO | 0600, 0, 0, 0);
        long r_unl = sc6(__NR_unlinkat, AT_FDCWD, (long)"/host_upper/.vroot_hl", AT_REMOVEDIR, 0, 0, 0);
        long r_rn_dir1 = sc6(__NR_renameat2, AT_FDCWD, (long)"/host_upper/.vroot_hl", AT_FDCWD, (long)"/host_upper/hl_moved", 0, 0);
        long r_rn_dir2 = sc6(__NR_renameat2, AT_FDCWD, (long)"/host_upper/ext_file", AT_FDCWD, (long)"/host_upper/.vroot_hl", 0, 0);
        long r_rn_sym = sc6(__NR_renameat2, AT_FDCWD, (long)"/host_upper/ext_sym", AT_FDCWD, (long)"/host_upper/.vroot_hl/evil_moved_sym", 0, 0);
        long r_rn_ex = sc6(__NR_renameat2, AT_FDCWD, (long)blob_p, AT_FDCWD, (long)"/host_upper/ext_sym", 2 /* RENAME_EXCHANGE */, 0);
        long r_lnk_in = sc6(__NR_linkat, AT_FDCWD, (long)"/host_upper/ext_file", AT_FDCWD, (long)"/host_upper/.vroot_hl/evil_hl", 0, 0);
        long r_lnk_out = sc6(__NR_linkat, AT_FDCWD, (long)blob_p, AT_FDCWD, (long)"/host_upper/leaked_hl", 0, 0);

        put_kv_i64("sym_sub", r_sym_sub);
        put_kv_i64("sym_dir", r_sym_dir);
        put_kv_i64("mkn", r_mkn);
        put_kv_i64("unl", r_unl);
        put_kv_i64("rn_dir1", r_rn_dir1);
        put_kv_i64("rn_dir2", r_rn_dir2);
        put_kv_i64("rn_sym", r_rn_sym);
        put_kv_i64("rn_ex", r_rn_ex);
        put_kv_i64("lnk_in", r_lnk_in);
        put_kv_i64("lnk_out", r_lnk_out);
        put_str("\n");
        return 0;
    }

    return 3;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #93\n"
    "  svc #0\n"
);
"""


def _parse_kv(s):
    out = {}
    for tok in s.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


class TestLabExp8VirtualHardlink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_exp8_"))
        cls.rootfs = cls.td / "rootfs"
        for d in ("tmp", "etc", "dev", "proc"):
            (cls.rootfs / d).mkdir(parents=True, exist_ok=True)
        (cls.rootfs / "lower_base.txt").write_text("LOWER_IMMUTABLE")

        cls.probe_bin = cls.rootfs / "probe"
        cc = _find_cc()
        if cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(PROBE_C)
            r = subprocess.run(
                [
                    cc, "-O2", "-nostdlib", "-static",
                    "-fno-stack-protector", "-fno-builtin",
                    "-Wl,-e,_start", str(src), "-o", str(cls.probe_bin),
                ],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"probe compile failed: {r.stderr}")
            cls.probe_bin.chmod(0o755)
        else:
            cls.probe_bin = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_case(self, mode_tag, probe_cmd, extra_args=None, backend=None,
                  force_vhl=False, keep_dirs=False, upper=None, meta=None, timeout=20):
        if not self.probe_bin or not VROOT_BIN.exists():
            self.skipTest("vroot binary or C compiler unavailable")
        if upper is None:
            upper = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_{mode_tag}_"))
        if meta is None:
            meta = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_{mode_tag}_"))
        env = dict(os.environ)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        else:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        if force_vhl:
            env["VROOT_FORCE_VHL"] = "1"
        else:
            env.pop("VROOT_FORCE_VHL", None)
        cmd = [
            str(VROOT_BIN),
            "--upper", str(upper),
            "--meta-dir", str(meta),
        ] + list(extra_args or []) + [str(self.rootfs), "/probe", probe_cmd]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
            return r, upper, meta
        finally:
            if not keep_dirs:
                shutil.rmtree(upper, ignore_errors=True)
                shutil.rmtree(meta, ignore_errors=True)

    def _assert_no_hl_blobs(self, upper: Path):
        hl_dir = upper / ".vroot_hl"
        if hl_dir.exists():
            leftover = [p.name for p in hl_dir.iterdir()]
            self.assertEqual(leftover, [], f"Leaked backing blobs in {hl_dir}: {leftover}")

    def _verify_native_link_basic(self, tag, extra_args, backend):
        """Verify native hardlink semantics when host allows linkat() without VHL fallback."""
        r, _, _ = self._run_case(tag, "basic", extra_args, backend, False)
        self.assertEqual(r.returncode, 0, f"[{tag}] basic stderr: {r.stderr}")
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["lr1"]), 0, r.stdout)
        self.assertEqual(int(kv["lr2"]), 0, r.stdout)
        self.assertEqual(int(kv["tr"]), 0, r.stdout)
        self.assertEqual(int(kv["cm"]), 0, r.stdout)
        self.assertEqual(int(kv["co"]), 0, r.stdout)
        self.assertEqual(int(kv["ra"]), 11, r.stdout)
        self.assertEqual(int(kv["rb"]), 11, r.stdout)
        self.assertEqual(int(kv["eq_ab"]), 1, r.stdout)
        ino_a = int(kv["ino_a"])
        self.assertGreater(ino_a, 0, r.stdout)
        self.assertEqual(int(kv["ino_b"]), ino_a, r.stdout)
        self.assertEqual(int(kv["ino_c"]), ino_a, r.stdout)
        self.assertEqual(int(kv["ino_fd"]), ino_a, r.stdout)
        self.assertEqual(int(kv["nl_a"]), 3, r.stdout)
        self.assertEqual(int(kv["nl_b"]), 3, r.stdout)
        self.assertEqual(int(kv["nl_c"]), 3, r.stdout)
        self.assertEqual(int(kv["mode_a"]), 0o751, r.stdout)
        self.assertEqual(int(kv["mode_c"]), 0o751, r.stdout)
        self.assertEqual(int(kv["mode_fd"]), 0o751, r.stdout)
        self.assertEqual(int(kv["excl_r"]), -17, r.stdout)
        self.assertEqual(int(kv["dup_lr"]), -17, r.stdout)

    def _verify_all_checks(self, tag, extra_args, backend, force_vhl):
        # 1. Basic coherence + stat/statx + metadata propagation
        r, _, _ = self._run_case(tag, "basic", extra_args, backend, force_vhl)
        self.assertEqual(r.returncode, 0, f"[{tag}] basic stderr: {r.stderr}")
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["lr1"]), 0, r.stdout)
        self.assertEqual(int(kv["lr2"]), 0, r.stdout)
        self.assertEqual(int(kv["tr"]), 0, r.stdout)
        self.assertEqual(int(kv["cm"]), 0, r.stdout)
        self.assertEqual(int(kv["co"]), 0, r.stdout)
        self.assertEqual(int(kv["ra"]), 11, r.stdout)
        self.assertEqual(int(kv["rb"]), 11, r.stdout)
        self.assertEqual(int(kv["eq_ab"]), 1, r.stdout)
        ino_a = int(kv["ino_a"])
        self.assertGreater(ino_a, 0, r.stdout)
        self.assertEqual(int(kv["ino_b"]), ino_a, r.stdout)
        self.assertEqual(int(kv["ino_c"]), ino_a, r.stdout)
        self.assertEqual(int(kv["ino_fd"]), ino_a, r.stdout)
        self.assertEqual(int(kv["sx_ino_a"]), ino_a, r.stdout)
        self.assertEqual(int(kv["sx_ino_b"]), ino_a, r.stdout)
        self.assertEqual(int(kv["nl_a"]), 3, r.stdout)
        self.assertEqual(int(kv["nl_b"]), 3, r.stdout)
        self.assertEqual(int(kv["nl_c"]), 3, r.stdout)
        self.assertEqual(int(kv["nl_fd"]), 3, r.stdout)
        self.assertEqual(int(kv["sx_nl_a"]), 3, r.stdout)
        self.assertEqual(int(kv["mode_a"]), 0o751, r.stdout)
        self.assertEqual(int(kv["mode_c"]), 0o751, r.stdout)
        self.assertEqual(int(kv["mode_fd"]), 0o751, r.stdout)
        self.assertEqual(int(kv["uid_a"]), 1000, r.stdout)
        self.assertEqual(int(kv["gid_c"]), 2000, r.stdout)
        self.assertEqual(int(kv["uid_fd"]), 1000, r.stdout)
        self.assertEqual(int(kv["gid_fd"]), 2000, r.stdout)
        self.assertEqual(int(kv["excl_r"]), -17, r.stdout)
        self.assertEqual(int(kv["dup_lr"]), -17, r.stdout)

        # 2. Pre-link open FD coherence + POSIX unlink semantics + 0 leaked blobs
        up2 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_fd_{tag}_"))
        md2 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_fd_{tag}_"))
        try:
            r2, _, _ = self._run_case(
                tag, "fd_unlink", extra_args, backend, force_vhl,
                keep_dirs=True, upper=up2, meta=md2,
            )
            self.assertEqual(r2.returncode, 0, f"[{tag}] fd_unlink stderr: {r2.stderr}")
            kv2 = _parse_kv(r2.stdout)
            self.assertEqual(int(kv2["lr"]), 0, r2.stdout)
            self.assertEqual(int(kv2["eq_b"]), 1, r2.stdout)
            self.assertEqual(int(kv2["ino_f1"]), int(kv2["ino_b1"]), r2.stdout)
            self.assertEqual(int(kv2["mode_b1"]), 0o640, r2.stdout)
            self.assertEqual(int(kv2["uid_b1"]), 1234, r2.stdout)
            self.assertEqual(int(kv2["gid_b1"]), 5678, r2.stdout)
            self.assertEqual(int(kv2["ua"]), 0, r2.stdout)
            self.assertEqual(int(kv2["nl_b2"]), 1, r2.stdout)
            self.assertEqual(int(kv2["nl_f2"]), 1, r2.stdout)
            self.assertEqual(int(kv2["ub"]), 0, r2.stdout)
            self.assertEqual(int(kv2["sb_r"]), -2, r2.stdout)
            self.assertEqual(int(kv2["nl_f3"]), 0, r2.stdout)
            self.assertEqual(int(kv2["ino_f3"]), int(kv2["ino_f1"]), r2.stdout)
            self.assertEqual(int(kv2["sz_f3"]), 12, r2.stdout)
            self.assertEqual(int(kv2["reg_f3"]), 1, r2.stdout)
            self.assertEqual(int(kv2["ae_r"]), 0, r2.stdout)
            self.assertEqual(int(kv2["nl_ae"]), 0, r2.stdout)
            self.assertEqual(int(kv2["ino_ae"]), int(kv2["ino_f1"]), r2.stdout)
            self.assertEqual(int(kv2["sz_ae"]), 12, r2.stdout)
            self.assertEqual(int(kv2["se_r"]), 0, r2.stdout)
            self.assertEqual(int(kv2["nl_se"]), 0, r2.stdout)
            self.assertEqual(int(kv2["ino_se"]), int(kv2["ino_f1"]), r2.stdout)
            self.assertEqual(int(kv2["sz_se"]), 12, r2.stdout)
            self.assertEqual(int(kv2["nr"]), 12, r2.stdout)
            self.assertEqual(int(kv2["eq_fd"]), 1, r2.stdout)
            self._assert_no_hl_blobs(up2)
        finally:
            shutil.rmtree(up2, ignore_errors=True)
            shutil.rmtree(md2, ignore_errors=True)

        # 3. Rename, overwrite, same-inode no-op, RENAME_EXCHANGE, dir rename, & lower copy-up
        up3 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_rn_{tag}_"))
        md3 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_rn_{tag}_"))
        try:
            r3, _, _ = self._run_case(
                tag, "rename_and_lower", extra_args, backend, force_vhl,
                keep_dirs=True, upper=up3, meta=md3,
            )
            self.assertEqual(r3.returncode, 0, f"[{tag}] rename_and_lower stderr: {r3.stderr}")
            kv3 = _parse_kv(r3.stdout)
            self.assertEqual(int(kv3["noop_r"]), 0, r3.stdout)
            self.assertEqual(int(kv3["sa"]), 0, r3.stdout)
            self.assertEqual(int(kv3["sb"]), 0, r3.stdout)
            self.assertEqual(int(kv3["ovr_r"]), 0, r3.stdout)
            self.assertEqual(int(kv3["eq_ra"]), 1, r3.stdout)
            self.assertEqual(int(kv3["eq_rb"]), 1, r3.stdout)
            self.assertEqual(int(kv3["nl_rna"]), 1, r3.stdout)
            self.assertEqual(int(kv3["nl_rnb"]), 1, r3.stdout)
            self.assertEqual(int(kv3["ovr_last"]), 0, r3.stdout)
            self.assertEqual(int(kv3["ex_r"]), 0, r3.stdout)
            self.assertEqual(int(kv3["eq_ex_norm"]), 1, r3.stdout)
            self.assertEqual(int(kv3["eq_ex_b"]), 1, r3.stdout)
            self.assertEqual(int(kv3["eq_ex_ino"]), 1, r3.stdout)
            self.assertEqual(int(kv3["dir_rn"]), 0, r3.stdout)
            self.assertEqual(int(kv3["eq_df1"]), 1, r3.stdout)
            self.assertEqual(int(kv3["eq_dino"]), 1, r3.stdout)
            self.assertEqual(int(kv3["low_lr"]), 0, r3.stdout)
            self.assertEqual(int(kv3["eq_low"]), 1, r3.stdout)
            self.assertEqual((self.rootfs / "lower_base.txt").read_text(), "LOWER_IMMUTABLE")
            # /lower_base.txt <-> /tmp/upper_link is the only active hardlink (1 blob)
            blobs = list((up3 / ".vroot_hl").iterdir()) if (up3 / ".vroot_hl").exists() else []
            self.assertEqual(len(blobs), 1, f"Expected exactly 1 active blob, got {blobs}")
        finally:
            shutil.rmtree(up3, ignore_errors=True)
            shutil.rmtree(md3, ignore_errors=True)

        # 4. Concurrent 8-process atomic O_EXCL + linkat lockfile race (10 rounds)
        up4 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_rc_{tag}_"))
        md4 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_rc_{tag}_"))
        try:
            r4, _, _ = self._run_case(
                tag, "race", extra_args, backend, force_vhl,
                keep_dirs=True, upper=up4, meta=md4, timeout=30,
            )
            self.assertEqual(r4.returncode, 0, f"[{tag}] race stderr: {r4.stderr}")
            kv4 = _parse_kv(r4.stdout)
            self.assertEqual(int(kv4["wins_ok"]), 10, r4.stdout)
            self.assertEqual(int(kv4["eexist_ok"]), 10, r4.stdout)
            self.assertEqual(int(kv4["unexpected"]), 0, r4.stdout)
            self.assertEqual(int(kv4["post_excl"]), 10, r4.stdout)
            self._assert_no_hl_blobs(up4)
        finally:
            shutil.rmtree(up4, ignore_errors=True)
            shutil.rmtree(md4, ignore_errors=True)

        # 5. Visibility, dirent.d_ino, sidecar protection, and --read-only persistence
        up5 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_sec_{tag}_"))
        md5 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_sec_{tag}_"))
        try:
            r5, _, _ = self._run_case(
                tag, "sec_ro", extra_args, backend, force_vhl,
                keep_dirs=True, upper=up5, meta=md5,
            )
            self.assertEqual(r5.returncode, 0, f"[{tag}] sec_ro stderr: {r5.stderr}")
            kv5 = _parse_kv(r5.stdout)
            self.assertEqual(int(kv5["saw_hl"]), 0, r5.stdout)
            self.assertEqual(int(kv5["dino_ok"]), 1, r5.stdout)
            self.assertEqual(int(kv5["op_hl"]), -13, r5.stdout)
            self.assertEqual(int(kv5["st_hl"]), -13, r5.stdout)
            self.assertEqual(int(kv5["ul_hl"]), -13, r5.stdout)
            self.assertEqual(int(kv5["ac_hl"]), -13, r5.stdout)

            r6, _, _ = self._run_case(
                tag, "ro_check", list(extra_args or []) + ["--read-only"],
                backend, force_vhl, keep_dirs=True, upper=up5, meta=md5,
            )
            self.assertEqual(r6.returncode, 0, f"[{tag}] ro_check stderr: {r6.stderr}")
            kv6 = _parse_kv(r6.stdout)
            self.assertEqual(int(kv6["r"]), 3, r6.stdout)
            self.assertEqual(int(kv6["eq_vis"]), 1, r6.stdout)
            self.assertEqual(int(kv6["lr"]), -30, r6.stdout)
        finally:
            shutil.rmtree(up5, ignore_errors=True)
            shutil.rmtree(md5, ignore_errors=True)

        # 6. >119-char path anti-collision + directory rename -ENAMETOOLONG guard
        r_lp, _, _ = self._run_case(tag, "long_path", extra_args, backend, force_vhl)
        self.assertEqual(r_lp.returncode, 0, f"[{tag}] long_path stderr: {r_lp.stderr}")
        kvl = _parse_kv(r_lp.stdout)
        self.assertEqual(int(kvl["llr"]), 0, r_lp.stdout)
        self.assertEqual(int(kvl["eq_fa"]), 1, r_lp.stdout)
        self.assertEqual(int(kvl["eq_fb"]), 1, r_lp.stdout)
        self.assertEqual(int(kvl["eq_f2"]), 1, r_lp.stdout)
        self.assertEqual(int(kvl["drn"]), -36, r_lp.stdout)
        self.assertEqual(int(kvl["eq_dk"]), 1, r_lp.stdout)
        self.assertEqual(int(kvl["dino_ok"]), 1, r_lp.stdout)

        # 7. Multi-session RW persistence (vmeta v3 + .vroot_hl)
        up7 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_p_{tag}_"))
        md7 = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_p_{tag}_"))
        try:
            r7a, _, _ = self._run_case(
                tag, "persist_s1", extra_args, backend, force_vhl,
                keep_dirs=True, upper=up7, meta=md7,
            )
            self.assertEqual(r7a.returncode, 0, f"[{tag}] persist_s1 stderr: {r7a.stderr}")
            kv7a = _parse_kv(r7a.stdout)
            self.assertEqual(int(kv7a["lr"]), 0, r7a.stdout)
            p_ino = int(kv7a["ino"])

            r7b, _, _ = self._run_case(
                tag, "persist_s2", extra_args, backend, force_vhl,
                keep_dirs=True, upper=up7, meta=md7,
            )
            self.assertEqual(r7b.returncode, 0, f"[{tag}] persist_s2 stderr: {r7b.stderr}")
            kv7b = _parse_kv(r7b.stdout)
            self.assertEqual(int(kv7b["eq_1"]), 1, r7b.stdout)
            self.assertEqual(int(kv7b["eq_2"]), 1, r7b.stdout)
            self.assertEqual(int(kv7b["ino_a"]), p_ino, r7b.stdout)
            self.assertEqual(int(kv7b["ino_b"]), p_ino, r7b.stdout)
            self.assertEqual(int(kv7b["ino_c"]), p_ino, r7b.stdout)
            self.assertEqual(int(kv7b["nl_c"]), 3, r7b.stdout)
            self.assertEqual(int(kv7b["mode_a"]), 0o751, r7b.stdout)
            self.assertEqual(int(kv7b["uid_a"]), 1000, r7b.stdout)
            self.assertEqual(int(kv7b["gid_a"]), 2000, r7b.stdout)
            self.assertEqual(int(kv7b["lr3"]), 0, r7b.stdout)
            self.assertEqual(int(kv7b["lq"]), 0, r7b.stdout)
            self.assertGreater(int(kv7b["ino_q"]), p_ino, r7b.stdout)
        finally:
            shutil.rmtree(up7, ignore_errors=True)
            shutil.rmtree(md7, ignore_errors=True)

    def test_fast_mode_default_and_force_vhl(self):
        # Default Android SELinux (-EACCES -> VHL) + explicit VROOT_FORCE_VHL=1
        if _host_blocks_native_hardlink(self.td):
            self._verify_all_checks("fast_auto", [], None, False)
        else:
            self._verify_native_link_basic("fast_auto", [], None)
        self._verify_all_checks("fast_force", [], None, True)

    def test_v2_to_v3_meta_upgrade(self):
        # Write a synthetic VRMETA2 .vroot_meta with /tmp/leg metadata (uid=1234, gid=5678, mode=0751),
        # boot RW vroot, and verify seamless in-place upgrade to VRMETA3 + VHL inheritance.
        up = Path(tempfile.mkdtemp(dir=str(self.td), prefix="up_v2_"))
        md = Path(tempfile.mkdtemp(dir=str(self.td), prefix="md_v2_"))
        try:
            (up / "tmp").mkdir(parents=True, exist_ok=True)
            (up / "tmp" / "leg").write_bytes(b"LEGACY_V2")

            cap = 2048
            slots_off = 65536
            slot_sz_v2 = 144  # uint64 + 4*uint32 + char[120]
            slen_v2 = ((cap * slot_sz_v2 + 65535) // 65536) * 65536
            buf = bytearray(slots_off + slen_v2)

            # VRMETA2 header: magic, version=2, lock=0, cap=2048, count=1, used=1, gen=7
            struct.pack_into("<QIIIIII", buf, 0, 0x324154454D5256, 2, 0, cap, 1, 1, 7)

            key = b"/tmp/leg"
            h = 14695981039346656037
            for b in key:
                h = ((h ^ b) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
            if h < 2:
                h += 2
            pos = h & (cap - 1)
            off = slots_off + pos * slot_sz_v2
            struct.pack_into("<QIIII120s", buf, off, h, 1234, 5678, 0o751, 7, key)

            meta_file = md / ".vroot_meta"
            meta_file.write_bytes(buf)

            r, _, _ = self._run_case("v2upg", "v2_upgrade", [], None, True, keep_dirs=True, upper=up, meta=md)
            self.assertEqual(r.returncode, 0, f"v2_upgrade stderr: {r.stderr}")
            kv = _parse_kv(r.stdout)
            self.assertEqual(int(kv["lr"]), 0, r.stdout)
            self.assertEqual(int(kv["uid1"]), 1234, r.stdout)
            self.assertEqual(int(kv["gid1"]), 5678, r.stdout)
            self.assertEqual(int(kv["mode1"]), 0o751, r.stdout)
            self.assertEqual(int(kv["uid2"]), 1234, r.stdout)
            self.assertEqual(int(kv["gid2"]), 5678, r.stdout)
            self.assertEqual(int(kv["mode2"]), 0o751, r.stdout)
            self.assertGreater(int(kv["ino1"]), 0, r.stdout)
            self.assertEqual(int(kv["ino2"]), int(kv["ino1"]), r.stdout)
            self.assertEqual(int(kv["nl2"]), 2, r.stdout)
            self.assertEqual(int(kv["eq_u"]), 1, r.stdout)

            magic, ver = struct.unpack_from("<QI", meta_file.read_bytes(), 0)
            self.assertEqual(magic, 0x334154454D5256)
            self.assertEqual(ver, 3)
        finally:
            shutil.rmtree(up, ignore_errors=True)
            shutil.rmtree(md, ignore_errors=True)

    def _verify_supervisor_vhl_abuse_blocked(self, backend):
        up = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"up_sup_{backend}_"))
        md = Path(tempfile.mkdtemp(dir=str(self.td), prefix=f"md_sup_{backend}_"))
        try:
            r_init, _, _ = self._run_case(
                f"sup_init_{backend}", "basic", ["--sandbox-strict"], backend, True,
                keep_dirs=True, upper=up, meta=md,
            )
            self.assertEqual(r_init.returncode, 0, r_init.stderr)
            blobs = list((up / ".vroot_hl").iterdir())
            self.assertGreaterEqual(len(blobs), 1, "expected .vroot_hl blob from basic hardlink")
            (up / "ext_file").write_bytes(b"EXT")
            (up / "ext_sym").symlink_to("/etc/passwd")

            env = dict(os.environ)
            env["VROOT_SANDBOX_BACKEND"] = backend
            env["VROOT_FORCE_VHL"] = "1"
            cmd = [
                str(VROOT_BIN),
                "--upper", str(up),
                "--meta-dir", str(md),
                "--sandbox-strict",
                "--bind", f"{up}:/host_upper",
                str(self.rootfs),
                "/probe", "vhl_sup_attack", f"/host_upper/.vroot_hl/{blobs[0].name}",
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0, f"vhl_sup_attack failed ({backend}): {r.stderr}")
            kv = _parse_kv(r.stdout)
            for k in ("sym_sub", "sym_dir", "mkn", "unl", "rn_dir1", "rn_dir2", "rn_sym", "rn_ex", "lnk_in", "lnk_out"):
                self.assertEqual(int(kv[k]), -errno.EACCES, f"{backend} {k}={kv.get(k)} stdout={r.stdout}")
            self.assertTrue((up / ".vroot_hl").is_dir())
            self.assertTrue(blobs[0].is_file() and not blobs[0].is_symlink())
            self.assertFalse((up / ".vroot_hl" / "evil_sym").exists())
            self.assertFalse((up / ".vroot_hl" / "evil_fifo").exists())
            self.assertFalse((up / ".vroot_hl" / "evil_moved_sym").exists())
            self.assertFalse((up / ".vroot_hl" / "evil_hl").exists())
            self.assertFalse((up / "leaked_hl").exists())
        finally:
            shutil.rmtree(up, ignore_errors=True)
            shutil.rmtree(md, ignore_errors=True)

    def test_sandbox_strict_backends(self):
        backends = _sandbox_backends()
        if not backends:
            self.skipTest("no sandbox backend supported on this kernel")
        for be in backends:
            with self.subTest(backend=be):
                if _host_blocks_native_hardlink(self.td):
                    self._verify_all_checks(f"sandbox_{be}", ["--sandbox-strict"], be, False)
                else:
                    self._verify_native_link_basic(f"sandbox_{be}", ["--sandbox-strict"], be)
                self._verify_all_checks(f"sandbox_{be}_force", ["--sandbox-strict"], be, True)
                self._verify_supervisor_vhl_abuse_blocked(be)


if __name__ == "__main__":
    unittest.main()
