#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""
scripts/diff_oracle.py - m1n1-inspired Differential Oracle for vroot!

Compiles a single freestanding static ARM64 ELF probe (no libc; raw svc #0)
and executes identical POSIX + OverlayFS syscall workloads side-by-side across:
  - native          (host Linux kernel baseline)
  - fast            (vroot binary rewriter)
  - sigsys          (vroot --no-rewrite SECCOMP_RET_TRAP)
  - sandbox-unotif  (vroot --sandbox USER_NOTIF on Linux 5.9+)
  - sandbox-ptrace  (VROOT_SANDBOX_BACKEND=ptrace vroot --sandbox)
  - sandbox-strict  (vroot --sandbox-strict)

Each probe emits `PROBE|<name>|rc=<int>|aux=<str>`. Any divergence in return
value, errno, or observable side effects across supported modes fails fast with
a structured diff table.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"

ORACLE_C = r"""
typedef signed char s8;
typedef unsigned char u8;
typedef unsigned short u16;
typedef int s32;
typedef unsigned int u32;
typedef long long s64;
typedef unsigned long long u64;

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define AT_EMPTY_PATH 0x1000

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0x40
#define O_EXCL 0x80
#define O_TRUNC 0x200
#define O_NONBLOCK 0x800
#define O_DIRECTORY 0x4000
#define O_NOFOLLOW 0x8000
#define O_CLOEXEC 0x80000
#define O_PATH 0x200000

#define F_GETFD 1
#define FD_CLOEXEC 1

#define RESOLVE_NO_XDEV       0x01ULL
#define RESOLVE_NO_MAGICLINKS 0x02ULL
#define RESOLVE_NO_SYMLINKS   0x04ULL
#define RESOLVE_BENEATH       0x08ULL
#define RESOLVE_IN_ROOT       0x10ULL
#define RESOLVE_CACHED        0x20ULL

#define CLOSE_RANGE_UNSHARE   2U
#define CLOSE_RANGE_CLOEXEC   4U

#define R_OK 4
#define W_OK 2
#define F_OK 0

#define SEEK_SET 0
#define SEEK_CUR 1

#define RENAME_NOREPLACE 1
#define RENAME_EXCHANGE 2

#define AF_UNIX 1
#define SOCK_STREAM 1

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20

#define SIGUSR1 10
#define SIGCHLD 17
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SS_DISABLE 2

#define EPOLL_CTL_ADD 1
#define EPOLLIN 1
#define EPOLLOUT 4

#define __NR_dup3 24
#define __NR_fcntl 25
#define __NR_epoll_create1 20
#define __NR_epoll_ctl 21
#define __NR_epoll_pwait 22
#define __NR_eventfd2 19
#define __NR_mkdirat 34
#define __NR_unlinkat 35
#define __NR_symlinkat 36
#define __NR_linkat 37
#define __NR_truncate 45
#define __NR_ftruncate 46
#define __NR_faccessat 48
#define __NR_chdir 49
#define __NR_fchmod 52
#define __NR_fchmodat 53
#define __NR_openat 56
#define __NR_close 57
#define __NR_pipe2 59
#define __NR_getdents64 61
#define __NR_lseek 62
#define __NR_read 63
#define __NR_write 64
#define __NR_pread64 67
#define __NR_pwrite64 68
#define __NR_readlinkat 78
#define __NR_newfstatat 79
#define __NR_utimensat 88
#define __NR_exit_group 94
#define __NR_sigaltstack 132
#define __NR_rt_sigprocmask 135
#define __NR_socketpair 199
#define __NR_munmap 215
#define __NR_mmap 222
#define __NR_clone 220
#define __NR_wait4 260
#define __NR_mprotect 226
#define __NR_renameat2 276
#define __NR_copy_file_range 285
#define __NR_statx 291
#define __NR_close_range 436
#define __NR_openat2 437
#define __NR_fchmodat2 452

struct k_open_how {
    u64 flags;
    u64 mode;
    u64 resolve;
};

struct k_timespec {
    s64 tv_sec;
    s64 tv_nsec;
};

struct k_stat {
    u64 st_dev;
    u64 st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u64 __pad1;
    s64 st_size;
    s32 st_blksize;
    s32 __pad2;
    s64 st_blocks;
    s64 st_atime_sec;
    s64 st_atime_nsec;
    s64 st_mtime_sec;
    s64 st_mtime_nsec;
    s64 st_ctime_sec;
    s64 st_ctime_nsec;
    u32 __unused[2];
};

struct k_statx_ts {
    s64 tv_sec;
    u32 tv_nsec;
    s32 __reserved;
};

struct k_statx {
    u32 stx_mask;
    u32 stx_blksize;
    u64 stx_attributes;
    u32 stx_nlink;
    u32 stx_uid;
    u32 stx_gid;
    u16 stx_mode;
    u16 __spare0[1];
    u64 stx_ino;
    u64 stx_size;
    u64 stx_blocks;
    u64 stx_attributes_mask;
    struct k_statx_ts stx_atime;
    struct k_statx_ts stx_btime;
    struct k_statx_ts stx_ctime;
    struct k_statx_ts stx_mtime;
    u32 stx_rdev_major;
    u32 stx_rdev_minor;
    u32 stx_dev_major;
    u32 stx_dev_minor;
    u64 __spare2[14];
};

struct k_dirent64 {
    u64 d_ino;
    s64 d_off;
    u16 d_reclen;
    u8 d_type;
    char d_name[];
};

struct k_epoll_event {
    u32 events;
    u64 data;
} __attribute__((packed));

struct k_stack_t {
    u64 ss_sp;
    s32 ss_flags;
    u32 __pad;
    u64 ss_size;
};

static inline s64 sc0(s64 nr) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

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

static inline s64 sc6(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3, s64 a4, s64 a5) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    register s64 x2 __asm__("x2") = a2;
    register s64 x3 __asm__("x3") = a3;
    register s64 x4 __asm__("x4") = a4;
    register s64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static u64 k_strlen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static int k_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static void k_strcpy(char *d, const char *s) {
    while ((*d++ = *s++) != 0) {}
}

static void k_memzero(void *p, u64 n) {
    u8 *b = (u8 *)p;
    for (u64 i = 0; i < n; i++) b[i] = 0;
}

static void write_str(const char *s) {
    sc3(__NR_write, 1, (s64)s, (s64)k_strlen(s));
}

static void write_i64(s64 v) {
    char buf[32];
    int i = 0;
    if (v == 0) {
        sc3(__NR_write, 1, (s64)"0", 1);
        return;
    }
    u64 uv;
    if (v < 0) {
        sc3(__NR_write, 1, (s64)"-", 1);
        uv = (u64)(-(v + 1)) + 1ULL;
    } else {
        uv = (u64)v;
    }
    while (uv > 0) {
        buf[i++] = (char)('0' + (uv % 10));
        uv /= 10;
    }
    while (i > 0) {
        sc3(__NR_write, 1, (s64)&buf[--i], 1);
    }
}

static void emit(const char *name, s64 rc, const char *aux) {
    write_str("PROBE|");
    write_str(name);
    write_str("|rc=");
    write_i64(rc);
    write_str("|aux=");
    write_str(aux ? aux : "-");
    write_str("\n");
}

static void emit_num(const char *name, s64 rc, s64 aux_num) {
    write_str("PROBE|");
    write_str(name);
    write_str("|rc=");
    write_i64(rc);
    write_str("|aux=");
    write_i64(aux_num);
    write_str("\n");
}

static void write_file_str(const char *p, const char *data, u32 mode) {
    s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)p, O_WRONLY | O_CREAT | O_TRUNC, (s64)mode);
    if (fd >= 0) {
        sc3(__NR_write, fd, (s64)data, (s64)k_strlen(data));
        sc1(__NR_close, fd);
    }
}

static s64 read_file_buf(const char *p, char *buf, s64 cap) {
    s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)p, O_RDONLY, 0);
    if (fd < 0) return fd;
    s64 n = sc3(__NR_read, fd, (s64)buf, cap - 1);
    sc1(__NR_close, fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static void run_posix_suite(void) {
    char buf[128];
    struct k_stat st;
    struct k_statx sx;

    // 1. Open & flag probes
    s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_RDWR | O_CREAT | O_EXCL, 0644);
    emit_num("open_creat_excl_ok", fd >= 0 ? 0 : fd, fd >= 0 ? 1 : 0);
    if (fd >= 0) {
        sc3(__NR_write, fd, (s64)"hello_oracle", 12);
        sc1(__NR_close, fd);
    }
    s64 rc = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_RDWR | O_CREAT | O_EXCL, 0644);
    emit("open_creat_excl_eexist", rc, "-");

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_WRONLY | O_TRUNC, 0);
    if (fd >= 0) {
        sc3(__NR_write, fd, (s64)"abcd", 4);
        sc1(__NR_close, fd);
    }
    k_memzero(&st, sizeof(st));
    rc = sc4(__NR_newfstatat, AT_FDCWD, (s64)"excl.txt", (s64)&st, 0);
    emit_num("open_trunc_existing", fd >= 0 ? 0 : fd, rc == 0 ? st.st_size : rc);

    rc = sc3(__NR_symlinkat, (s64)"excl.txt", AT_FDCWD, (s64)"sym_excl");
    if (rc == 0) {
        s64 nl = sc4(__NR_openat, AT_FDCWD, (s64)"sym_excl", O_RDONLY | O_NOFOLLOW, 0);
        emit("open_nofollow_symlink_eloop", nl, "-");
        if (nl >= 0) sc1(__NR_close, nl);
    } else {
        emit("open_nofollow_symlink_eloop", rc, "sym_fail");
    }

    rc = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_RDONLY | O_DIRECTORY, 0);
    emit("open_dir_on_file_enotdir", rc, "-");
    if (rc >= 0) sc1(__NR_close, rc);

    rc = sc4(__NR_openat, AT_FDCWD, (s64)"no_such_dir/file.txt", O_RDONLY, 0);
    emit("open_missing_parent_enoent", rc, "-");
    if (rc >= 0) sc1(__NR_close, rc);

    rc = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt/", O_RDONLY, 0);
    emit("open_trailing_slash_file_enotdir", rc, "-");
    if (rc >= 0) sc1(__NR_close, rc);

    // F-04 check: O_PATH without O_CLOEXEC must NOT set FD_CLOEXEC
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_PATH, 0);
    s64 clo = (fd >= 0) ? sc2(__NR_fcntl, fd, F_GETFD) : -1;
    emit_num("open_opath_cloexec_flag", fd >= 0 ? 0 : fd, (fd >= 0) ? (clo & FD_CLOEXEC) : clo);
    if (fd >= 0) sc1(__NR_close, fd);

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_PATH | O_CLOEXEC, 0);
    clo = (fd >= 0) ? sc2(__NR_fcntl, fd, F_GETFD) : -1;
    emit_num("open_opath_with_cloexec_flag", fd >= 0 ? 0 : fd, (fd >= 0) ? (clo & FD_CLOEXEC) : clo);
    if (fd >= 0) sc1(__NR_close, fd);

    // 2. Stat / access / readlink probes
    k_memzero(&st, sizeof(st));
    rc = sc4(__NR_newfstatat, AT_FDCWD, (s64)"excl.txt", (s64)&st, 0);
    emit_num("fstatat_reg_size", rc, st.st_size);

    k_memzero(&st, sizeof(st));
    rc = sc4(__NR_newfstatat, AT_FDCWD, (s64)"sym_excl", (s64)&st, AT_SYMLINK_NOFOLLOW);
    emit_num("fstatat_symlink_nofollow_islnk", rc, (st.st_mode & 0170000U) == 0120000U ? 1 : 0);

    k_memzero(&st, sizeof(st));
    rc = sc4(__NR_newfstatat, AT_FDCWD, (s64)"definitely_missing", (s64)&st, 0);
    emit("fstatat_missing_enoent", rc, "-");

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_RDONLY, 0);
    k_memzero(&st, sizeof(st));
    rc = (fd >= 0) ? sc4(__NR_newfstatat, fd, (s64)"", (s64)&st, AT_EMPTY_PATH) : fd;
    emit_num("fstatat_empty_path", rc, st.st_size);

    k_memzero(&sx, sizeof(sx));
    rc = sc5(__NR_statx, AT_FDCWD, (s64)"excl.txt", 0, 0x7ffU, (s64)&sx);
    emit_num("statx_reg_size", rc, (s64)sx.stx_size);

    k_memzero(&sx, sizeof(sx));
    rc = (fd >= 0) ? sc5(__NR_statx, fd, (s64)"", AT_EMPTY_PATH, 0x7ffU, (s64)&sx) : fd;
    emit_num("statx_empty_path", rc, (s64)sx.stx_size);
    if (fd >= 0) sc1(__NR_close, fd);

    s64 acc_ok = sc3(__NR_faccessat, AT_FDCWD, (s64)"excl.txt", R_OK | W_OK);
    s64 acc_no = sc3(__NR_faccessat, AT_FDCWD, (s64)"no_such", F_OK);
    emit_num("faccessat_ok_and_enoent", acc_ok, acc_no);

    k_memzero(buf, sizeof(buf));
    rc = sc4(__NR_readlinkat, AT_FDCWD, (s64)"sym_excl", (s64)buf, sizeof(buf) - 1);
    emit("readlinkat_symlink", rc, rc > 0 ? buf : "-");

    rc = sc4(__NR_readlinkat, AT_FDCWD, (s64)"excl.txt", (s64)buf, sizeof(buf) - 1);
    emit("readlinkat_reg_einval", rc, "-");

    rc = sc4(__NR_readlinkat, AT_FDCWD, (s64)"no_such_sym", (s64)buf, sizeof(buf) - 1);
    emit("readlinkat_missing_enoent", rc, "-");

    // 3. Directory & file mutations
    s64 mk1 = sc3(__NR_mkdirat, AT_FDCWD, (s64)"subd", 0755);
    s64 mk2 = sc3(__NR_mkdirat, AT_FDCWD, (s64)"subd", 0755);
    emit_num("mkdirat_ok_and_eexist", mk1, mk2);

    write_file_str("subd/inner.txt", "inside", 0644);
    rc = sc3(__NR_unlinkat, AT_FDCWD, (s64)"subd", AT_REMOVEDIR);
    emit("unlinkat_nonempty_dir_enotempty", rc, "-");

    rc = sc3(__NR_unlinkat, AT_FDCWD, (s64)"subd", 0);
    emit("unlinkat_dir_eisdir", rc, "-");

    s64 ul1 = sc3(__NR_unlinkat, AT_FDCWD, (s64)"subd/inner.txt", 0);
    s64 ul2 = sc3(__NR_unlinkat, AT_FDCWD, (s64)"subd", AT_REMOVEDIR);
    emit_num("unlinkat_file_then_empty_dir", ul1, ul2);

    write_file_str("ren_a.txt", "AAA", 0644);
    write_file_str("ren_b.txt", "BBB", 0644);
    rc = sc5(__NR_renameat2, AT_FDCWD, (s64)"ren_a.txt", AT_FDCWD, (s64)"ren_b.txt", RENAME_NOREPLACE);
    emit("renameat2_noreplace_eexist", rc, "-");

    rc = sc5(__NR_renameat2, AT_FDCWD, (s64)"ren_a.txt", AT_FDCWD, (s64)"ren_b.txt", RENAME_EXCHANGE);
    s64 n_b = read_file_buf("ren_b.txt", buf, sizeof(buf));
    emit("renameat2_exchange_swap", rc, n_b > 0 ? buf : "-");

    rc = sc5(__NR_renameat2, AT_FDCWD, (s64)"ren_b.txt", AT_FDCWD, (s64)"ren_c.txt", 0);
    s64 n_c = read_file_buf("ren_c.txt", buf, sizeof(buf));
    emit("renameat2_normal", rc, n_c > 0 ? buf : "-");

    // Chmod / fchmodat / fchmodat2 / utimensat / truncate
    write_file_str("mode.txt", "12345678", 0600);
    rc = sc3(__NR_fchmodat, AT_FDCWD, (s64)"mode.txt", 0640);
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"mode.txt", (s64)&st, 0);
    emit_num("fchmodat_mode", rc, st.st_mode & 0777);

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"mode.txt", O_RDWR, 0);
    rc = (fd >= 0) ? sc2(__NR_fchmod, fd, 0644) : fd;
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"mode.txt", (s64)&st, 0);
    emit_num("fchmod_mode", rc, st.st_mode & 0777);

    // fchmodat2 with AT_EMPTY_PATH (may return -ENOSYS on kernel < 6.6 or SIGSYS on Android native seccomp; always virtualized in vroot)
    s64 fc2_rc1 = -38, fc2_aux1 = -38, fc2_rc2 = -38;
    int fc2_p[2] = { -1, -1 };
    if (sc2(__NR_pipe2, (s64)fc2_p, O_CLOEXEC) == 0) {
        s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
        if (cpid == 0) {
            sc1(__NR_close, fc2_p[0]);
            s64 vals[3];
            vals[0] = (fd >= 0) ? sc4(__NR_fchmodat2, fd, (s64)"", 0600, AT_EMPTY_PATH) : fd;
            k_memzero(&st, sizeof(st));
            sc4(__NR_newfstatat, AT_FDCWD, (s64)"mode.txt", (s64)&st, 0);
            vals[1] = (vals[0] == 0) ? (s64)(st.st_mode & 0777) : vals[0];
            sc3(__NR_mkdirat, AT_FDCWD, (s64)"fc2_cwd", 0700);
            if (sc1(__NR_chdir, (s64)"fc2_cwd") == 0) {
                vals[2] = sc4(__NR_fchmodat2, AT_FDCWD, (s64)"", 0755, AT_EMPTY_PATH);
            } else {
                vals[2] = -2;
            }
            sc3(__NR_write, fc2_p[1], (s64)vals, sizeof(vals));
            sc1(__NR_close, fc2_p[1]);
            sc1(__NR_exit_group, 0);
        }
        sc1(__NR_close, fc2_p[1]);
        int wst = 0;
        if (cpid > 0 && sc4(__NR_wait4, cpid, (s64)&wst, 0, 0) == cpid && (wst & 0x7f) == 0) {
            s64 vals[3];
            if (sc3(__NR_read, fc2_p[0], (s64)vals, sizeof(vals)) == (s64)sizeof(vals)) {
                fc2_rc1 = vals[0];
                fc2_aux1 = vals[1];
                fc2_rc2 = vals[2];
            }
        }
        sc1(__NR_close, fc2_p[0]);
    }
    emit_num("fchmodat2_empty_path_fd", fc2_rc1, fc2_aux1);
    if (fd >= 0) sc1(__NR_close, fd);
    emit("fchmodat2_empty_path_atfdcwd", fc2_rc2, "-");

    struct k_timespec ts[2];
    ts[0].tv_sec = 1700000123LL;
    ts[0].tv_nsec = 456000000LL;
    ts[1].tv_sec = 1700000456LL;
    ts[1].tv_nsec = 789000000LL;
    rc = sc4(__NR_utimensat, AT_FDCWD, (s64)"mode.txt", (s64)ts, 0);
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"mode.txt", (s64)&st, 0);
    emit_num("utimensat_path_mtime", rc, st.st_mtime_sec);

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"mode.txt", O_RDWR, 0);
    ts[1].tv_sec = 1700000999LL;
    ts[1].tv_nsec = 0;
    rc = (fd >= 0) ? sc4(__NR_utimensat, fd, 0, (s64)ts, 0) : fd;
    k_memzero(&st, sizeof(st));
    if (fd >= 0) sc4(__NR_newfstatat, fd, (s64)"", (s64)&st, AT_EMPTY_PATH);
    emit_num("utimensat_fd_null_mtime", rc, st.st_mtime_sec);
    if (fd >= 0) sc1(__NR_close, fd);

    rc = sc2(__NR_truncate, (s64)"mode.txt", 3);
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"mode.txt", (s64)&st, 0);
    emit_num("truncate_size", rc, st.st_size);

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"mode.txt", O_RDWR, 0);
    rc = (fd >= 0) ? sc2(__NR_ftruncate, fd, 1) : fd;
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"mode.txt", (s64)&st, 0);
    emit_num("ftruncate_size", rc, st.st_size);
    if (fd >= 0) sc1(__NR_close, fd);

    // 4. Directory listing & I/O probes
    sc3(__NR_mkdirat, AT_FDCWD, (s64)"dlist", 0755);
    write_file_str("dlist/alpha", "a", 0644);
    write_file_str("dlist/beta", "b", 0644);
    write_file_str("dlist/gamma", "g", 0644);
    sc3(__NR_unlinkat, AT_FDCWD, (s64)"dlist/beta", 0);
    s64 dfd = sc4(__NR_openat, AT_FDCWD, (s64)"dlist", O_RDONLY | O_DIRECTORY, 0);
    char dbuf[1024];
    char names[8][32];
    int ncnt = 0;
    if (dfd >= 0) {
        s64 dn = sc3(__NR_getdents64, dfd, (s64)dbuf, sizeof(dbuf));
        s64 off = 0;
        while (off < dn) {
            struct k_dirent64 *de = (struct k_dirent64 *)(dbuf + off);
            if (k_strcmp(de->d_name, ".") != 0 && k_strcmp(de->d_name, "..") != 0 && ncnt < 8) {
                k_strcpy(names[ncnt++], de->d_name);
            }
            off += de->d_reclen;
        }
        sc1(__NR_close, dfd);
    }
    // Sort names deterministically
    for (int i = 0; i < ncnt; i++) {
        for (int j = i + 1; j < ncnt; j++) {
            if (k_strcmp(names[i], names[j]) > 0) {
                char tmpn[32];
                k_strcpy(tmpn, names[i]);
                k_strcpy(names[i], names[j]);
                k_strcpy(names[j], tmpn);
            }
        }
    }
    char joined[128];
    joined[0] = '\0';
    int jp = 0;
    for (int i = 0; i < ncnt; i++) {
        if (i > 0) joined[jp++] = ',';
        for (int k = 0; names[i][k]; k++) joined[jp++] = names[i][k];
    }
    joined[jp] = '\0';
    emit("getdents64_entries", dfd >= 0 ? 0 : dfd, joined);

    write_file_str("pio.txt", "0123456789", 0644);
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"pio.txt", O_RDWR, 0);
    s64 cur0 = -1, cur1 = -1;
    if (fd >= 0) {
        sc3(__NR_lseek, fd, 2, SEEK_SET);
        sc4(__NR_pwrite64, fd, (s64)"XY", 2, 5);
        cur0 = sc3(__NR_lseek, fd, 0, SEEK_CUR);
        k_memzero(buf, sizeof(buf));
        sc4(__NR_pread64, fd, (s64)buf, 4, 4);
        cur1 = sc3(__NR_lseek, fd, 0, SEEK_CUR);
        sc1(__NR_close, fd);
    }
    emit("pread_pwrite_preserves_lseek", (cur0 == 2 && cur1 == 2) ? 0 : -1, buf);

    s64 sfd = sc4(__NR_openat, AT_FDCWD, (s64)"pio.txt", O_RDONLY, 0);
    s64 dfd2 = sc4(__NR_openat, AT_FDCWD, (s64)"cfr_out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    s64 cfr = (sfd >= 0 && dfd2 >= 0) ? sc6(__NR_copy_file_range, sfd, 0, dfd2, 0, 10, 0) : -1;
    if (sfd >= 0) sc1(__NR_close, sfd);
    if (dfd2 >= 0) sc1(__NR_close, dfd2);
    read_file_buf("cfr_out.txt", buf, sizeof(buf));
    emit("copy_file_range_bytes", cfr, buf);

    fd = sc4(__NR_openat, AT_FDCWD, (s64)"pio.txt", O_RDONLY, 0);
    s64 d3_self = (fd >= 0) ? sc3(__NR_dup3, fd, fd, O_CLOEXEC) : -1;
    emit("dup3_same_fd_einval", d3_self, "-");
    s64 d3_ok = (fd >= 0) ? sc3(__NR_dup3, fd, 31, O_CLOEXEC) : -1;
    s64 d3_clo = (d3_ok >= 0) ? sc2(__NR_fcntl, d3_ok, F_GETFD) : -1;
    emit_num("dup3_cloexec_flag", d3_ok == 31 ? 0 : d3_ok, d3_clo & FD_CLOEXEC);
    if (d3_ok >= 0) sc1(__NR_close, d3_ok);
    if (fd >= 0) sc1(__NR_close, fd);

    // 5. IPC / Memory / Signal probes
    int pfd[2] = {-1, -1};
    rc = sc2(__NR_pipe2, (s64)pfd, O_NONBLOCK);
    char rtmp[16];
    s64 p_empty = (rc == 0) ? sc3(__NR_read, pfd[0], (s64)rtmp, 4) : rc;
    if (rc == 0) {
        sc3(__NR_write, pfd[1], (s64)"PING", 4);
        k_memzero(rtmp, sizeof(rtmp));
        s64 pr = sc3(__NR_read, pfd[0], (s64)rtmp, 4);
        sc1(__NR_close, pfd[0]);
        sc1(__NR_close, pfd[1]);
        emit("pipe2_nonblock_eagain_and_rw", (p_empty == -11 && pr == 4) ? 0 : p_empty, rtmp);
    } else {
        emit("pipe2_nonblock_eagain_and_rw", rc, "-");
    }

    int sv[2] = {-1, -1};
    rc = sc4(__NR_socketpair, AF_UNIX, SOCK_STREAM, 0, (s64)sv);
    if (rc == 0) {
        sc3(__NR_write, sv[0], (s64)"SP", 2);
        sc1(__NR_close, sv[0]);
        k_memzero(rtmp, sizeof(rtmp));
        s64 r1 = sc3(__NR_read, sv[1], (s64)rtmp, 4);
        s64 r2 = sc3(__NR_read, sv[1], (s64)rtmp, 4);
        sc1(__NR_close, sv[1]);
        emit("socketpair_unix_stream_rw_eof", (r1 == 2 && r2 == 0) ? 0 : -1, rtmp);
    } else {
        emit("socketpair_unix_stream_rw_eof", rc, "-");
    }

    s64 efd = sc2(__NR_eventfd2, 3, O_NONBLOCK);
    u64 ev_add = 4, ev_out = 0;
    if (efd >= 0) {
        sc3(__NR_write, efd, (s64)&ev_add, 8);
        sc3(__NR_read, efd, (s64)&ev_out, 8);
        sc1(__NR_close, efd);
    }
    emit_num("eventfd2_rw", efd >= 0 ? 0 : efd, (s64)ev_out);

    int ep_pipe[2] = {-1, -1};
    s64 epfd = sc1(__NR_epoll_create1, O_CLOEXEC);
    sc2(__NR_pipe2, (s64)ep_pipe, O_NONBLOCK);
    s64 ep_n = -1;
    u64 ep_data = 0;
    if (epfd >= 0 && ep_pipe[0] >= 0) {
        struct k_epoll_event ev;
        ev.events = EPOLLIN;
        ev.data = 0x123456789ABCDEF0ULL;
        sc4(__NR_epoll_ctl, epfd, EPOLL_CTL_ADD, ep_pipe[0], (s64)&ev);
        sc3(__NR_write, ep_pipe[1], (s64)"Z", 1);
        struct k_epoll_event out_ev;
        k_memzero(&out_ev, sizeof(out_ev));
        ep_n = sc5(__NR_epoll_pwait, epfd, (s64)&out_ev, 1, 50, 0);
        ep_data = out_ev.data;
    }
    if (ep_pipe[0] >= 0) sc1(__NR_close, ep_pipe[0]);
    if (ep_pipe[1] >= 0) sc1(__NR_close, ep_pipe[1]);
    if (epfd >= 0) sc1(__NR_close, epfd);
    emit_num("epoll_ctl_wait_ready", ep_n, ep_data == 0x123456789ABCDEF0ULL ? 1 : 0);

    s64 maddr = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    s64 mp_rc = (maddr > 0) ? sc3(__NR_mprotect, maddr, 4096, PROT_READ) : maddr;
    s64 mu_rc = (maddr > 0) ? sc2(__NR_munmap, maddr, 4096) : maddr;
    emit_num("mmap_mprotect_munmap", (maddr > 0 && mp_rc == 0 && mu_rc == 0) ? 0 : -1, mp_rc);

    u64 m_blk = (1ULL << (SIGUSR1 - 1)), m_cur = 0, m_old = 0;
    s64 sp1 = sc4(__NR_rt_sigprocmask, SIG_BLOCK, (s64)&m_blk, (s64)&m_old, 8);
    s64 sp2 = sc4(__NR_rt_sigprocmask, SIG_SETMASK, 0, (s64)&m_cur, 8);
    s64 sp3 = sc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (s64)&m_blk, 0, 8);
    emit_num("rt_sigprocmask_roundtrip", (sp1 == 0 && sp2 == 0 && sp3 == 0) ? 0 : -1, (m_cur & m_blk) ? 1 : 0);

    struct k_stack_t dis_ss, q_ss;
    k_memzero(&dis_ss, sizeof(dis_ss));
    k_memzero(&q_ss, sizeof(q_ss));
    dis_ss.ss_flags = SS_DISABLE;
    s64 ss1 = sc2(__NR_sigaltstack, (s64)&dis_ss, 0);
    s64 ss2 = sc2(__NR_sigaltstack, 0, (s64)&q_ss);
    emit_num("sigaltstack_disable_query", (ss1 == 0 && ss2 == 0) ? 0 : -1, q_ss.ss_flags & SS_DISABLE);
}

static void run_posix_oa2_cr(int do_oa2) {
    struct k_open_how oh;
    s64 dfd = sc4(__NR_openat, AT_FDCWD, (s64)".", O_RDONLY | O_DIRECTORY, 0);
    if (do_oa2 && dfd >= 0) {
        k_memzero(&oh, sizeof(oh));
        s64 r_ok = sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 24);
        if (r_ok >= 0) sc1(__NR_close, r_ok);
        emit("openat2_ok_read", r_ok >= 0 ? 0 : r_ok, "-");

        emit("openat2_size_lt24_einval", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 16), "-");
        emit("openat2_size_gt_page_e2big", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 65537), "-");

        u8 ext[32];
        k_memzero(ext, sizeof(ext));
        ext[24] = 1;
        emit("openat2_ext_nonzero_e2big", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)ext, 32), "-");
        ext[24] = 0;
        s64 r_ext0 = sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)ext, 32);
        if (r_ext0 >= 0) sc1(__NR_close, r_ext0);
        emit("openat2_ext_zero_ok", r_ext0 >= 0 ? 0 : r_ext0, "-");

        k_memzero(&oh, sizeof(oh));
        oh.mode = 0644;
        emit("openat2_mode_no_creat_einval", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 24), "-");

        k_memzero(&oh, sizeof(oh));
        oh.flags = (1ULL << 30);
        emit("openat2_bad_flags_einval", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 24), "-");

        k_memzero(&oh, sizeof(oh));
        oh.resolve = 0x40ULL;
        emit("openat2_bad_resolve_einval", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 24), "-");

        k_memzero(&oh, sizeof(oh));
        oh.resolve = RESOLVE_BENEATH | RESOLVE_IN_ROOT;
        emit("openat2_beneath_inroot_einval", sc4(__NR_openat2, dfd, (s64)"excl.txt", (s64)&oh, 24), "-");

        k_memzero(&oh, sizeof(oh));
        oh.resolve = RESOLVE_BENEATH;
        emit("openat2_beneath_abs_exdev", sc4(__NR_openat2, dfd, (s64)"/etc", (s64)&oh, 24), "-");
        emit("openat2_beneath_dotdot_exdev", sc4(__NR_openat2, dfd, (s64)"../nope", (s64)&oh, 24), "-");

        k_memzero(&oh, sizeof(oh));
        oh.resolve = RESOLVE_IN_ROOT;
        s64 r_ir = sc4(__NR_openat2, dfd, (s64)"/../excl.txt", (s64)&oh, 24);
        if (r_ir >= 0) sc1(__NR_close, r_ir);
        emit("openat2_in_root_clamped", r_ir >= 0 ? 0 : r_ir, "-");

        k_memzero(&oh, sizeof(oh));
        oh.resolve = RESOLVE_NO_SYMLINKS;
        emit("openat2_no_symlinks_eloop", sc4(__NR_openat2, dfd, (s64)"sym_excl", (s64)&oh, 24), "-");
    } else {
        emit("openat2_ok_read", -38, "-");
        emit("openat2_size_lt24_einval", -38, "-");
        emit("openat2_size_gt_page_e2big", -38, "-");
        emit("openat2_ext_nonzero_e2big", -38, "-");
        emit("openat2_ext_zero_ok", -38, "-");
        emit("openat2_mode_no_creat_einval", -38, "-");
        emit("openat2_bad_flags_einval", -38, "-");
        emit("openat2_bad_resolve_einval", -38, "-");
        emit("openat2_beneath_inroot_einval", -38, "-");
        emit("openat2_beneath_abs_exdev", -38, "-");
        emit("openat2_beneath_dotdot_exdev", -38, "-");
        emit("openat2_in_root_clamped", -38, "-");
        emit("openat2_no_symlinks_eloop", -38, "-");
    }
    if (dfd >= 0) sc1(__NR_close, dfd);

    emit("close_range_first_gt_last_einval", sc3(__NR_close_range, 40, 35, 0), "-");
    emit("close_range_bad_flags_einval", sc3(__NR_close_range, 40, 45, 0x100), "-");

    s64 keep_fd = sc4(__NR_openat, AT_FDCWD, (s64)"excl.txt", O_RDONLY, 0);
    s64 d_hi = (keep_fd >= 0) ? sc3(__NR_dup3, keep_fd, 42, 0) : -1;
    s64 cr_clo = sc3(__NR_close_range, 42, 42, CLOSE_RANGE_CLOEXEC);
    s64 post_clo = (cr_clo == 0 && d_hi >= 0) ? sc2(__NR_fcntl, d_hi, F_GETFD) : -1;
    emit_num("close_range_cloexec_flag", cr_clo, (cr_clo == 0) ? (post_clo & FD_CLOEXEC) : cr_clo);
    s64 cr_cls = sc3(__NR_close_range, 42, 0xFFFFFFFFU, 0);
    s64 post_cls = (cr_cls == 0 && d_hi >= 0) ? sc2(__NR_fcntl, d_hi, F_GETFD) : -1;
    emit_num("close_range_max_closes_fds", cr_cls, post_cls);
    if (keep_fd >= 0) sc1(__NR_close, keep_fd);
}

static void run_overlay_suite(void) {
    char buf[128];
    struct k_stat st;

    // 1. Lower-layer O_RDONLY read
    s64 n = read_file_buf("/ovl_test/base_ro.txt", buf, sizeof(buf));
    emit("ovl_lower_read", n > 0 ? 0 : n, n > 0 ? buf : "-");

    // 2. Lower-layer fchmod copy-up (must succeed without touching host lower file)
    s64 fd = sc4(__NR_openat, AT_FDCWD, (s64)"/ovl_test/base_fchmod.txt", O_RDONLY, 0);
    s64 rc = (fd >= 0) ? sc2(__NR_fchmod, fd, 0640) : fd;
    if (fd >= 0) sc1(__NR_close, fd);
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"/ovl_test/base_fchmod.txt", (s64)&st, 0);
    emit_num("ovl_lower_fchmod_copyup", rc, st.st_mode & 0777);

    // 3. Lower-layer utimensat(fd, NULL, ...) copy-up
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/ovl_test/base_utime.txt", O_RDONLY, 0);
    struct k_timespec ts[2];
    ts[0].tv_sec = 1700000100LL; ts[0].tv_nsec = 0;
    ts[1].tv_sec = 1700000777LL; ts[1].tv_nsec = 0;
    rc = (fd >= 0) ? sc4(__NR_utimensat, fd, 0, (s64)ts, 0) : fd;
    if (fd >= 0) sc1(__NR_close, fd);
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"/ovl_test/base_utime.txt", (s64)&st, 0);
    emit_num("ovl_lower_utimensat_fd_copyup", rc, st.st_mtime_sec);

    // 4. Lower-layer O_RDWR append + truncate
    fd = sc4(__NR_openat, AT_FDCWD, (s64)"/ovl_test/base_rw.txt", O_RDWR, 0);
    if (fd >= 0) {
        sc3(__NR_lseek, fd, 0, 2); // SEEK_END
        sc3(__NR_write, fd, (s64)"+MOD", 4);
        sc1(__NR_close, fd);
    }
    n = read_file_buf("/ovl_test/base_rw.txt", buf, sizeof(buf));
    emit("ovl_lower_ordwr_copyup", fd >= 0 ? 0 : fd, n > 0 ? buf : "-");

    // 5. Lower-layer unlink whiteout
    rc = sc3(__NR_unlinkat, AT_FDCWD, (s64)"/ovl_test/base_del.txt", 0);
    k_memzero(&st, sizeof(st));
    s64 post = sc4(__NR_newfstatat, AT_FDCWD, (s64)"/ovl_test/base_del.txt", (s64)&st, 0);
    emit_num("ovl_lower_unlink_whiteout", rc, post);

    // 6. Lower-layer rename
    rc = sc5(__NR_renameat2, AT_FDCWD, (s64)"/ovl_test/base_ren.txt", AT_FDCWD, (s64)"/ovl_test/moved_ren.txt", 0);
    k_memzero(&st, sizeof(st));
    s64 old_ex = sc4(__NR_newfstatat, AT_FDCWD, (s64)"/ovl_test/base_ren.txt", (s64)&st, 0);
    n = read_file_buf("/ovl_test/moved_ren.txt", buf, sizeof(buf));
    emit_num("ovl_lower_rename_old_gone", rc, old_ex);
    emit("ovl_lower_rename_new_data", n > 0 ? 0 : n, n > 0 ? buf : "-");

    // 7. Virtual/host hardlink st_nlink & cross-link mutation
    write_file_str("/ovl_test/hl_a.txt", "HL0", 0644);
    rc = sc5(__NR_linkat, AT_FDCWD, (s64)"/ovl_test/hl_a.txt", AT_FDCWD, (s64)"/ovl_test/hl_b.txt", 0);
    k_memzero(&st, sizeof(st));
    sc4(__NR_newfstatat, AT_FDCWD, (s64)"/ovl_test/hl_a.txt", (s64)&st, 0);
    write_file_str("/ovl_test/hl_b.txt", "HL1_SHARED", 0644);
    n = read_file_buf("/ovl_test/hl_a.txt", buf, sizeof(buf));
    emit_num("ovl_linkat_nlink", rc, st.st_nlink);
    emit("ovl_linkat_cross_read", n > 0 ? 0 : n, n > 0 ? buf : "-");
}

static void c_main(s64 *sp);
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl c_main\n");
}
__attribute__((used)) static void c_main(s64 *sp) {
    int argc = (int)sp[0];
    const char **argv = (const char **)(sp + 1);
    if (argc >= 3 && k_strcmp(argv[1], "posix") == 0) {
        if (sc1(__NR_chdir, (s64)argv[2]) == 0) {
            int do_oa2 = (argc >= 4 && k_strcmp(argv[3], "no_oa2") == 0) ? 0 : 1;
            run_posix_suite();
            run_posix_oa2_cr(do_oa2);
        }
    } else if (argc >= 2 && k_strcmp(argv[1], "probe_openat2") == 0) {
        struct k_open_how oh;
        k_memzero(&oh, sizeof(oh));
        s64 fd = sc4(__NR_openat2, AT_FDCWD, (s64)"/dev/null", (s64)&oh, 24);
        if (fd >= 0) {
            sc1(__NR_close, fd);
            sc1(__NR_exit_group, 0);
        }
        sc1(__NR_exit_group, 1);
    } else if (argc >= 2 && k_strcmp(argv[1], "overlay") == 0) {
        run_overlay_suite();
    }
    sc1(__NR_exit_group, 0);
}
"""


ALL_VROOT_MODES = ("fast", "sigsys", "sandbox-unotif", "sandbox-ptrace", "sandbox-strict")


@dataclass(frozen=True)
class ProbeObs:
    rc: int
    aux: str


@dataclass(frozen=True)
class DriftItem:
    probe: str
    mode: str
    expected: ProbeObs
    actual: ProbeObs
    detail: str


def _parse_probe_lines(stdout: str) -> dict[str, ProbeObs]:
    out: dict[str, ProbeObs] = {}
    for line in stdout.splitlines():
        if not line.startswith("PROBE|"):
            continue
        parts = line.split("|", 3)
        if len(parts) != 4:
            continue
        _, name, rc_s, aux_s = parts
        if not rc_s.startswith("rc=") or not aux_s.startswith("aux="):
            continue
        out[name] = ProbeObs(rc=int(rc_s[3:]), aux=aux_s[4:])
    return out


def compile_oracle_elf(out_path: Path) -> None:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        raise RuntimeError("diff_oracle requires clang or gcc")
    src = out_path.with_suffix(".c")
    src.write_text(ORACLE_C, encoding="utf-8")
    r = subprocess.run(
        [
            cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector",
            "-fno-builtin", "-mno-outline-atomics", "-Wl,-z,max-page-size=16384",
            "-o", str(out_path), str(src),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        r = subprocess.run(
            [
                cc, "-O2", "-nostdlib", "-static-pie", "-fno-stack-protector",
                "-fno-builtin", "-mno-outline-atomics", "-Wl,-z,max-page-size=16384",
                "-o", str(out_path), str(src),
            ],
            capture_output=True, text=True,
        )
    if r.returncode != 0:
        raise RuntimeError(f"Failed to compile oracle ELF:\n{r.stderr}")
    os.chmod(out_path, 0o755)


def detect_supported_modes() -> list[str]:
    modes = ["fast", "sigsys"]
    if not VROOT_BIN.exists():
        return modes
    pr = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
    if pr.returncode != 0:
        return modes
    kp = json.loads(pr.stdout.strip())
    has_unotif = bool(kp.get("user_notif") and kp.get("pidfd_open") and kp.get("pidfd_getfd") and kp.get("addfd"))
    has_ptrace = bool(kp.get("ptrace_seccomp"))
    if has_unotif:
        modes.append("sandbox-unotif")
    if has_ptrace:
        modes.append("sandbox-ptrace")
    if has_unotif or has_ptrace:
        modes.append("sandbox-strict")
    return modes


def _run_vroot_probe(
    mode: str,
    rootfs: Path,
    upper: Path,
    meta: Path,
    binds: list[str],
    guest_argv: list[str],
    timeout: float = 20.0,
) -> dict[str, ProbeObs]:
    cmd = [str(VROOT_BIN), "--pid1", "--upper", str(upper), "--meta-dir", str(meta)]
    env = dict(os.environ)
    if mode == "fast":
        env.pop("VROOT_SANDBOX_BACKEND", None)
    elif mode == "sigsys":
        cmd.append("--no-rewrite")
    elif mode == "sandbox-unotif":
        cmd.append("--sandbox")
        env["VROOT_SANDBOX_BACKEND"] = "user_notif"
    elif mode == "sandbox-ptrace":
        cmd.append("--sandbox")
        env["VROOT_SANDBOX_BACKEND"] = "ptrace"
    elif mode == "sandbox-strict":
        cmd.append("--sandbox-strict")
        env.pop("VROOT_SANDBOX_BACKEND", None)
    else:
        raise ValueError(f"Unknown oracle mode: {mode}")

    for b in binds:
        cmd.extend(["--bind", b])
    cmd.append(str(rootfs))
    cmd.extend(guest_argv)

    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"Oracle mode '{mode}' exited with rc={r.returncode}:\nstdout={r.stdout}\nstderr={r.stderr}")
    return _parse_probe_lines(r.stdout)


def _seed_overlay_fixture(lower_dir: Path) -> None:
    ov = lower_dir / "ovl_test"
    ov.mkdir(parents=True, exist_ok=True)
    files = {
        "base_ro.txt": ("LOWER_RO", 0o444),
        "base_fchmod.txt": ("FCHMOD_LOWER", 0o600),
        "base_utime.txt": ("UTIME_LOWER", 0o644),
        "base_rw.txt": ("BASE", 0o644),
        "base_del.txt": ("DELETE_ME", 0o644),
        "base_ren.txt": ("RENAME_LOWER", 0o644),
    }
    for fname, (content, fmode) in files.items():
        p = ov / fname
        p.write_text(content, encoding="utf-8")
        os.chmod(p, fmode)
        os.utime(p, (1600000000, 1600000000))


def _verify_lower_untouched(lower_dir: Path) -> list[str]:
    ov = lower_dir / "ovl_test"
    errs: list[str] = []
    expected = {
        "base_ro.txt": ("LOWER_RO", 0o444),
        "base_fchmod.txt": ("FCHMOD_LOWER", 0o600),
        "base_utime.txt": ("UTIME_LOWER", 0o644),
        "base_rw.txt": ("BASE", 0o644),
        "base_del.txt": ("DELETE_ME", 0o644),
        "base_ren.txt": ("RENAME_LOWER", 0o644),
    }
    for fname, (exp_txt, exp_mode) in expected.items():
        p = ov / fname
        if not p.exists():
            errs.append(f"lower file deleted: {fname}")
            continue
        if p.read_text(encoding="utf-8") != exp_txt:
            errs.append(f"lower file mutated: {fname}")
        if (os.stat(p).st_mode & 0o777) != exp_mode:
            errs.append(f"lower mode mutated: {fname} got={oct(os.stat(p).st_mode & 0o777)}")
        if int(os.stat(p).st_mtime) != 1600000000:
            errs.append(f"lower mtime mutated: {fname}")
    if (ov / "moved_ren.txt").exists() or (ov / "hl_a.txt").exists() or (ov / "hl_b.txt").exists():
        errs.append("unexpected write leaked into lower rootfs")
    return errs


def compare_mode_results(
    results_by_mode: dict[str, dict[str, ProbeObs]],
    baseline_mode: str = "native",
    allowlist: dict[tuple[str, str], str] | None = None,
    mode_overrides: dict[tuple[str, str], tuple[ProbeObs, str]] | None = None,
) -> tuple[list[DriftItem], list[dict[str, str]]]:
    """Compare all probe observations against baseline_mode and surface unexpected drifts."""
    drifts: list[DriftItem] = []
    expected_diffs: list[dict[str, str]] = []
    if baseline_mode not in results_by_mode:
        raise KeyError(f"Baseline mode '{baseline_mode}' missing from results")

    base = results_by_mode[baseline_mode]
    vroot_modes = [m for m in results_by_mode if m != baseline_mode]
    allow = allowlist or {}
    overrides = mode_overrides or {}

    for probe_name, base_obs in sorted(base.items()):
        # Syscalls missing on older host kernels (e.g. fchmodat2 before 6.6, openat2/close_range before 5.6/5.9,
        # or openat2 blocked by Android Zygote seccomp): when host returns -ENOSYS (-38),
        # vroot virtualizes them uniformly across all vroot modes.
        native_enosys_virt = (
            probe_name.startswith("fchmodat2_")
            or probe_name.startswith("openat2_")
            or probe_name.startswith("close_range_")
        ) and base_obs.rc == -38
        ref_obs = base_obs
        if native_enosys_virt and vroot_modes:
            first_v = results_by_mode[vroot_modes[0]].get(probe_name)
            if first_v is not None:
                ref_obs = first_v
                sc_label = (
                    "__NR_openat2"
                    if probe_name.startswith("openat2_")
                    else ("__NR_close_range" if probe_name.startswith("close_range_") else "__NR_fchmodat2")
                )
                expected_diffs.append({
                    "probe": probe_name,
                    "mode": "native",
                    "reason": f"host kernel lacks {sc_label} (-38 ENOSYS); vroot modes virtualize rc={first_v.rc}",
                })

        for mode in vroot_modes:
            got = results_by_mode[mode].get(probe_name)
            if got is None:
                drifts.append(DriftItem(probe_name, mode, ref_obs, ProbeObs(-999, "MISSING"), "missing probe output"))
                continue
            if (probe_name, mode) in overrides:
                exp_override, reason = overrides[(probe_name, mode)]
                if got == exp_override:
                    expected_diffs.append({
                        "probe": probe_name,
                        "mode": mode,
                        "reason": reason,
                    })
                    continue
                drifts.append(
                    DriftItem(
                        probe_name,
                        mode,
                        exp_override,
                        got,
                        f"expected override (rc={exp_override.rc}, aux={exp_override.aux!r}), got (rc={got.rc}, aux={got.aux!r})",
                    )
                )
                continue
            if got == ref_obs:
                continue
            if (probe_name, mode) in allow:
                expected_diffs.append({
                    "probe": probe_name,
                    "mode": mode,
                    "reason": allow[(probe_name, mode)],
                })
                continue
            drifts.append(
                DriftItem(
                    probe_name,
                    mode,
                    ref_obs,
                    got,
                    f"expected (rc={ref_obs.rc}, aux={ref_obs.aux!r}), got (rc={got.rc}, aux={got.aux!r})",
                )
            )
    return drifts, expected_diffs


def run_oracle(
    modes: list[str] | None = None,
    include_overlay: bool = True,
) -> dict[str, Any]:
    target_modes = modes if modes is not None else detect_supported_modes()
    with tempfile.TemporaryDirectory(prefix="vroot_oracle_") as td_raw:
        td = Path(td_raw)
        elf = td / "oracle_elf"
        compile_oracle_elf(elf)

        # Shared read-only mini rootfs for posix suite
        rf_posix = td / "rf_posix"
        (rf_posix / "bin").mkdir(parents=True)
        (rf_posix / "work").mkdir(parents=True)
        (rf_posix / "tmp").mkdir(parents=True)
        shutil.copy2(elf, rf_posix / "bin" / "oracle")

        posix_results: dict[str, dict[str, ProbeObs]] = {}
        # 1. Native baseline (probe openat2 safely first so Android Zygote SIGSYS won't abort native oracle)
        w_nat = td / "work_native"
        w_nat.mkdir()
        try:
            nat_oa2_ok = subprocess.run([str(elf), "probe_openat2"], capture_output=True, timeout=5).returncode == 0
        except Exception:
            nat_oa2_ok = False
        nat_cmd = [str(elf), "posix", str(w_nat)] + ([] if nat_oa2_ok else ["no_oa2"])
        r_nat = subprocess.run(nat_cmd, capture_output=True, text=True, timeout=20)
        if r_nat.returncode != 0:
            raise RuntimeError(f"Native posix oracle failed: {r_nat.stderr}")
        posix_results["native"] = _parse_probe_lines(r_nat.stdout)

        # 2. vroot modes for POSIX suite
        for mode in target_modes:
            up = td / f"up_posix_{mode}"
            meta = td / f"meta_posix_{mode}"
            work = td / f"work_posix_{mode}"
            for d in (up, meta, work):
                d.mkdir(parents=True, exist_ok=True)
            os.chmod(meta, 0o700)
            posix_results[mode] = _run_vroot_probe(
                mode, rf_posix, up, meta, [f"{work}:/work"], ["/bin/oracle", "posix", "/work"]
            )

        posix_overrides: dict[tuple[str, str], tuple[ProbeObs, str]] = {}
        if posix_results["native"].get("fchmodat2_empty_path_atfdcwd") == ProbeObs(0, "-"):
            for mode in target_modes:
                posix_overrides[("fchmodat2_empty_path_atfdcwd", mode)] = (
                    ProbeObs(-9, "-"),
                    "F-02 hardening: vroot rejects fchmodat2(AT_FDCWD, '', ..., AT_EMPTY_PATH) with -EBADF (-9)",
                )
        drifts, expected_diffs = compare_mode_results(
            posix_results, baseline_mode="native", mode_overrides=posix_overrides
        )

        # 3. Optional OverlayFS CoW suite
        ovl_results: dict[str, dict[str, ProbeObs]] = {}
        lower_leaks: dict[str, list[str]] = {}
        if include_overlay:
            rf_ovl = td / "rf_ovl"
            (rf_ovl / "bin").mkdir(parents=True)
            shutil.copy2(elf, rf_ovl / "bin" / "oracle")
            _seed_overlay_fixture(rf_ovl)

            # Native reference copy of overlay fixture using a symlink/mount-root equivalent?
            # Native runs directly on a private scratch copy under td/ovl_native_root mapped with identical paths:
            # Instead, verify vroot modes against the canonical expected OverlayFS outcomes anchored from fast mode + checks.
            ovl_expected: dict[str, ProbeObs] = {
                "ovl_lower_read": ProbeObs(0, "LOWER_RO"),
                "ovl_lower_fchmod_copyup": ProbeObs(0, str(0o640)),
                "ovl_lower_utimensat_fd_copyup": ProbeObs(0, "1700000777"),
                "ovl_lower_ordwr_copyup": ProbeObs(0, "BASE+MOD"),
                "ovl_lower_unlink_whiteout": ProbeObs(0, "-2"),
                "ovl_lower_rename_old_gone": ProbeObs(0, "-2"),
                "ovl_lower_rename_new_data": ProbeObs(0, "RENAME_LOWER"),
                "ovl_linkat_nlink": ProbeObs(0, "2"),
                "ovl_linkat_cross_read": ProbeObs(0, "HL1_SHARED"),
            }
            ovl_results["expected"] = ovl_expected
            for mode in target_modes:
                up = td / f"up_ovl_{mode}"
                meta = td / f"meta_ovl_{mode}"
                up.mkdir(parents=True, exist_ok=True)
                meta.mkdir(parents=True, exist_ok=True)
                os.chmod(meta, 0o700)
                ovl_results[mode] = _run_vroot_probe(
                    mode, rf_ovl, up, meta, [], ["/bin/oracle", "overlay"]
                )
                leaks = _verify_lower_untouched(rf_ovl)
                if leaks:
                    lower_leaks[mode] = leaks
            ovl_overrides: dict[tuple[str, str], tuple[ProbeObs, str]] = {}
            for mode in target_modes:
                if mode.startswith("sandbox-"):
                    ovl_overrides[("ovl_lower_fchmod_copyup", mode)] = (
                        ProbeObs(-13, str(0o600)),
                        "H-03/Issue #26: --sandbox enforces RO base-image confinement on lower-layer O_RDONLY FD fchmod (-EACCES)",
                    )
                    ovl_overrides[("ovl_lower_utimensat_fd_copyup", mode)] = (
                        ProbeObs(-13, "1600000000"),
                        "H-03/Issue #26: --sandbox enforces RO base-image confinement on lower-layer O_RDONLY FD utimensat (-EACCES)",
                    )
            ovl_drifts, ovl_exp_diffs = compare_mode_results(
                ovl_results, baseline_mode="expected", mode_overrides=ovl_overrides
            )
            drifts.extend(ovl_drifts)
            expected_diffs.extend(ovl_exp_diffs)
            for mode, leaks in lower_leaks.items():
                drifts.append(
                    DriftItem(
                        "ovl_lower_untouched",
                        mode,
                        ProbeObs(0, "clean"),
                        ProbeObs(1, "; ".join(leaks)),
                        f"lower rootfs modified: {leaks}",
                    )
                )

        return {
            "modes": ["native"] + target_modes,
            "posix_probe_count": len(posix_results["native"]),
            "overlay_probe_count": len(ovl_results.get("expected", {})) if include_overlay else 0,
            "drift_count": len(drifts),
            "drifts": [
                {
                    "probe": d.probe,
                    "mode": d.mode,
                    "expected": {"rc": d.expected.rc, "aux": d.expected.aux},
                    "actual": {"rc": d.actual.rc, "aux": d.actual.aux},
                    "detail": d.detail,
                }
                for d in drifts
            ],
            "expected_diffs": expected_diffs,
        }


def main() -> None:
    ap = argparse.ArgumentParser(description="m1n1-inspired Differential Oracle for vroot")
    ap.add_argument("--modes", default="auto", help="Comma-separated vroot modes or 'auto'")
    ap.add_argument("--no-overlay", action="store_true", help="Skip OverlayFS copy-up/whiteout/hardlink probes")
    ap.add_argument("--json", help="Write full JSON report to this path")
    ap.add_argument("--quiet", action="store_true", help="Suppress summary output on success")
    args = ap.parse_args()

    modes = None if args.modes == "auto" else [m.strip() for m in args.modes.split(",") if m.strip()]
    report = run_oracle(modes=modes, include_overlay=not args.no_overlay)
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")

    if report["drift_count"] > 0:
        print(
            f"[ORACLE FAIL] {report['drift_count']} drift(s) across modes {report['modes']}:",
            file=sys.stderr,
        )
        for d in report["drifts"]:
            print(f"  - {d['probe']} [{d['mode']}]: {d['detail']}", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        print(
            f"[ORACLE OK] 0 unexpected drifts across {len(report['modes'])} modes "
            f"({', '.join(report['modes'])}): "
            f"{report['posix_probe_count']} POSIX + {report['overlay_probe_count']} OverlayFS probes passed!"
        )
        for ed in report["expected_diffs"]:
            print(f"  (note) {ed['probe']} [{ed['mode']}]: {ed['reason']}")


if __name__ == "__main__":
    main()
