#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""
tests/test_checkpoint_hardening.py - Regression tests for Batch 1 Mini-CRIU & Sandbox hardening:
  1. Caller-IP/LR & strict one-shot enforcement for sup_is_ckpt_allowed_open() under --sandbox-strict
     (both USER_NOTIF and ptrace backends).
  2. Fail-closed rejection of forged is_island=1 VMA descriptors (with valid recomputed CRC-32).
  3. Collision-free RLIMIT_NOFILE >= 640 check on restore (fail-closed when max<=512, auto-raise when max>=1024).
  4. Multithread small-stack (16 KiB + SA_ONSTACK) & back-to-back live checkpoint/restore stability.
"""
import json
import os
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VROOT_BIN = ROOT / "vroot"
sys.path.insert(0, str(ROOT))
import vrun  # noqa: E402

CKPT_CRC_OFF = struct.calcsize("<Q8I6I1024s1024s65s3s")  # offsetof(struct ckpt_header, crc32) == 2180

PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;

#define NR_fcntl        25
#define NR_unlinkat     35
#define NR_close        57
#define NR_openat       56
#define NR_pipe2        59
#define NR_getdents64   61
#define NR_lseek        62
#define NR_read         63
#define NR_write        64
#define NR_nanosleep    101
#define NR_sigaltstack  132
#define NR_prctl        167
#define NR_eventfd2     19
#define NR_clone        220
#define NR_mmap         222
#define NR_seccomp      277
#define NR_memfd_create 279
#define NR_exit         93
#define NR_exit_group   94

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR   2
#define O_CREAT  0100
#define O_TRUNC  01000
#define O_APPEND 02000
#define O_DIRECTORY 040000
#define O_NOFOLLOW 0400000
#define O_CLOEXEC  02000000
#define O_NONBLOCK 04000
#define F_SETPIPE_SZ 1031
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define EFD_CLOEXEC 02000000

struct k_sock_filter { unsigned short code; unsigned char jt; unsigned char jf; unsigned int k; };
struct k_sock_fprog { unsigned short len; struct k_sock_filter *filter; };
struct k_dirent64 { u64 d_ino; i64 d_off; unsigned short d_reclen; unsigned char d_type; char d_name[]; };

#define PROT_READ  1
#define PROT_WRITE 2
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20

#define CLONE_VM      0x00000100
#define CLONE_FS      0x00000200
#define CLONE_FILES   0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD  0x00010000

struct timespec_k { i64 tv_sec; i64 tv_nsec; };
struct stack_k { void *ss_sp; int ss_flags; u64 ss_size; };

static inline i64 sc0(i64 nr) {
    register i64 x0 __asm__("x0") = 0;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline i64 sc1(i64 nr, i64 a0) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline i64 sc2(i64 nr, i64 a0, i64 a1) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory");
    return x0;
}
static inline i64 sc3(i64 nr, i64 a0, i64 a1, i64 a2) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}
static inline i64 sc4(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}
static inline i64 sc6(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
    return x0;
}

static int streq(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return *a == *b;
}
static int memeq(const void *a, const void *b, u64 n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    for (u64 i = 0; i < n; i++) if (x[i] != y[i]) return 0;
    return 1;
}
static void put_str(const char *s) {
    u64 n = 0; while (s[n]) n++;
    (void)sc3(NR_write, 1, (i64)s, (i64)n);
}
static void put_u64(u64 v) {
    char b[32]; int i = 0;
    if (v == 0) b[i++] = '0';
    else { char t[32]; int k = 0; while (v) { t[k++] = (char)('0' + (v % 10)); v /= 10; } while (k > 0) b[i++] = t[--k]; }
    (void)sc3(NR_write, 1, (i64)b, i);
}
static void put_i64(i64 v) {
    if (v < 0) { put_str("-"); put_u64((u64)(-v)); }
    else put_u64((u64)v);
}
static void sleep_ms(int ms) {
    struct timespec_k ts = { ms / 1000, (ms % 1000) * 1000000L };
    (void)sc2(NR_nanosleep, (i64)&ts, 0);
}
static void signal_file(const char *p) {
    i64 fd = sc4(NR_openat, AT_FDCWD, (i64)p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { (void)sc3(NR_write, fd, (i64)"1\n", 2); (void)sc1(NR_close, fd); }
}
static int check_file(const char *p) {
    i64 fd = sc4(NR_openat, AT_FDCWD, (i64)p, O_RDONLY, 0);
    if (fd < 0) return 0;
    (void)sc1(NR_close, fd);
    return 1;
}

static i64 spawn_thread(void *sp_top, void (*fn)(void *), void *arg) {
    u64 sp = ((u64)sp_top) & ~15ULL;
    sp -= 16;
    *((u64 *)(sp + 0)) = (u64)arg;
    *((u64 *)(sp + 8)) = (u64)fn;
    i64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register i64 x0 __asm__("x0") = flags;
    register i64 x1 __asm__("x1") = (i64)sp;
    register i64 x2 __asm__("x2") = 0;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = 0;
    register i64 x8 __asm__("x8") = NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr x0, [sp, #0]\n"
        "ldr x16, [sp, #8]\n"
        "blr x16\n"
        "mov x8, #93\n"
        "mov x0, #0\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x16", "memory", "cc"
    );
    return x0;
}

/* Hostile attacker state for test 1 */
static volatile int g_attack_stop = 0;
static volatile u64 g_attack_attempts = 0;
static volatile u64 g_attack_leaks = 0;
static const char *g_atk_ctl = 0;
static const char *g_atk_out = 0;

static __attribute__((noinline)) i64 raw_openat_unrewritten(const char *path, int flags, int mode) {
    register i64 x0 __asm__("x0") = AT_FDCWD;
    register i64 x1 __asm__("x1") = (i64)path;
    register i64 x2 __asm__("x2") = flags;
    register i64 x3 __asm__("x3") = mode;
    register i64 x8 __asm__("x8") = NR_openat;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static void hostile_attacker_thread(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_attack_stop, __ATOMIC_ACQUIRE)) {
        i64 f1 = raw_openat_unrewritten(g_atk_ctl, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
        if (f1 >= 0) {
            __atomic_fetch_add(&g_attack_leaks, 1, __ATOMIC_RELAXED);
            (void)sc1(NR_close, f1);
        }
        i64 f2 = raw_openat_unrewritten(g_atk_out, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (f2 >= 0) {
            __atomic_fetch_add(&g_attack_leaks, 1, __ATOMIC_RELAXED);
            (void)sc1(NR_close, f2);
        }
        __atomic_fetch_add(&g_attack_attempts, 2, __ATOMIC_RELAXED);
        sleep_ms(1);
    }
}

/* Multithread worker state for test 4 */
static volatile int g_mt_stop = 0;
static volatile u64 g_w1_cnt = 0;
static volatile u64 g_w2_cnt = 0;
static void *g_w1_alt = 0;

static void worker1_with_altstack(void *arg) {
    (void)arg;
    if (g_w1_alt) {
        struct stack_k ss = { g_w1_alt, 0, 32768 };
        (void)sc2(NR_sigaltstack, (i64)&ss, 0);
    }
    while (!__atomic_load_n(&g_mt_stop, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&g_w1_cnt, 1, __ATOMIC_RELAXED);
        sleep_ms(1);
    }
}

static void worker2_tiny_stack(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_mt_stop, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&g_w2_cnt, 1, __ATOMIC_RELAXED);
        sleep_ms(1);
    }
}

int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "hostile_race")) {
        if (argc < 4) return 10;
        g_atk_ctl = argv[2];
        g_atk_out = argv[3];
        void *stk = (void *)sc6(NR_mmap, 0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((i64)stk < 0 && (i64)stk > -4096) return 11;
        if (spawn_thread((char *)stk + 32768, hostile_attacker_thread, 0) < 0) return 12;
        while (__atomic_load_n(&g_attack_attempts, __ATOMIC_RELAXED) < 10) sleep_ms(1);
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 800; i++) {
            if (check_file("/tmp/h_done")) break;
            sleep_ms(10);
        }
        __atomic_store_n(&g_attack_stop, 1, __ATOMIC_RELEASE);
        sleep_ms(20);
        put_str("attempts="); put_u64(g_attack_attempts);
        put_str(" leaks="); put_u64(g_attack_leaks);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "vma_rw_4k")) {
        char *p = (char *)sc6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((i64)p < 0 && (i64)p > -4096) return 20;
        p[0] = 'M'; p[1] = 'K'; p[2] = '4'; p[3] = 'K';
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                put_str("vma_ok="); put_i64(memeq(p, "MK4K", 4) ? 1 : 0); put_str("\n");
                return 0;
            }
            sleep_ms(10);
        }
        return 21;
    }

    if (streq(mode, "pipe_memfd")) {
        int pfd[2] = { -1, -1 };
        if (sc2(NR_pipe2, (i64)pfd, O_CLOEXEC) != 0) return 30;
        if (sc3(NR_write, pfd[1], (i64)"PIPE_SECRET_512", 15) != 15) return 31;
        i64 mfd = sc2(NR_memfd_create, (i64)"rlim_mfd", 0);
        if (mfd < 0) return 32;
        if (sc3(NR_write, mfd, (i64)"MEMFD_SECRET_512", 16) != 16) return 33;
        if (sc3(NR_lseek, mfd, 0, 0) != 0) return 34;
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                char pb[32], mb[32];
                i64 pr = sc3(NR_read, pfd[0], (i64)pb, 15);
                i64 mr = sc3(NR_read, mfd, (i64)mb, 16);
                put_str("pipe_ok="); put_i64(pr == 15 && memeq(pb, "PIPE_SECRET_512", 15) ? 1 : 0);
                put_str(" memfd_ok="); put_i64(mr == 16 && memeq(mb, "MEMFD_SECRET_512", 16) ? 1 : 0);
                put_str("\n");
                return 0;
            }
            sleep_ms(10);
        }
        return 35;
    }

    if (streq(mode, "mt_small")) {
        void *s1 = (void *)sc6(NR_mmap, 0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        void *s2 = (void *)sc6(NR_mmap, 0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        g_w1_alt = (void *)sc6(NR_mmap, 0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (((i64)s1 < 0 && (i64)s1 > -4096) || ((i64)s2 < 0 && (i64)s2 > -4096)) return 40;
        if (spawn_thread((char *)s1 + 16384, worker1_with_altstack, 0) < 0) return 41;
        if (spawn_thread((char *)s2 + 16384, worker2_tiny_stack, 0) < 0) return 42;
        while (__atomic_load_n(&g_w1_cnt, __ATOMIC_RELAXED) < 5 ||
               __atomic_load_n(&g_w2_cnt, __ATOMIC_RELAXED) < 5) {
            sleep_ms(2);
        }
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 800; i++) {
            if (check_file("/tmp/h_go")) {
                u64 c1_a = __atomic_load_n(&g_w1_cnt, __ATOMIC_RELAXED);
                u64 c2_a = __atomic_load_n(&g_w2_cnt, __ATOMIC_RELAXED);
                sleep_ms(40);
                u64 c1_b = __atomic_load_n(&g_w1_cnt, __ATOMIC_RELAXED);
                u64 c2_b = __atomic_load_n(&g_w2_cnt, __ATOMIC_RELAXED);
                __atomic_store_n(&g_mt_stop, 1, __ATOMIC_RELEASE);
                sleep_ms(10);
                put_str("w1_a="); put_u64(c1_a);
                put_str(" w1_b="); put_u64(c1_b);
                put_str(" w2_a="); put_u64(c2_a);
                put_str(" w2_b="); put_u64(c2_b);
                put_str("\n");
                return 0;
            }
            sleep_ms(10);
        }
        return 45;
    }

    if (streq(mode, "lower_ordwr")) {
        if (argc < 3) return 50;
        i64 fd = sc4(NR_openat, AT_FDCWD, (i64)argv[2], O_RDWR, 0);
        if (fd < 0) return 51;
        if (sc3(NR_lseek, fd, 6, 0) != 6) return 52;
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                i64 nw = sc3(NR_write, fd, (i64)"MUTATED_", 8);
                (void)sc1(NR_close, fd);
                put_str("wrote="); put_i64(nw == 8 ? 1 : 0); put_str("\n");
                return 0;
            }
            sleep_ms(10);
        }
        return 53;
    }

    if (streq(mode, "vseccomp_active")) {
        if (sc6(NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) != 0) return 60;
        struct k_sock_filter flt[1] = { { 0x06, 0, 0, SECCOMP_RET_ALLOW } };
        struct k_sock_fprog prog = { 1, flt };
        if (sc3(NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, (i64)&prog) != 0) return 61;
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_done")) return 0;
            sleep_ms(10);
        }
        return 0;
    }

    if (streq(mode, "dup_fd_ckpt")) {
        i64 f1 = sc4(NR_openat, AT_FDCWD, (i64)"/tmp/dup_a", O_RDWR | O_CREAT | O_TRUNC, 0644);
        i64 f2 = sc4(NR_openat, AT_FDCWD, (i64)"/tmp/dup_b", O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (f1 < 0 || f2 < 0) return 70;
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                (void)sc1(NR_close, f1);
                (void)sc1(NR_close, f2);
                return 0;
            }
            sleep_ms(10);
        }
        return 71;
    }

    if (streq(mode, "pipe_over_64k")) {
        int pfd[2] = { -1, -1 };
        if (sc2(NR_pipe2, (i64)pfd, O_CLOEXEC) != 0) return 80;
        if (sc3(NR_fcntl, pfd[1], F_SETPIPE_SZ, 131072) < 70000) {
            put_str("setpipe_failed=1\n");
            return 81;
        }
        static unsigned char pat[70000];
        for (int i = 0; i < 70000; i++) pat[i] = (unsigned char)((i * 31 + 7) & 0xff);
        int off = 0;
        while (off < 70000) {
            i64 w = sc3(NR_write, pfd[1], (i64)(pat + off), 70000 - off);
            if (w <= 0) return 82;
            off += (int)w;
        }
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 800; i++) {
            if (check_file("/tmp/h_done")) break;
            sleep_ms(10);
        }
        static unsigned char got[70000];
        int roff = 0;
        while (roff < 70000) {
            i64 r = sc3(NR_read, pfd[0], (i64)(got + roff), 70000 - roff);
            if (r <= 0) break;
            roff += (int)r;
        }
        int intact = (roff == 70000);
        for (int i = 0; intact && i < 70000; i++) {
            if (got[i] != pat[i]) intact = 0;
        }
        put_str("pipe_intact="); put_i64(intact);
        put_str(" total="); put_i64(roff);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "eventfd64")) {
        i64 efd = sc2(NR_eventfd2, 0, EFD_CLOEXEC);
        if (efd < 0) return 90;
        u64 v = 0x000000010000002aULL;
        if (sc3(NR_write, efd, (i64)&v, 8) != 8) return 91;
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                u64 outv = 0;
                i64 r = sc3(NR_read, efd, (i64)&outv, 8);
                put_str("efd_read="); put_i64(r);
                put_str(" efd_val="); put_u64(outv);
                put_str("\n");
                return 0;
            }
            sleep_ms(10);
        }
        return 92;
    }

    if (streq(mode, "ovl_dir_fd")) {
        (void)sc3(NR_unlinkat, AT_FDCWD, (i64)"/ovltest/deleted.txt", 0);
        i64 afd = sc4(NR_openat, AT_FDCWD, (i64)"/ovltest/added.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (afd < 0) return 100;
        (void)sc1(NR_close, afd);
        i64 dfd = sc4(NR_openat, AT_FDCWD, (i64)"/ovltest", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd < 0) return 101;
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                char dbuf[4096];
                put_str("names=");
                int first = 1;
                for (;;) {
                    i64 n = sc3(NR_getdents64, dfd, (i64)dbuf, sizeof(dbuf));
                    if (n <= 0) break;
                    i64 pos = 0;
                    while (pos < n) {
                        struct k_dirent64 *d = (struct k_dirent64 *)(dbuf + pos);
                        if (!first) put_str(",");
                        first = 0;
                        put_str(d->d_name);
                        pos += d->d_reclen;
                    }
                }
                put_str("\n");
                (void)sc1(NR_close, dfd);
                return 0;
            }
            sleep_ms(10);
        }
        return 102;
    }

    if (streq(mode, "std_alias_ckpt")) {
        i64 fd_out = sc4(NR_openat, AT_FDCWD, (i64)"/dev/stdout", O_WRONLY | O_APPEND, 0);
        i64 fd_err = sc4(NR_openat, AT_FDCWD, (i64)"/dev/stderr", O_WRONLY | O_APPEND, 0);
        i64 fd_null = sc4(NR_openat, AT_FDCWD, (i64)"/dev/null", O_RDWR, 0);
        if (fd_out < 3 || fd_err < 3 || fd_null < 3) return 110;
        (void)sc3(NR_write, fd_out, (i64)"PRE_OUT\n", 8);
        (void)sc3(NR_write, fd_err, (i64)"PRE_ERR\n", 8);
        signal_file("/tmp/h_ready");
        for (int i = 0; i < 600; i++) {
            if (check_file("/tmp/h_go")) {
                (void)sc3(NR_write, fd_out, (i64)"POST_STDOUT_ALIAS_OK\n", 21);
                (void)sc3(NR_write, fd_err, (i64)"POST_STDERR_ALIAS_OK\n", 21);
                char nbuf[16];
                i64 nr = sc3(NR_read, fd_null, (i64)nbuf, sizeof(nbuf));
                i64 nw = sc3(NR_write, fd_null, (i64)"X", 1);
                if (nr == 0 && nw == 1) {
                    (void)sc3(NR_write, fd_out, (i64)"NULL_FD_OK=1\n", 13);
                } else {
                    (void)sc3(NR_write, fd_out, (i64)"NULL_FD_OK=0\n", 13);
                }
                (void)sc1(NR_close, fd_out);
                (void)sc1(NR_close, fd_err);
                (void)sc1(NR_close, fd_null);
                return 0;
            }
            sleep_ms(10);
        }
        return 111;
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


def _parse_kv(text: str) -> dict:
    out = {}
    for tok in text.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _compile_probe(out_path: Path) -> bool:
    src = out_path.with_suffix(".c")
    src.write_text(PROBE_C, encoding="utf-8")
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        return False
    r = subprocess.run(
        [
            cc, "-O2", "-nostdlib", "-static", "-ffreestanding",
            "-fno-stack-protector", "-fno-builtin", "-mno-outline-atomics",
            str(src), "-o", str(out_path),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"probe compile failed: {r.stderr}")
    os.chmod(out_path, 0o755)
    return True


def _trigger_checkpoint(pid: int, ctl: Path, img: Path) -> str:
    done = Path(str(ctl) + ".done")
    status_line = ""
    for _ in range(40):
        done.unlink(missing_ok=True)
        ctl.write_text(str(img) + "\n", encoding="utf-8")
        os.kill(pid, 63)  # VROOT_CKPT_SIG
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if done.exists():
                txt = done.read_text(encoding="utf-8").strip()
                if txt:
                    status_line = txt
                    break
            time.sleep(0.01)
        if status_line.startswith("OK"):
            break
        if status_line.startswith("RETRY"):
            time.sleep(0.01)
            continue
        break
    return status_line


def _recompute_ckpt_crc(raw: bytearray) -> None:
    struct.pack_into("<I", raw, CKPT_CRC_OFF, 0)
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    struct.pack_into("<I", raw, CKPT_CRC_OFF, crc)


def _locate_tables_offsets(raw: bytes):
    hdr = struct.unpack_from(vrun.CKPT_V5_HDR_FMT, raw, 0)
    _magic, ver, thr_c, vma_c, isl_c, fd_c, pipe_c, sock_c, epoll_c = hdr[:9]
    off = vrun.CKPT_V5_HDR_SZ
    if ver == 6:
        off += vrun.CKPT_V6_EXT_SZ
    elif ver >= 7:
        off += vrun.CKPT_V7_EXT_SZ
    off += thr_c * vrun.CKPT_V5_THREAD_SZ
    off += pipe_c * vrun.CKPT_V5_PIPE_SZ
    off += sock_c * vrun.CKPT_V5_SOCK_SZ
    off += epoll_c * vrun.CKPT_V5_EPOLL_SZ
    fd_off = off
    off += fd_c * vrun.CKPT_V5_FD_SZ
    return fd_off, fd_c, off, vma_c, isl_c


def _locate_vma_table_offset(raw: bytes):
    _fd_off, _fd_c, vma_off, vma_c, isl_c = _locate_tables_offsets(raw)
    return vma_off, vma_c, isl_c


class CheckpointHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot-ckpt-harden-"))
        cls.rootfs = cls.td / "rootfs"
        (cls.rootfs / "tmp").mkdir(parents=True)
        cls.probe_bin = cls.rootfs / "probe"
        if not VROOT_BIN.exists() or not _compile_probe(cls.probe_bin):
            cls.probe_bin = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _clean_markers(self):
        for name in ("h_ready", "h_go", "h_done"):
            (self.rootfs / "tmp" / name).unlink(missing_ok=True)

    def _capture_live_ckpt(self, mode: str, extra_args=None, probe_args=None) -> tuple:
        self._clean_markers()
        ctl = self.td / f"{mode}.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / f"{mode}.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")
        cmd = [str(VROOT_BIN), "--ckpt-ctl", str(ctl)] + list(extra_args or []) + [str(self.rootfs), "/probe", mode] + list(probe_args or [])
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = self.rootfs / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"{mode}: exited before ready rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), f"{mode}: probe never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertTrue(status.startswith("OK"), f"{mode}: checkpoint failed: {status!r}")
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        return status, img

    def test_sandbox_ckpt_open_caller_ip_and_oneshot(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        probe_k = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        info = json.loads(probe_k.stdout)
        backends = []
        if info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"):
            backends.append("unotif")
        if info.get("ptrace_seccomp"):
            backends.append("ptrace")
        if not backends:
            self.skipTest("--sandbox not supported on this kernel")

        for bk in backends:
            with self.subTest(backend=bk):
                self._clean_markers()
                ctl = self.td / f"hostile_race_{bk}.ctl"
                done = Path(str(ctl) + ".done")
                img = self.td / f"hostile_race_{bk}.img"
                for p in (ctl, done, img):
                    p.unlink(missing_ok=True)
                ctl.write_text("placeholder\n", encoding="utf-8")

                env = os.environ.copy()
                env["VROOT_SANDBOX_BACKEND"] = bk
                cmd = [
                    str(VROOT_BIN), "--sandbox-strict", "--ckpt-ctl", str(ctl),
                    str(self.rootfs), "/probe", "hostile_race", str(ctl), str(img),
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                ready = self.rootfs / "tmp" / "h_ready"
                try:
                    deadline = time.monotonic() + 5.0
                    while not ready.exists() and time.monotonic() < deadline:
                        if proc.poll() is not None:
                            out, err = proc.communicate(timeout=2)
                            self.fail(f"[{bk}] hostile_race exited before ready rc={proc.returncode} out={out!r} err={err!r}")
                        time.sleep(0.01)
                    self.assertTrue(ready.exists(), f"[{bk}] hostile_race never signaled ready")
                    status = _trigger_checkpoint(proc.pid, ctl, img)
                    self.assertTrue(status.startswith("OK"), f"[{bk}] hostile_race checkpoint failed: {status!r}")
                    (self.rootfs / "tmp" / "h_done").write_text("1\n", encoding="utf-8")
                    out, err = proc.communicate(timeout=5)
                    self.assertEqual(proc.returncode, 0, f"[{bk}] hostile_race rc={proc.returncode} out={out!r} err={err!r}")
                    kv = _parse_kv(out)
                    self.assertGreater(int(kv.get("attempts", 0)), 10, out)
                    self.assertEqual(int(kv.get("leaks", -1)), 0, f"[{bk}] Hostile guest opened ctl/out during ckpt window: {out!r}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=3)
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()

    def test_restore_rejects_forged_is_island_4k_rw(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        _st, img = self._capture_live_ckpt("vma_rw_4k")
        orig = img.read_bytes()
        vma_off, vma_c, isl_c = _locate_vma_table_offset(orig)

        page_sz = os.sysconf("SC_PAGE_SIZE")
        target_idx = None
        for idx in range(vma_c):
            st, en, pr, is_isl, db = struct.unpack_from(vrun.CKPT_V5_VMA_FMT, orig, vma_off + idx * vrun.CKPT_V5_VMA_SZ)
            if is_isl == 0 and (en - st) == page_sz and pr == 3 and db == page_sz:
                target_idx = idx
                break
        self.assertIsNotNone(target_idx, f"expected at least one {page_sz}B RW non-island VMA in test image")

        for bump_isl_hdr in (False, True):
            forged = bytearray(orig)
            off = vma_off + target_idx * vrun.CKPT_V5_VMA_SZ
            st, en, pr, _is_isl, db = struct.unpack_from(vrun.CKPT_V5_VMA_FMT, forged, off)
            struct.pack_into(vrun.CKPT_V5_VMA_FMT, forged, off, st, en, pr, 1, db)
            if bump_isl_hdr:
                struct.pack_into("<I", forged, 20, isl_c + 1)  # offsetof(ckpt_header, island_count) == 20
            _recompute_ckpt_crc(forged)
            bad_img = self.td / f"forged_isl_{int(bump_isl_hdr)}.img"
            bad_img.write_bytes(forged)

            res = subprocess.run(
                [str(VROOT_BIN), "--restore", str(bad_img), str(self.rootfs), "/probe", "vma_rw_4k"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(
                res.returncode, 125,
                f"forged is_island=1 (bump={bump_isl_hdr}) was not rejected fail-closed! rc={res.returncode} err={res.stderr!r}",
            )
            self.assertIn("invalid island vma descriptor", res.stderr)

    def test_restore_rlimit_nofile_fail_closed_and_auto_raise(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        _st, img = self._capture_live_ckpt("pipe_memfd")
        (self.rootfs / "tmp" / "h_go").write_text("1\n", encoding="utf-8")

        def _set_nofile_256_256():
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))

        fail_res = None
        for _ in range(10):
            fail_res = subprocess.run(
                [str(VROOT_BIN), "--restore", str(img), str(self.rootfs), "/probe", "pipe_memfd"],
                preexec_fn=_set_nofile_256_256,
                capture_output=True, text=True, timeout=10,
            )
            if fail_res.returncode != 75:
                break
        self.assertIsNotNone(fail_res)
        self.assertEqual(fail_res.returncode, 125, f"expected fail-closed rc=125: err={fail_res.stderr!r}")
        self.assertIn("RLIMIT_NOFILE", fail_res.stderr)

        def _set_nofile_256_1024():
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 1024))

        ok_res = None
        for _ in range(10):
            ok_res = subprocess.run(
                [str(VROOT_BIN), "--restore", str(img), str(self.rootfs), "/probe", "pipe_memfd"],
                preexec_fn=_set_nofile_256_1024,
                capture_output=True, text=True, timeout=10,
            )
            if ok_res.returncode != 75:
                break
        self.assertIsNotNone(ok_res)
        self.assertEqual(ok_res.returncode, 0, f"expected auto-raised restore rc=0: err={ok_res.stderr!r}")
        kv = _parse_kv(ok_res.stdout)
        self.assertEqual(int(kv.get("pipe_ok", 0)), 1, ok_res.stdout)
        self.assertEqual(int(kv.get("memfd_ok", 0)), 1, ok_res.stdout)

    def test_multithread_small_stack_and_back_to_back_checkpoints(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._clean_markers()
        ctl = self.td / "mt_small.ctl"
        done = Path(str(ctl) + ".done")
        imgs = [self.td / f"mt_small_{k}.img" for k in range(3)]
        for p in [ctl, done, *imgs]:
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")

        cmd = [str(VROOT_BIN), "--ckpt-ctl", str(ctl), str(self.rootfs), "/probe", "mt_small"]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = self.rootfs / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"mt_small exited before ready rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "mt_small never signaled ready")
            for k, img in enumerate(imgs):
                status = _trigger_checkpoint(proc.pid, ctl, img)
                self.assertTrue(status.startswith("OK"), f"mt_small round {k} failed: {status!r}")
                skv = _parse_kv(status[3:])
                self.assertEqual(int(skv.get("threads", 0)), 3, status)
                time.sleep(0.015)
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        (self.rootfs / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rest = subprocess.run(
                [str(VROOT_BIN), "--restore", str(imgs[-1]), str(self.rootfs), "/probe", "mt_small"],
                capture_output=True, text=True, timeout=12,
            )
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(rest.returncode, 0, f"mt_small restore failed rc={rest.returncode} err={rest.stderr!r}")
        kv = _parse_kv(rest.stdout)
        self.assertGreater(int(kv.get("w1_b", 0)), int(kv.get("w1_a", 0)), rest.stdout)
        self.assertGreater(int(kv.get("w2_b", 0)), int(kv.get("w2_a", 0)), rest.stdout)

    def test_restore_lower_layer_ordwr_copy_up_and_ro_reject(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._clean_markers()
        lower_file = self.rootfs / "lower_ro.txt"
        orig_txt = "LOWER_ORIGINAL_CONTENT\n"
        lower_file.write_text(orig_txt, encoding="utf-8")

        up1 = self.td / "up_lower_1"
        up2 = self.td / "up_lower_2"
        up3 = self.td / "up_lower_3"
        for up in (up1, up2, up3):
            shutil.rmtree(up, ignore_errors=True)
            (up / "tmp").mkdir(parents=True)

        ctl = self.td / "lower_ordwr.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "lower_ordwr.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")

        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up1), "--ckpt-ctl", str(ctl),
             str(self.rootfs), "/probe", "lower_ordwr", "/lower_ro.txt"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = up1 / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"lower_ordwr exited early rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "lower_ordwr never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertTrue(status.startswith("OK"), f"lower_ordwr ckpt failed: {status!r}")
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # 1. Restore onto fresh empty up2 (Fast Mode) -> must copy-up lower_ro.txt without touching lower image
        (up2 / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rest = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up2), "--restore", str(img),
                 str(self.rootfs), "/probe", "lower_ordwr", "/lower_ro.txt"],
                capture_output=True, text=True, timeout=12,
            )
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(rest.returncode, 0, f"lower_ordwr restore rc={rest.returncode} err={rest.stderr!r}")
        self.assertEqual(_parse_kv(rest.stdout).get("wrote"), "1", rest.stdout)
        self.assertEqual(lower_file.read_text(encoding="utf-8"), orig_txt)
        self.assertEqual((up2 / "lower_ro.txt").read_text(encoding="utf-8"), "LOWER_MUTATED__CONTENT\n")

        # 2. Same check under --sandbox-strict when supported
        probe_k = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        info = json.loads(probe_k.stdout)
        if (info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd")) or info.get("ptrace_seccomp"):
            (up3 / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
            srest = None
            for _ in range(10):
                srest = subprocess.run(
                    [str(VROOT_BIN), "--sandbox-strict", "--upper", str(up3), "--restore", str(img),
                     str(self.rootfs), "/probe", "lower_ordwr", "/lower_ro.txt"],
                    capture_output=True, text=True, timeout=12,
                )
                if srest.returncode != 75:
                    break
            self.assertIsNotNone(srest)
            self.assertEqual(srest.returncode, 0, f"sandbox lower_ordwr restore rc={srest.returncode} err={srest.stderr!r}")
            self.assertEqual(lower_file.read_text(encoding="utf-8"), orig_txt)
            self.assertEqual((up3 / "lower_ro.txt").read_text(encoding="utf-8"), "LOWER_MUTATED__CONTENT\n")

        # 3. Restore under --read-only -> must fail closed (rc=125) without modifying lower image
        ro_go = self.rootfs / "tmp" / "h_go"
        ro_go.write_text("1\n", encoding="utf-8")
        try:
            ro_res = None
            for _ in range(10):
                ro_res = subprocess.run(
                    [str(VROOT_BIN), "--read-only", "--restore", str(img),
                     str(self.rootfs), "/probe", "lower_ordwr", "/lower_ro.txt"],
                    capture_output=True, text=True, timeout=12,
                )
                if ro_res.returncode != 75:
                    break
            self.assertIsNotNone(ro_res)
            self.assertEqual(ro_res.returncode, 125, f"expected --read-only fail-closed rc=125: err={ro_res.stderr!r}")
            self.assertIn("read-only", ro_res.stderr)
            self.assertEqual(lower_file.read_text(encoding="utf-8"), orig_txt)
        finally:
            ro_go.unlink(missing_ok=True)
            lower_file.unlink(missing_ok=True)

        # 4. Dump O_RDWR on :rw bind mount, restore with :ro bind mount -> must fail closed (rc=125)
        bdir = self.td / "bind_ro_dir"
        shutil.rmtree(bdir, ignore_errors=True)
        bdir.mkdir(parents=True)
        bfile = bdir / "f.txt"
        bfile.write_text("BIND_ORIGINAL_CONTENT\n", encoding="utf-8")
        b_img = self.td / "bind_ordwr.img"
        b_ctl = self.td / "bind_ordwr.ctl"
        b_done = Path(str(b_ctl) + ".done")
        for p in (b_ctl, b_done, b_img):
            p.unlink(missing_ok=True)
        b_ctl.write_text("placeholder\n", encoding="utf-8")
        self._clean_markers()
        bproc = subprocess.Popen(
            [str(VROOT_BIN), "--bind", f"{bdir}:/robind:rw", "--ckpt-ctl", str(b_ctl),
             str(self.rootfs), "/probe", "lower_ordwr", "/robind/f.txt"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        bready = self.rootfs / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not bready.exists() and time.monotonic() < deadline:
                if bproc.poll() is not None:
                    out, err = bproc.communicate(timeout=2)
                    self.fail(f"bind lower_ordwr exited early rc={bproc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(bready.exists(), "bind lower_ordwr never signaled ready")
            bst = _trigger_checkpoint(bproc.pid, b_ctl, b_img)
            self.assertTrue(bst.startswith("OK"), f"bind lower_ordwr ckpt failed: {bst!r}")
        finally:
            bproc.kill()
            bproc.wait(timeout=3)
            if bproc.stdout:
                bproc.stdout.close()
            if bproc.stderr:
                bproc.stderr.close()

        (self.rootfs / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
        bro_res = None
        for _ in range(10):
            bro_res = subprocess.run(
                [str(VROOT_BIN), "--bind", f"{bdir}:/robind:ro", "--restore", str(b_img),
                 str(self.rootfs), "/probe", "lower_ordwr", "/robind/f.txt"],
                capture_output=True, text=True, timeout=12,
            )
            if bro_res.returncode != 75:
                break
        self.assertIsNotNone(bro_res)
        self.assertEqual(bro_res.returncode, 125, f"expected :ro bind fail-closed rc=125: err={bro_res.stderr!r}")
        self.assertIn("read-only", bro_res.stderr)
        self.assertEqual(bfile.read_text(encoding="utf-8"), "BIND_ORIGINAL_CONTENT\n")
        self._clean_markers()

    def test_dump_rejects_active_vseccomp(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._clean_markers()
        ctl = self.td / "vseccomp.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "vseccomp.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")
        proc = subprocess.Popen(
            [str(VROOT_BIN), "--ckpt-ctl", str(ctl), str(self.rootfs), "/probe", "vseccomp_active"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = self.rootfs / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"vseccomp_active exited early rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "vseccomp_active never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertEqual(status, "ERR_VSECCOMP", f"expected ERR_VSECCOMP, got {status!r}")
            (self.rootfs / "tmp" / "h_done").write_text("1\n", encoding="utf-8")
            proc.communicate(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_restore_rejects_duplicate_fd_in_vckpt(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        _st, img = self._capture_live_ckpt("dup_fd_ckpt")
        orig = img.read_bytes()
        fd_off, fd_c, _vma_off, _vma_c, _isl_c = _locate_tables_offsets(orig)
        self.assertGreaterEqual(fd_c, 2, "expected at least 2 captured FDs")
        fd0 = struct.unpack_from("<i", orig, fd_off)[0]
        mut = bytearray(orig)
        struct.pack_into("<i", mut, fd_off + vrun.CKPT_V5_FD_SZ, fd0)
        _recompute_ckpt_crc(mut)
        bad_img = self.td / "dup_fd.img"
        bad_img.write_bytes(mut)
        (self.rootfs / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
        res = None
        for _ in range(10):
            res = subprocess.run(
                [str(VROOT_BIN), "--restore", str(bad_img), str(self.rootfs), "/probe", "dup_fd_ckpt"],
                capture_output=True, text=True, timeout=10,
            )
            if res.returncode != 75:
                break
        self.assertIsNotNone(res)
        self.assertEqual(res.returncode, 125, f"duplicate FD not rejected fail-closed! rc={res.returncode} err={res.stderr!r}")
        self.assertIn("duplicate fd", res.stderr.lower())

    def test_dump_pipe_over_64k_fails_closed_without_scrambling(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._clean_markers()
        ctl = self.td / "pipe_big.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "pipe_big.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")
        proc = subprocess.Popen(
            [str(VROOT_BIN), "--ckpt-ctl", str(ctl), str(self.rootfs), "/probe", "pipe_over_64k"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = self.rootfs / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    if "setpipe_failed=1" in out:
                        self.skipTest("kernel disallowed F_SETPIPE_SZ=131072")
                    self.fail(f"pipe_over_64k exited early rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "pipe_over_64k never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertEqual(status, "ERR_PIPE_TOO_LARGE", f"expected ERR_PIPE_TOO_LARGE, got {status!r}")
            (self.rootfs / "tmp" / "h_done").write_text("1\n", encoding="utf-8")
            out, err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, f"pipe_over_64k rc={proc.returncode} out={out!r} err={err!r}")
            kv = _parse_kv(out)
            self.assertEqual(int(kv.get("pipe_intact", 0)), 1, out)
            self.assertEqual(int(kv.get("total", 0)), 70000, out)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_restore_eventfd_64bit_over_u32_max(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        _st, img = self._capture_live_ckpt("eventfd64")
        (self.rootfs / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rest = subprocess.run(
                [str(VROOT_BIN), "--restore", str(img), str(self.rootfs), "/probe", "eventfd64"],
                capture_output=True, text=True, timeout=10,
            )
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(rest.returncode, 0, f"eventfd64 restore rc={rest.returncode} err={rest.stderr!r}")
        kv = _parse_kv(rest.stdout)
        self.assertEqual(int(kv.get("efd_read", 0)), 8, rest.stdout)
        self.assertEqual(int(kv.get("efd_val", 0)), 0x000000010000002A, rest.stdout)

    def test_restore_overlayfs_dir_fd_hides_whiteouts(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._clean_markers()
        ovl_lower = self.rootfs / "ovltest"
        ovl_lower.mkdir(exist_ok=True)
        (ovl_lower / "keep.txt").write_text("k", encoding="utf-8")
        (ovl_lower / "deleted.txt").write_text("d", encoding="utf-8")

        up = self.td / "up_ovl_dir"
        shutil.rmtree(up, ignore_errors=True)
        (up / "tmp").mkdir(parents=True)

        ctl = self.td / "ovl_dir.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "ovl_dir.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")

        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--ckpt-ctl", str(ctl),
             str(self.rootfs), "/probe", "ovl_dir_fd"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = up / "tmp" / "h_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"ovl_dir_fd exited early rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "ovl_dir_fd never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertTrue(status.startswith("OK"), f"ovl_dir_fd ckpt failed: {status!r}")
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        self.assertTrue((up / "ovltest" / ".wh.deleted.txt").exists(), "expected whiteout file in upper/")
        (up / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rest = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--restore", str(img),
                 str(self.rootfs), "/probe", "ovl_dir_fd"],
                capture_output=True, text=True, timeout=10,
            )
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(rest.returncode, 0, f"ovl_dir_fd restore rc={rest.returncode} err={rest.stderr!r}")
        kv = _parse_kv(rest.stdout)
        names = [n for n in kv.get("names", "").split(",") if n]
        self.assertIn("keep.txt", names, rest.stdout)
        self.assertIn("added.txt", names, rest.stdout)
        self.assertNotIn("deleted.txt", names, rest.stdout)
        self.assertFalse(any(n.startswith(".wh.") or n.startswith(".vroot_") for n in names), names)

    def test_restore_std_alias_fds_rebind_and_devnull_isolated(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._clean_markers()
        cont_a = self.td / "cont_a"
        shutil.rmtree(cont_a, ignore_errors=True)
        (cont_a / "upper" / "tmp").mkdir(parents=True)
        log_a = cont_a / "container.log"
        ctl = self.td / "std_alias.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "std_alias.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("placeholder\n", encoding="utf-8")

        with open(log_a, "wb") as log_af:
            proc = subprocess.Popen(
                [str(VROOT_BIN), "--upper", str(cont_a / "upper"), "--ckpt-ctl", str(ctl),
                 str(self.rootfs), "/probe", "std_alias_ckpt"],
                stdin=subprocess.DEVNULL, stdout=log_af, stderr=log_af,
            )
            ready = cont_a / "upper" / "tmp" / "h_ready"
            try:
                deadline = time.monotonic() + 5.0
                while not ready.exists() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        self.fail(f"std_alias_ckpt exited early rc={proc.returncode} log={log_a.read_text(errors='replace')!r}")
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "std_alias_ckpt never signaled ready")
                status = _trigger_checkpoint(proc.pid, ctl, img)
                self.assertTrue(status.startswith("OK"), f"std_alias_ckpt failed: {status!r}")
            finally:
                proc.kill()
                proc.wait(timeout=3)

        # Verify FD table recorded /dev/stdout (or /dev/stderr) + /dev/null and NEVER misclassified /dev/null as /dev/stdin!
        raw = img.read_bytes()
        fd_off, fd_c, _vma_off, _vma_c, _isl_c = _locate_tables_offsets(raw)
        saved_paths = []
        for idx in range(fd_c):
            _fd, _ofl, _fdfl, _idir, kind, _pidx, _off, gp = struct.unpack_from(
                "<iiiiIiq1024s", raw, fd_off + idx * vrun.CKPT_V5_FD_SZ
            )
            if kind == 0:
                saved_paths.append(gp.split(b"\x00", 1)[0].decode("utf-8", errors="replace"))
        self.assertTrue(
            any(p in ("/dev/stdout", "/dev/stderr") for p in saved_paths),
            f"expected /dev/stdout or /dev/stderr alias in FD table, got: {saved_paths!r}",
        )
        self.assertIn("/dev/null", saved_paths, f"expected /dev/null preserved, got: {saved_paths!r}")
        self.assertNotIn("/dev/stdin", saved_paths, f"/dev/null must not be misclassified as /dev/stdin: {saved_paths!r}")

        # Delete container A completely (including its old container.log) before restoring to container B!
        shutil.rmtree(cont_a)
        self.assertFalse(log_a.exists())

        probe_k = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        info = json.loads(probe_k.stdout)
        backends = []
        if info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"):
            backends.append("unotif")
        if info.get("ptrace_seccomp"):
            backends.append("ptrace")
        if not backends:
            self.skipTest("--sandbox not supported on this kernel")

        for bk in backends:
            with self.subTest(backend=bk):
                cont_b = self.td / f"cont_b_{bk}"
                shutil.rmtree(cont_b, ignore_errors=True)
                (cont_b / "upper" / "tmp").mkdir(parents=True)
                (cont_b / "upper" / "tmp" / "h_go").write_text("1\n", encoding="utf-8")
                log_b = cont_b / "container.log"
                env = os.environ.copy()
                env["VROOT_SANDBOX_BACKEND"] = bk
                rest = None
                for _ in range(10):
                    with open(log_b, "wb") as log_bf:
                        rest = subprocess.run(
                            [str(VROOT_BIN), "--sandbox-strict", "--upper", str(cont_b / "upper"),
                             "--restore", str(img), str(self.rootfs), "/probe", "std_alias_ckpt"],
                            input=b"STDIN_DATA_NOT_NULL\n",
                            stdout=log_bf, stderr=log_bf, timeout=12, env=env,
                        )
                    if rest.returncode != 75:
                        break
                self.assertIsNotNone(rest)
                out_txt = log_b.read_text(encoding="utf-8", errors="replace")
                self.assertEqual(rest.returncode, 0, f"[{bk}] restore rc={rest.returncode} log={out_txt!r}")
                self.assertIn("POST_STDOUT_ALIAS_OK", out_txt)
                self.assertIn("POST_STDERR_ALIAS_OK", out_txt)
                self.assertIn("NULL_FD_OK=1", out_txt)


if __name__ == "__main__":
    unittest.main()
