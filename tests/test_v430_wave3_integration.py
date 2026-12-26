#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Wave 3 cross-feature regression tests (.vckpt v7 x Exp #17 savepoint/rewind x Exp #8 .vroot_hl x Exp #1 vtid, plus Exp #12 vwake TCP hold/.vckpt v7 dual-backend)."""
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
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
VWAKE_BIN = REPO_ROOT / "vwake"
VRUN_PY = REPO_ROOT / "vrun.py"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402

PROBE_W3_C = r"""
#include <stdint.h>
#include <stddef.h>

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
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
static long sc0(long n) { return sc6(n, 0, 0, 0, 0, 0, 0); }
static long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }
static long sc5(long n, long a0, long a1, long a2, long a3, long a4) { return sc6(n, a0, a1, a2, a3, a4, 0); }

enum {
    NR_unlinkat = 35,
    NR_linkat = 37,
    NR_fchmodat = 53,
    NR_openat = 56,
    NR_close = 57,
    NR_read = 63,
    NR_write = 64,
    NR_newfstatat = 79,
    NR_exit = 93,
    NR_exit_group = 94,
    NR_nanosleep = 101,
    NR_gettid = 178,
};

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT  0100
#define O_TRUNC  01000
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_CHILD_SETTID 0x01000000

struct k_timespec { long tv_sec; long tv_nsec; };

struct k_stat_aarch64 {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    int32_t  st_blksize;
    int32_t  __pad2;
    int64_t  st_blocks;
    int64_t  st_atime_s, st_atime_ns;
    int64_t  st_mtime_s, st_mtime_ns;
    int64_t  st_ctime_s, st_ctime_ns;
    uint32_t __unused[2];
};

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void scopy(char *dst, const char *src, size_t cap) {
    size_t i = 0;
    while (i + 1 < cap && src[i]) { dst[i] = src[i]; i++; }
    if (cap > 0) dst[i] = '\0';
}
static void sappend(char *dst, const char *src, size_t cap) {
    size_t n = slen(dst), i = 0;
    while (n + i + 1 < cap && src[i]) { dst[n + i] = src[i]; i++; }
    if (n + i < cap) dst[n + i] = '\0';
}
static void sappend_u64(char *dst, uint64_t v, size_t cap) {
    char tmp[32];
    int i = 0;
    if (v == 0) { sappend(dst, "0", cap); return; }
    while (v > 0 && i < 31) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    size_t n = slen(dst);
    while (i > 0 && n + 1 < cap) dst[n++] = tmp[--i];
    if (n < cap) dst[n] = '\0';
}
static void sappend_i64(char *dst, int64_t v, size_t cap) {
    if (v < 0) {
        sappend(dst, "-", cap);
        sappend_u64(dst, (uint64_t)(-(v + 1)) + 1ULL, cap);
    } else {
        sappend_u64(dst, (uint64_t)v, cap);
    }
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void sleep_ms(long ms) {
    struct k_timespec ts = { ms / 1000L, (ms % 1000L) * 1000000L };
    (void)sc2(NR_nanosleep, (long)&ts, 0);
}
static int write_file_str(const char *path, const char *txt, long mode) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return (int)fd;
    long n = (long)slen(txt);
    long wr = (n > 0) ? sc3(NR_write, fd, (long)txt, n) : 0;
    (void)sc1(NR_close, fd);
    return (wr == n) ? 0 : -1;
}
static long read_file_str(const char *path, char *buf, size_t cap) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return fd;
    long n = sc3(NR_read, fd, (long)buf, (long)(cap - 1));
    (void)sc1(NR_close, fd);
    if (n < 0) return n;
    buf[n] = '\0';
    return n;
}
static void make_seq_path(char *out, size_t cap, const char *prefix, uint64_t seq) {
    scopy(out, prefix, cap);
    sappend_u64(out, seq, cap);
}

struct w3_worker {
    volatile int32_t ready;
    volatile int32_t stop;
    volatile int32_t ptid;
    volatile int32_t ctid;
    volatile int32_t vtid;
    volatile uint64_t ticks;
};

static void w3_worker_fn(void *arg) {
    struct w3_worker *ws = (struct w3_worker *)arg;
    __atomic_store_n(&ws->vtid, (int32_t)sc0(NR_gettid), __ATOMIC_RELEASE);
    __atomic_store_n(&ws->ready, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&ws->stop, __ATOMIC_ACQUIRE) == 0) {
        uint64_t next_tick = __atomic_load_n(&ws->ticks, __ATOMIC_RELAXED) + 1ULL;
        __atomic_store_n(&ws->ticks, next_tick, __ATOMIC_RELEASE);
        sleep_ms(10);
    }
}

static long spawn_worker(void (*fn)(void *), void *arg, void *stack_top, int32_t *ptid, int32_t *ctid) {
    uintptr_t sp = ((uintptr_t)stack_top) & ~15UL;
    sp -= 16;
    *(volatile uint64_t *)(sp + 0) = (uint64_t)(uintptr_t)fn;
    *(volatile uint64_t *)(sp + 8) = (uint64_t)(uintptr_t)arg;
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                          CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = (long)ptid;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)ctid;
    register long x8 __asm__("x8") = 220; /* __NR_clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr x16, [sp, #0]\n"
        "ldr x0,  [sp, #8]\n"
        "blr x16\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x16", "x30", "cc", "memory"
    );
    return x0;
}

void _start(void) {
    if (write_file_str("/data/hl_a", "PRE_SP_VHL_v1", 0640) != 0) sc1(NR_exit_group, 10);
    if (sc5(NR_linkat, AT_FDCWD, (long)"/data/hl_a", AT_FDCWD, (long)"/data/hl_b", 0) != 0) {
        sc1(NR_exit_group, 11);
    }
    (void)sc4(NR_fchmodat, AT_FDCWD, (long)"/data/hl_b", 0640, 0);

    static struct w3_worker ws;
    for (size_t i = 0; i < sizeof(ws); i++) ((char *)&ws)[i] = 0;
    void *wstack = (void *)sc6(222 /* __NR_mmap */, 0, 65536, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((long)wstack < 0 && (long)wstack > -4096) sc1(NR_exit_group, 12);
    long wt = spawn_worker(w3_worker_fn, &ws, (char *)wstack + 65536, (int32_t *)&ws.ptid, (int32_t *)&ws.ctid);
    if (wt <= 0) sc1(NR_exit_group, 13);
    while (__atomic_load_n(&ws.ready, __ATOMIC_ACQUIRE) == 0) sleep_ms(2);

    struct k_stat_aarch64 sta;
    for (size_t i = 0; i < sizeof(sta); i++) ((char *)&sta)[i] = 0;
    long sr = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/hl_a", (long)&sta, AT_SYMLINK_NOFOLLOW);

    char ready_msg[256];
    scopy(ready_msg, "main_vtid=", sizeof(ready_msg));
    sappend_i64(ready_msg, sc0(NR_gettid), sizeof(ready_msg));
    sappend(ready_msg, "\nworker_vtid=", sizeof(ready_msg));
    sappend_i64(ready_msg, (int64_t)__atomic_load_n(&ws.vtid, __ATOMIC_ACQUIRE), sizeof(ready_msg));
    sappend(ready_msg, "\ninit_ino=", sizeof(ready_msg));
    sappend_u64(ready_msg, (sr == 0) ? sta.st_ino : 0ULL, sizeof(ready_msg));
    sappend(ready_msg, "\ninit_nlink=", sizeof(ready_msg));
    sappend_u64(ready_msg, (sr == 0) ? sta.st_nlink : 0ULL, sizeof(ready_msg));
    sappend(ready_msg, "\n", sizeof(ready_msg));
    write_file_str("/ctl/ready", ready_msg, 0644);

    for (uint64_t seq = 1;; seq++) {
        char cmd_path[64], resp_path[64], ack_path[64], cmd[64];
        make_seq_path(cmd_path, sizeof(cmd_path), "/ctl/cmd.", seq);
        make_seq_path(resp_path, sizeof(resp_path), "/ctl/resp.", seq);
        make_seq_path(ack_path, sizeof(ack_path), "/ctl/ack.", seq);
        for (;;) {
            long n = read_file_str(cmd_path, cmd, sizeof(cmd));
            if (n > 0) {
                while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r')) cmd[--n] = '\0';
                break;
            }
            sleep_ms(10);
        }

        if (streq(cmd, "INSPECT")) {
            uint64_t t0 = __atomic_load_n(&ws.ticks, __ATOMIC_ACQUIRE);
            sleep_ms(50);
            uint64_t t1 = __atomic_load_n(&ws.ticks, __ATOMIC_ACQUIRE);
            int worker_alive = (t1 > t0) ? 1 : 0;

            struct k_stat_aarch64 sa, sb, sm;
            for (size_t i = 0; i < sizeof(sa); i++) ((char *)&sa)[i] = 0;
            for (size_t i = 0; i < sizeof(sb); i++) ((char *)&sb)[i] = 0;
            for (size_t i = 0; i < sizeof(sm); i++) ((char *)&sm)[i] = 0;
            long ra = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/hl_a", (long)&sa, AT_SYMLINK_NOFOLLOW);
            long rb = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/hl_b", (long)&sb, AT_SYMLINK_NOFOLLOW);
            long rm = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/post_sp_marker", (long)&sm, AT_SYMLINK_NOFOLLOW);

            char ba[64], bb[64];
            ba[0] = '\0'; bb[0] = '\0';
            (void)read_file_str("/data/hl_a", ba, sizeof(ba));
            (void)read_file_str("/data/hl_b", bb, sizeof(bb));

            char out[512];
            out[0] = '\0';
            sappend(out, "main_vtid=", sizeof(out));
            sappend_i64(out, sc0(NR_gettid), sizeof(out));
            sappend(out, "\nworker_vtid=", sizeof(out));
            sappend_i64(out, (int64_t)__atomic_load_n(&ws.vtid, __ATOMIC_ACQUIRE), sizeof(out));
            sappend(out, "\nworker_alive=", sizeof(out));
            sappend_i64(out, worker_alive, sizeof(out));
            sappend(out, "\nhl_a_rc=", sizeof(out)); sappend_i64(out, ra, sizeof(out));
            sappend(out, "\nhl_b_rc=", sizeof(out)); sappend_i64(out, rb, sizeof(out));
            sappend(out, "\nhl_a_ino=", sizeof(out)); sappend_u64(out, sa.st_ino, sizeof(out));
            sappend(out, "\nhl_b_ino=", sizeof(out)); sappend_u64(out, sb.st_ino, sizeof(out));
            sappend(out, "\nhl_a_nlink=", sizeof(out)); sappend_u64(out, sa.st_nlink, sizeof(out));
            sappend(out, "\nhl_b_nlink=", sizeof(out)); sappend_u64(out, sb.st_nlink, sizeof(out));
            sappend(out, "\nhl_a_mode=", sizeof(out)); sappend_u64(out, sa.st_mode & 07777U, sizeof(out));
            sappend(out, "\nhl_a_data=", sizeof(out)); sappend(out, ba, sizeof(out));
            sappend(out, "\nhl_b_data=", sizeof(out)); sappend(out, bb, sizeof(out));
            sappend(out, "\nmarker_exists=", sizeof(out)); sappend_i64(out, (rm == 0) ? 1 : 0, sizeof(out));
            sappend(out, "\n", sizeof(out));
            write_file_str(resp_path, out, 0644);
        } else if (streq(cmd, "MUTATE")) {
            write_file_str("/data/hl_a", "MUTATED_POST_SP", 0600);
            (void)sc3(NR_unlinkat, AT_FDCWD, (long)"/data/hl_b", 0);
            write_file_str("/data/post_sp_marker", "DIRTY", 0644);
            write_file_str(ack_path, "OK_MUTATE\n", 0644);
        } else if (streq(cmd, "QUIT")) {
            __atomic_store_n(&ws.stop, 1, __ATOMIC_RELEASE);
            write_file_str(ack_path, "OK_QUIT\n", 0644);
            sc1(NR_exit_group, 0);
        }
    }
}
"""

TCP_HOLD_SRV_C = r"""
#include <stdint.h>
#include <stddef.h>

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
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
static long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }
static long sc5(long n, long a0, long a1, long a2, long a3, long a4) { return sc6(n, a0, a1, a2, a3, a4, 0); }

enum {
    NR_openat = 56,
    NR_close = 57,
    NR_read = 63,
    NR_write = 64,
    NR_exit_group = 94,
    NR_socket = 198,
    NR_bind = 200,
    NR_listen = 201,
    NR_accept = 202,
    NR_setsockopt = 208,
};

struct k_sockaddr_in {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

static uint16_t htons_u16(uint16_t p) { return (uint16_t)((p >> 8) | ((p & 0xffU) << 8)); }

void _start(void) {
    char pbuf[32];
    long pfd = sc4(NR_openat, -100 /* AT_FDCWD */, (long)"/srv_port", 0, 0);
    if (pfd < 0) sc1(NR_exit_group, 2);
    long pn = sc3(NR_read, pfd, (long)pbuf, sizeof(pbuf) - 1);
    sc1(NR_close, pfd);
    if (pn <= 0) sc1(NR_exit_group, 2);
    pbuf[pn] = '\0';
    int port = 0;
    for (long i = 0; i < pn && pbuf[i] >= '0' && pbuf[i] <= '9'; i++) {
        port = port * 10 + (pbuf[i] - '0');
    }
    if (port <= 0 || port > 65535) sc1(NR_exit_group, 2);

    int lfd = (int)sc3(NR_socket, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
    if (lfd < 0) sc1(NR_exit_group, 3);
    int one = 1;
    (void)sc5(NR_setsockopt, lfd, 1 /* SOL_SOCKET */, 2 /* SO_REUSEADDR */, (long)&one, sizeof(one));
    struct k_sockaddr_in sin;
    for (size_t i = 0; i < sizeof(sin); i++) ((char *)&sin)[i] = 0;
    sin.sin_family = 2;
    sin.sin_port = htons_u16((uint16_t)port);
    sin.sin_addr = 0x0100007fU; /* 127.0.0.1 in little-endian u32 */
    if (sc3(NR_bind, lfd, (long)&sin, sizeof(sin)) < 0) sc1(NR_exit_group, 4);
    if (sc2(NR_listen, lfd, 8) < 0) sc1(NR_exit_group, 5);

    uint64_t counter = 0;
    for (;;) {
        int cfd = (int)sc4(NR_accept, lfd, 0, 0, 0);
        if (cfd < 0) continue;
        char buf[64];
        size_t pos = 0;
        for (;;) {
            char ch = 0;
            long r = sc3(NR_read, cfd, (long)&ch, 1);
            if (r <= 0) break;
            if (ch == '\n') {
                if (pos == 4 && buf[0] == 'P' && buf[1] == 'I' && buf[2] == 'N' && buf[3] == 'G') {
                    counter++;
                    char out[64] = "PONG ";
                    char rev[24];
                    int rp = 0;
                    uint64_t v = counter;
                    while (v > 0) { rev[rp++] = (char)('0' + (v % 10)); v /= 10; }
                    size_t oi = 5;
                    while (rp > 0) out[oi++] = rev[--rp];
                    out[oi++] = '\n';
                    (void)sc3(NR_write, cfd, (long)out, (long)oi);
                }
                pos = 0;
            } else if (pos + 1 < sizeof(buf)) {
                buf[pos++] = ch;
            }
        }
        sc1(NR_close, cfd);
    }
}
"""


def _compile_static(c_src: str, out_path: Path, freestanding: bool) -> bool:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists():
        return False
    src = out_path.with_suffix(".c")
    src.write_text(c_src, encoding="utf-8")
    flags = [cc, "-O2", "-static", "-Wl,-z,max-page-size=16384"]
    if freestanding:
        flags += ["-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin"]
    r = subprocess.run(flags + [str(src), "-o", str(out_path)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile failed: {r.stderr}")
    os.chmod(out_path, 0o755)
    return True


def _free_port(exclude=()) -> int:
    ex = set(exclude)
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            p = int(s.getsockname()[1])
            if p not in ex:
                return p
    raise RuntimeError("failed to find free TCP port")


def _parse_kv(txt: str) -> dict:
    out = {}
    for line in txt.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _supported_sandbox_backends() -> list[str]:
    if not VROOT_BIN.exists():
        return []
    r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return []
    info = json.loads(r.stdout)
    out: list[str] = []
    if info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"):
        out.append("unotif")
    if info.get("ptrace_seccomp"):
        out.append("ptrace")
    return out


class TestV430Wave3Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot-w3-int-"))
        cls.store = cls.td / "oci-store"
        cls.img_dir = cls.store / "images" / "library_w3probe__v1"
        cls.rootfs = cls.img_dir / "rootfs"
        for sub in ("etc", "data", "tmp", "run", "ctl"):
            (cls.rootfs / sub).mkdir(parents=True, exist_ok=True)
        (cls.img_dir / "meta.json").write_text(
            json.dumps({"config": {"Cmd": ["/probe"], "WorkingDir": "/"}}), encoding="utf-8",
        )
        cls.probe_bin = cls.rootfs / "probe"
        cls.srv_bin = cls.td / "tcp_hold_srv"
        cls.has_probe = _compile_static(PROBE_W3_C, cls.probe_bin, freestanding=True)
        cls.has_srv = _compile_static(TCP_HOLD_SRV_C, cls.srv_bin, freestanding=True) and VWAKE_BIN.exists()

    @classmethod
    def tearDownClass(cls):
        croot = cls.store / "containers"
        if croot.exists():
            env = dict(os.environ)
            env["VROOT_STORE_DIR"] = str(cls.store)
            for d in croot.iterdir():
                if (d / "state.json").exists():
                    subprocess.run([sys.executable, str(VRUN_PY), "rm", "-f", d.name], env=env, capture_output=True)
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_vrun(self, argv, extra_env=None):
        env = dict(os.environ)
        env["VROOT_STORE_DIR"] = str(self.store)
        if extra_env:
            env.update(extra_env)
        return subprocess.run([sys.executable, str(VRUN_PY)] + list(argv), env=env, capture_output=True, text=True, timeout=30)

    def _wait_file(self, path: Path, timeout_s: float = 8.0) -> str:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            if path.exists():
                t = path.read_text(encoding="utf-8")
                if t:
                    return t
            time.sleep(0.01)
        self.fail(f"timed out waiting for {path}")

    def test_exp17_savepoint_rewind_with_vhl_and_multithread_vtid_on_vckpt_v7(self):
        if not self.has_probe:
            self.skipTest("vroot or compiler unavailable")
        cname = "w3-sp-vhl-vtid"
        sp_name = "sp-w3-vhl-vtid"
        ctl_dir = self.td / "ctl-w3"
        ctl_dir.mkdir(parents=True, exist_ok=True)
        env_vhl = {"VROOT_FORCE_VHL": "1"}

        self._run_vrun(["rm", "-f", cname])
        self._run_vrun(["savepoints", "rm", sp_name])
        r = self._run_vrun(["run", "-d", "--name", cname, "-v", f"{ctl_dir}:/ctl", "w3probe:v1"], extra_env=env_vhl)
        self.assertEqual(r.returncode, 0, f"run failed: out={r.stdout!r} err={r.stderr!r}")

        try:
            ready_kv = _parse_kv(self._wait_file(ctl_dir / "ready"))
            main_vtid0 = int(ready_kv["main_vtid"])
            worker_vtid0 = int(ready_kv["worker_vtid"])
            ino0 = int(ready_kv["init_ino"])
            self.assertGreaterEqual(worker_vtid0, 100001, ready_kv)
            self.assertEqual(int(ready_kv["init_nlink"]), 2, ready_kv)

            # Save synchronized savepoint across .vckpt v7 + .vroot_hl + vtid
            sp = self._run_vrun(["savepoint", cname, sp_name, "-m", "vhl-vtid-v7"])
            self.assertEqual(sp.returncode, 0, f"savepoint failed: out={sp.stdout!r} err={sp.stderr!r}")
            self.assertIn("held=1", sp.stdout)

            sp_dir = self.store / "savepoints" / sp_name
            vckpt_bytes = (sp_dir / "process.vckpt").read_bytes()
            pfx, vmas, data_off = vrun.parse_ckpt_v5_layout(vckpt_bytes)
            self.assertEqual(len(pfx), data_off)
            self.assertGreater(len(vmas), 0)
            ver = struct.unpack_from("<I", vckpt_bytes, 8)[0]
            self.assertEqual(ver, 7)
            v7_fields = struct.unpack_from(vrun.CKPT_V7_EXT_FMT, vckpt_bytes, vrun.CKPT_V5_HDR_SZ)
            vtid_c = v7_fields[3]
            self.assertGreaterEqual(vtid_c, 2)
            self.assertTrue((sp_dir / "upper" / ".vroot_hl").is_dir())

            # Mutate timeline after savepoint: overwrite hl_a, unlink hl_b, add marker
            ack = ctl_dir / "ack.1"
            ack.unlink(missing_ok=True)
            (ctl_dir / "cmd.1").write_text("MUTATE\n", encoding="utf-8")
            self.assertEqual(self._wait_file(ack).strip(), "OK_MUTATE")

            resp2 = ctl_dir / "resp.2"
            resp2.unlink(missing_ok=True)
            (ctl_dir / "cmd.2").write_text("INSPECT\n", encoding="utf-8")
            kv_mut = _parse_kv(self._wait_file(resp2))
            self.assertEqual(kv_mut["hl_a_data"], "MUTATED_POST_SP")
            self.assertNotEqual(int(kv_mut["hl_b_rc"]), 0)
            self.assertEqual(kv_mut["marker_exists"], "1")

            # Clean host-bound control files BEFORE rewind so restored container starts at seq=1!
            for p in ctl_dir.iterdir():
                if p.name.startswith(("cmd.", "resp.", "ack.")):
                    p.unlink(missing_ok=True)

            # Rewind cleanly restores BOTH virtual hardlink (.vroot_hl/vmeta) AND multithread vtid!
            rw = self._run_vrun(["rewind", cname, sp_name], extra_env=env_vhl)
            self.assertEqual(rw.returncode, 0, f"rewind failed: out={rw.stdout!r} err={rw.stderr!r}")

            resp_rew = ctl_dir / "resp.1"
            (ctl_dir / "cmd.1").write_text("INSPECT\n", encoding="utf-8")
            kv_rew = _parse_kv(self._wait_file(resp_rew))
            self.assertEqual(int(kv_rew["main_vtid"]), main_vtid0, kv_rew)
            self.assertEqual(int(kv_rew["worker_vtid"]), worker_vtid0, kv_rew)
            self.assertEqual(kv_rew["worker_alive"], "1", kv_rew)
            self.assertEqual(kv_rew["hl_a_rc"], "0", kv_rew)
            self.assertEqual(kv_rew["hl_b_rc"], "0", kv_rew)
            self.assertEqual(int(kv_rew["hl_a_ino"]), ino0, kv_rew)
            self.assertEqual(int(kv_rew["hl_b_ino"]), ino0, kv_rew)
            self.assertEqual(kv_rew["hl_a_nlink"], "2", kv_rew)
            self.assertEqual(kv_rew["hl_b_nlink"], "2", kv_rew)
            self.assertEqual(int(kv_rew["hl_a_mode"]), 0o640, kv_rew)
            self.assertEqual(kv_rew["hl_a_data"], "PRE_SP_VHL_v1", kv_rew)
            self.assertEqual(kv_rew["hl_b_data"], "PRE_SP_VHL_v1", kv_rew)
            self.assertEqual(kv_rew["marker_exists"], "0", kv_rew)
        finally:
            self._run_vrun(["rm", "-f", cname])
            self._run_vrun(["savepoints", "rm", sp_name])

    def test_exp12_vwake_tcp_hold_and_idle_freeze_v7_dual_backend(self):
        if not self.has_srv:
            self.skipTest("vroot/vwake/clang unavailable")
        backends = _supported_sandbox_backends()
        if not backends:
            self.skipTest("no sandbox backend supported on this kernel")
        for backend in backends:
            with self.subTest(backend=backend), tempfile.TemporaryDirectory(prefix=f"vroot_w3_if_{backend}_") as td_s:
                td = Path(td_s)
                rootfs = td / "rootfs"
                upper = td / "upper"
                meta = td / "meta"
                rw_tmp = td / "rw_tmp"
                (rootfs / "tmp").mkdir(parents=True, exist_ok=True)
                upper.mkdir(parents=True, exist_ok=True)
                meta.mkdir(parents=True, exist_ok=True)
                rw_tmp.mkdir(parents=True, exist_ok=True)
                os.chmod(meta, 0o700)
                shutil.copy2(self.srv_bin, rootfs / "srv")
                os.chmod(rootfs / "srv", 0o755)

                listen_port = _free_port()
                be_port = _free_port([listen_port])
                reattach_port = _free_port([listen_port, be_port])
                (rootfs / "srv_port").write_text(f"{be_port}\n", encoding="utf-8")
                ctl_sock = td / "vwake.ctl"
                ckpt_ctl = td / "ckpt.ctl"
                idle_img = td / "idle_v7.img"
                log_path = td / "vwake.log"

                base_flags = [
                    "--pid1",
                    "--upper", str(upper),
                    "--meta-dir", str(meta),
                    "--ckpt-ctl", str(ckpt_ctl),
                    "--bind", f"{rw_tmp}:/tmp",
                    "--sandbox-strict",
                    "--map-port", f"{be_port}:{be_port}:127.0.0.1",
                ]
                init_cmd = [str(VROOT_BIN)] + base_flags + [str(rootfs), "/srv"]
                rest_cmd = [
                    str(VROOT_BIN),
                    "--restore", str(idle_img),
                    "--vwake-reattach", str(reattach_port),
                ] + base_flags + [str(rootfs)]
                vw_cmd = [
                    str(VWAKE_BIN),
                    "--host", "127.0.0.1",
                    "--port", str(listen_port),
                    "--backend-port", str(be_port),
                    "--idle", "0",
                    "--idle-freeze", "1.1",
                    "--idle-freeze-ctl", str(ckpt_ctl),
                    "--idle-freeze-img", str(idle_img),
                    "--idle-freeze-cpu-ticks", "1",
                    "--idle-freeze-io-bytes", "64",
                    "--idle-freeze-sample-ms", "120",
                    "--ready-timeout", "8",
                    "--hold-timeout", "60",
                    "--name", f"w3-if-{backend}",
                    "--ctl-sock", str(ctl_sock),
                    "--reattach-port", str(reattach_port),
                    "--log", str(log_path),
                    "--",
                ] + init_cmd + ["---"] + rest_cmd

                env = dict(os.environ)
                env["VROOT_SANDBOX_BACKEND"] = backend
                vp = subprocess.Popen(vw_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                cli = None
                try:
                    dl = time.monotonic() + 5.0
                    ready = False
                    while time.monotonic() < dl:
                        if ctl_sock.exists():
                            try:
                                if vrun._vwake_ctl_send(ctl_sock, "STATUS\n", timeout=1.0).startswith("OK "):
                                    ready = True
                                    break
                            except OSError:
                                pass
                        time.sleep(0.02)
                    self.assertTrue(ready, f"{backend}: vwake ctl never ready")

                    cli = socket.create_connection(("127.0.0.1", listen_port), timeout=6.0)
                    cli.sendall(b"PING\n")
                    line1 = b""
                    while not line1.endswith(b"\n"):
                        ch = cli.recv(64)
                        self.assertTrue(ch, f"{backend}: unexpected EOF on PING 1")
                        line1 += ch
                    self.assertEqual(line1.decode().strip(), "PONG 1")

                    # Wait until idle-freeze produces FROZEN + held=1 on .vckpt v7
                    dl = time.monotonic() + 8.0
                    st_frz = {}
                    while time.monotonic() < dl:
                        raw_st = vrun._vwake_ctl_send(ctl_sock, "STATUS\n", timeout=2.0)
                        st_frz = {kv.split("=", 1)[0]: kv.split("=", 1)[1] for kv in raw_st.split()[1:] if "=" in kv}
                        if st_frz.get("state") == "FROZEN" and int(st_frz.get("freezes", "0")) >= 1:
                            break
                        time.sleep(0.08)
                    self.assertEqual(st_frz.get("state"), "FROZEN", st_frz)
                    self.assertEqual(st_frz.get("held"), "1", st_frz)
                    self.assertTrue(idle_img.is_file())

                    raw_img = idle_img.read_bytes()
                    pfx, vmas, doff = vrun.parse_ckpt_v5_layout(raw_img)
                    self.assertEqual(len(pfx), doff)
                    self.assertGreater(len(vmas), 0)
                    ver = struct.unpack_from("<I", raw_img, 8)[0]
                    self.assertEqual(ver, 7)
                    v7_ext = struct.unpack_from(vrun.CKPT_V7_EXT_FMT, raw_img, vrun.CKPT_V5_HDR_SZ)
                    self.assertGreaterEqual(v7_ext[4], 1, f"{backend}: expected hold_count>=1, got {v7_ext}")

                    # Send PING 2 over the SAME held socket -> warm v7 restore + VWH1 reattach
                    cli.settimeout(8.0)
                    cli.sendall(b"PING\n")
                    line2 = b""
                    while not line2.endswith(b"\n"):
                        ch = cli.recv(64)
                        self.assertTrue(ch, f"{backend}: unexpected EOF on PING 2")
                        line2 += ch
                    self.assertEqual(line2.decode().strip(), "PONG 2")
                finally:
                    if cli is not None:
                        cli.close()
                    if vp.poll() is None:
                        vp.terminate()
                        try:
                            vp.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            vp.kill()
                            vp.wait(timeout=3)
                    for s in (vp.stdout, vp.stderr):
                        if s is not None:
                            s.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
