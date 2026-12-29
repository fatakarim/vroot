#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Wave 2 cross-feature regression tests (.vckpt v7, Exp #1 vtid x Exp #4 mtree, Exp #15 x Exp #4 mmap, Exp #8 bind fix)."""
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402

CKPT_V5_HDR_FMT = "<Q8I6I1024s1024s65s3sI"
CKPT_V7_EXT_FMT = "<IIIIIHHII"
CKPT_CRC_OFF = struct.calcsize("<Q8I6I1024s1024s65s3s")  # 2180

PROBE_W2_C = r"""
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
    NR_linkat = 37,
    NR_fchmod = 52,
    NR_openat = 56,
    NR_close = 57,
    NR_read = 63,
    NR_write = 64,
    NR_newfstatat = 79,
    NR_exit = 93,
    NR_exit_group = 94,
    NR_futex = 98,
    NR_nanosleep = 101,
    NR_getpid = 172,
    NR_gettid = 178,
    NR_clone = 220,
    NR_mmap = 222,
    NR_wait4 = 260,
};

enum {
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_RDWR = 2,
    O_WRONLY = 1,
    O_CREAT = 0100,
    O_TRUNC = 01000,
    SIGCHLD = 17,
    PROT_READ = 1,
    PROT_WRITE = 2,
    PROT_EXEC = 4,
    MAP_SHARED = 0x01,
    MAP_PRIVATE = 0x02,
    MAP_ANONYMOUS = 0x20,
    CLONE_VM = 0x00000100,
    CLONE_FS = 0x00000200,
    CLONE_FILES = 0x00000400,
    CLONE_SIGHAND = 0x00000800,
    CLONE_THREAD = 0x00010000,
    CLONE_PARENT_SETTID = 0x00100000,
    CLONE_CHILD_CLEARTID = 0x00200000,
    CLONE_CHILD_SETTID = 0x01000000,
};

struct k_timespec { long tv_sec; long tv_nsec; };

struct k_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    int      st_blksize;
    int      __pad2;
    int64_t  st_blocks;
    int64_t  st_atime_sec;
    int64_t  st_atime_nsec;
    int64_t  st_mtime_sec;
    int64_t  st_mtime_nsec;
    int64_t  st_ctime_sec;
    int64_t  st_ctime_nsec;
    uint32_t _k_pad[2];
};

static size_t k_slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int k_streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int k_contains(const char *hay, const char *ned) {
    size_t nl = k_slen(ned);
    if (nl == 0) return 1;
    for (size_t i = 0; hay[i]; i++) {
        size_t j = 0;
        while (j < nl && hay[i + j] == ned[j]) j++;
        if (j == nl) return 1;
    }
    return 0;
}
static void w_str_fd(int fd, const char *s) { (void)sc3(NR_write, fd, (long)s, (long)k_slen(s)); }
static void w_i64_fd(int fd, long v) {
    char buf[32], rev[24];
    int pos = 0, rp = 0;
    uint64_t uv;
    if (v < 0) { buf[pos++] = '-'; uv = (uint64_t)(-v); } else uv = (uint64_t)v;
    if (uv == 0) rev[rp++] = '0';
    while (uv > 0) { rev[rp++] = (char)('0' + (uv % 10)); uv /= 10; }
    while (rp > 0) buf[pos++] = rev[--rp];
    (void)sc3(NR_write, fd, (long)buf, pos);
}
static void w_kv(const char *k, long v) { w_str_fd(1, k); w_str_fd(1, "="); w_i64_fd(1, v); w_str_fd(1, "\n"); }
static void sleep_ms(long ms) {
    struct k_timespec ts = { ms / 1000L, (ms % 1000L) * 1000000L };
    (void)sc2(NR_nanosleep, (long)&ts, 0);
}
static int file_exists(const char *p) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)p, O_RDONLY, 0);
    if (fd >= 0) { sc1(NR_close, fd); return 1; }
    return 0;
}
static void touch_file(const char *p, const char *txt) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { w_str_fd((int)fd, txt); sc1(NR_close, fd); }
}

struct worker_state {
    volatile int32_t ready;
    volatile int32_t ctid;
    volatile int32_t ptid;
    volatile int32_t vtid_before;
    volatile int32_t vtid_after;
};

static volatile int32_t g_workers_go = 0;

static void worker_fn(void *arg) {
    struct worker_state *ws = (struct worker_state *)arg;
    __atomic_store_n(&ws->vtid_before, (int32_t)sc0(NR_gettid), __ATOMIC_RELEASE);
    __atomic_store_n(&ws->ready, 1, __ATOMIC_RELEASE);
    while (!file_exists("/tmp/w2_go") && __atomic_load_n(&g_workers_go, __ATOMIC_ACQUIRE) == 0) {
        sleep_ms(5);
    }
    __atomic_store_n(&ws->vtid_after, (int32_t)sc0(NR_gettid), __ATOMIC_RELEASE);
}

static long spawn_worker(void (*fn)(void *), void *arg, void *stack_top, int32_t *ptid, int32_t *ctid) {
    uintptr_t sp = ((uintptr_t)stack_top) & ~15UL;
    sp -= 16;
    *(volatile uint64_t *)(sp + 0) = (uint64_t)(uintptr_t)fn;
    *(volatile uint64_t *)(sp + 8) = (uint64_t)(uintptr_t)arg;
    *(volatile uint64_t *)(sp - 32) = 0x4d2ULL;  /* Go runtime.clone red-zone canary */
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                          CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = (long)ptid;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)ctid;
    register long x8 __asm__("x8") = NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldur x10, [sp, #-32]\n"
        "mov  x11, #0x4d2\n"
        "cmp  x10, x11\n"
        "b.eq 2f\n"
        "mov  x0, xzr\n"
        "str  x0, [x0]\n"
        "2:\n"
        "ldr x16, [sp, #0]\n"
        "ldr x0,  [sp, #8]\n"
        "blr x16\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x10", "x11", "x16", "x30", "cc", "memory"
    );
    return x0;
}

static void join_worker(volatile int32_t *ctid) {
    for (int i = 0; i < 400; i++) {
        int32_t cur = __atomic_load_n(ctid, __ATOMIC_ACQUIRE);
        if (cur == 0) return;
        sleep_ms(5);
    }
}

static int run_mp_mt_ckpt(void) {
    void *stk = (void *)sc6(NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((long)stk < 0 && (long)stk > -4096) return 10;

    long cpid = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (cpid < 0) return 11;

    if (cpid == 0) {
        struct worker_state ws;
        for (size_t i = 0; i < sizeof(ws); i++) ((char *)&ws)[i] = 0;
        void *cstk = (void *)sc6(NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((long)cstk < 0 && (long)cstk > -4096) sc1(NR_exit_group, 12);
        long wt = spawn_worker(worker_fn, &ws, (char *)cstk + 65536, (int32_t *)&ws.ptid, (int32_t *)&ws.ctid);
        if (wt <= 0) sc1(NR_exit_group, 13);
        while (__atomic_load_n(&ws.ready, __ATOMIC_ACQUIRE) == 0) sleep_ms(2);
        touch_file("/tmp/c2_ready", "1\n");
        while (!file_exists("/tmp/w2_go")) sleep_ms(5);
        __atomic_store_n(&g_workers_go, 1, __ATOMIC_RELEASE);
        join_worker(&ws.ctid);

        long p = sc0(NR_getpid);
        long mt = sc0(NR_gettid);
        int fd = (int)sc4(NR_openat, AT_FDCWD, (long)"/tmp/c2_res", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) sc1(NR_exit_group, 14);
        w_str_fd(fd, "c2_vpid="); w_i64_fd(fd, p);
        w_str_fd(fd, "\nc2_mtid="); w_i64_fd(fd, mt);
        w_str_fd(fd, "\nc2_wb="); w_i64_fd(fd, ws.vtid_before);
        w_str_fd(fd, "\nc2_wa="); w_i64_fd(fd, ws.vtid_after);
        w_str_fd(fd, "\nc2_wt="); w_i64_fd(fd, wt);
        w_str_fd(fd, "\n");
        sc1(NR_close, fd);
        sc1(NR_exit_group, 0);
    }

    struct worker_state pws;
    for (size_t i = 0; i < sizeof(pws); i++) ((char *)&pws)[i] = 0;
    long pwt = spawn_worker(worker_fn, &pws, (char *)stk + 65536, (int32_t *)&pws.ptid, (int32_t *)&pws.ctid);
    if (pwt <= 0) return 15;
    while (__atomic_load_n(&pws.ready, __ATOMIC_ACQUIRE) == 0) sleep_ms(2);
    while (!file_exists("/tmp/c2_ready")) sleep_ms(5);
    touch_file("/tmp/mp_ready", "1\n");

    while (!file_exists("/tmp/w2_go")) sleep_ms(5);
    __atomic_store_n(&g_workers_go, 1, __ATOMIC_RELEASE);
    join_worker(&pws.ctid);

    int wst = 0;
    if (sc4(NR_wait4, cpid, (long)&wst, 0, 0) != cpid || ((wst >> 8) & 0xff) != 0) return 16;

    long p1 = sc0(NR_getpid);
    long mt1 = sc0(NR_gettid);
    w_kv("p1_vpid", p1);
    w_kv("p1_mtid", mt1);
    w_kv("p1_wb", pws.vtid_before);
    w_kv("p1_wa", pws.vtid_after);
    w_kv("p1_wt", pwt);

    int rfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/tmp/c2_res", O_RDONLY, 0);
    if (rfd < 0) return 17;
    char rbuf[512];
    long rn = sc3(NR_read, rfd, (long)rbuf, sizeof(rbuf) - 1);
    sc1(NR_close, rfd);
    if (rn <= 0) return 18;
    rbuf[rn] = '\0';
    w_str_fd(1, rbuf);
    return 0;
}

static int run_anon_shmanon(void) {
    /* 1. MAP_SHARED | MAP_ANONYMOUS across fork (vk_mmap_shmanon) */
    uint64_t *shm = (uint64_t *)sc6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if ((long)shm < 0 && (long)shm > -4096) return 20;
    *shm = 0x11223344ULL;

    /* 2. File-backed PROT_EXEC under --anon-exec -> anonymous r-xp stub (vk_do_mmap) */
    const char *spath = "/tmp/stub.bin";
    int sfd = (int)sc4(NR_openat, AT_FDCWD, (long)spath, O_RDWR | O_CREAT | O_TRUNC, 0755);
    if (sfd < 0) return 21;
    uint32_t insns[2] = { 0x52800540U /* mov w0, #42 */, 0xd65f03c0U /* ret */ };
    if (sc3(NR_write, sfd, (long)insns, sizeof(insns)) != (long)sizeof(insns)) return 22;
    sc1(NR_close, sfd);

    int rfd = (int)sc4(NR_openat, AT_FDCWD, (long)spath, O_RDONLY, 0);
    if (rfd < 0) return 23;
    long fn_addr = sc6(NR_mmap, 0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, rfd, 0);
    sc1(NR_close, rfd);
    if (fn_addr < 0 && fn_addr > -4096) return 24;

    int (*fn)(void) = (int (*)(void))(uintptr_t)fn_addr;
    int p_ret = fn();

    long cpid = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (cpid < 0) return 25;
    if (cpid == 0) {
        int c_ret = fn();
        if (c_ret != 42) sc1(NR_exit_group, 26);
        *shm = 0xCAFEBABE12345678ULL;
        sc1(NR_exit_group, 0);
    }
    int wst = 0;
    if (sc4(NR_wait4, cpid, (long)&wst, 0, 0) != cpid || ((wst >> 8) & 0xff) != 0) return 27;

    /* 3. Inspect /proc/self/maps to verify anonymous r-xp & zero file-backed stub/probe r-xp */
    int mfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    int anon_rx = 0, file_rx_stub = 0, file_rx_probe = 0;
    if (mfd >= 0) {
        char buf[4096], line[512];
        size_t lp = 0;
        for (;;) {
            long nr = sc3(NR_read, mfd, (long)buf, sizeof(buf));
            if (nr <= 0) break;
            for (long i = 0; i < nr; i++) {
                char c = buf[i];
                if (c == '\n') {
                    line[lp] = '\0';
                    if (k_contains(line, " r-xp ")) {
                        if (k_contains(line, "/stub.bin")) file_rx_stub = 1;
                        else if (k_contains(line, "/probe")) file_rx_probe = 1;
                        else if (!k_contains(line, "/")) anon_rx++;
                    }
                    lp = 0;
                } else if (lp + 1 < sizeof(line)) {
                    line[lp++] = c;
                }
            }
        }
        sc1(NR_close, mfd);
    }

    w_kv("p_ret", p_ret);
    w_kv("shm_ok", (*shm == 0xCAFEBABE12345678ULL) ? 1 : 0);
    w_kv("anon_rx", anon_rx);
    w_kv("file_rx_stub", file_rx_stub);
    w_kv("file_rx_probe", file_rx_probe);
    return (p_ret == 42 && *shm == 0xCAFEBABE12345678ULL) ? 0 : 28;
}

static int run_vhl_parent_bind(void) {
    int fda = (int)sc4(NR_openat, AT_FDCWD, (long)"/tmp/hl_a", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fda < 0) return 30;
    (void)sc3(NR_write, fda, (long)"VHL_BIND_OK\n", 12);
    long lr = sc5(NR_linkat, AT_FDCWD, (long)"/tmp/hl_a", AT_FDCWD, (long)"/tmp/hl_b", 0);
    long fc = sc2(NR_fchmod, fda, 0640);
    sc1(NR_close, fda);

    struct k_stat sta, stb;
    long sa = sc4(NR_newfstatat, AT_FDCWD, (long)"/tmp/hl_a", (long)&sta, 0);
    long sb = sc4(NR_newfstatat, AT_FDCWD, (long)"/tmp/hl_b", (long)&stb, 0);
    w_kv("lr", lr);
    w_kv("fc", fc);
    w_kv("sa", sa);
    w_kv("sb", sb);
    w_kv("mode_a", (long)(sta.st_mode & 0777));
    w_kv("mode_b", (long)(stb.st_mode & 0777));
    w_kv("ino_eq", (sta.st_ino == stb.st_ino) ? 1 : 0);
    return (lr == 0 && fc == 0 && sa == 0 && sb == 0 && sta.st_ino == stb.st_ino) ? 0 : 31;
}

static void main_entry(long *sp);

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)&sp[1];
    const char *mode = (argc >= 2) ? argv[1] : "";
    int rc = 1;
    if (k_streq(mode, "mp_mt_ckpt")) rc = run_mp_mt_ckpt();
    else if (k_streq(mode, "anon_shmanon")) rc = run_anon_shmanon();
    else if (k_streq(mode, "vhl_parent_bind")) rc = run_vhl_parent_bind();
    sc1(NR_exit_group, rc);
}
"""


def _probe_kernel():
    out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
    return json.loads(out.strip())


def _sandbox_backends():
    info = _probe_kernel()
    backends = []
    if info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"):
        backends.append("unotif")
    if info.get("ptrace_seccomp"):
        backends.append("ptrace")
    return backends


def _parse_kv(stdout: str):
    res = {}
    for ln in stdout.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            res[k.strip()] = v.strip()
    return res


def _wait_file(path: Path, proc: subprocess.Popen, timeout_s: float = 6.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.01)
    return path.exists()


def _kill_proc_group(proc: subprocess.Popen):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=3)
    except Exception:
        pass


def _trigger_ckpt(pid: int, ctl: Path, img: Path) -> str:
    done = Path(str(ctl) + ".done")
    status = ""
    for _ in range(30):
        done.unlink(missing_ok=True)
        ctl.write_text(str(img) + "\n", encoding="utf-8")
        os.kill(pid, 63)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if done.exists():
                txt = done.read_text(encoding="utf-8").strip()
                if txt:
                    status = txt
                    break
            time.sleep(0.01)
        if status.startswith("OK"):
            return status
        if status.startswith("RETRY"):
            time.sleep(0.02)
            continue
        break
    return status


def _run_restore_with_retry(cmd, env, timeout_s=15):
    res = None
    for _ in range(10):
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout_s)
        if res.returncode != 75:
            return res
        time.sleep(0.02)
    return res


def _stamp_crc32_at(buf: bytearray, crc_off: int):
    buf[crc_off : crc_off + 4] = b"\x00\x00\x00\x00"
    crc = zlib.crc32(buf) & 0xFFFFFFFF
    struct.pack_into("<I", buf, crc_off, crc)


def _build_synthetic_minimal_v6_image() -> bytes:
    """Build a minimal valid .vckpt v6 image (1 thread, 1 zeroed VMA) for backward-compat testing."""
    buf = bytearray()
    hdr = struct.pack(
        CKPT_V5_HDR_FMT,
        0x3154504B435256,  # magic
        6,                 # version 6
        1, 1, 0,           # thread_count, vma_count, island_count
        0, 0, 0, 0,        # fd, pipe, sock, epoll
        0, 0, 0, 0, 0, 0,  # uts/fds/rsv
        b"/probe".ljust(1024, b"\x00"),
        b"/".ljust(1024, b"\x00"),
        b"vroot".ljust(65, b"\x00"),
        b"\x00" * 3,
        0,
    )
    v6_ext = struct.pack("<IIII", 0, 0, 0, 0)
    thread_desc = b"\x00" * vrun.CKPT_V5_THREAD_SZ
    vma_desc = struct.pack(vrun.CKPT_V5_VMA_FMT, 0x10000000, 0x10001000, 3, 0, 4096)
    pages = b"\x00" * 4096
    buf.extend(hdr)
    buf.extend(v6_ext)
    buf.extend(thread_desc)
    buf.extend(vma_desc)
    buf.extend(pages)
    _stamp_crc32_at(buf, CKPT_CRC_OFF)
    return bytes(buf)


class TestV430Wave2Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vroot_w2_test_")
        cls.td = Path(cls._td.name)
        cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cc or not VROOT_BIN.exists():
            raise RuntimeError("Missing compiler or vroot binary")
        cls.probe_bin = cls.td / "probe"
        src = cls.td / "probe.c"
        src.write_text(PROBE_W2_C, encoding="utf-8")
        subprocess.check_call(
            [
                cc, "-O2", "-fno-builtin", "-nostdlib", "-static",
                "-fno-stack-protector", "-mno-outline-atomics",
                "-Wl,-z,max-page-size=16384", str(src), "-o", str(cls.probe_bin),
            ],
            timeout=20,
        )

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _mk_env(self, prefix: str):
        base = Path(tempfile.mkdtemp(dir=str(self.td), prefix=prefix))
        rf = base / "rootfs"
        up = base / "upper"
        md = base / "meta"
        rw_tmp = base / "rw_tmp"
        (rf / "bin").mkdir(parents=True)
        (rf / "tmp").mkdir(parents=True)
        (rf / "proc").mkdir(parents=True)
        up.mkdir(parents=True)
        md.mkdir(parents=True)
        rw_tmp.mkdir(parents=True)
        os.chmod(md, 0o700)
        shutil.copy2(self.probe_bin, rf / "bin" / "probe")
        os.chmod(rf / "bin" / "probe", 0o755)
        return base, rf, up, md, rw_tmp

    def test_vckpt_v7_multithread_vtid_inside_multiprocess_criu_and_v6_compat(self):
        base, rf, up, md, rw_tmp = self._mk_env("ckpt_v7_")
        try:
            ctl = base / "ckpt.ctl"
            img = base / "tree_v7.img"
            base_flags = [
                "--pid1", "--upper", str(up), "--meta-dir", str(md),
                "--ckpt-ctl", str(ctl), "--bind", f"{rw_tmp}:/tmp",
            ]
            p0 = subprocess.Popen(
                [str(VROOT_BIN), *base_flags, str(rf), "/bin/probe", "mp_mt_ckpt"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True,
            )
            try:
                self.assertTrue(_wait_file(rw_tmp / "mp_ready", p0, 6.0), "mp_mt_ckpt never reached mp_ready")
                st = _trigger_ckpt(p0.pid, ctl, img)
                self.assertTrue(st.startswith("OK procs=2 "), f"unexpected ckpt status: {st!r}")
            finally:
                _kill_proc_group(p0)
                for s in (p0.stdout, p0.stderr):
                    if s is not None:
                        s.close()

            # Inspect .vckpt v7 MTREE + inner slices via vrun.parse_ckpt_v5_layout()
            raw = img.read_bytes()
            top_magic, mt_ver, proc_c, _nvpid, _fl, _crc, _pad, *_rsv = struct.unpack_from(
                vrun.CKPT_MTREE_HDR_FMT, raw, 0
            )
            self.assertEqual(top_magic, vrun.CKPT_MTREE_MAGIC)
            self.assertEqual(mt_ver, 7)
            self.assertEqual(proc_c, 2)

            pfx, vmas, doff = vrun.parse_ckpt_v5_layout(raw)
            self.assertEqual(len(pfx), doff)
            self.assertGreater(len(vmas), 0)

            slice0_bytes = b""
            for i in range(proc_c):
                p_off = vrun.CKPT_MTREE_HDR_SZ + i * vrun.CKPT_MTREE_PROC_SZ
                _vp, _pvp, _pg, _sid, _pfl, _pp, img_off, img_sz = struct.unpack_from(
                    vrun.CKPT_MTREE_PROC_FMT, raw, p_off
                )
                sl = raw[img_off : img_off + img_sz]
                if i == 0:
                    slice0_bytes = sl
                shdr = struct.unpack_from(CKPT_V5_HDR_FMT, sl, 0)
                self.assertEqual(shdr[1], 7)       # inner version == 7
                self.assertEqual(shdr[2], 2)       # thread_count == 2 (main + worker)
                sv7 = struct.unpack_from(CKPT_V7_EXT_FMT, sl, vrun.CKPT_V5_HDR_SZ)
                self.assertEqual(sv7[3], 2)        # vtid_count == 2
                self.assertNotEqual(sv7[7] & vrun.CKPT_V7_HAS_ALTSTACK, 0)
                self.assertEqual(sv7[7] & ~(vrun.CKPT_V7_HAS_FD_OFD | vrun.CKPT_V7_HAS_ALTSTACK), 0)
                self.assertEqual(sv7[8], 0)        # _reserved == 0

            # Restore and verify post-restore vpid==main_tid and worker vtid stability
            (rw_tmp / "w2_go").write_text("GO\n", encoding="utf-8")
            rest = _run_restore_with_retry(
                [str(VROOT_BIN), "--restore", str(img), *base_flags, str(rf)],
                os.environ.copy(),
            )
            self.assertEqual(rest.returncode, 0, f"restore failed rc={rest.returncode} out={rest.stdout!r} err={rest.stderr!r}")
            kv = _parse_kv(rest.stdout)
            self.assertEqual(int(kv["p1_vpid"]), 1, kv)
            self.assertEqual(int(kv["p1_mtid"]), 1, kv)
            self.assertEqual(int(kv["p1_wa"]), int(kv["p1_wb"]), kv)
            self.assertEqual(int(kv["p1_wb"]), int(kv["p1_wt"]), kv)
            self.assertEqual(int(kv["c2_vpid"]), 2, kv)
            self.assertEqual(int(kv["c2_mtid"]), 2, kv)
            self.assertEqual(int(kv["c2_wa"]), int(kv["c2_wb"]), kv)
            self.assertEqual(int(kv["c2_wb"]), int(kv["c2_wt"]), kv)

            # Backward-compat: vrun.parse_ckpt_v5_layout accepts minimal synthetic v6 image
            v6_raw = _build_synthetic_minimal_v6_image()
            v6_pfx, v6_vmas, v6_doff = vrun.parse_ckpt_v5_layout(v6_raw)
            self.assertEqual(len(v6_pfx), v6_doff)
            self.assertEqual(len(v6_vmas), 1)

            # Fail-closed: restoring single-process v7 slice with unknown flags (1 << 31) must be rejected
            bad_v7 = bytearray(slice0_bytes)
            sv7 = list(struct.unpack_from(CKPT_V7_EXT_FMT, bad_v7, vrun.CKPT_V5_HDR_SZ))
            sv7[7] = (1 << 31)
            struct.pack_into(CKPT_V7_EXT_FMT, bad_v7, vrun.CKPT_V5_HDR_SZ, *sv7)
            _stamp_crc32_at(bad_v7, CKPT_CRC_OFF)
            bad_img = base / "bad_v7_flags.img"
            bad_img.write_bytes(bad_v7)
            bad_res = subprocess.run(
                [str(VROOT_BIN), "--restore", str(bad_img), *base_flags, str(rf)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(bad_res.returncode, 0, "Unknown v7 flags must be rejected on --restore")
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_anon_exec_combined_with_shmanon_and_fork(self):
        backends = _sandbox_backends()
        self.assertTrue(len(backends) >= 1, "Expected at least one sandbox backend")

        cases = [
            ([], None),
            (["--no-rewrite"], None),
        ] + [
            (["--sandbox-strict"], b) for b in backends
        ]

        for extra_flags, backend in cases:
            base, rf, up, md, rw_tmp = self._mk_env("anon_shm_")
            try:
                env = os.environ.copy()
                if backend:
                    env["VROOT_SANDBOX_BACKEND"] = backend
                cmd = [
                    str(VROOT_BIN), "--pid1", "--anon-exec",
                    "--upper", str(up), "--meta-dir", str(md),
                    "--bind", f"{rw_tmp}:/tmp",
                    *extra_flags, str(rf), "/bin/probe", "anon_shmanon",
                ]
                r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20)
                self.assertEqual(
                    r.returncode, 0,
                    f"flags={extra_flags} backend={backend} rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
                )
                kv = _parse_kv(r.stdout)
                self.assertEqual(int(kv["p_ret"]), 42, (extra_flags, backend, kv))
                self.assertEqual(int(kv["shm_ok"]), 1, (extra_flags, backend, kv))
                self.assertGreaterEqual(int(kv["anon_rx"]), 2, (extra_flags, backend, kv))
                self.assertEqual(int(kv["file_rx_stub"]), 0, (extra_flags, backend, kv))
                self.assertEqual(int(kv["file_rx_probe"]), 0, (extra_flags, backend, kv))
            finally:
                shutil.rmtree(base, ignore_errors=True)

    def test_vhl_host_to_guest_survives_parent_bind_mount(self):
        backends = _sandbox_backends()
        self.assertTrue(len(backends) >= 1, "Expected at least one sandbox backend")

        cases = [([], None)] + [(["--sandbox"], b) for b in backends]
        for extra_flags, backend in cases:
            base, rf, up, md, _ = self._mk_env("vhl_bind_")
            try:
                env = os.environ.copy()
                env["VROOT_FORCE_VHL"] = "1"
                if backend:
                    env["VROOT_SANDBOX_BACKEND"] = backend
                cmd = [
                    str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(md),
                    "--bind", f"{base}:/host_parent:ro",
                    "--hostname", "w2-vhl-bind",
                    *extra_flags, str(rf), "/bin/probe", "vhl_parent_bind",
                ]
                r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20)
                self.assertEqual(
                    r.returncode, 0,
                    f"flags={extra_flags} backend={backend} rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
                )
                kv = _parse_kv(r.stdout)
                self.assertEqual(int(kv["lr"]), 0, (extra_flags, backend, kv))
                self.assertEqual(int(kv["fc"]), 0, (extra_flags, backend, kv))
                self.assertEqual(int(kv["sa"]), 0, (extra_flags, backend, kv))
                self.assertEqual(int(kv["sb"]), 0, (extra_flags, backend, kv))
                self.assertEqual(int(kv["mode_a"]), 0o640, (extra_flags, backend, kv))
                self.assertEqual(int(kv["mode_b"]), 0o640, (extra_flags, backend, kv))
                self.assertEqual(int(kv["ino_eq"]), 1, (extra_flags, backend, kv))
            finally:
                shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
