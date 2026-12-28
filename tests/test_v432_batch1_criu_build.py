#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# ARM64 reproduction & regression tests for v4.3.2 Batch 1:
#   1. MTREE child process forbidden from hijacking coordinator + stale epoch rejection.
#   2. CKPT_FD_TCP_HOLD fail-closed when --vwake-reattach is missing/unreachable.
#   3. MTREE Barrier #2 (vma_mapped_procs) & futex resume gate prevent peer/worker guest execution on fail.
#   4. Tree-level >64 unique pipes fail-closed at dump (ERR_TOO_MANY_PIPES).
#   5. Socketpair DGRAM queued data (ERR_SPAIR_DGRAM_QUEUED) & unsupported TCP socket fail-closed.
#   6. vrun build --sandbox default / --sandbox-strict / --no-sandbox opt-out.
#   7. Gate 4 comment/string-only spoofing rejection.
#   8. vswarm 127.0.0.1 default & vrun_ui zero .innerHTML DOM construction.
import http.client
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import ci_fortress_gate  # noqa: E402
import vrun  # noqa: E402
import vrun_ui  # noqa: E402

MTREE_HDR_FMT = "<QIIiIII4Q"
MTREE_HDR_SIZE = struct.calcsize(MTREE_HDR_FMT)  # 64
MTREE_CRC_OFF = 24
MTREE_PROC_FMT = "<iiiiIIQQ"
MTREE_PROC_SIZE = struct.calcsize(MTREE_PROC_FMT)  # 40

PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;

#define __NR_openat         56
#define __NR_close          57
#define __NR_pipe2          59
#define __NR_read           63
#define __NR_write          64
#define __NR_nanosleep      101
#define __NR_rt_sigprocmask 135
#define __NR_socket         198
#define __NR_socketpair     199
#define __NR_bind           200
#define __NR_listen         201
#define __NR_accept         202
#define __NR_connect        203
#define __NR_sendto         206
#define __NR_setsockopt     208
#define __NR_clone          220
#define __NR_wait4          260
#define __NR_exit           93
#define __NR_exit_group     94

#define AT_FDCWD   (-100)
#define O_RDONLY   0
#define O_WRONLY   1
#define O_RDWR     2
#define O_CREAT    0100
#define O_TRUNC    01000
#define O_CLOEXEC  02000000
#define AF_UNIX    1
#define AF_INET    2
#define SOCK_STREAM 1
#define SOCK_DGRAM  2
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
#define SIG_BLOCK   0
#define SIG_UNBLOCK 1
#define SIGCHLD    17
#define CLONE_VM      0x00000100
#define CLONE_FS      0x00000200
#define CLONE_FILES   0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD  0x00010000

struct k_ts { i64 tv_sec; i64 tv_nsec; };
struct k_sockaddr_in { u16 sin_family; u16 sin_port; u32 sin_addr; u8 pad[8]; };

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
static inline i64 sc5(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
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
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

static void touch_file(const char *p) {
    i64 fd = sc4(__NR_openat, AT_FDCWD, (i64)p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        sc3(__NR_write, fd, (i64)"1", 1);
        sc1(__NR_close, fd);
    }
}

static int parse_u16(const char *s) {
    int v = 0;
    for (int i = 0; s[i]; i++) v = v * 10 + (s[i] - '0');
    return v;
}

static int mode_child_hijack(void) {
    i64 cpid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (cpid < 0) return 10;
    if (cpid == 0) {
        touch_file("/tmp/child_masked");
        for (int w = 0; w < 600; w++) {
            i64 ufd = sc4(__NR_openat, AT_FDCWD, (i64)"/tmp/unblock_child", O_RDONLY, 0);
            if (ufd >= 0) { sc1(__NR_close, ufd); break; }
            sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 10000000L}, 0);
        }
        touch_file("/tmp/child_unblocked");
        for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 100000000L}, 0);
    }
    for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 100000000L}, 0);
}

static int mode_tcp_hold_srv(const char *port_s) {
    int port = parse_u16(port_s);
    int lfd = (int)sc3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 20;
    int one = 1;
    sc5(__NR_setsockopt, lfd, SOL_SOCKET, SO_REUSEADDR, (i64)&one, sizeof(one));
    struct k_sockaddr_in sa;
    for (unsigned long i = 0; i < sizeof(sa); i++) ((u8 *)&sa)[i] = 0;
    sa.sin_family = AF_INET;
    sa.sin_port = (u16)(((port & 0xff) << 8) | ((port >> 8) & 0xff));
    sa.sin_addr = 0x0100007fU;
    if (sc3(__NR_bind, lfd, (i64)&sa, sizeof(sa)) != 0) return 21;
    if (sc2(__NR_listen, lfd, 4) != 0) return 22;
    touch_file("/tmp/srv_listening");
    int cfd = (int)sc4(__NR_accept, lfd, 0, 0, 0);
    if (cfd < 0) return 23;
    sc1(__NR_close, lfd);
    touch_file("/tmp/srv_accepted");
    for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 100000000L}, 0);
}

static volatile i32 g_w_started = 0;
static volatile i32 g_w_flag = 0;
static u8 __attribute__((aligned(16))) g_w_stack[16384];

static void __attribute__((noinline)) mtree_worker_body(void) {
    __atomic_store_n(&g_w_started, 1, __ATOMIC_RELEASE);
    for (;;) {
        if (__atomic_load_n(&g_w_flag, __ATOMIC_ACQUIRE)) {
            touch_file("/tmp/worker_resumed_marker");
        }
        sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 5000000L}, 0);
    }
}

static i64 __attribute__((noinline)) mtree_spawn_worker(void) {
    i64 wflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    u64 *wsp = (u64 *)(g_w_stack + sizeof(g_w_stack) - 16);
    wsp[0] = (u64)mtree_worker_body;
    register i64 x0 __asm__("x0") = wflags;
    register i64 x1 __asm__("x1") = (i64)wsp;
    register i64 x2 __asm__("x2") = 0;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = 0;
    register i64 x8 __asm__("x8") = __NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr x9, [sp]\n"
        "blr x9\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x9", "x30", "memory"
    );
    return x0;
}

static int mode_mtree_sentinel(void) {
    i64 cpid = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (cpid < 0) return 30;
    if (cpid == 0) {
        i64 pfd = sc4(__NR_openat, AT_FDCWD, (i64)"/tmp/peer_only.txt", O_RDONLY | O_CREAT, 0644);
        if (pfd < 0) return 31;
        touch_file("/tmp/child_ok");
        for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 50000000L}, 0);
    }
    if (mtree_spawn_worker() < 0) return 32;
    while (!__atomic_load_n(&g_w_started, __ATOMIC_ACQUIRE)) {
        sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 5000000L}, 0);
    }
    touch_file("/tmp/tree_ready");
    for (;;) {
        i64 gfd = sc4(__NR_openat, AT_FDCWD, (i64)"/tmp/arm_sentinel", O_RDONLY, 0);
        if (gfd >= 0) {
            sc1(__NR_close, gfd);
            __atomic_store_n(&g_w_flag, 1, __ATOMIC_RELEASE);
            break;
        }
        sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 10000000L}, 0);
    }
    for (;;) {
        touch_file("/tmp/parent_resumed_marker");
        sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 5000000L}, 0);
    }
}

static int mode_many_pipes(void) {
    i64 c1 = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (c1 < 0) return 40;
    if (c1 == 0) {
        for (int i = 0; i < 23; i++) {
            int p[2];
            if (sc2(__NR_pipe2, (i64)p, O_CLOEXEC) < 0) return 41;
        }
        touch_file("/tmp/pipes_c1");
        for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 50000000L}, 0);
    }
    i64 c2 = sc6(__NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (c2 < 0) return 42;
    if (c2 == 0) {
        for (int i = 0; i < 23; i++) {
            int p[2];
            if (sc2(__NR_pipe2, (i64)p, O_CLOEXEC) < 0) return 43;
        }
        touch_file("/tmp/pipes_c2");
        for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 50000000L}, 0);
    }
    for (int i = 0; i < 23; i++) {
        int p[2];
        if (sc2(__NR_pipe2, (i64)p, O_CLOEXEC) < 0) return 44;
    }
    touch_file("/tmp/pipes_p0");
    for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 50000000L}, 0);
}

static int mode_dgram_spair(void) {
    int sv[2] = {-1, -1};
    if (sc4(__NR_socketpair, AF_UNIX, SOCK_DGRAM | 02000000, 0, (i64)sv) < 0) return 50;
    if (sc6(__NR_sendto, sv[1], (i64)"HELLO", 5, 0, 0, 0) != 5) return 51;
    touch_file("/tmp/dgram_ready");
    for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 50000000L}, 0);
}

static int mode_tcp_connected(const char *port_s) {
    int port = parse_u16(port_s);
    int lfd = (int)sc3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 60;
    int one = 1;
    sc5(__NR_setsockopt, lfd, SOL_SOCKET, SO_REUSEADDR, (i64)&one, sizeof(one));
    struct k_sockaddr_in sa;
    for (unsigned long i = 0; i < sizeof(sa); i++) ((u8 *)&sa)[i] = 0;
    sa.sin_family = AF_INET;
    sa.sin_port = (u16)(((port & 0xff) << 8) | ((port >> 8) & 0xff));
    sa.sin_addr = 0x0100007fU;
    if (sc3(__NR_bind, lfd, (i64)&sa, sizeof(sa)) != 0) return 61;
    if (sc2(__NR_listen, lfd, 4) != 0) return 62;
    touch_file("/tmp/tcp_listening");
    int cfd = (int)sc4(__NR_accept, lfd, 0, 0, 0);
    if (cfd < 0) return 63;
    sc1(__NR_close, lfd);
    touch_file("/tmp/tcp_connected");
    for (;;) sc2(__NR_nanosleep, (i64)&(struct k_ts){0, 50000000L}, 0);
}

static int mode_build_probe(const char *target) {
    if (streq(target, "write_ok")) {
        touch_file("/etc/built_ok");
        return 0;
    }
    int port = parse_u16(target);
    int fd = (int)sc3(__NR_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 76;
    struct k_sockaddr_in sa;
    for (unsigned long i = 0; i < sizeof(sa); i++) ((u8 *)&sa)[i] = 0;
    sa.sin_family = AF_INET;
    sa.sin_port = (u16)(((port & 0xff) << 8) | ((port >> 8) & 0xff));
    sa.sin_addr = 0x0100007fU;
    i64 rc = sc3(__NR_connect, fd, (i64)&sa, sizeof(sa));
    sc1(__NR_close, fd);
    return (rc == 0) ? 0 : 77;
}

static void c_main(i64 *sp);
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl c_main\n");
}
__attribute__((used)) static void c_main(i64 *sp) {
    int argc = (int)sp[0];
    const char **argv = (const char **)(sp + 1);
    int rc = 1;
    if (argc >= 2) {
        if (streq(argv[1], "child_hijack")) rc = mode_child_hijack();
        else if (streq(argv[1], "tcp_hold_srv") && argc >= 3) rc = mode_tcp_hold_srv(argv[2]);
        else if (streq(argv[1], "mtree_sentinel")) rc = mode_mtree_sentinel();
        else if (streq(argv[1], "many_pipes")) rc = mode_many_pipes();
        else if (streq(argv[1], "dgram_spair")) rc = mode_dgram_spair();
        else if (streq(argv[1], "tcp_connected") && argc >= 3) rc = mode_tcp_connected(argv[2]);
        else if (streq(argv[1], "build_probe") && argc >= 3) rc = mode_build_probe(argv[2]);
    }
    sc1(__NR_exit_group, rc);
}
"""


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_file(p: Path, timeout: float = 5.0) -> bool:
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if p.exists():
            return True
        time.sleep(0.015)
    return False


def _recompute_mtree_crc(buf: bytearray) -> bytes:
    buf[MTREE_CRC_OFF:MTREE_CRC_OFF + 4] = b"\x00\x00\x00\x00"
    crc = zlib.crc32(bytes(buf)) & 0xFFFFFFFF
    buf[MTREE_CRC_OFF:MTREE_CRC_OFF + 4] = struct.pack("<I", crc)
    return bytes(buf)


class V432Batch1CriuBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vroot_b1_432_")
        cls.base = Path(cls._td.name)
        cls.cc = shutil.which("clang") or shutil.which("gcc")
        cls.has_cc = bool(cls.cc and VROOT_BIN.exists())
        cls.probe_bin = cls.base / "probe"
        if cls.has_cc:
            src = cls.base / "probe.c"
            src.write_text(PROBE_C, encoding="utf-8")
            r = subprocess.run(
                [cls.cc, "-O2", "-nostdlib", "-static", "-fno-builtin", "-mno-outline-atomics",
                 "-Wl,-z,max-page-size=16384", "-o", str(cls.probe_bin), str(src)],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                r = subprocess.run(
                    [cls.cc, "-O2", "-nostdlib", "-static-pie", "-fno-builtin", "-mno-outline-atomics",
                     "-Wl,-z,max-page-size=16384", "-o", str(cls.probe_bin), str(src)],
                    capture_output=True, text=True,
                )
            if r.returncode != 0:
                raise RuntimeError(f"Failed to compile probe binary:\n{r.stderr}")

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _mk_rf(self, sub: str):
        td = self.base / sub
        rf = td / "rootfs"
        up = td / "upper"
        meta = td / "meta"
        tmp_bind = td / "tmp_bind"
        for d in (rf / "bin", rf / "etc", rf / "tmp", up, meta, tmp_bind):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(meta, 0o700)
        shutil.copy2(self.probe_bin, rf / "bin" / "probe")
        os.chmod(rf / "bin" / "probe", 0o755)
        return td, rf, up, meta, tmp_bind

    def _find_child_pid(self, parent_pid: int) -> int:
        children_file = Path(f"/proc/{parent_pid}/task/{parent_pid}/children")
        if children_file.exists():
            parts = children_file.read_text().strip().split()
            if parts:
                return int(parts[0])
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat = (entry / "stat").read_text()
                rparen = stat.rfind(")")
                fields = stat[rparen + 2:].split()
                if len(fields) >= 2 and int(fields[1]) == parent_pid:
                    return int(entry.name)
            except OSError:
                continue
        raise RuntimeError(f"Child process of {parent_pid} not found")

    def test_1_mtree_child_never_hijacks_coordinator_and_epoch_recovers(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        td, rf, up, meta, tb = self._mk_rf("t1_hijack")
        ctl = td / "ckpt.ctl"
        done = td / "ckpt.ctl.done"
        img1 = td / "stale.vckpt"
        img2 = td / "clean.vckpt"
        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
             "--bind", f"{tb}:/tmp", "--ckpt-ctl", str(ctl), "--pid1",
             str(rf), "/bin/probe", "child_hijack"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        child_pid = None
        try:
            self.assertTrue(_wait_file(tb / "child_masked"), "child did not start")
            child_pid = self._find_child_pid(proc.pid)
            os.kill(child_pid, signal.SIGSTOP)
            time.sleep(0.05)

            # Attempt 1: child stopped (SIGSTOP queues VROOT_CKPT_SIG) -> coordinator aborts cleanly with RETRY
            done.unlink(missing_ok=True)
            ctl.write_text(f"{img1}\n")
            os.kill(proc.pid, 63)
            self.assertTrue(_wait_file(done, timeout=20.0), "coordinator did not emit RETRY")
            st1 = done.read_text().strip()
            self.assertEqual(st1, "RETRY", st1)

            # Wake child: delayed VROOT_CKPT_SIG MUST NOT make child become coordinator!
            done.unlink(missing_ok=True)
            os.kill(child_pid, signal.SIGCONT)
            (tb / "unblock_child").write_text("1")
            self.assertTrue(_wait_file(tb / "child_unblocked"), "child did not resume after SIGCONT")
            time.sleep(0.4)
            self.assertFalse(done.exists(), f"child hijacked coordinator and wrote: {done.read_text() if done.exists() else ''}")
            self.assertFalse(img1.exists(), "child hijacked coordinator and created stale image!")

            # Attempt 2 (new epoch): must now succeed cleanly with OK procs=2
            ctl.write_text(f"{img2}\n")
            os.kill(proc.pid, 63)
            self.assertTrue(_wait_file(done, timeout=5.0), "attempt 2 checkpoint timed out")
            st2 = done.read_text().strip()
            self.assertTrue(st2.startswith("OK procs=2"), st2)
        finally:
            if child_pid is not None:
                try:
                    os.kill(child_pid, signal.SIGCONT)
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            for s in (proc.stdout, proc.stderr):
                if s:
                    s.close()

    def test_2_tcp_hold_restore_fail_closed_without_vwake_reattach(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        td, rf, up, meta, tb = self._mk_rf("t2_hold_fc")
        be_port = _free_port()
        reattach_port = _free_port()
        ctl = td / "ckpt.ctl"
        done = td / "ckpt.ctl.done"
        img = td / "hold.vckpt"
        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
             "--bind", f"{tb}:/tmp", "--ckpt-ctl", str(ctl), "--pid1",
             str(rf), "/bin/probe", "tcp_hold_srv", str(be_port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        cli = None
        try:
            self.assertTrue(_wait_file(tb / "srv_listening"), "srv did not listen")
            cli = socket.create_connection(("127.0.0.1", be_port), timeout=2.0)
            self.assertTrue(_wait_file(tb / "srv_accepted"), "srv did not accept")
            laddr = cli.getsockname()
            peer = cli.getpeername()
            done.unlink(missing_ok=True)
            ctl.write_text(f"{img}\nVW_HOLD {reattach_port} {peer[1]} {laddr[1]} 11223344 5566778899aabbcc\n")
            os.kill(proc.pid, 63)
            self.assertTrue(_wait_file(done, timeout=5.0), "hold checkpoint timed out")
            st = done.read_text().strip()
            self.assertTrue(st.startswith("OK ") and "fds=1 " in st and "socks=0 " in st, st)
        finally:
            if cli:
                cli.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            for s in (proc.stdout, proc.stderr):
                if s:
                    s.close()

        # Restoring without --vwake-reattach MUST fail closed (never silently skip/continue!)
        r = None
        for _ in range(10):
            r = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                 "--bind", f"{tb}:/tmp", "--pid1", "--restore", str(img), str(rf)],
                capture_output=True, text=True, timeout=15,
            )
            if r.returncode != 75:
                break
        self.assertIsNotNone(r)
        self.assertEqual(r.returncode, 125, f"expected rc=125 fail-closed, got rc={r.returncode} stderr={r.stderr!r}")
        self.assertIn("failed to restore TCP hold socket", r.stderr)

    def test_3_mtree_futex_resume_gate_prevents_parent_and_worker_execution_on_peer_fail(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        td, rf, up, meta, tb = self._mk_rf("t3_gate")
        ctl = td / "ckpt.ctl"
        done = td / "ckpt.ctl.done"
        img = td / "mt_valid.vckpt"
        bad_img = td / "mt_corrupt_peer.vckpt"
        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
             "--bind", f"{tb}:/tmp", "--ckpt-ctl", str(ctl), "--pid1",
             str(rf), "/bin/probe", "mtree_sentinel"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertTrue(_wait_file(tb / "child_ok"), "child did not open /tmp/peer_only.txt")
            self.assertTrue(_wait_file(tb / "tree_ready"), "parent+worker did not reach tree_ready")
            (tb / "arm_sentinel").write_text("1")
            self.assertTrue(_wait_file(tb / "parent_resumed_marker"), "parent marker never appeared pre-ckpt")
            self.assertTrue(_wait_file(tb / "worker_resumed_marker"), "worker marker never appeared pre-ckpt")
            st = "TIMEOUT"
            for attempt in range(25):
                done.unlink(missing_ok=True)
                ctl.write_text(f"{img}\n")
                os.kill(proc.pid, 63)
                self.assertTrue(_wait_file(done, timeout=5.0), "MTREE checkpoint timed out")
                st = done.read_text().strip()
                if st == "RETRY":
                    time.sleep(0.01 + 0.002 * (attempt % 4))
                    continue
                break
            self.assertTrue(st.startswith("OK procs=2"), st)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            for s in (proc.stdout, proc.stderr):
                if s:
                    s.close()

        # Corrupt proc 1's slice file FD path ".../peer_only.txt" -> ".../miss_only.txt" + fix CRC
        raw = bytearray(img.read_bytes())
        magic, ver, pcnt, _nv, _fl, _crc, _pad, *_rsv = struct.unpack_from(MTREE_HDR_FMT, raw, 0)
        self.assertGreaterEqual(pcnt, 2)
        p1 = struct.unpack_from(MTREE_PROC_FMT, raw, MTREE_HDR_SIZE + MTREE_PROC_SIZE)
        off1, sz1 = p1[6], p1[7]
        needle = b"peer_only.txt\x00"
        idx = raw.find(needle, off1, off1 + sz1)
        self.assertGreater(idx, 0, "could not locate child FD path in slice 1")
        repl = b"miss_only.txt\x00"
        self.assertEqual(len(repl), len(needle))
        raw[idx:idx + len(needle)] = repl
        bad_img.write_bytes(_recompute_mtree_crc(raw))

        (tb / "parent_resumed_marker").unlink(missing_ok=True)
        (tb / "worker_resumed_marker").unlink(missing_ok=True)

        # Even if proc 0's slice restores cleanly first, proc 1 failure MUST abort via futex gate
        # before proc 0 main or worker thread ever executes guest instructions!
        for _ in range(4):
            r = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                 "--bind", f"{tb}:/tmp", "--pid1", "--restore", str(bad_img), str(rf)],
                capture_output=True, text=True, timeout=15,
            )
            if r.returncode != 75:
                break
        self.assertEqual(r.returncode, 125, f"expected rc=125 on peer fail, got rc={r.returncode} err={r.stderr!r}")
        self.assertFalse((tb / "parent_resumed_marker").exists(), "parent leaked into guest execution despite peer restore fail!")
        self.assertFalse((tb / "worker_resumed_marker").exists(), "worker thread leaked into guest execution despite peer restore fail!")

    def test_4_tree_over_64_unique_pipes_fails_at_dump(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        td, rf, up, meta, tb = self._mk_rf("t4_pipes")
        ctl = td / "ckpt.ctl"
        done = td / "ckpt.ctl.done"
        img = td / "over64.vckpt"
        proc = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
             "--bind", f"{tb}:/tmp", "--ckpt-ctl", str(ctl), "--pid1",
             str(rf), "/bin/probe", "many_pipes"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertTrue(_wait_file(tb / "pipes_c1"))
            self.assertTrue(_wait_file(tb / "pipes_c2"))
            self.assertTrue(_wait_file(tb / "pipes_p0"))
            time.sleep(0.05)
            done.unlink(missing_ok=True)
            ctl.write_text(f"{img}\n")
            os.kill(proc.pid, 63)
            self.assertTrue(_wait_file(done, timeout=5.0), "checkpoint did not respond")
            st = done.read_text().strip()
            self.assertEqual(st, "ERR_TOO_MANY_PIPES", st)
            self.assertFalse(img.exists(), "unrestorable >64 pipe image should not remain on disk")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            for s in (proc.stdout, proc.stderr):
                if s:
                    s.close()

    def test_5_dgram_spair_queued_and_unsupported_tcp_socket_fail_closed(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        # 5a: SOCK_DGRAM socketpair with unread queued datagram -> ERR_SPAIR_DGRAM_QUEUED
        td1, rf1, up1, meta1, tb1 = self._mk_rf("t5a_dgram")
        ctl1 = td1 / "ckpt.ctl"
        done1 = td1 / "ckpt.ctl.done"
        img1 = td1 / "dg.vckpt"
        p1 = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up1), "--meta-dir", str(meta1),
             "--bind", f"{tb1}:/tmp", "--ckpt-ctl", str(ctl1), "--pid1",
             str(rf1), "/bin/probe", "dgram_spair"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertTrue(_wait_file(tb1 / "dgram_ready"))
            done1.unlink(missing_ok=True)
            ctl1.write_text(f"{img1}\n")
            os.kill(p1.pid, 63)
            self.assertTrue(_wait_file(done1, timeout=5.0))
            self.assertEqual(done1.read_text().strip(), "ERR_SPAIR_DGRAM_QUEUED")
        finally:
            if p1.poll() is None:
                p1.kill()
                p1.wait(timeout=3)
            for s in (p1.stdout, p1.stderr):
                if s:
                    s.close()

        # 5b: connected AF_INET TCP socket without VW_HOLD hints -> ERR_UNSUPPORTED_SOCK
        td2, rf2, up2, meta2, tb2 = self._mk_rf("t5b_tcp")
        port = _free_port()
        ctl2 = td2 / "ckpt.ctl"
        done2 = td2 / "ckpt.ctl.done"
        img2 = td2 / "tc.vckpt"
        p2 = subprocess.Popen(
            [str(VROOT_BIN), "--upper", str(up2), "--meta-dir", str(meta2),
             "--bind", f"{tb2}:/tmp", "--ckpt-ctl", str(ctl2), "--pid1",
             str(rf2), "/bin/probe", "tcp_connected", str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        cli = None
        try:
            self.assertTrue(_wait_file(tb2 / "tcp_listening"))
            cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            self.assertTrue(_wait_file(tb2 / "tcp_connected"))
            done2.unlink(missing_ok=True)
            ctl2.write_text(f"{img2}\n")
            os.kill(p2.pid, 63)
            self.assertTrue(_wait_file(done2, timeout=5.0))
            self.assertEqual(done2.read_text().strip(), "ERR_UNSUPPORTED_SOCK")
        finally:
            if cli:
                cli.close()
            if p2.poll() is None:
                p2.kill()
                p2.wait(timeout=3)
            for s in (p2.stdout, p2.stderr):
                if s:
                    s.close()

    def test_6_vrun_build_sandbox_default_strict_and_opt_out(self):
        if not self.has_cc:
            self.skipTest("clang/vroot unavailable")
        td, base_rf, _, _, _ = self._mk_rf("t6_build")
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.1)
        canary_port = srv.getsockname()[1]
        accepted = [0]
        stop_ev = threading.Event()

        def _accept_loop():
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                    accepted[0] += 1
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        th = threading.Thread(target=_accept_loop, daemon=True)
        th.start()

        store = td / "store"
        imgs = store / "images"
        conts = store / "containers"
        snaps = store / "snapshots"
        repo, tag = vrun.parse_image_ref("tinybase:v1")
        bdir = imgs / vrun.image_key(repo, tag)
        (bdir / "rootfs").parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(base_rf, bdir / "rootfs", symlinks=True)
        (bdir / "meta.json").write_text(json.dumps({"ref": "tinybase:v1", "config": {"WorkingDir": "/"}}))

        ctx = td / "ctx"
        ctx.mkdir(exist_ok=True)
        df_benign = ctx / "Dockerfile.ok"
        df_benign.write_text("FROM tinybase:v1\nRUN [\"/bin/probe\", \"build_probe\", \"write_ok\"]\n")
        df_loopback = ctx / "Dockerfile.loopback"
        df_loopback.write_text(f"FROM tinybase:v1\nRUN [\"/bin/probe\", \"build_probe\", \"{canary_port}\"]\n")

        class Args:
            def __init__(self, t, f, strict=False, no_sbx=False):
                self.tag = t
                self.file = str(f)
                self.context = str(ctx)
                self.sandbox = not no_sbx
                self.sandbox_strict = strict
                self.no_sandbox = no_sbx

        try:
            with mock.patch.object(vrun, "STORE_DIR", store), \
                 mock.patch.object(vrun, "IMAGES_DIR", imgs), \
                 mock.patch.object(vrun, "CONTAINERS_DIR", conts), \
                 mock.patch.object(vrun, "SNAPSHOTS_DIR", snaps):
                # Benign build succeeds under default --sandbox and --sandbox-strict
                vrun.cmd_build(Args("out-ok:v1", df_benign))
                vrun.cmd_build(Args("out-strict:v1", df_benign, strict=True))
                # Host loopback connect MUST be blocked under default --sandbox and --sandbox-strict
                with self.assertRaises(RuntimeError):
                    vrun.cmd_build(Args("out-blk1:v1", df_loopback))
                with self.assertRaises(RuntimeError):
                    vrun.cmd_build(Args("out-blk2:v1", df_loopback, strict=True))
                self.assertEqual(accepted[0], 0, "loopback reached host listener despite --sandbox!")
                # Conflicting flags rejected
                with self.assertRaises(RuntimeError):
                    vrun.cmd_build(Args("out-bad:v1", df_benign, strict=True, no_sbx=True))
                # Explicit --no-sandbox opts out to Fast Mode where host loopback connect succeeds
                vrun.cmd_build(Args("out-fast:v1", df_loopback, no_sbx=True))
                self.assertGreaterEqual(accepted[0], 1, "loopback did not connect under --no-sandbox")
        finally:
            stop_ev.set()
            srv.close()
            th.join(timeout=2.0)

    def test_7_gate4_rejects_comment_and_string_spoofing(self):
        fake_root = self.base / "t7_gate4_fake"
        (fake_root / "src").mkdir(parents=True, exist_ok=True)
        vk_src = (REPO_ROOT / "src/vkernel.c").read_text(encoding="utf-8")
        sbx_src = (REPO_ROOT / "src/sandbox.c").read_text(encoding="utf-8")

        # 1. Real sources pass
        with mock.patch.object(ci_fortress_gate, "ROOT", REPO_ROOT):
            ci_fortress_gate.gate_4_syscall_cbpf_coverage()

        # 2. Moving AUDIT_ARCH_AARCH64 into a comment must FAIL Gate 4
        spoof_sbx = sbx_src.replace("AUDIT_ARCH_AARCH64", "0 /* AUDIT_ARCH_AARCH64 */")
        (fake_root / "src/vkernel.c").write_text(vk_src, encoding="utf-8")
        (fake_root / "src/sandbox.c").write_text(spoof_sbx, encoding="utf-8")
        with mock.patch.object(ci_fortress_gate, "ROOT", fake_root):
            with self.assertRaises(SystemExit):
                ci_fortress_gate.gate_4_syscall_cbpf_coverage()

        # 3. Moving __NR_bpf into a comment must FAIL Gate 4
        spoof_bpf = sbx_src.replace("__NR_bpf", "0 /* __NR_bpf */")
        (fake_root / "src/sandbox.c").write_text(spoof_bpf, encoding="utf-8")
        with mock.patch.object(ci_fortress_gate, "ROOT", fake_root):
            with self.assertRaises(SystemExit):
                ci_fortress_gate.gate_4_syscall_cbpf_coverage()

    def test_8_vswarm_loopback_default_and_vrun_ui_zero_innerhtml(self):
        for sub in ("init", "join"):
            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "vswarm.py"), sub, "--help"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("default: 127.0.0.1", r.stdout)

        srv = vrun_ui.ThreadingHTTPServer(("127.0.0.1", 0), vrun_ui.UIHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            conn.request("GET", "/")
            html = conn.getresponse().read().decode("utf-8")
            conn.close()
            self.assertEqual(html.count(".innerHTML"), 0)
            self.assertIn("document.createElement", html)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
