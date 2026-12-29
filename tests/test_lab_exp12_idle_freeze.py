#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Lab Exp #12 regression & integration suite (`vwake --idle-freeze` PPK/LMKD survival):
#   1. Dual-signal anti-false-freeze:
#      - CPU burn with 0 TCP traffic for > idle_freeze_sec must NOT freeze; freezes
#        cleanly to 0 processes / 0 B RAM once CPU goes quiet.
#      - File I/O work (/proc/<pid>/io wchar growth, near-0 CPU & 0 TCP) must NOT freeze;
#        freezes cleanly to 0 processes / 0 B RAM once I/O stops.
#   2. Zero-connection auto-freeze + warm RAM-preserving wake on new TCP connect.
#   3. Held-connection auto-freeze (0 procs / 0 B RAM, 0 TCP disconnect) + automatic
#      wake-on-data + VWH1 reattach across Fast Mode & multi-generation (Gen 1 -> Gen 2).
#   4. Full sandbox parity: --sandbox-strict (USER_NOTIF) & VROOT_SANDBOX_BACKEND=ptrace
#      (both supervisor AND guest killed to 0 processes while held socket stays open!).
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
VWAKE_BIN = REPO_ROOT / "vwake"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


IDLE_SERVER_C = r"""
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
    NR_epoll_create1 = 20,
    NR_epoll_ctl = 21,
    NR_epoll_pwait = 22,
    NR_fcntl = 25,
    NR_openat = 56,
    NR_close = 57,
    NR_read = 63,
    NR_write = 64,
    NR_exit_group = 94,
    NR_nanosleep = 101,
    NR_clock_gettime = 113,
    NR_getpid = 172,
    NR_socket = 198,
    NR_bind = 200,
    NR_listen = 201,
    NR_accept = 202,
    NR_setsockopt = 208,
};

enum {
    AT_FDCWD = -100,
    O_WRONLY = 1,
    O_CREAT = 0100,
    O_TRUNC = 01000,
    O_APPEND = 02000,
    O_NONBLOCK = 04000,
    F_SETFL = 4,
    EPOLL_CLOEXEC = 02000000,
    EPOLL_CTL_ADD = 1,
    EPOLL_CTL_DEL = 2,
    EPOLLIN = 1,
    EAGAIN = 11,
    CLOCK_MONOTONIC = 1,
    AF_INET = 2,
    SOCK_STREAM = 1,
    SOL_SOCKET = 1,
    SO_REUSEADDR = 2,
    IPPROTO_TCP = 6,
    TCP_NODELAY = 1,
};

struct timespec_k { long tv_sec; long tv_nsec; };
struct epoll_event_k { uint32_t events; uint32_t _pad; uint64_t data; };
struct sockaddr_in_k { uint16_t family; uint16_t port; uint32_t addr; uint8_t zero[8]; };

static void mzero(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

static uint64_t mono_ms_k(void) {
    struct timespec_k ts;
    sc2(NR_clock_gettime, CLOCK_MONOTONIC, (long)&ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_k(int ms) {
    struct timespec_k ts = { ms / 1000, (ms % 1000) * 1000000L };
    sc2(NR_nanosleep, (long)&ts, 0);
}

static int parse_u(const char *s) {
    int v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
    return v;
}

static int starts_with(const char *s, const char *pfx) {
    while (*pfx) {
        if (*s++ != *pfx++) return 0;
    }
    return 1;
}

static char *put_str(char *dst, const char *s) {
    while (*s) *dst++ = *s++;
    return dst;
}

static char *put_u64(char *dst, uint64_t v) {
    char tmp[32];
    int k = 0;
    if (v == 0) { *dst++ = '0'; return dst; }
    while (v) { tmp[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k > 0) *dst++ = tmp[--k];
    return dst;
}

static uint16_t htons_k(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static void write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        long w = sc3(NR_write, fd, (long)(buf + sent), (long)(len - sent));
        if (w > 0) sent += (size_t)w;
        else if (w == -EAGAIN) sleep_ms_k(1);
        else break;
    }
}

static void main_entry(long *sp);

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    if (argc < 2) sc1(NR_exit_group, 2);

    int port = parse_u(argv[1]);
    int lfd = (int)sc3(NR_socket, AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lfd < 0) sc1(NR_exit_group, 10);
    int one = 1;
    sc5(NR_setsockopt, lfd, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one));
    struct sockaddr_in_k a4;
    mzero(&a4, sizeof(a4));
    a4.family = AF_INET;
    a4.port = htons_k((uint16_t)port);
    a4.addr = 0x0100007fU;
    if (sc3(NR_bind, lfd, (long)&a4, sizeof(a4)) < 0) sc1(NR_exit_group, 11);
    if (sc2(NR_listen, lfd, 16) < 0) sc1(NR_exit_group, 12);

    int epfd = (int)sc1(NR_epoll_create1, EPOLL_CLOEXEC);
    if (epfd < 0) sc1(NR_exit_group, 14);
    struct epoll_event_k lev = { EPOLLIN, 0, 1 };
    if (sc4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, lfd, (long)&lev) < 0) sc1(NR_exit_group, 15);

    int cfd = -1;
    int io_fd = -1;
    uint64_t counter = 0;
    uint64_t burn_until_ms = 0;
    uint64_t io_until_ms = 0;
    uint64_t next_io_tick_ms = 0;
    char linebuf[512];
    size_t linelen = 0;
    char outbuf[256];
    uint8_t io_chunk[512];
    for (size_t i = 0; i < sizeof(io_chunk); i++) io_chunk[i] = (uint8_t)('A' + (i % 26));

    for (;;) {
        uint64_t now = mono_ms_k();
        int wait_ms = 100;
        if (burn_until_ms > now) {
            volatile uint64_t sink = 0;
            uint64_t slice_end = now + 25;
            if (slice_end > burn_until_ms) slice_end = burn_until_ms;
            for (int iter = 0; iter < 400000; iter++) {
                sink += (uint64_t)iter ^ (sink >> 3);
                if ((iter & 0x3fff) == 0 && mono_ms_k() >= slice_end) break;
            }
            (void)sink;
            wait_ms = 0;
        } else if (io_until_ms > now) {
            if (now >= next_io_tick_ms) {
                if (io_fd < 0) {
                    io_fd = (int)sc4(NR_openat, AT_FDCWD, (long)"/tmp/iowork.dat",
                                     O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
                }
                if (io_fd >= 0) {
                    sc3(NR_write, io_fd, (long)io_chunk, sizeof(io_chunk));
                }
                next_io_tick_ms = now + 60;
            }
            wait_ms = 25;
        } else if (io_fd >= 0) {
            sc1(NR_close, io_fd);
            io_fd = -1;
        }

        struct epoll_event_k evs[4];
        long nf = sc5(NR_epoll_pwait, epfd, (long)evs, 4, wait_ms, 0);
        if (nf <= 0) continue;

        for (long ei = 0; ei < nf; ei++) {
            if (evs[ei].data == 1) {
                int nfd = (int)sc3(NR_accept, lfd, 0, 0);
                if (nfd < 0) continue;
                if (cfd >= 0) {
                    sc4(NR_epoll_ctl, epfd, EPOLL_CTL_DEL, cfd, 0);
                    sc1(NR_close, cfd);
                }
                cfd = nfd;
                linelen = 0;
                sc5(NR_setsockopt, cfd, IPPROTO_TCP, TCP_NODELAY, (long)&one, sizeof(one));
                sc3(NR_fcntl, cfd, F_SETFL, O_NONBLOCK);
                struct epoll_event_k cev = { EPOLLIN, 0, 2 };
                sc4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, cfd, (long)&cev);
                continue;
            }

            if (cfd < 0) continue;
            uint8_t rx[256];
            for (;;) {
                long nr = sc3(NR_read, cfd, (long)rx, sizeof(rx));
                if (nr > 0) {
                    for (long k = 0; k < nr; k++) {
                        char ch = (char)rx[k];
                        if (ch == '\r') continue;
                        if (ch == '\n') {
                            linebuf[linelen] = '\0';
                            if (starts_with(linebuf, "PING")) {
                                counter++;
                                long gpid = sc1(NR_getpid, 0);
                                char *p = outbuf;
                                p = put_str(p, "PONG ");
                                p = put_u64(p, counter);
                                *p++ = ' ';
                                p = put_u64(p, (uint64_t)(gpid > 0 ? gpid : 0));
                                *p++ = '\n';
                                write_all(cfd, outbuf, (size_t)(p - outbuf));
                            } else if (starts_with(linebuf, "COUNT")) {
                                char *p = outbuf;
                                p = put_str(p, "COUNT ");
                                p = put_u64(p, counter);
                                *p++ = '\n';
                                write_all(cfd, outbuf, (size_t)(p - outbuf));
                            } else if (starts_with(linebuf, "BURN ")) {
                                int ms = parse_u(linebuf + 5);
                                burn_until_ms = mono_ms_k() + (uint64_t)(ms > 0 ? ms : 100);
                                write_all(cfd, "ARMED_BURN\n", 11);
                            } else if (starts_with(linebuf, "IOWORK ")) {
                                int ms = parse_u(linebuf + 7);
                                uint64_t t = mono_ms_k();
                                io_until_ms = t + (uint64_t)(ms > 0 ? ms : 100);
                                next_io_tick_ms = t;
                                write_all(cfd, "ARMED_IO\n", 9);
                            } else {
                                write_all(cfd, "ERR\n", 4);
                            }
                            linelen = 0;
                        } else if (linelen + 1 < sizeof(linebuf)) {
                            linebuf[linelen++] = ch;
                        }
                    }
                } else if (nr == -EAGAIN) {
                    break;
                } else {
                    sc4(NR_epoll_ctl, epfd, EPOLL_CTL_DEL, cfd, 0);
                    sc1(NR_close, cfd);
                    cfd = -1;
                    linelen = 0;
                    break;
                }
            }
        }
    }
}
"""


def _free_port(exclude=()):
    ex = {int(p) for p in exclude if p}
    for _ in range(32):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", 0))
            p = int(s.getsockname()[1])
            if p not in ex:
                return p
        finally:
            s.close()
    raise RuntimeError("failed to find free port")


def _probe_kernel():
    try:
        r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        return json.loads(r.stdout.strip())
    except Exception:
        return {}


def _compile_server(out_bin: Path) -> bool:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists() or not VWAKE_BIN.exists():
        return False
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(IDLE_SERVER_C, encoding="utf-8")
    cmd = [cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector", str(c_path), "-o", str(out_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    c_path.unlink(missing_ok=True)
    return r.returncode == 0 and out_bin.exists()


class _LineConn:
    """Buffered line reader over a TCP socket so coalesced responses are never truncated."""

    def __init__(self, host: str, port: int, timeout: float = 6.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = bytearray()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def sendall(self, data: bytes):
        self.sock.sendall(data)

    def recv_line(self, timeout: float = 6.0) -> str:
        self.sock.settimeout(timeout)
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError(f"unexpected EOF after {bytes(self.buf)!r}")
            self.buf.extend(chunk)
        idx = self.buf.index(b"\n")
        line = bytes(self.buf[: idx + 1])
        del self.buf[: idx + 1]
        return line.decode("utf-8", errors="replace")

    def close(self):
        self.sock.close()


def _parse_status(resp: str) -> dict:
    res = {}
    for tok in resp.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            res[k] = v
    return res


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _descendants_alive(root_pid: int) -> list:
    """Walk /proc to assert 0 live child/descendant processes remain while frozen."""
    if root_pid <= 0:
        return []
    found = []
    for ent in os.listdir("/proc"):
        if not ent.isdigit():
            continue
        p = int(ent)
        if p == root_pid:
            found.append(p)
            continue
        try:
            raw = Path(f"/proc/{p}/stat").read_text(encoding="utf-8", errors="ignore")
            rp = raw.rfind(")")
            if rp > 0:
                fields = raw[rp + 2:].split()
                ppid = int(fields[1])
                pgrp = int(fields[2])
                if ppid == root_pid or pgrp == root_pid:
                    found.append(p)
        except OSError:
            pass
    return found


class _IdleFreezeEnv:
    def __init__(self, td: Path, srv_bin: Path, sandbox_strict: bool = False, backend: str = "",
                 idle_freeze_sec: float = 1.4, sample_ms: int = 150, hold_timeout: float = 60.0):
        self.td = td
        self.rootfs = td / "rootfs"
        self.upper = td / "upper"
        self.meta = td / "meta"
        self.rw_tmp = td / "rw_tmp"
        (self.rootfs / "tmp").mkdir(parents=True, exist_ok=True)
        (self.rootfs / "run").mkdir(parents=True, exist_ok=True)
        self.upper.mkdir(parents=True, exist_ok=True)
        self.meta.mkdir(parents=True, exist_ok=True)
        self.rw_tmp.mkdir(parents=True, exist_ok=True)
        os.chmod(self.meta, 0o700)
        shutil.copy2(srv_bin, self.rootfs / "srv")
        os.chmod(self.rootfs / "srv", 0o755)

        self.listen_port = _free_port()
        self.be_port = _free_port([self.listen_port])
        self.reattach_port = _free_port([self.listen_port, self.be_port])
        self.ctl_sock = td / "vwake.ctl"
        self.ckpt_ctl = td / "ckpt.ctl"
        self.idle_img = td / "idle_ckpt.img"
        self.log_path = td / "container.log"
        self.sandbox_strict = sandbox_strict
        self.backend = backend
        self.idle_freeze_sec = idle_freeze_sec
        self.sample_ms = sample_ms
        self.hold_timeout = hold_timeout
        self.vwake_proc = None

    def _base_vroot_flags(self):
        flags = [
            "--pid1",
            "--upper", str(self.upper),
            "--meta-dir", str(self.meta),
            "--ckpt-ctl", str(self.ckpt_ctl),
            "--bind", f"{self.rw_tmp}:/tmp",
        ]
        if self.sandbox_strict:
            flags.append("--sandbox-strict")
        flags.extend(["--map-port", f"{self.be_port}:{self.be_port}:127.0.0.1"])
        return flags

    def start(self):
        env = dict(os.environ)
        if self.backend:
            env["VROOT_SANDBOX_BACKEND"] = self.backend
        init_cmd = [str(VROOT_BIN)] + self._base_vroot_flags() + [str(self.rootfs), "/srv", str(self.be_port)]
        rest_cmd = [
            str(VROOT_BIN),
            "--restore", str(self.idle_img),
            "--vwake-reattach", str(self.reattach_port),
        ] + self._base_vroot_flags() + [str(self.rootfs)]
        cmd = [
            str(VWAKE_BIN),
            "--host", "127.0.0.1",
            "--port", str(self.listen_port),
            "--backend-port", str(self.be_port),
            "--idle", "0",
            "--idle-freeze", str(self.idle_freeze_sec),
            "--idle-freeze-ctl", str(self.ckpt_ctl),
            "--idle-freeze-img", str(self.idle_img),
            "--idle-freeze-cpu-ticks", "1",
            "--idle-freeze-io-bytes", "64",
            "--idle-freeze-sample-ms", str(self.sample_ms),
            "--ready-timeout", "8",
            "--hold-timeout", str(self.hold_timeout),
            "--name", "exp12-test",
            "--ctl-sock", str(self.ctl_sock),
            "--reattach-port", str(self.reattach_port),
            "--log", str(self.log_path),
            "--",
        ] + init_cmd + ["---"] + rest_cmd
        self.vwake_proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.ctl_sock.exists():
                try:
                    resp = vrun._vwake_ctl_send(self.ctl_sock, "STATUS\n", timeout=1.0)
                    if resp.startswith("OK "):
                        return
                except OSError:
                    pass
            if self.vwake_proc.poll() is not None:
                out, err = self.vwake_proc.communicate(timeout=2)
                raise AssertionError(f"vwake exited early rc={self.vwake_proc.returncode}: out={out!r} err={err!r}")
            time.sleep(0.015)
        raise AssertionError("vwake never became ready")

    def status(self) -> dict:
        return _parse_status(vrun._vwake_ctl_send(self.ctl_sock, "STATUS\n", timeout=2.0))

    def wait_frozen(self, expected_freezes: int, timeout: float = 8.0) -> dict:
        deadline = time.monotonic() + timeout
        last = {}
        while time.monotonic() < deadline:
            last = self.status()
            if (last.get("state") == "FROZEN"
                    and int(last.get("freezes", "0")) >= expected_freezes
                    and int(last.get("child_pid", "0")) == -1):
                return last
            time.sleep(0.08)
        raise AssertionError(f"timed out waiting for FROZEN (freezes>={expected_freezes}), last={last}")

    def cleanup(self):
        if self.vwake_proc is not None:
            if self.vwake_proc.poll() is None:
                self.vwake_proc.terminate()
                try:
                    self.vwake_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.vwake_proc.kill()
                    self.vwake_proc.wait(timeout=3)
            for s in (self.vwake_proc.stdout, self.vwake_proc.stderr):
                if s is not None:
                    s.close()


class TestLabExp12IdleFreeze(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_class = tempfile.TemporaryDirectory(prefix="vroot_exp12_bin_")
        cls.srv_bin = Path(cls._tmp_class.name) / "srv"
        cls.has_bin = _compile_server(cls.srv_bin)

    @classmethod
    def tearDownClass(cls):
        cls._tmp_class.cleanup()

    def test_dual_signal_cpu_busy_prevents_false_freeze(self):
        if not self.has_bin:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp12_cpu_") as td_s:
            env = _IdleFreezeEnv(Path(td_s), self.srv_bin, idle_freeze_sec=1.3, sample_ms=120)
            try:
                env.start()
                with _LineConn("127.0.0.1", env.listen_port, timeout=6.0) as cli:
                    cli.sendall(b"PING\n")
                    r1 = cli.recv_line()
                    self.assertTrue(r1.startswith("PONG 1 "), r1)
                    st0 = env.status()
                    child_pid = int(st0["child_pid"])
                    self.assertGreater(child_pid, 0)

                    # Trigger 2.8s pure CPU burn (> 1.3s idle_freeze), then close client
                    # so network has 0 active conns and 0 TCP bytes!
                    cli.sendall(b"BURN 2800\n")
                    self.assertEqual(cli.recv_line().strip(), "ARMED_BURN")

                # Wait past 1.3s idle-freeze while CPU burn is still running (~2.0s < 2.8s)
                time.sleep(1.9)
                st_busy = env.status()
                self.assertEqual(st_busy["state"], "RUNNING", st_busy)
                self.assertEqual(int(st_busy["freezes"]), 0, st_busy)
                self.assertEqual(int(st_busy["child_pid"]), child_pid)
                self.assertTrue(_pid_alive(child_pid))

                # After burn ends + idle window elapses, container must auto-freeze to 0 procs
                st_frz = env.wait_frozen(expected_freezes=1, timeout=6.0)
                self.assertEqual(int(st_frz["tree_procs"]), 0)
                self.assertFalse(_pid_alive(child_pid))
                self.assertEqual(_descendants_alive(child_pid), [])
                self.assertTrue(env.idle_img.exists() and env.idle_img.stat().st_size > 0)
            finally:
                env.cleanup()

    def test_dual_signal_io_busy_prevents_false_freeze(self):
        if not self.has_bin:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp12_io_") as td_s:
            env = _IdleFreezeEnv(Path(td_s), self.srv_bin, idle_freeze_sec=1.3, sample_ms=120)
            try:
                env.start()
                with _LineConn("127.0.0.1", env.listen_port, timeout=6.0) as cli:
                    cli.sendall(b"PING\n")
                    self.assertTrue(cli.recv_line().startswith("PONG 1 "))
                    child_pid = int(env.status()["child_pid"])
                    # 2.8s quiet file I/O (~0 CPU ticks, 0 TCP traffic)
                    cli.sendall(b"IOWORK 2800\n")
                    self.assertEqual(cli.recv_line().strip(), "ARMED_IO")

                time.sleep(1.9)
                st_io = env.status()
                self.assertEqual(st_io["state"], "RUNNING", st_io)
                self.assertEqual(int(st_io["freezes"]), 0, st_io)

                st_frz = env.wait_frozen(expected_freezes=1, timeout=6.0)
                self.assertEqual(int(st_frz["child_pid"]), -1)
                self.assertFalse(_pid_alive(child_pid))
            finally:
                env.cleanup()

    def test_zero_conn_auto_freeze_and_warm_ram_wake(self):
        if not self.has_bin:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp12_zero_") as td_s:
            env = _IdleFreezeEnv(Path(td_s), self.srv_bin, idle_freeze_sec=1.1, sample_ms=120)
            try:
                env.start()
                with _LineConn("127.0.0.1", env.listen_port, timeout=6.0) as cli:
                    for expected in (1, 2, 3):
                        cli.sendall(b"PING\n")
                        self.assertTrue(cli.recv_line().startswith(f"PONG {expected} "))
                    pid_before = int(env.status()["child_pid"])

                st_frz = env.wait_frozen(expected_freezes=1, timeout=6.0)
                self.assertEqual(int(st_frz["active"]), 0)
                self.assertFalse(_pid_alive(pid_before))

                # New TCP connection wakes container from idle_ckpt.img preserving counter=3!
                with _LineConn("127.0.0.1", env.listen_port, timeout=6.0) as cli2:
                    cli2.sendall(b"COUNT\n")
                    rc = cli2.recv_line()
                    self.assertEqual(rc.strip(), "COUNT 3")
                    cli2.sendall(b"PING\n")
                    self.assertTrue(cli2.recv_line().startswith("PONG 4 "))
                st_w = env.status()
                self.assertEqual(int(st_w["wakes"]), 2)
                self.assertGreater(int(st_w["child_pid"]), 0)
                self.assertNotEqual(int(st_w["child_pid"]), pid_before)
            finally:
                env.cleanup()

    def _run_held_conn_idle_freeze(self, sandbox_strict: bool = False, backend: str = "", gen2: bool = False):
        if not self.has_bin:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp12_held_") as td_s:
            env = _IdleFreezeEnv(
                Path(td_s), self.srv_bin,
                sandbox_strict=sandbox_strict, backend=backend,
                idle_freeze_sec=1.2, sample_ms=120, hold_timeout=60.0,
            )
            cli = None
            try:
                env.start()
                cli = _LineConn("127.0.0.1", env.listen_port, timeout=6.0)
                cli.sendall(b"PING\n")
                r1 = cli.recv_line()
                self.assertTrue(r1.startswith("PONG 1 "), r1)
                pid1 = int(env.status()["child_pid"])
                self.assertGreater(pid1, 0)

                # Wait silently with TCP socket OPEN -> auto-freeze to 0 procs while holding client!
                st_frz1 = env.wait_frozen(expected_freezes=1, timeout=6.0)
                self.assertEqual(int(st_frz1["active"]), 1, st_frz1)
                self.assertEqual(int(st_frz1["held"]), 1, st_frz1)
                self.assertEqual(int(st_frz1["tree_procs"]), 0, st_frz1)
                self.assertFalse(_pid_alive(pid1))
                self.assertEqual(_descendants_alive(pid1), [])

                # Send PING on the SAME held TCP connection -> triggers warm restore + VWH1 reattach!
                cli.sendall(b"PING\n")
                r2 = cli.recv_line(timeout=8.0)
                self.assertTrue(r2.startswith("PONG 2 "), r2)
                st_w1 = env.status()
                self.assertEqual(st_w1["state"], "RUNNING", st_w1)
                self.assertEqual(int(st_w1["held"]), 0, st_w1)
                pid2 = int(st_w1["child_pid"])
                self.assertGreater(pid2, 0)
                self.assertNotEqual(pid2, pid1)

                if gen2:
                    # Generation 2: go silent again on the SAME reattached socket -> freeze again!
                    st_frz2 = env.wait_frozen(expected_freezes=2, timeout=6.0)
                    self.assertEqual(int(st_frz2["active"]), 1, st_frz2)
                    self.assertEqual(int(st_frz2["held"]), 1, st_frz2)
                    self.assertFalse(_pid_alive(pid2))

                    cli.sendall(b"COUNT\nPING\n")
                    rc = cli.recv_line(timeout=8.0)
                    rp = cli.recv_line(timeout=8.0)
                    self.assertEqual(rc.strip(), "COUNT 2")
                    self.assertTrue(rp.startswith("PONG 3 "), rp)
                    self.assertGreaterEqual(int(env.status()["wakes"]), 3)
            finally:
                if cli is not None:
                    cli.close()
                env.cleanup()

    def test_held_conn_idle_freeze_fast_and_gen2(self):
        self._run_held_conn_idle_freeze(sandbox_strict=False, gen2=True)

    def test_held_conn_idle_freeze_sandbox_strict_unotif(self):
        pk = _probe_kernel()
        if not (pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd")):
            self.skipTest("seccomp USER_NOTIF unsupported by host kernel")
        self._run_held_conn_idle_freeze(sandbox_strict=True, backend="unotif", gen2=False)

    def test_held_conn_idle_freeze_sandbox_strict_ptrace(self):
        pk = _probe_kernel()
        if not pk.get("ptrace_seccomp"):
            self.skipTest("SECCOMP_RET_TRACE + PTRACE_SEIZE unsupported by host kernel")
        self._run_held_conn_idle_freeze(sandbox_strict=True, backend="ptrace", gen2=False)

    def test_stay_frozen_blocks_guest_post_dump_until_sigkill(self):
        if not self.has_bin:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp12_stay_") as td_s:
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
            port = _free_port()
            ckpt_ctl = td / "ckpt.ctl"
            ckpt_done = Path(str(ckpt_ctl) + ".done")
            img_path = td / "stay.img"
            p = subprocess.Popen(
                [
                    str(VROOT_BIN),
                    "--pid1",
                    "--upper", str(upper),
                    "--meta-dir", str(meta),
                    "--ckpt-ctl", str(ckpt_ctl),
                    "--bind", f"{rw_tmp}:/tmp",
                    "--map-port", f"{port}:{port}:127.0.0.1",
                    str(rootfs), "/srv", str(port),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            cli = None
            cli2 = None
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        cli = _LineConn("127.0.0.1", port, timeout=2.0)
                        break
                    except OSError:
                        time.sleep(0.02)
                self.assertIsNotNone(cli)
                cli.sendall(b"PING\n")
                self.assertTrue(cli.recv_line().startswith("PONG 1 "))
                cli.close()
                cli = None
                time.sleep(0.05)

                # Send STAY_FROZEN directive: after OK is written, guest must remain halted until SIGKILL
                ckpt_done.unlink(missing_ok=True)
                ckpt_ctl.write_text(f"{img_path}\nSTAY_FROZEN\n", encoding="utf-8")
                os.kill(p.pid, 63)
                dl = time.monotonic() + 3.0
                status = ""
                while time.monotonic() < dl:
                    if ckpt_done.exists():
                        status = ckpt_done.read_text(encoding="utf-8").strip()
                        if status:
                            break
                    time.sleep(0.01)
                self.assertTrue(status.startswith("OK "), f"unexpected status={status!r}")
                self.assertTrue(img_path.exists() and img_path.stat().st_size > 0)

                cli2 = _LineConn("127.0.0.1", port, timeout=2.0)
                cli2.sendall(b"PING\n")
                with self.assertRaises((socket.timeout, TimeoutError)):
                    cli2.recv_line(timeout=0.35)
                self.assertIsNone(p.poll(), "guest should remain halted in STAY_FROZEN loop")
            finally:
                if cli is not None:
                    cli.close()
                if cli2 is not None:
                    cli2.close()
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=3)
                for s in (p.stdout, p.stderr):
                    if s is not None:
                        s.close()

    def test_hold_timeout_zero_keeps_socket_and_wakes(self):
        if not self.has_bin:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp12_ht0_") as td_s:
            env = _IdleFreezeEnv(
                Path(td_s), self.srv_bin,
                idle_freeze_sec=1.0, sample_ms=120, hold_timeout=0.0,
            )
            cli = None
            try:
                env.start()
                cli = _LineConn("127.0.0.1", env.listen_port, timeout=6.0)
                cli.sendall(b"PING\n")
                self.assertTrue(cli.recv_line().startswith("PONG 1 "))
                st_frz = env.wait_frozen(expected_freezes=1, timeout=6.0)
                self.assertEqual(int(st_frz["held"]), 1)
                # Exceed 1.0s well past any non-zero hold timer while frozen with hold_timeout=0
                time.sleep(1.3)
                st_still = env.status()
                self.assertEqual(st_still["state"], "FROZEN")
                self.assertEqual(int(st_still["held"]), 1)
                cli.sendall(b"PING\n")
                self.assertTrue(cli.recv_line(timeout=8.0).startswith("PONG 2 "))
            finally:
                if cli is not None:
                    cli.close()
                env.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
