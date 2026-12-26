#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Lab Exp #3 regression & integration suite (`vwake` TCP Connection Hold):
#   1. Host ctl-sock barrier protocol: STATUS / PAUSE / RESUME / DROP_HOLDS,
#      b2c drain during PAUSE, c2b buffering & ordered release on RESUME.
#   2. Full live external TCP hold across freeze -> stop (0 B container RAM) ->
#      mid-freeze client writes -> restore (--vwake-reattach), verifying:
#      - 0 EOF / RST seen by external client while container is dead
#      - Non-destructive kernel RX peek (FIONREAD + MSG_PEEK -> replay_rx)
#        strictly ordered BEFORE buffered mid-freeze c2b bytes
#      - Survival of O_NONBLOCK, FD_CLOEXEC, TCP_NODELAY, SO_KEEPALIVE,
#        SO_OOBINLINE, TCP_KEEP*, SO_RCVTIMEO, and epoll registration/tag
#      - Multi-generation freeze -> stop -> restore (Gen 1 -> Gen 2 -> Gen 3)
#   3. Sandbox parity: --sandbox-strict (USER_NOTIF), --sandbox-strict
#      (VROOT_SANDBOX_BACKEND=ptrace), and AF_INET6 dual-stack (:: / ::ffff:127.0.0.1).
#   4. Security & parser gates: VWNO rejection on bad hold_token / conn_id
#      and parse_ckpt_v5_layout() accounting on ckpt=v6 images with holds + rx.
import argparse
import json
import os
import shutil
import signal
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
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


PROBE_TCP_C = r"""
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
    NR_socket = 198,
    NR_bind = 200,
    NR_listen = 201,
    NR_accept = 202,
    NR_setsockopt = 208,
    NR_getsockopt = 209,
};

enum {
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_WRONLY = 1,
    O_CREAT = 0100,
    O_TRUNC = 01000,
    O_NONBLOCK = 04000,
    F_GETFD = 1,
    F_SETFD = 2,
    FD_CLOEXEC = 1,
    F_GETFL = 3,
    F_SETFL = 4,
    EPOLL_CLOEXEC = 02000000,
    EPOLL_CTL_ADD = 1,
    EPOLLIN = 1,
    EAGAIN = 11,
};

enum {
    AF_INET = 2,
    AF_INET6 = 10,
    SOCK_STREAM = 1,
    SOL_SOCKET = 1,
    SO_REUSEADDR = 2,
    SO_KEEPALIVE = 9,
    SO_OOBINLINE = 10,
    SO_RCVTIMEO = 20,
    IPPROTO_TCP = 6,
    IPPROTO_IPV6 = 41,
    TCP_NODELAY = 1,
    TCP_KEEPIDLE = 4,
    TCP_KEEPINTVL = 5,
    TCP_KEEPCNT = 6,
    IPV6_V6ONLY = 26,
};

struct timespec_k { long tv_sec; long tv_nsec; };
struct timeval_k { long tv_sec; long tv_usec; };
struct epoll_event_k { uint32_t events; uint32_t _pad; uint64_t data; };
struct sockaddr_in_k { uint16_t family; uint16_t port; uint32_t addr; uint8_t zero[8]; };
struct sockaddr_in6_k { uint16_t family; uint16_t port; uint32_t flow; uint8_t addr[16]; uint32_t scope; };

static void mzero(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

static size_t slen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int parse_u(const char *s) {
    int v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
    return v;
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

static void sleep_ms(int ms) {
    struct timespec_k ts = { ms / 1000, (ms % 1000) * 1000000L };
    sc2(NR_nanosleep, (long)&ts, 0);
}

static int file_exists(const char *p) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)p, O_RDONLY, 0);
    if (fd >= 0) { sc1(NR_close, fd); return 1; }
    return 0;
}

static void touch_file(const char *p) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { sc3(NR_write, fd, (long)"1\n", 2); sc1(NR_close, fd); }
}

static uint16_t htons_k(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static void main_entry(long *sp);

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    if (argc < 3) sc1(NR_exit_group, 2);

    const char *mode = argv[1]; /* "v4" or "v6" */
    int port = parse_u(argv[2]);
    int use_v6 = (mode[0] == 'v' && mode[1] == '6');

    int lfd = (int)sc3(NR_socket, use_v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lfd < 0) sc1(NR_exit_group, 10);
    int one = 1;
    sc5(NR_setsockopt, lfd, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one));
    if (use_v6) {
        int v6o = 0;
        sc5(NR_setsockopt, lfd, IPPROTO_IPV6, IPV6_V6ONLY, (long)&v6o, sizeof(v6o));
        struct sockaddr_in6_k a6;
        mzero(&a6, sizeof(a6));
        a6.family = AF_INET6;
        a6.port = htons_k((uint16_t)port);
        if (sc3(NR_bind, lfd, (long)&a6, sizeof(a6)) < 0) sc1(NR_exit_group, 11);
    } else {
        struct sockaddr_in_k a4;
        mzero(&a4, sizeof(a4));
        a4.family = AF_INET;
        a4.port = htons_k((uint16_t)port);
        a4.addr = 0x0100007fU; /* 127.0.0.1 LE */
        if (sc3(NR_bind, lfd, (long)&a4, sizeof(a4)) < 0) sc1(NR_exit_group, 11);
    }
    if (sc2(NR_listen, lfd, 16) < 0) sc1(NR_exit_group, 12);
    touch_file("/tmp/srv_ready");

    int epfd = (int)sc1(NR_epoll_create1, EPOLL_CLOEXEC);
    if (epfd < 0) sc1(NR_exit_group, 14);
    struct epoll_event_k lev;
    lev.events = EPOLLIN;
    lev.data = 1; /* listen socket tag */
    if (sc4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, lfd, (long)&lev) < 0) sc1(NR_exit_group, 15);

    int cfd = -1;
    uint64_t seq = 0;
    uint8_t inbuf[4096];
    char outbuf[4608];

    for (;;) {
        if (file_exists("/tmp/stop_srv")) break;

        if (cfd >= 0 && file_exists("/tmp/emit_inflight")) {
            long d = sc4(NR_openat, AT_FDCWD, (long)"/tmp/emit_inflight_done", O_RDONLY, 0);
            if (d < 0) {
                touch_file("/tmp/emit_inflight_done");
                const char *msg = "SERVER-INFLIGHT\n";
                sc3(NR_write, cfd, (long)msg, 16);
            } else {
                sc1(NR_close, d);
            }
        }

        if (file_exists("/tmp/gate_read")) {
            sleep_ms(10);
            continue;
        }

        struct epoll_event_k events[4];
        long nf = sc5(NR_epoll_pwait, epfd, (long)events, 4, 20, 0);
        if (nf <= 0) continue;

        for (long ei = 0; ei < nf; ei++) {
            if (events[ei].data == 1) {
                int nfd = (int)sc3(NR_accept, lfd, 0, 0);
                if (nfd < 0) continue;
                if (cfd >= 0) {
                    /* Drop idle previous connection (e.g. closed health probe) cleanly */
                    sc4(NR_epoll_ctl, epfd, 2 /* EPOLL_CTL_DEL */, cfd, 0);
                    sc1(NR_close, cfd);
                    cfd = -1;
                }
                cfd = nfd;
                /* Configure sticky TCP/socket options + epoll tag BEFORE checkpoint! */
                sc5(NR_setsockopt, cfd, IPPROTO_TCP, TCP_NODELAY, (long)&one, sizeof(one));
                sc5(NR_setsockopt, cfd, SOL_SOCKET, SO_KEEPALIVE, (long)&one, sizeof(one));
                sc5(NR_setsockopt, cfd, SOL_SOCKET, SO_OOBINLINE, (long)&one, sizeof(one));
                int ki = 17, kv = 5, kc = 4;
                sc5(NR_setsockopt, cfd, IPPROTO_TCP, TCP_KEEPIDLE, (long)&ki, sizeof(ki));
                sc5(NR_setsockopt, cfd, IPPROTO_TCP, TCP_KEEPINTVL, (long)&kv, sizeof(kv));
                sc5(NR_setsockopt, cfd, IPPROTO_TCP, TCP_KEEPCNT, (long)&kc, sizeof(kc));
                struct timeval_k rtv = { 3, 200000 };
                sc5(NR_setsockopt, cfd, SOL_SOCKET, SO_RCVTIMEO, (long)&rtv, sizeof(rtv));
                sc3(NR_fcntl, cfd, F_SETFD, FD_CLOEXEC);
                sc3(NR_fcntl, cfd, F_SETFL, O_NONBLOCK);
                struct epoll_event_k cev;
                cev.events = EPOLLIN;
                cev.data = 0xCAFEBABE12340001ULL;
                if (sc4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, cfd, (long)&cev) < 0) sc1(NR_exit_group, 16);
                continue;
            }

            if (cfd < 0) continue;
            int tag_ok = (events[ei].data == 0xCAFEBABE12340001ULL) ? 1 : 0;
            long total = 0;
            int got_eof = 0;
            for (;;) {
                long r = sc3(NR_read, cfd, (long)(inbuf + total), (long)(sizeof(inbuf) - 1 - (size_t)total));
                if (r > 0) {
                    total += r;
                    if ((size_t)total >= sizeof(inbuf) - 1) break;
                    continue;
                }
                if (r == -EAGAIN) break;
                if (r == 0) { got_eof = 1; break; }
                break;
            }
            if (total <= 0) {
                if (got_eof) {
                    if (seq > 0) sc1(NR_exit_group, 0);
                    sc4(NR_epoll_ctl, epfd, 2 /* EPOLL_CTL_DEL */, cfd, 0);
                    sc1(NR_close, cfd);
                    cfd = -1;
                }
                continue;
            }

            seq++;
            int v_nd = 0, v_ka = 0, v_oo = 0, v_ki = 0, v_kv = 0, v_kc = 0;
            uint32_t vl = sizeof(int);
            sc5(NR_getsockopt, cfd, IPPROTO_TCP, TCP_NODELAY, (long)&v_nd, (long)&vl);
            vl = sizeof(int);
            sc5(NR_getsockopt, cfd, SOL_SOCKET, SO_KEEPALIVE, (long)&v_ka, (long)&vl);
            vl = sizeof(int);
            sc5(NR_getsockopt, cfd, SOL_SOCKET, SO_OOBINLINE, (long)&v_oo, (long)&vl);
            vl = sizeof(int);
            sc5(NR_getsockopt, cfd, IPPROTO_TCP, TCP_KEEPIDLE, (long)&v_ki, (long)&vl);
            vl = sizeof(int);
            sc5(NR_getsockopt, cfd, IPPROTO_TCP, TCP_KEEPINTVL, (long)&v_kv, (long)&vl);
            vl = sizeof(int);
            sc5(NR_getsockopt, cfd, IPPROTO_TCP, TCP_KEEPCNT, (long)&v_kc, (long)&vl);
            struct timeval_k gtv;
            mzero(&gtv, sizeof(gtv));
            vl = sizeof(gtv);
            sc5(NR_getsockopt, cfd, SOL_SOCKET, SO_RCVTIMEO, (long)&gtv, (long)&vl);
            long fl = sc2(NR_fcntl, cfd, F_GETFL);
            long fdfl = sc2(NR_fcntl, cfd, F_GETFD);
            int v_nb = (fl >= 0 && (fl & O_NONBLOCK)) ? 1 : 0;
            int v_ce = (fdfl >= 0 && (fdfl & FD_CLOEXEC)) ? 1 : 0;

            char *p = outbuf;
            p = put_str(p, "SEQ="); p = put_u64(p, seq);
            p = put_str(p, " OPT=");
            *p++ = (char)('0' + (v_nd ? 1 : 0));
            *p++ = (char)('0' + (v_ka ? 1 : 0));
            *p++ = (char)('0' + (v_oo ? 1 : 0));
            *p++ = (char)('0' + v_nb);
            *p++ = (char)('0' + v_ce);
            p = put_str(p, ":"); p = put_u64(p, (uint64_t)(v_ki > 0 ? v_ki : 0));
            p = put_str(p, ","); p = put_u64(p, (uint64_t)(v_kv > 0 ? v_kv : 0));
            p = put_str(p, ","); p = put_u64(p, (uint64_t)(v_kc > 0 ? v_kc : 0));
            p = put_str(p, ":"); p = put_u64(p, (uint64_t)(gtv.tv_sec > 0 ? gtv.tv_sec : 0));
            p = put_str(p, "."); p = put_u64(p, (uint64_t)(gtv.tv_usec > 0 ? gtv.tv_usec : 0));
            p = put_str(p, " EP="); p = put_u64(p, (uint64_t)tag_ok);
            p = put_str(p, " DATA=");
            for (long i = 0; i < total; i++) {
                uint8_t c = inbuf[i];
                if (c == '\n') *p++ = '|';
                else if (c != '\r') *p++ = (char)c;
            }
            *p++ = '\n';
            long wlen = (long)(p - outbuf);
            long sent = 0;
            while (sent < wlen) {
                long w = sc3(NR_write, cfd, (long)(outbuf + sent), wlen - sent);
                if (w > 0) sent += w;
                else if (w == -EAGAIN) sleep_ms(1);
                else break;
            }
        }
    }
    if (cfd >= 0) sc1(NR_close, cfd);
    sc1(NR_close, epfd);
    sc1(NR_close, lfd);
    sc1(NR_exit_group, 0);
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


def _compile_probe(out_bin: Path) -> bool:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists() or not VWAKE_BIN.exists():
        return False
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(PROBE_TCP_C, encoding="utf-8")
    cmd = [cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector", str(c_path), "-o", str(out_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    c_path.unlink(missing_ok=True)
    return r.returncode == 0 and out_bin.exists()


def _wait_file(path: Path, timeout: float = 6.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.015)
    return False


def _trigger_ckpt(pid: int, ctl_path: Path, img_path: Path, hold_lines=()):
    done_path = Path(str(ctl_path) + ".done")
    status = ""
    payload = str(img_path) + "\n" + "".join(
        ln if ln.endswith("\n") else (ln + "\n") for ln in hold_lines
    )
    for _ in range(25):
        done_path.unlink(missing_ok=True)
        ctl_path.write_text(payload, encoding="utf-8")
        os.kill(pid, 63)  # VROOT_CKPT_SIG
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if done_path.exists():
                txt = done_path.read_text(encoding="utf-8").strip()
                if txt:
                    status = txt
                    break
            time.sleep(0.01)
        if status.startswith("OK"):
            break
        if status.startswith("RETRY"):
            time.sleep(0.01)
            continue
        break
    done_path.unlink(missing_ok=True)
    return status


def _recv_line(sock: socket.socket, timeout: float = 5.0) -> str:
    sock.settimeout(timeout)
    buf = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError(f"unexpected EOF after {bytes(buf)!r}")
        buf.extend(chunk)
        if b"\n" in buf:
            idx = buf.index(b"\n")
            return bytes(buf[: idx + 1]).decode("utf-8", errors="replace")


class _HoldEnv:
    def __init__(self, td: Path, probe_src_bin: Path, sandbox_strict: bool = False,
                 backend: str = "", ipv6: bool = False):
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
        shutil.copy2(probe_src_bin, self.rootfs / "probe")
        os.chmod(self.rootfs / "probe", 0o755)

        self.listen_port = _free_port()
        self.be_port = _free_port([self.listen_port])
        self.reattach_port = _free_port([self.listen_port, self.be_port])
        self.ctl_sock = td / "vwake.ctl"
        self.ckpt_ctl = td / "ckpt.ctl"
        self.sandbox_strict = sandbox_strict
        self.backend = backend
        self.ipv6 = ipv6
        self.vwake_proc = None
        self.restored_procs = []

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

    def start_vwake(self):
        env = dict(os.environ)
        if self.backend:
            env["VROOT_SANDBOX_BACKEND"] = self.backend
        mode = "v6" if self.ipv6 else "v4"
        cmd = [
            str(VWAKE_BIN),
            "--host", "127.0.0.1",
            "--port", str(self.listen_port),
            "--backend-port", str(self.be_port),
            "--idle", "60",
            "--ready-timeout", "8",
            "--hold-timeout", "60",
            "--name", "exp3-test",
            "--ctl-sock", str(self.ctl_sock),
            "--reattach-port", str(self.reattach_port),
            "--",
            str(VROOT_BIN),
        ] + self._base_vroot_flags() + [str(self.rootfs), "/probe", mode, str(self.be_port)]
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
                raise AssertionError(f"vwake exited prematurely rc={self.vwake_proc.returncode}: out={out!r} err={err!r}")
            time.sleep(0.015)
        raise AssertionError("vwake never became ready")

    def spawn_restore(self, img_path: Path):
        env = dict(os.environ)
        if self.backend:
            env["VROOT_SANDBOX_BACKEND"] = self.backend
        cmd = [
            str(VROOT_BIN),
            "--restore", str(img_path),
            "--vwake-reattach", str(self.reattach_port),
        ] + self._base_vroot_flags() + [str(self.rootfs)]
        for _ in range(8):
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            self.restored_procs.append(p)
            deadline = time.monotonic() + 0.15
            while time.monotonic() < deadline:
                rc = p.poll()
                if rc is not None:
                    break
                time.sleep(0.01)
            if p.poll() == 75:
                continue
            return p
        return self.restored_procs[-1]

    def cleanup(self):
        for p in self.restored_procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
            for stream in (p.stdout, p.stderr):
                if stream is not None:
                    stream.close()
        if self.vwake_proc is not None:
            if self.vwake_proc.poll() is None:
                self.vwake_proc.terminate()
                try:
                    self.vwake_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.vwake_proc.kill()
                    self.vwake_proc.wait(timeout=3)
            for stream in (self.vwake_proc.stdout, self.vwake_proc.stderr):
                if stream is not None:
                    stream.close()


class TestLabExp3VwakeHold(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_class = tempfile.TemporaryDirectory(prefix="vroot_exp3_bin_")
        cls.probe_bin = Path(cls._tmp_class.name) / "probe"
        cls.has_probe = _compile_probe(cls.probe_bin)

    @classmethod
    def tearDownClass(cls):
        cls._tmp_class.cleanup()

    def _run_hold_cycle(self, sandbox_strict: bool = False, backend: str = "", ipv6: bool = False, multi_gen: bool = False):
        if not self.has_probe:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp3_cyc_") as td_s:
            td = Path(td_s)
            henv = _HoldEnv(td, self.probe_bin, sandbox_strict=sandbox_strict, backend=backend, ipv6=ipv6)
            cli = None
            try:
                henv.start_vwake()
                cli = socket.create_connection(("127.0.0.1", henv.listen_port), timeout=5.0)

                # 1. Pre-freeze baseline roundtrip (also waits for wake + backend readiness)
                cli.sendall(b"MSG-1\n")
                r1 = _recv_line(cli, timeout=6.0)
                self.assertIn("SEQ=1 ", r1)
                self.assertRegex(r1, r"OPT=11111:17,5,4:3\.20\d+ EP=1")
                opt_str = [tok for tok in r1.split() if tok.startswith("OPT=")][0]
                self.assertIn("DATA=MSG-1|", r1)

                # Gate guest read so bytes sent before PAUSE stay unread in kernel RX (FIONREAD + MSG_PEEK)
                (henv.rw_tmp / "gate_read").write_text("1\n", encoding="utf-8")
                time.sleep(0.03)
                cli.sendall(b"UNREAD-PRE:")
                time.sleep(0.04)

                # 2. Barrier PAUSE on vwake + inspect STATUS/HOLD
                st_resp = vrun._vwake_ctl_send(henv.ctl_sock, "STATUS\n")
                self.assertTrue(st_resp.startswith("OK active=1 held=0 paused=0 "), st_resp)
                child_pid = 0
                for tok in st_resp.split():
                    if tok.startswith("child_pid="):
                        child_pid = int(tok.split("=", 1)[1])
                self.assertGreater(child_pid, 0, st_resp)

                p_resp = vrun._vwake_ctl_send(henv.ctl_sock, "PAUSE\n")
                plines = [ln.strip() for ln in p_resp.splitlines() if ln.strip()]
                self.assertGreaterEqual(len(plines), 2, p_resp)
                hp0 = plines[0].split()
                self.assertEqual(hp0[0], "OK")
                rport = int(hp0[1])
                self.assertEqual(int(hp0[2]), 1)
                hfields = plines[1].split()
                self.assertEqual(hfields[0], "HOLD")
                hold_line = f"VW_HOLD {rport} {hfields[1]} {hfields[2]} {hfields[3]} {hfields[4]}"

                # 3. Live checkpoint while PAUSEd
                img1 = td / "gen1.img"
                status1 = _trigger_ckpt(child_pid, henv.ckpt_ctl, img1, [hold_line])
                self.assertTrue(status1.startswith("OK "), f"gen1 checkpoint failed: {status1!r}")

                # Verify vrun.parse_ckpt_v5_layout() parses ckpt=v7 with hold_count + replay_rx cleanly
                pfx, vmas, data_off = vrun.parse_ckpt_v5_layout(img1.read_bytes())
                self.assertEqual(len(pfx), data_off)
                self.assertGreater(len(vmas), 0)
                ver = struct.unpack_from("<I", img1.read_bytes(), 8)[0]
                self.assertEqual(ver, 7)
                hold_c = struct.unpack_from(vrun.CKPT_V7_EXT_FMT, img1.read_bytes(), vrun.CKPT_V5_HDR_SZ)[4]
                self.assertEqual(hold_c, 1)

                # 4. Kill child (0 B container RAM!) while vwake hold_paused==1, then RESUME
                os.kill(child_pid, signal.SIGKILL)
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    st_dead = vrun._vwake_ctl_send(henv.ctl_sock, "STATUS\n")
                    if "held=1 " in st_dead and "child_pid=-1" in st_dead:
                        break
                    time.sleep(0.01)
                self.assertIn("held=1 ", vrun._vwake_ctl_send(henv.ctl_sock, "STATUS\n"))
                self.assertEqual(vrun._vwake_ctl_send(henv.ctl_sock, "RESUME\n").strip(), "OK")

                # 5. External client sends bytes WHILE container RAM is 0 B!
                cli.sendall(b"MID-FREEZE-A\n")
                cli.sendall(b"MID-FREEZE-B\n")
                time.sleep(0.04)

                # Also verify invalid VWH1 reattach token gets "VWNO" without disturbing held conn
                bad = socket.create_connection(("127.0.0.1", henv.reattach_port), timeout=2.0)
                try:
                    bad_hdr = struct.pack("<IIQQII", 0x31485756, 0, int(hfields[3], 16), 0xDEADBEEFCAFEBABE, 0, 0)
                    bad.sendall(bad_hdr)
                    ack = bad.recv(4)
                    self.assertEqual(ack, b"VWNO")
                finally:
                    bad.close()

                # 6. Restore container with --vwake-reattach & verify ordered replay + options + epoll
                (henv.rw_tmp / "gate_read").unlink(missing_ok=True)
                rp1 = henv.spawn_restore(img1)
                r2 = _recv_line(cli, timeout=6.0)
                self.assertIn("SEQ=2 ", r2)
                self.assertIn(opt_str + " EP=1", r2)
                self.assertIn("DATA=UNREAD-PRE:MID-FREEZE-A|MID-FREEZE-B|", r2)

                st_after = vrun._vwake_ctl_send(henv.ctl_sock, "STATUS\n")
                self.assertIn("active=1 held=0 ", st_after)

                if multi_gen:
                    # 7. Gen-2 checkpoint on the ALREADY-reattached container!
                    p_resp2 = vrun._vwake_ctl_send(henv.ctl_sock, "PAUSE\n")
                    pl2 = [ln.strip() for ln in p_resp2.splitlines() if ln.strip()]
                    self.assertEqual(len(pl2), 2, p_resp2)
                    hf2 = pl2[1].split()
                    hold_line2 = f"VW_HOLD {henv.reattach_port} {hf2[1]} {hf2[2]} {hf2[3]} {hf2[4]}"

                    img2 = td / "gen2.img"
                    status2 = _trigger_ckpt(rp1.pid, henv.ckpt_ctl, img2, [hold_line2])
                    self.assertTrue(status2.startswith("OK "), f"gen2 checkpoint failed: {status2!r}")

                    rp1.kill()
                    rp1.wait(timeout=3)
                    time.sleep(0.03)
                    self.assertEqual(vrun._vwake_ctl_send(henv.ctl_sock, "RESUME\n").strip(), "OK")

                    cli.sendall(b"GEN2-LIVE\n")
                    time.sleep(0.03)

                    rp2 = henv.spawn_restore(img2)
                    r3 = _recv_line(cli, timeout=6.0)
                    self.assertIn("SEQ=3 ", r3)
                    self.assertIn(opt_str + " EP=1", r3)
                    self.assertIn("DATA=GEN2-LIVE|", r3)

                cli.sendall(b"BYE\n")
                r_bye = _recv_line(cli)
                self.assertIn("DATA=BYE|", r_bye)
                (henv.rw_tmp / "stop_srv").write_text("1\n", encoding="utf-8")
                cli.close()
                cli = None
                if not multi_gen and rp1.poll() is None:
                    rp1.wait(timeout=4)
                elif multi_gen and rp2.poll() is None:
                    rp2.wait(timeout=4)
            finally:
                if cli is not None:
                    cli.close()
                henv.cleanup()

    def test_vwake_ctl_pause_drain_and_resume(self):
        if not self.has_probe:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp3_ctl_") as td_s:
            td = Path(td_s)
            henv = _HoldEnv(td, self.probe_bin)
            cli = None
            try:
                henv.start_vwake()
                cli = socket.create_connection(("127.0.0.1", henv.listen_port), timeout=5.0)

                cli.sendall(b"PRE-PAUSE\n")
                self.assertIn("DATA=PRE-PAUSE|", _recv_line(cli, timeout=6.0))

                presp = vrun._vwake_ctl_send(henv.ctl_sock, "PAUSE\n")
                self.assertTrue(presp.startswith(f"OK {henv.reattach_port} 1\n"), presp)

                # b2c must STILL drain cleanly to external client while paused!
                (henv.rw_tmp / "emit_inflight").write_text("1\n", encoding="utf-8")
                self.assertEqual(_recv_line(cli), "SERVER-INFLIGHT\n")

                # c2b must stay buffered in vwake until RESUME!
                cli.sendall(b"WHILE-PAUSED\n")
                cli.settimeout(0.12)
                with self.assertRaises(socket.timeout):
                    cli.recv(1024)

                self.assertEqual(vrun._vwake_ctl_send(henv.ctl_sock, "RESUME\n").strip(), "OK")
                r_res = _recv_line(cli, timeout=4.0)
                self.assertIn("SEQ=2 ", r_res)
                self.assertIn("DATA=WHILE-PAUSED|", r_res)

                self.assertEqual(vrun._vwake_ctl_send(henv.ctl_sock, "DROP_HOLDS\n").strip(), "OK")
            finally:
                if cli is not None:
                    cli.close()
                henv.cleanup()

    def test_live_tcp_hold_fast_and_gen2(self):
        self._run_hold_cycle(sandbox_strict=False, multi_gen=True)

    def test_live_tcp_hold_ipv6_dualstack(self):
        self._run_hold_cycle(sandbox_strict=False, ipv6=True, multi_gen=False)

    def test_live_tcp_hold_sandbox_strict_unotif(self):
        pk = _probe_kernel()
        if not (pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd")):
            self.skipTest("SECCOMP_RET_USER_NOTIF unsupported on this kernel")
        self._run_hold_cycle(sandbox_strict=True, backend="unotif", multi_gen=True)

    def test_live_tcp_hold_sandbox_strict_ptrace(self):
        pk = _probe_kernel()
        if not pk.get("ptrace_seccomp"):
            self.skipTest("SECCOMP_RET_TRACE + PTRACE_SEIZE unsupported on this kernel")
        self._run_hold_cycle(sandbox_strict=True, backend="ptrace", multi_gen=False)

    def test_vrun_cli_checkpoint_and_restore_with_vwake(self):
        if not self.has_probe:
            self.skipTest("vroot/vwake/clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp3_vrun_") as td_s:
            td = Path(td_s)
            henv = _HoldEnv(td, self.probe_bin)
            old_cdir, old_ckdir = vrun.CONTAINERS_DIR, vrun.CHECKPOINTS_DIR
            vrun.CONTAINERS_DIR = td / "containers"
            vrun.CHECKPOINTS_DIR = td / "checkpoints"
            vrun.CONTAINERS_DIR.mkdir(parents=True, exist_ok=True)
            vrun.CHECKPOINTS_DIR.mkdir(parents=True, exist_ok=True)
            cli = None
            try:
                cname = "wapp"
                cdir = vrun.CONTAINERS_DIR / cname
                cdir.mkdir(parents=True, exist_ok=True)
                # Point vwake.ctl inside vrun's container dir so cmd_checkpoint discovers it automatically
                henv.ctl_sock = cdir / "vwake.ctl"
                henv.start_vwake()
                cli = socket.create_connection(("127.0.0.1", henv.listen_port), timeout=5.0)
                cli.sendall(b"CLI-1\n")
                self.assertIn("DATA=CLI-1|", _recv_line(cli, timeout=6.0))

                st_resp = vrun._vwake_ctl_send(henv.ctl_sock, "STATUS\n")
                child_pid = int([t.split("=")[1] for t in st_resp.split() if t.startswith("child_pid=")][0])
                self.assertGreater(child_pid, 0)

                shutil.copytree(henv.upper, cdir / "upper", symlinks=True)
                shutil.copytree(henv.meta, cdir / "meta", symlinks=True)
                rw_dir = cdir / "rw"
                (rw_dir / "tmp").mkdir(parents=True, exist_ok=True)
                (rw_dir / "run").mkdir(parents=True, exist_ok=True)
                (cdir / "state.json").write_text(json.dumps({
                    "name": cname,
                    "rootfs": str(henv.rootfs),
                    "pid": child_pid,
                    "ip": "10.0.0.10",
                    "ports": [f"127.0.0.1:{henv.be_port}:{henv.be_port}"],
                    "user_volumes": [],
                    "ckpt_ctl": str(henv.ckpt_ctl),
                    "sandbox": False,
                    "sandbox_strict": False,
                    "sandbox_audit": False,
                    "hardened": False,
                    "no_net": False,
                    "read_only": False,
                    "pids_limit": 0,
                    "no_rewrite": False,
                }), encoding="utf-8")

                vrun.cmd_checkpoint(argparse.Namespace(
                    container=cname, name="wckpt1", leave_running=False,
                    parent=None, export=None, vwake_ctl=None,
                ))
                st_held = vrun._vwake_ctl_send(henv.ctl_sock, "STATUS\n")
                self.assertIn("held=1 ", st_held, st_held)
                self.assertIn("paused=0 ", st_held, st_held)

                cli.sendall(b"VIA-VRUN\n")
                time.sleep(0.03)

                vrun.cmd_restore(argparse.Namespace(
                    checkpoint="wckpt1", from_bundle=None, sha256="",
                    name="wapp2", ip=None, publish=None, detach=True,
                    sandbox=False, sandbox_strict=False, sandbox_audit=False,
                    hardened=False, read_only=False, pids_limit=0,
                    allow_loopback=None, no_net=False, gpu=False,
                    no_rewrite=False, debug=False,
                    vwake_reattach=henv.reattach_port, vwake_ctl=str(henv.ctl_sock),
                ))
                r2 = _recv_line(cli, timeout=6.0)
                self.assertIn("SEQ=2 ", r2)
                self.assertIn("DATA=VIA-VRUN|", r2)
                cli.sendall(b"BYE\n")
                self.assertIn("DATA=BYE|", _recv_line(cli, timeout=4.0))
                (vrun.CONTAINERS_DIR / "wapp2" / "rw" / "tmp" / "stop_srv").write_text("1\n", encoding="utf-8")
                cli.close()
                cli = None
                st2 = json.loads((vrun.CONTAINERS_DIR / "wapp2" / "state.json").read_text(encoding="utf-8"))
                self.assertEqual(st2.get("vwake_ctl"), str(henv.ctl_sock))
                rpid = int(st2.get("pid", 0))
                for _ in range(50):
                    if not vrun.pid_alive(rpid):
                        break
                    time.sleep(0.02)
                if rpid > 0 and vrun.pid_alive(rpid):
                    try:
                        os.kill(rpid, signal.SIGKILL)
                    except OSError:
                        pass
            finally:
                if cli is not None:
                    cli.close()
                henv.cleanup()
                vrun.CONTAINERS_DIR = old_cdir
                vrun.CHECKPOINTS_DIR = old_ckdir


if __name__ == "__main__":
    unittest.main()
