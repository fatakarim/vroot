#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Tests for PR #49: Anti-PPK Android API 31+ automatic --idle-freeze policy in vcompose.py & vrootd.py."""

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vcompose  # noqa: E402
import vrootd  # noqa: E402
import vrun  # noqa: E402

VROOT_BIN = REPO_ROOT / "vroot"
VWAKE_BIN = REPO_ROOT / "vwake"


TINY_TCP_SRV_C = r"""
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
    F_SETFL = 4,
    O_NONBLOCK = 04000,
    EPOLL_CLOEXEC = 02000000,
    EPOLL_CTL_ADD = 1,
    EPOLL_CTL_DEL = 2,
    EPOLLIN = 1,
    EAGAIN = 11,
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

static uint16_t htons_k(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static void write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        long w = sc3(NR_write, fd, (long)(buf + sent), (long)(len - sent));
        if (w > 0) sent += (size_t)w;
        else if (w == -EAGAIN) {
            struct timespec_k ts = { 0, 1000000L };
            sc2(NR_nanosleep, (long)&ts, 0);
        } else break;
    }
}

static void main_entry(long *sp);

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    int port = (argc >= 2) ? parse_u(argv[1]) : 8080;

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
    uint64_t counter = 0;
    char linebuf[256];
    size_t linelen = 0;
    char outbuf[128];

    for (;;) {
        struct epoll_event_k evs[4];
        long nf = sc5(NR_epoll_pwait, epfd, (long)evs, 4, 100, 0);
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
            uint8_t rx[128];
            for (;;) {
                long nr = sc3(NR_read, cfd, (long)rx, sizeof(rx));
                if (nr > 0) {
                    for (long k = 0; k < nr; k++) {
                        uint8_t ch = rx[k];
                        if (ch == '\n') {
                            counter++;
                            char *p = outbuf;
                            p = put_str(p, "PONG ");
                            p = put_u64(p, counter);
                            *p++ = '\n';
                            write_all(cfd, outbuf, (size_t)(p - outbuf));
                            linelen = 0;
                        } else if (linelen + 1 < sizeof(linebuf)) {
                            linebuf[linelen++] = (char)ch;
                        }
                    }
                } else if (nr == 0) {
                    sc4(NR_epoll_ctl, epfd, EPOLL_CTL_DEL, cfd, 0);
                    sc1(NR_close, cfd);
                    cfd = -1;
                    break;
                } else {
                    break;
                }
            }
        }
    }
}
"""

TINY_WORKER_C = r"""
static long sc2(long n, long a0, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}
struct timespec_k { long tv_sec; long tv_nsec; };
__attribute__((naked)) void _start(void) {
    __asm__ volatile("bl worker_main\n");
}
__attribute__((used)) static void worker_main(void) {
    struct timespec_k ts = { 0, 200000000L };
    for (;;) sc2(101, (long)&ts, 0);
}
"""


def _compile_static_bin(src: str, out_bin: Path) -> bool:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists() or not VWAKE_BIN.exists():
        return False
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(src, encoding="utf-8")
    cmd = [cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector", str(c_path), "-o", str(out_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    c_path.unlink(missing_ok=True)
    return r.returncode == 0 and out_bin.exists()


def _free_tcp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def _parse_status(resp: str) -> dict[str, str]:
    res: dict[str, str] = {}
    for tok in resp.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            res[k] = v
    return res


def _unix_http_request(sock_path: Path, method: str, path: str, body: object = None) -> tuple[int, bytes]:
    class _UnixConn(http.client.HTTPConnection):
        def connect(self) -> None:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(10.0)
            s.connect(str(sock_path))
            self.sock = s

    conn = _UnixConn("localhost")
    try:
        headers: dict[str, str] = {}
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _procs_matching_marker(marker: str) -> list[int]:
    m_bytes = marker.encode("utf-8")
    pids: list[int] = []
    self_pid = os.getpid()
    for ent in os.listdir("/proc"):
        if not ent.isdigit():
            continue
        p = int(ent)
        if p <= 1 or p == self_pid:
            continue
        try:
            cmd = Path(f"/proc/{p}/cmdline").read_bytes()
            if m_bytes in cmd:
                pids.append(p)
        except OSError:
            pass
    return pids


class TestAndroidDetectionAndValidation(unittest.TestCase):
    def test_android_sdk_env_override_and_getprop_fallback(self):
        self.assertEqual(vrun.detect_android_sdk({"VROOT_ANDROID_SDK": "36"}), 36)
        self.assertTrue(vrun.is_android_ppk_restricted({"VROOT_ANDROID_SDK": "36"}))
        self.assertTrue(vrun.is_android_ppk_restricted({"VROOT_ANDROID_SDK": "31"}))
        self.assertFalse(vrun.is_android_ppk_restricted({"VROOT_ANDROID_SDK": "30"}))
        self.assertFalse(vrun.is_android_ppk_restricted({"VROOT_ANDROID_SDK": "0"}))
        self.assertFalse(vrun.is_android_ppk_restricted({"VROOT_ANDROID_SDK": "off"}))
        self.assertFalse(vrun.is_android_ppk_restricted({"VROOT_ANDROID_SDK": "-1"}))

        with mock.patch("vrun.shutil.which", return_value="/system/bin/getprop"):
            with mock.patch("vrun.subprocess.run") as mrun:
                mrun.return_value = mock.Mock(returncode=0, stdout="33\n")
                self.assertEqual(vrun.detect_android_sdk({}), 33)
                self.assertTrue(vrun.is_android_ppk_restricted({}))

                mrun.return_value = mock.Mock(returncode=0, stdout="30\n")
                self.assertEqual(vrun.detect_android_sdk({}), 30)
                self.assertFalse(vrun.is_android_ppk_restricted({}))

    def test_timeout_and_toggle_validation(self):
        self.assertEqual(vrun.parse_idle_timeout(1), 1)
        self.assertEqual(vrun.parse_idle_timeout("30"), 30)
        self.assertEqual(vrun.parse_idle_timeout(86400), 86400)
        for bad in (True, False, 0, -1, -30, "0", "-5", "1.5", 1.5, 86401, "86401", "10\x00", "", "abc", None, [], {}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    vrun.parse_idle_timeout(bad)

        self.assertEqual(vrun.parse_idle_freeze_toggle(None), (None, None))
        self.assertEqual(vrun.parse_idle_freeze_toggle(True), (True, None))
        self.assertEqual(vrun.parse_idle_freeze_toggle(False), (False, None))
        self.assertEqual(vrun.parse_idle_freeze_toggle("auto"), (None, None))
        self.assertEqual(vrun.parse_idle_freeze_toggle("0"), (False, None))
        self.assertEqual(vrun.parse_idle_freeze_toggle("1"), (True, None))
        self.assertEqual(vrun.parse_idle_freeze_toggle(15, allow_timeout_int=True), (True, 15))
        self.assertEqual(vrun.parse_idle_freeze_toggle("25", allow_timeout_int=True), (True, 25))
        for bad_t in ("maybe", "10\x00", 1.5, ["true"]):
            with self.assertRaises(ValueError):
                vrun.parse_idle_freeze_toggle(bad_t, allow_timeout_int=True)
        with self.assertRaises(ValueError):
            vrun.parse_idle_freeze_toggle(15, allow_timeout_int=False)

    def test_wakeable_tcp_port_detection(self):
        self.assertEqual(vrun.parse_wakeable_tcp_port("8080:80"), ("127.0.0.1", 8080, 80))
        self.assertEqual(vrun.parse_wakeable_tcp_port("0.0.0.0:8080:80/tcp"), ("0.0.0.0", 8080, 80))
        self.assertIsNone(vrun.parse_wakeable_tcp_port("5353:53/udp"))
        self.assertIsNone(vrun.parse_wakeable_tcp_port("8080:80/sctp"))
        self.assertIsNone(vrun.parse_wakeable_tcp_port("8080:80\x00"))
        self.assertIsNone(vrun.parse_wakeable_tcp_port("not-a-port"))
        self.assertTrue(vrun.has_wakeable_tcp_ports(["5353:53/udp", "8080:80"]))
        self.assertFalse(vrun.has_wakeable_tcp_ports(["5353:53/udp"]))
        self.assertFalse(vrun.has_wakeable_tcp_ports([]))


class TestVComposeAutoIdleFreezePolicy(unittest.TestCase):
    def test_api31_auto_enable_and_anti_blind_freeze(self):
        web_cfg = {"image": "nginx:alpine", "ports": ["8080:80"]}
        worker_cfg = {"image": "alpine:latest", "command": "sleep 60"}
        udp_cfg = {"image": "coredns:latest", "ports": ["5353:53/udp"]}
        optout_cfg = {"image": "nginx:alpine", "ports": ["8081:80"], "idle_freeze": False}
        custom_to_cfg = {"image": "nginx:alpine", "ports": ["8082:80"], "idle_timeout": 12}
        ext_cfg = {"image": "nginx:alpine", "ports": ["8083:80"], "x-vroot-idle-freeze": True, "x-vroot-idle-timeout": 9}
        lbl_optout_cfg = {"image": "nginx:alpine", "ports": ["8084:80"], "labels": {"vroot.idle_freeze": "0"}}

        # Android API 31+ (PPK restricted)
        self.assertEqual(vcompose.resolve_service_idle_freeze("web", web_cfg, android_ppk=True), 30)
        self.assertIsNone(vcompose.resolve_service_idle_freeze("worker", worker_cfg, android_ppk=True))
        self.assertIsNone(vcompose.resolve_service_idle_freeze("dns", udp_cfg, android_ppk=True))
        self.assertIsNone(vcompose.resolve_service_idle_freeze("optout", optout_cfg, android_ppk=True))
        self.assertIsNone(vcompose.resolve_service_idle_freeze("lbl_out", lbl_optout_cfg, android_ppk=True))
        self.assertEqual(vcompose.resolve_service_idle_freeze("custom", custom_to_cfg, android_ppk=True), 12)
        self.assertEqual(vcompose.resolve_service_idle_freeze("ext", ext_cfg, android_ppk=True), 9)

        # Android < 31 / non-Android
        self.assertIsNone(vcompose.resolve_service_idle_freeze("web", web_cfg, android_ppk=False))
        self.assertEqual(vcompose.resolve_service_idle_freeze("ext", ext_cfg, android_ppk=False), 9)
        self.assertEqual(vcompose.resolve_service_idle_freeze("web", web_cfg, cli_idle_freeze=15, android_ppk=False), 15)
        self.assertIsNone(vcompose.resolve_service_idle_freeze("worker", worker_cfg, cli_idle_freeze=15, android_ppk=False))
        self.assertIsNone(vcompose.resolve_service_idle_freeze("optout", optout_cfg, cli_idle_freeze=15, android_ppk=True))

        # CLI --no-idle-freeze disables all
        self.assertIsNone(vcompose.resolve_service_idle_freeze("ext", ext_cfg, cli_no_idle_freeze=True, android_ppk=True))

        # Multi-port TCP: auto-skipped safely (even under CLI --idle-freeze), rejected on explicit opt-in
        multi_tcp = {"image": "nginx:alpine", "ports": ["8080:80", "8443:443"]}
        self.assertIsNone(vcompose.resolve_service_idle_freeze("multi", multi_tcp, android_ppk=True))
        self.assertIsNone(vcompose.resolve_service_idle_freeze("multi", multi_tcp, cli_idle_freeze=15, android_ppk=True))
        with self.assertRaises(ValueError):
            vcompose.resolve_service_idle_freeze("multi_force", {**multi_tcp, "idle_freeze": True}, android_ppk=True)
        # 1 TCP + 1 UDP still has only 1 wakeable TCP port -> auto-enabled safely
        mixed_tcp_udp = {"image": "nginx:alpine", "ports": ["8080:80", "5353:53/udp"]}
        self.assertEqual(vcompose.resolve_service_idle_freeze("mixed", mixed_tcp_udp, android_ppk=True), 30)

    def test_vcompose_validation_errors(self):
        for bad_cfg in (
            {"image": "a", "ports": ["8080:80"], "idle_timeout": True},
            {"image": "a", "ports": ["8080:80"], "idle_timeout": 0},
            {"image": "a", "ports": ["8080:80"], "idle_timeout": -5},
            {"image": "a", "ports": ["8080:80"], "idle_timeout": "10\x00"},
            {"image": "a", "ports": ["8080:80"], "idle_freeze": "maybe"},
            {"image": "a", "ports": ["8080:80"], "idle_freeze": 10, "idle_timeout": 20},
            {"image": "a", "idle_freeze": True},  # portless explicit enable must fail
            {"image": "a", "ports": ["8080:80"], "labels": {"vroot.idle_timeout": "abc"}},
        ):
            with self.subTest(bad_cfg=bad_cfg):
                with self.assertRaises(ValueError):
                    vcompose.resolve_service_idle_freeze("svc", bad_cfg, android_ppk=True)

    def test_compose_up_argv_dispatch_under_mock(self):
        with tempfile.TemporaryDirectory(prefix="vc_unit_") as td:
            td_p = Path(td)
            cf = td_p / "docker-compose.yml"
            cf.write_text(
                "services:\n"
                "  web:\n"
                "    image: alpine:latest\n"
                "    ports:\n"
                "      - 18080:80\n"
                "    idle_timeout: 7\n"
                "  worker:\n"
                "    image: alpine:latest\n"
                "    command: sleep 10\n",
                encoding="utf-8",
            )
            calls: list[list[str]] = []

            def fake_run(cmd, **_kw):
                calls.append(list(cmd))
                return mock.Mock(returncode=0)

            with mock.patch.dict(os.environ, {"VROOT_ANDROID_SDK": "36"}):
                with mock.patch.object(vcompose, "CONTAINERS_DIR", td_p / "containers"):
                    with mock.patch.object(vcompose.subprocess, "run", side_effect=fake_run):
                        vcompose.compose_up(cf)

            self.assertEqual(len(calls), 2)
            self.assertIn("--idle-freeze", calls[0])
            idx = calls[0].index("--idle-freeze")
            self.assertEqual(calls[0][idx + 1], "7")
            self.assertNotIn("--idle-freeze", calls[1])


class TestVRootdAutoIdleFreezePolicy(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="vd_unit_"))
        self.sock_path = self.td / "vrootd.sock"
        self.cdir = self.td / "containers"
        self.cdir.mkdir(parents=True, exist_ok=True)
        self.orig_cdir = vrootd.CONTAINERS_DIR
        vrootd.CONTAINERS_DIR = self.cdir
        old_u = os.umask(0o077)
        try:
            self.srv = vrootd.ThreadingUnixHTTPServer(str(self.sock_path), vrootd.DockerAPIHandler)
        finally:
            os.umask(old_u)
        self.thr = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thr.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        vrootd.CONTAINERS_DIR = self.orig_cdir
        shutil.rmtree(self.td, ignore_errors=True)

    def test_create_validation_returns_400(self):
        bad_bodies = [
            ("bad_lbl_val", {"Image": "alpine:latest", "Labels": {"vroot.idle_freeze": True}}),
            ("bad_toggle", {"Image": "alpine:latest", "Labels": {"vroot.idle_freeze": "maybe"}}),
            ("bad_to_zero", {"Image": "alpine:latest", "Labels": {"vroot.idle_timeout": "0"}}),
            ("bad_to_neg", {"Image": "alpine:latest", "Labels": {"vroot.idle_timeout": "-5"}}),
            ("bad_to_bool", {"Image": "alpine:latest", "Labels": {"vroot.idle_timeout": "true"}}),
            ("bad_to_float", {"Image": "alpine:latest", "Labels": {"vroot.idle_timeout": "1.5"}}),
            ("bad_to_max", {"Image": "alpine:latest", "Labels": {"vroot.idle_timeout": "999999"}}),
            ("bad_to_nul", {"Image": "alpine:latest", "Labels": {"vroot.idle_timeout": "10\x00"}}),
            ("portless_force", {"Image": "alpine:latest", "Labels": {"vroot.idle_freeze": "true"}}),
            (
                "multi_tcp_force",
                {
                    "Image": "alpine:latest",
                    "Labels": {"vroot.idle_freeze": "true"},
                    "HostConfig": {
                        "PortBindings": {
                            "80/tcp": [{"HostPort": "19180"}],
                            "443/tcp": [{"HostPort": "19443"}],
                        }
                    },
                },
            ),
            (
                "bad_proto",
                {
                    "Image": "alpine:latest",
                    "HostConfig": {"PortBindings": {"80/sctp": [{"HostPort": "8080"}]}},
                },
            ),
        ]
        for idx, (tag, body) in enumerate(bad_bodies):
            with self.subTest(case=tag):
                st, raw = _unix_http_request(self.sock_path, "POST", f"/containers/create?name=bad{idx}", body)
                self.assertEqual(st, 400, f"{tag}: expected 400, got {st} ({raw!r})")

    def test_start_policy_enforcement_and_opt_out(self):
        specs = [
            (
                "tcp_auto",
                {
                    "Image": "alpine:latest",
                    "HostConfig": {"PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "19081"}]}},
                },
            ),
            (
                "tcp_optout",
                {
                    "Image": "alpine:latest",
                    "Labels": {"vroot.idle_freeze": "false"},
                    "HostConfig": {"PortBindings": {"80/tcp": [{"HostPort": "19082"}]}},
                },
            ),
            (
                "udp_only",
                {
                    "Image": "alpine:latest",
                    "HostConfig": {"PortBindings": {"53/udp": [{"HostPort": "19053"}]}},
                },
            ),
            ("worker", {"Image": "alpine:latest", "Cmd": ["sleep", "5"]}),
            (
                "tcp_custom_to",
                {
                    "Image": "alpine:latest",
                    "Labels": {"vroot.idle_timeout": "11"},
                    "HostConfig": {"PortBindings": {"80/tcp": [{"HostPort": "19083"}]}},
                },
            ),
            (
                "multi_tcp_auto",
                {
                    "Image": "alpine:latest",
                    "HostConfig": {
                        "PortBindings": {
                            "80/tcp": [{"HostPort": "19084"}],
                            "443/tcp": [{"HostPort": "19444"}],
                        }
                    },
                },
            ),
        ]
        for name, body in specs:
            st, raw = _unix_http_request(self.sock_path, "POST", f"/containers/create?name={name}", body)
            self.assertEqual(st, 201, f"create {name}: {raw!r}")

        recorded: dict[str, list[str]] = {}

        def fake_run_vrun(argv, timeout=180):
            idx = argv.index("--name")
            recorded[argv[idx + 1]] = list(argv)
            return 0, ""

        with mock.patch.object(vrootd, "run_vrun", side_effect=fake_run_vrun):
            with mock.patch.dict(os.environ, {"VROOT_ANDROID_SDK": "36", "VROOTD_AUTO_IDLE_FREEZE": "auto"}):
                for name, _ in specs:
                    st, _ = _unix_http_request(self.sock_path, "POST", f"/containers/{name}/start")
                    self.assertEqual(st, 204)
                self.assertIn("--idle-freeze", recorded["tcp_auto"])
                self.assertEqual(recorded["tcp_auto"][recorded["tcp_auto"].index("--idle-freeze") + 1], "30")
                self.assertNotIn("--idle-freeze", recorded["tcp_optout"])
                self.assertNotIn("--idle-freeze", recorded["udp_only"])
                self.assertNotIn("--idle-freeze", recorded["worker"])
                self.assertIn("--idle-freeze", recorded["tcp_custom_to"])
                self.assertEqual(recorded["tcp_custom_to"][recorded["tcp_custom_to"].index("--idle-freeze") + 1], "11")
                self.assertNotIn("--idle-freeze", recorded["multi_tcp_auto"])

            # Explicit daemon policy='on' also skips multi-port TCP safely
            with mock.patch.dict(os.environ, {"VROOT_ANDROID_SDK": "30", "VROOTD_AUTO_IDLE_FREEZE": "on"}):
                st, _ = _unix_http_request(self.sock_path, "POST", "/containers/multi_tcp_auto/start")
                self.assertEqual(st, 204)
                self.assertNotIn("--idle-freeze", recorded["multi_tcp_auto"])

            # Non-PPK SDK (< 31): auto OFF unless daemon policy="on"
            recorded.clear()
            with mock.patch.dict(os.environ, {"VROOT_ANDROID_SDK": "30", "VROOTD_AUTO_IDLE_FREEZE": "auto"}):
                st, _ = _unix_http_request(self.sock_path, "POST", "/containers/tcp_auto/start")
                self.assertEqual(st, 204)
                self.assertNotIn("--idle-freeze", recorded["tcp_auto"])

            with mock.patch.dict(os.environ, {"VROOT_ANDROID_SDK": "30", "VROOTD_AUTO_IDLE_FREEZE": "on", "VROOTD_IDLE_TIMEOUT": "19"}):
                st, _ = _unix_http_request(self.sock_path, "POST", "/containers/tcp_auto/start")
                self.assertEqual(st, 204)
                self.assertIn("--idle-freeze", recorded["tcp_auto"])
                self.assertEqual(recorded["tcp_auto"][recorded["tcp_custom_to"].index("--idle-freeze") + 1 if "--idle-freeze" in recorded.get("tcp_custom_to", []) else recorded["tcp_auto"].index("--idle-freeze") + 1], "19")

            # Daemon policy OFF overrides auto even on API 36
            with mock.patch.dict(os.environ, {"VROOT_ANDROID_SDK": "36", "VROOTD_AUTO_IDLE_FREEZE": "off"}):
                st, _ = _unix_http_request(self.sock_path, "POST", "/containers/tcp_auto/start")
                self.assertEqual(st, 204)
                self.assertNotIn("--idle-freeze", recorded["tcp_auto"])


class TestMultiPortCLIAndPidReuseSafety(unittest.TestCase):
    def test_vrun_cli_rejects_multi_port_idle_freeze(self):
        with self.assertRaises(SystemExit) as ctx:
            vrun.cmd_run(
                argparse.Namespace(
                    image="alpine:latest",
                    name="multi-cli-test",
                    publish=["18080:80", "18443:443"],
                    idle_freeze=10,
                    gpu=False,
                )
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_pid_reuse_foreign_process_never_signaled(self):
        import signal as _sig

        td = Path(tempfile.mkdtemp(prefix="vr_pidreuse_"))
        foreign_proc = None
        try:
            ready_file = td / "foreign.ready"
            sig_file = td / "foreign.signaled"
            foreign_proc = subprocess.Popen([
                sys.executable,
                "-c",
                "import signal, sys, time\n"
                "def on_sig(s, _f):\n"
                "    open(sys.argv[2], 'w').write(str(s))\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, on_sig)\n"
                "open(sys.argv[1], 'w').write('ready')\n"
                "time.sleep(30)\n",
                str(ready_file),
                str(sig_file),
            ])
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not ready_file.exists():
                time.sleep(0.02)
            self.assertTrue(ready_file.exists())

            cdir = td / "containers" / "reused_app"
            cdir.mkdir(parents=True)
            ctl_sock = cdir / "vwake.ctl"
            idle_img = cdir / "idle_ckpt.img"
            ctl_sock.write_text("stale", encoding="utf-8")
            idle_img.write_text("stale", encoding="utf-8")
            st_data = {
                "name": "reused_app",
                "image": "alpine:latest",
                "pid": foreign_proc.pid,
                "upper": str(cdir / "upper"),
                "ckpt_ctl": str(cdir / "ckpt.ctl"),
                "vwake_ctl": str(ctl_sock),
                "idle_freeze": 30,
                "idle_freeze_img": str(idle_img),
            }
            (cdir / "state.json").write_text(json.dumps(st_data), encoding="utf-8")

            self.assertEqual(vrun._collect_container_pids(foreign_proc.pid, cdir, st=st_data), [])
            with mock.patch.object(vrun, "CONTAINERS_DIR", td / "containers"):
                self.assertTrue(vrun._stop_one_container("reused_app"))
                self.assertFalse(ctl_sock.exists())
                self.assertFalse(idle_img.exists())
                self.assertIsNone(foreign_proc.poll())
                self.assertFalse(sig_file.exists())

                self.assertTrue(vrun._rm_one_container("reused_app", force=False))
                self.assertFalse(cdir.exists())
                self.assertIsNone(foreign_proc.poll())
                self.assertFalse(sig_file.exists())
        finally:
            if foreign_proc is not None and foreign_proc.poll() is None:
                try:
                    os.kill(foreign_proc.pid, _sig.SIGKILL)
                except OSError:
                    pass
                foreign_proc.wait(timeout=3)
            shutil.rmtree(td, ignore_errors=True)


class TestOrchestratorIdleFreezeE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_dir = Path(tempfile.mkdtemp(prefix="vr_e2e_bin_"))
        cls.srv_bin = cls.build_dir / "srv"
        cls.worker_bin = cls.build_dir / "worker"
        cls.bins_ok = _compile_static_bin(TINY_TCP_SRV_C, cls.srv_bin) and _compile_static_bin(
            TINY_WORKER_C, cls.worker_bin
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build_dir, ignore_errors=True)

    def _stage_local_image(self, store_dir: Path, repo: str, bin_path: Path, cmd: list[str]) -> None:
        key = vrun.image_key(repo, "latest")
        img_dir = store_dir / "images" / key
        rootfs = img_dir / "rootfs"
        (rootfs / "tmp").mkdir(parents=True, exist_ok=True)
        os.chmod(rootfs / "tmp", 0o777)
        dst = rootfs / bin_path.name
        shutil.copy2(bin_path, dst)
        os.chmod(dst, 0o755)
        (img_dir / "meta.json").write_text(
            json.dumps({"ref": f"{repo}:latest", "config": {"Cmd": cmd, "WorkingDir": "/"}}),
            encoding="utf-8",
        )

    def _wait_for_frozen(self, ctl_sock: Path, timeout: float = 12.0) -> dict[str, str]:
        deadline = time.monotonic() + timeout
        last = {}
        while time.monotonic() < deadline:
            try:
                raw = vrun._vwake_ctl_send(ctl_sock, "STATUS\n", timeout=1.0)
                st = _parse_status(raw)
                last = st
                if st.get("state") == "FROZEN" and st.get("child_pid") == "-1" and st.get("tree_procs") == "0":
                    return st
            except OSError:
                pass
            time.sleep(0.15)
        raise AssertionError(f"container did not reach FROZEN state in {timeout}s (last={last})")

    def _ping_tcp(self, port: int, timeout: float = 10.0) -> str:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        try:
            s.settimeout(timeout)
            s.sendall(b"PING\n")
            buf = bytearray()
            while b"\n" not in buf:
                chunk = s.recv(1024)
                if not chunk:
                    break
                buf.extend(chunk)
            return buf.decode("utf-8", errors="replace").strip()
        finally:
            s.close()

    def test_e2e_vcompose_auto_idle_freeze_wake_and_clean_down(self):
        if not self.bins_ok:
            self.skipTest("vroot/vwake/clang unavailable")
        store_dir = Path(tempfile.mkdtemp(prefix="vr_"))
        try:
            self._stage_local_image(store_dir, "test/tcpsrv", self.srv_bin, ["/srv", "8080"])
            self._stage_local_image(store_dir, "test/worker", self.worker_bin, ["/worker"])
            ext_port = _free_tcp_port()
            cf = store_dir / "docker-compose.yml"
            cf.write_text(
                "services:\n"
                "  web:\n"
                "    image: test/tcpsrv:latest\n"
                "    ports:\n"
                f"      - {ext_port}:8080\n"
                "    idle_timeout: 1\n"
                "  worker:\n"
                "    image: test/worker:latest\n",
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["VROOT_STORE_DIR"] = str(store_dir)
            env["VROOT_ANDROID_SDK"] = "36"

            up_res = subprocess.run(
                [sys.executable, str(REPO_ROOT / "vcompose.py"), "-f", str(cf), "up"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(up_res.returncode, 0, f"compose up failed: {up_res.stdout}\n{up_res.stderr}")
            self.assertIn("Auto/explicit --idle-freeze 1s enabled for 'web'", up_res.stdout)

            web_cdir = store_dir / "containers" / "web"
            worker_cdir = store_dir / "containers" / "worker"
            web_st = json.loads((web_cdir / "state.json").read_text(encoding="utf-8"))
            worker_st = json.loads((worker_cdir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(web_st.get("idle_freeze"), 1)
            self.assertEqual(worker_st.get("idle_freeze"), 0)
            self.assertEqual(worker_st.get("vwake_ctl"), "")
            ctl_sock = Path(web_st["vwake_ctl"])

            # 1. Cold-wake on first TCP request
            self.assertEqual(self._ping_tcp(ext_port), "PONG 1")
            # 2. Wait for automatic idle-freeze -> 0 container procs
            st_frozen = self._wait_for_frozen(ctl_sock)
            self.assertGreaterEqual(int(st_frozen.get("freezes", "0")), 1)
            # 3. Warm-wake on second TCP request preserves state counter (PONG 2!)
            self.assertEqual(self._ping_tcp(ext_port), "PONG 2")
            st_woken = _parse_status(vrun._vwake_ctl_send(ctl_sock, "STATUS\n", timeout=2.0))
            self.assertGreaterEqual(int(st_woken.get("wakes", "0")), 2)

            # 4. Clean teardown via vcompose down -> ZERO_PROCS + no leftover idle-freeze artifacts
            down_res = subprocess.run(
                [sys.executable, str(REPO_ROOT / "vcompose.py"), "-f", str(cf), "down"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(down_res.returncode, 0, f"compose down failed: {down_res.stdout}\n{down_res.stderr}")
            self.assertEqual(_procs_matching_marker(str(store_dir)), [])
            for artifact in ("vwake.ctl", "idle_ckpt.img", "ckpt.ctl", "ckpt.ctl.done"):
                self.assertFalse((web_cdir / artifact).exists(), f"stale {artifact} remained")
            self.assertFalse(ctl_sock.exists())
        finally:
            for pid in _procs_matching_marker(str(store_dir)):
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass
            shutil.rmtree(store_dir, ignore_errors=True)

    def test_e2e_vrootd_auto_idle_freeze_wake_and_clean_stop(self):
        if not self.bins_ok:
            self.skipTest("vroot/vwake/clang unavailable")
        store_dir = Path(tempfile.mkdtemp(prefix="vr_"))
        sock_path = store_dir / "vrootd.sock"
        daemon_proc = None
        try:
            self._stage_local_image(store_dir, "test/tcpsrv", self.srv_bin, ["/srv", "8080"])
            ext_port = _free_tcp_port()
            dns_port = _free_tcp_port()
            env = os.environ.copy()
            env["VROOT_STORE_DIR"] = str(store_dir)
            env["VROOT_ANDROID_SDK"] = "36"
            env["VROOTD_AUTO_IDLE_FREEZE"] = "auto"

            daemon_proc = subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "vrootd.py"), "--socket", str(sock_path), "--dns-port", str(dns_port)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if daemon_proc.poll() is not None:
                    out = daemon_proc.stdout.read() if daemon_proc.stdout else ""
                    raise AssertionError(f"vrootd exited early: {out}")
                if sock_path.exists():
                    try:
                        st, _ = _unix_http_request(sock_path, "GET", "/_ping")
                        if st == 200:
                            break
                    except OSError:
                        pass
                time.sleep(0.05)

            body = {
                "Image": "test/tcpsrv:latest",
                "Labels": {"vroot.idle_timeout": "1"},
                "HostConfig": {
                    "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(ext_port)}]}
                },
            }
            st_c, raw_c = _unix_http_request(sock_path, "POST", "/containers/create?name=apiweb", body)
            self.assertEqual(st_c, 201, raw_c)

            st_s, raw_s = _unix_http_request(sock_path, "POST", "/containers/apiweb/start")
            self.assertEqual(st_s, 204, raw_s)

            cdir = store_dir / "containers" / "apiweb"
            cst = json.loads((cdir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(cst.get("idle_freeze"), 1)
            ctl_sock = Path(cst["vwake_ctl"])

            self.assertEqual(self._ping_tcp(ext_port), "PONG 1")
            st_frozen = self._wait_for_frozen(ctl_sock)
            self.assertGreaterEqual(int(st_frozen.get("freezes", "0")), 1)
            self.assertEqual(self._ping_tcp(ext_port), "PONG 2")

            st_stop, _ = _unix_http_request(sock_path, "POST", "/containers/apiweb/stop")
            self.assertEqual(st_stop, 204)
            self.assertEqual(_procs_matching_marker(str(store_dir / "containers")), [])
            for artifact in ("vwake.ctl", "idle_ckpt.img", "ckpt.ctl", "ckpt.ctl.done"):
                self.assertFalse((cdir / artifact).exists(), f"stale {artifact} remained")

            st_del, _ = _unix_http_request(sock_path, "DELETE", "/containers/apiweb")
            self.assertEqual(st_del, 204)
            self.assertFalse(cdir.exists())
        finally:
            if daemon_proc is not None:
                daemon_proc.terminate()
                try:
                    daemon_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon_proc.kill()
                    daemon_proc.wait(timeout=3)
                if daemon_proc.stdout is not None:
                    daemon_proc.stdout.close()
            for pid in _procs_matching_marker(str(store_dir)):
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass
            shutil.rmtree(store_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
