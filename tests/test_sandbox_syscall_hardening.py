#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Cicilan 1 (v4.2.3 prep): Regression tests for sandbox syscall hardening:
#   1. socket() domain allowlist (AF_UNIX, AF_INET, AF_INET6, AF_NETLINK+NETLINK_ROUTE only)
#      + socketpair(AF_UNIX) + tighter --no-net netlink protocol check.
#   2. Target-PID guards: move_pages / migrate_pages hard-denied; sched_setattr &
#      ioprio_set mediated by supervisor (self/in-sandbox OK, external PID & IOPRIO_WHO_USER -EPERM).
#   3. get_robust_list() locked to arg0 == 0 self-only (-EPERM for any arg0 != 0).
# Run with: python3 -m unittest tests/test_sandbox_syscall_hardening.py -v
import json
import os
import shutil
import signal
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


PROBE_C = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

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

#ifndef __NR_ioprio_set
#define __NR_ioprio_set 30
#endif
#ifndef __NR_close
#define __NR_close 57
#endif
#ifndef __NR_pipe2
#define __NR_pipe2 59
#endif
#ifndef __NR_read
#define __NR_read 63
#endif
#ifndef __NR_write
#define __NR_write 64
#endif
#ifndef __NR_exit
#define __NR_exit 93
#endif
#ifndef __NR_exit_group
#define __NR_exit_group 94
#endif
#ifndef __NR_get_robust_list
#define __NR_get_robust_list 100
#endif
#ifndef __NR_getpid
#define __NR_getpid 172
#endif
#ifndef __NR_socket
#define __NR_socket 198
#endif
#ifndef __NR_socketpair
#define __NR_socketpair 199
#endif
#ifndef __NR_clone
#define __NR_clone 220
#endif
#ifndef __NR_migrate_pages
#define __NR_migrate_pages 238
#endif
#ifndef __NR_move_pages
#define __NR_move_pages 239
#endif
#ifndef __NR_wait4
#define __NR_wait4 260
#endif
#ifndef __NR_sched_setattr
#define __NR_sched_setattr 274
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif

struct k_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

struct k_sched_attr {
    uint32_t size;
    uint32_t sched_policy;
    uint64_t sched_flags;
    int32_t  sched_nice;
    uint32_t sched_priority;
    uint64_t sched_runtime;
    uint64_t sched_deadline;
    uint64_t sched_period;
    uint32_t util_min;
    uint32_t util_max;
};

static int slen(const char *s) { int n = 0; while (s && s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static long parse_i64(const char *s) {
    long v = 0;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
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
static void put_kv(const char *k, long v) {
    put_str(k); put_str("="); put_i64(v); put_str(" ");
}

static long do_sock(int dom, int type, int proto) {
    long r = sc6(__NR_socket, dom, type, proto, 0, 0, 0);
    if (r >= 0) sc6(__NR_close, r, 0, 0, 0, 0, 0);
    return r;
}

int probe_main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *mode = argv[1];
    long ext_pid = parse_i64(argv[2]);
    long ext_pgrp = parse_i64(argv[3]);

    if (streq(mode, "host_rl0")) {
        void *h = NULL;
        size_t l = 0;
        (void)sc6(__NR_get_robust_list, 0, (long)&h, (long)&l, 0, 0, 0);
        return 0;
    }
    if (streq(mode, "host_movep")) {
        (void)sc6(__NR_move_pages, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    if (streq(mode, "host_migp")) {
        (void)sc6(__NR_migrate_pages, 0, 0, 0, 0, 0, 0);
        return 0;
    }

    // 1. Socket domain & netlink protocol checks
    long r_unix = do_sock(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
    long r_inet4 = do_sock(2 /* AF_INET */, 1, 0);
    long r_inet6 = do_sock(10 /* AF_INET6 */, 1, 0);
    long r_nl_route = do_sock(16 /* AF_NETLINK */, 2 /* SOCK_DGRAM */, 0 /* NETLINK_ROUTE */);
    long r_nl_uevent = do_sock(16 /* AF_NETLINK */, 2, 15 /* NETLINK_KOBJECT_UEVENT */);
    long r_nl_genl = do_sock(16 /* AF_NETLINK */, 2, 16 /* NETLINK_GENERIC */);
    long r_packet = do_sock(17 /* AF_PACKET */, 3 /* SOCK_RAW */, 0);
    long r_alg = do_sock(38 /* AF_ALG */, 5 /* SOCK_SEQPACKET */, 0);
    long r_vsock = do_sock(40 /* AF_VSOCK */, 1, 0);
    int sp_fds[2] = { -1, -1 };
    long r_spair = sc6(__NR_socketpair, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, (long)sp_fds, 0, 0);
    if (r_spair == 0) {
        sc6(__NR_close, sp_fds[0], 0, 0, 0, 0, 0);
        sc6(__NR_close, sp_fds[1], 0, 0, 0, 0, 0);
    }

    // 2. move_pages / migrate_pages hard-denied; openat2 opens "/" cleanly (never -EPERM)
    long r_movep = sc6(__NR_move_pages, 0, 0, 0, 0, 0, 0);
    long r_migp = sc6(__NR_migrate_pages, 0, 0, 0, 0, 0, 0);
    struct k_open_how oh;
    k_bzero(&oh, sizeof(oh));
    long r_oa2 = sc6(__NR_openat2, -100, (long)"/", (long)&oh, sizeof(oh), 0, 0);
    if (r_oa2 >= 0) sc6(__NR_close, r_oa2, 0, 0, 0, 0, 0);

    // 3. get_robust_list self-only (arg0 == 0 allowed; arg0 != 0 -> -EPERM)
    long self_pid = sc6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    void *rl_head = NULL;
    size_t rl_len = 0;
    long r_rl0 = sc6(__NR_get_robust_list, 0, (long)&rl_head, (long)&rl_len, 0, 0, 0);
    long r_rl1 = sc6(__NR_get_robust_list, 1, (long)&rl_head, (long)&rl_len, 0, 0, 0);
    long r_rl_self = sc6(__NR_get_robust_list, self_pid, (long)&rl_head, (long)&rl_len, 0, 0, 0);
    long r_rl_ext = sc6(__NR_get_robust_list, ext_pid, (long)&rl_head, (long)&rl_len, 0, 0, 0);

    // 4. sched_setattr & ioprio_set (self + live in-container child allowed; external PID/pgrp & USER denied)
    struct k_sched_attr sa;
    k_bzero(&sa, sizeof(sa));
    sa.size = 56;
    sa.sched_policy = 0; // SCHED_NORMAL
    sa.sched_nice = 0;
    long r_sa_self = sc6(__NR_sched_setattr, 0, (long)&sa, 0, 0, 0, 0);
    long r_sa_1 = sc6(__NR_sched_setattr, 1, (long)&sa, 0, 0, 0, 0);
    long r_sa_ext = sc6(__NR_sched_setattr, ext_pid, (long)&sa, 0, 0, 0, 0);

    int prio = (2 << 13) | 4; // IOPRIO_CLASS_BE, level 4
    long r_io_self = sc6(__NR_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, prio, 0, 0, 0);
    long r_io_user = sc6(__NR_ioprio_set, 3 /* IOPRIO_WHO_USER */, 0, prio, 0, 0, 0);
    long r_io_1 = sc6(__NR_ioprio_set, 1, 1, prio, 0, 0, 0);
    long r_io_ext = sc6(__NR_ioprio_set, 1, ext_pid, prio, 0, 0, 0);
    long r_io_pgrp_ext = sc6(__NR_ioprio_set, 2 /* IOPRIO_WHO_PGRP */, ext_pgrp, prio, 0, 0, 0);

    long r_sa_child = -999;
    long r_io_child = -999;
    if (streq(mode, "sbx")) {
        int p1[2], p2[2];
        if (sc6(__NR_pipe2, (long)p1, O_CLOEXEC, 0, 0, 0, 0) == 0 &&
            sc6(__NR_pipe2, (long)p2, O_CLOEXEC, 0, 0, 0, 0) == 0) {
            long cpid = sc6(__NR_clone, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
            if (cpid == 0) {
                sc6(__NR_close, p1[0], 0, 0, 0, 0, 0);
                sc6(__NR_close, p2[1], 0, 0, 0, 0, 0);
                sc6(__NR_write, p1[1], (long)"R", 1, 0, 0, 0);
                char b = 0;
                sc6(__NR_read, p2[0], (long)&b, 1, 0, 0, 0);
                sc6(__NR_exit, 0, 0, 0, 0, 0, 0);
            }
            sc6(__NR_close, p1[1], 0, 0, 0, 0, 0);
            sc6(__NR_close, p2[0], 0, 0, 0, 0, 0);
            char ready = 0;
            sc6(__NR_read, p1[0], (long)&ready, 1, 0, 0, 0);
            r_sa_child = sc6(__NR_sched_setattr, cpid, (long)&sa, 0, 0, 0, 0);
            r_io_child = sc6(__NR_ioprio_set, 1, cpid, prio, 0, 0, 0);
            sc6(__NR_write, p2[1], (long)"G", 1, 0, 0, 0);
            sc6(__NR_close, p1[0], 0, 0, 0, 0, 0);
            sc6(__NR_close, p2[1], 0, 0, 0, 0, 0);
            int st = 0;
            sc6(__NR_wait4, cpid, (long)&st, 0, 0, 0, 0);
        }
    }

    put_kv("unix", r_unix);
    put_kv("inet4", r_inet4);
    put_kv("inet6", r_inet6);
    put_kv("nl_route", r_nl_route);
    put_kv("nl_uevent", r_nl_uevent);
    put_kv("nl_genl", r_nl_genl);
    put_kv("packet", r_packet);
    put_kv("alg", r_alg);
    put_kv("vsock", r_vsock);
    put_kv("spair", r_spair);
    put_kv("movep", r_movep);
    put_kv("migp", r_migp);
    put_kv("oa2", r_oa2);
    put_kv("rl0", r_rl0);
    put_kv("rl1", r_rl1);
    put_kv("rl_self", r_rl_self);
    put_kv("rl_ext", r_rl_ext);
    put_kv("sa_self", r_sa_self);
    put_kv("sa_1", r_sa_1);
    put_kv("sa_ext", r_sa_ext);
    put_kv("sa_child", r_sa_child);
    put_kv("io_self", r_io_self);
    put_kv("io_user", r_io_user);
    put_kv("io_1", r_io_1);
    put_kv("io_ext", r_io_ext);
    put_kv("io_pgrp_ext", r_io_pgrp_ext);
    put_kv("io_child", r_io_child);
    put_str("\n");
    return 0;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #94\n"
    "  svc #0\n"
);
"""


def _parse_kv(s):
    out = {}
    for tok in s.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = int(v)
    return out


class TestSandboxSyscallHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_sbxh_"))
        cls.rootfs = cls.td / "rootfs"
        for d in ("tmp", "etc", "dev", "proc", "bin"):
            (cls.rootfs / d).mkdir(parents=True, exist_ok=True)
        cls.probe_bin = cls.rootfs / "bin" / "probe"
        cc = _find_cc()
        if cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(PROBE_C, encoding="utf-8")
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
            cls._host_sigsys = {
                name: cls._detect_host_sigsys(mode)
                for name, mode in (
                    ("movep", "host_movep"),
                    ("migp", "host_migp"),
                    ("rl0", "host_rl0"),
                )
            }
        else:
            cls.probe_bin = None
            cls._host_sigsys = {}

    @classmethod
    def _detect_host_sigsys(cls, mode):
        r = subprocess.run(
            [str(cls.probe_bin), mode, "0", "0"],
            capture_output=True, text=True, timeout=5,
        )
        return r.returncode == -signal.SIGSYS

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_probe(self, mode, flags, backend=None):
        if not self.probe_bin or not VROOT_BIN.exists():
            self.skipTest("vroot binary or C compiler unavailable")
        upper = Path(tempfile.mkdtemp(dir=str(self.td), prefix="up_"))
        meta = Path(tempfile.mkdtemp(dir=str(self.td), prefix="md_"))
        env = dict(os.environ)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        else:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        # Keep the test runner itself as live same-UID external host PID/PGID
        ext_pid = str(os.getpid())
        ext_pgrp = str(os.getpgrp())
        cmd = [
            str(VROOT_BIN), "--upper", str(upper), "--meta-dir", str(meta),
            *flags, str(self.rootfs), "/bin/probe", mode, ext_pid, ext_pgrp,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=25)
            self.assertEqual(r.returncode, 0, f"flags={flags} backend={backend} stderr={r.stderr!r}")
            return _parse_kv(r.stdout)
        finally:
            shutil.rmtree(upper, ignore_errors=True)
            shutil.rmtree(meta, ignore_errors=True)

    def _assert_sandbox_common(self, kv, no_net=False, check_supervisor=True):
        # Item 1: socket() domain & NETLINK_ROUTE restriction
        self.assertGreaterEqual(kv["unix"], 0, kv)
        self.assertEqual(kv["spair"], 0, kv)
        # AF_NETLINK + NETLINK_ROUTE must NOT be blocked by our -EPERM/-EACCES filter
        self.assertNotIn(kv["nl_route"], (-1, -13), kv)
        if no_net:
            self.assertEqual(kv["inet4"], -13, kv)
            self.assertEqual(kv["inet6"], -13, kv)
            self.assertEqual(kv["nl_uevent"], -13, kv)
            self.assertEqual(kv["nl_genl"], -13, kv)
            self.assertEqual(kv["packet"], -13, kv)
            self.assertEqual(kv["alg"], -13, kv)
            self.assertEqual(kv["vsock"], -13, kv)
        else:
            self.assertGreaterEqual(kv["inet4"], 0, kv)
            self.assertGreaterEqual(kv["inet6"], 0, kv)
            self.assertEqual(kv["nl_uevent"], -1, kv)
            self.assertEqual(kv["nl_genl"], -1, kv)
            self.assertEqual(kv["packet"], -1, kv)
            self.assertEqual(kv["alg"], -1, kv)
            self.assertEqual(kv["vsock"], -1, kv)

        # Item 2: move_pages / migrate_pages + sched_setattr / ioprio_set
        # Note: Android Zygote seccomp installs SECCOMP_RET_TRAP (higher precedence
        # than vroot's SECCOMP_RET_ERRNO) on move_pages, migrate_pages, and
        # get_robust_list, so vroot's SIGSYS dispatcher returns -ENOSYS (-38) there
        # instead of -EPERM (-1). Require exact -EPERM (and rl0==0) whenever the
        # host environment does not pre-trap those syscalls with SIGSYS.
        if self._host_sigsys.get("movep"):
            self.assertIn(kv["movep"], (-1, -38), kv)
        else:
            self.assertEqual(kv["movep"], -1, kv)
        if self._host_sigsys.get("migp"):
            self.assertIn(kv["migp"], (-1, -38), kv)
        else:
            self.assertEqual(kv["migp"], -1, kv)
        # openat2 is emulated/mediated safely (returns valid FD >= 0 on "/", NEVER -EPERM)
        self.assertGreaterEqual(kv["oa2"], 0, kv)
        # Supervisor-mediated target-PID checks (sched_setattr & ioprio_set) only
        # apply under --sandbox / --sandbox-strict, not pure-cBPF --hardened Fast Mode.
        if check_supervisor:
            self.assertEqual(kv["sa_self"], 0, kv)
            self.assertEqual(kv["sa_1"], -1, kv)
            self.assertEqual(kv["sa_ext"], -1, kv)
            self.assertEqual(kv["sa_child"], 0, kv)
            self.assertEqual(kv["io_self"], 0, kv)
            self.assertEqual(kv["io_user"], -1, kv)
            self.assertEqual(kv["io_1"], -1, kv)
            self.assertEqual(kv["io_ext"], -1, kv)
            self.assertEqual(kv["io_pgrp_ext"], -1, kv)
            self.assertEqual(kv["io_child"], 0, kv)

        # Item 3: get_robust_list self-only (arg0 == 0)
        if self._host_sigsys.get("rl0"):
            self.assertIn(kv["rl0"], (0, -38), kv)
            self.assertIn(kv["rl1"], (-1, -38), kv)
            self.assertIn(kv["rl_self"], (-1, -38), kv)
            self.assertIn(kv["rl_ext"], (-1, -38), kv)
        else:
            self.assertEqual(kv["rl0"], 0, kv)
            self.assertEqual(kv["rl1"], -1, kv)
            self.assertEqual(kv["rl_self"], -1, kv)
            self.assertEqual(kv["rl_ext"], -1, kv)

    def test_sandbox_and_strict_both_backends(self):
        backends = _sandbox_backends()
        if not backends:
            self.skipTest("no sandbox backend supported on this kernel")
        for be in backends:
            for flags in (["--sandbox"], ["--sandbox-strict"]):
                with self.subTest(backend=be, flags=flags):
                    kv = self._run_probe("sbx", flags, backend=be)
                    self._assert_sandbox_common(kv, no_net=False, check_supervisor=True)
            with self.subTest(backend=be, flags=["--sandbox-strict", "--no-net"]):
                kv = self._run_probe("sbx", ["--sandbox-strict", "--no-net"], backend=be)
                self._assert_sandbox_common(kv, no_net=True, check_supervisor=True)

    def test_hardened_fast_mode_socket_and_robust_list(self):
        kv = self._run_probe("hardened", ["--hardened"])
        self._assert_sandbox_common(kv, no_net=False, check_supervisor=False)

        kv_nn = self._run_probe("hardened", ["--hardened", "--no-net"])
        self._assert_sandbox_common(kv_nn, no_net=True, check_supervisor=False)


if __name__ == "__main__":
    unittest.main()
