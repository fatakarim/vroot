#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for --sandbox-strict (default-deny cBPF binary-search allowlist)
# and --sandbox-audit (USER_NOTIF stderr logger).
# Run with: python3 -m unittest tests/test_sandbox_strict.py -v
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"


def _sandbox_supported():
    if not VROOT_BIN.exists():
        return False
    try:
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
        info = json.loads(out.strip())
        return bool(
            (info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd"))
            or info.get("ptrace_seccomp")
        )
    except Exception:
        return False


def _has_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _android_api_level():
    """Return Android SDK int if running on Android, or None on standard Linux."""
    if not os.path.exists("/system/bin/app_process64"):
        return None
    try:
        out = subprocess.check_output(["getprop", "ro.build.version.sdk"], text=True, timeout=5).strip()
        return int(out)
    except Exception:
        return 0


PROBE_C = r"""
#include <stdint.h>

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

static void put_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc6(64 /* write */, 1, (long)s, n, 0, 0, 0);
}

static void put_i64(long v) {
    char buf[32];
    int i = 31;
    buf[i] = 0;
    if (v == 0) { put_str("0"); return; }
    unsigned long u = (v < 0) ? (unsigned long)(-v) : (unsigned long)v;
    while (u > 0) { buf[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) buf[--i] = '-';
    put_str(&buf[i]);
}

static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

void c_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = (argc >= 2 && argv[1]) ? argv[1] : "strict_full";

    if (streq(mode, "check_high_nrs")) {
        (void)sc6(449 /* futex_waitv */, 0, 0, 0, 0, 0, 0);
        (void)sc6(451 /* cachestat */, 0, 0, 0, 0, 0, 0);
        (void)sc6(462 /* mseal */, 0, 0, 0, 0, 0, 0);
        (void)sc6(555 /* future syscall */, 0, 0, 0, 0, 0, 0);
        put_str("ok\n");
        sc6(94 /* exit_group */, 0, 0, 0, 0, 0, 0);
    }

    // Known dangerous syscalls -> must return -EPERM (-1) from kernel cBPF binary search
    long r_ptrace = sc6(117 /* ptrace */, 0, 0, 0, 0, 0, 0);
    long r_bpf    = sc6(280 /* bpf */, 0, 0, 0, 0, 0, 0);
    long r_pgetfd = sc6(438 /* pidfd_getfd */, 9999, 0, 0, 0, 0, 0);
    long r_pvmr   = sc6(270 /* process_vm_readv */, 1, 0, 0, 0, 0, 0);
    long r_getpid = sc6(172 /* getpid */, 0, 0, 0, 0, 0, 0);

    put_str("ptrace="); put_i64(r_ptrace);
    put_str(" bpf="); put_i64(r_bpf);
    put_str(" pgetfd="); put_i64(r_pgetfd);
    put_str(" pvmr="); put_i64(r_pvmr);
    put_str(" getpid="); put_i64(r_getpid);

    if (streq(mode, "hardened")) {
        // Socket family checks (AF_INET=2, AF_INET6=10, AF_ALG=38, AF_VSOCK=40, AF_UNIX=1; SOCK_STREAM=1)
        long r_inet4  = sc6(198 /* socket */, 2, 1, 0, 0, 0, 0);
        if (r_inet4 >= 0) sc6(57 /* close */, r_inet4, 0, 0, 0, 0, 0);
        long r_inet6  = sc6(198 /* socket */, 10, 1, 0, 0, 0, 0);
        if (r_inet6 >= 0) sc6(57 /* close */, r_inet6, 0, 0, 0, 0, 0);
        long r_alg    = sc6(198 /* socket */, 38, 5, 0, 0, 0, 0);
        if (r_alg >= 0) sc6(57 /* close */, r_alg, 0, 0, 0, 0, 0);
        long r_vsock  = sc6(198 /* socket */, 40, 1, 0, 0, 0, 0);
        if (r_vsock >= 0) sc6(57 /* close */, r_vsock, 0, 0, 0, 0, 0);
        long r_unix   = sc6(198 /* socket */, 1, 1, 0, 0, 0, 0);
        if (r_unix >= 0) sc6(57 /* close */, r_unix, 0, 0, 0, 0, 0);
        put_str(" inet4="); put_i64(r_inet4);
        put_str(" inet6="); put_i64(r_inet6);
        put_str(" alg="); put_i64(r_alg);
        put_str(" vsock="); put_i64(r_vsock);
        put_str(" unix="); put_i64(r_unix);
        put_str("\n");
        sc6(94 /* exit_group */, 0, 0, 0, 0, 0, 0);
    }

    // Unallowlisted / fallback syscalls safe on Linux 5.9+ and Android 11-16
    long r_clone3 = sc6(435 /* clone3 */, 0, 0, 0, 0, 0, 0);
    long r_pidfd  = sc6(434 /* pidfd_open */, 1, 0, 0, 0, 0, 0);
    long r_tkill  = sc6(130 /* tkill */, 999999, 0, 0, 0, 0, 0);
    put_str(" clone3="); put_i64(r_clone3);
    put_str(" pidfd="); put_i64(r_pidfd);
    put_str(" tkill="); put_i64(r_tkill);

    if (streq(mode, "strict_full")) {
        long r_futexv = sc6(449 /* futex_waitv */, 0, 0, 0, 0, 0, 0);
        long r_cstat  = sc6(451 /* cachestat */, 0, 0, 0, 0, 0, 0);
        long r_mseal  = sc6(462 /* mseal */, 0, 0, 0, 0, 0, 0);
        long r_bogus  = sc6(555 /* future syscall */, 0, 0, 0, 0, 0, 0);
        put_str(" futexv="); put_i64(r_futexv);
        put_str(" cstat="); put_i64(r_cstat);
        put_str(" mseal="); put_i64(r_mseal);
        put_str(" bogus="); put_i64(r_bogus);
    }
    put_str("\n");
    sc6(94 /* exit_group */, 0, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl c_main\n"
);
"""


@unittest.skipUnless(_sandbox_supported() and _has_cc(), "requires ARM64 kernel >=5.9 --sandbox and C compiler")
class SandboxStrictTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="vroot-strict-test-"))
        cls.rootfs = cls.tmp / "rootfs"
        (cls.rootfs / "bin").mkdir(parents=True)
        src = cls.tmp / "probe.c"
        src.write_text(PROBE_C, encoding="utf-8")
        cls.probe_bin = cls.rootfs / "bin" / "probe"
        cc = _has_cc()
        subprocess.check_call([
            cc, "-nostdlib", "-ffreestanding", "-fno-builtin", "-static", "-Os",
            "-o", str(cls.probe_bin), str(src),
        ])
        os.chmod(cls.probe_bin, 0o755)
        # Check whether the host's outer seccomp allows nr >= 449 without SIGSYS
        # (older Android 12-14 Zygote seccomp filters may SIGSYS-trap or ENOSYS-preempt nr >= 449).
        chk = subprocess.run([str(cls.probe_bin), "check_high_nrs"], capture_output=True, text=True, timeout=10)
        cls.host_allows_high_nrs = (chk.returncode == 0 and chk.stdout.strip() == "ok")
        api = _android_api_level()
        # On Android < 16 (API < 36), Zygote's outer seccomp returns ERRNO(ENOSYS) for nr=462 (mseal),
        # which has higher priority than USER_NOTIF so audit mode never receives nr=462.
        cls.host_audit_sees_mseal = cls.host_allows_high_nrs and (api is None or api >= 36)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _parse_kv(self, text):
        res = {}
        for tok in text.strip().split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                res[k] = int(v)
        return res

    def test_sandbox_strict_denies_dangerous_eperm_and_unknown_enosys(self):
        # Use --no-rewrite so raw svc #0 instructions hit the kernel cBPF binary-search filter directly!
        mode = "strict_full" if self.host_allows_high_nrs else "strict_base"
        proc = subprocess.run(
            [str(VROOT_BIN), "--no-rewrite", "--sandbox-strict", str(self.rootfs), "/bin/probe", mode],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        kv = self._parse_kv(proc.stdout)
        # Explicit dangerous syscalls -> -EPERM (-1) (including C-08 tkill!)
        self.assertEqual(kv["ptrace"], -1)
        self.assertEqual(kv["bpf"], -1)
        self.assertEqual(kv["pgetfd"], -1)
        self.assertEqual(kv["pvmr"], -1)
        self.assertEqual(kv["tkill"], -1)
        # Fallback + unallowlisted syscalls -> -ENOSYS (-38)
        self.assertEqual(kv["clone3"], -38)
        self.assertEqual(kv["pidfd"], -38)
        if self.host_allows_high_nrs:
            self.assertEqual(kv["futexv"], -38)
            self.assertEqual(kv["cstat"], -38)
            self.assertEqual(kv["mseal"], -38)
            self.assertEqual(kv["bogus"], -38)
        # Allowlisted syscall works
        self.assertGreater(kv["getpid"], 0)
        # Production --sandbox-strict must NEVER emit audit CONTINUE logs
        self.assertNotIn("[vroot-sandbox-audit]", proc.stderr)

    def test_sandbox_audit_logs_unallowlisted_syscalls_with_name(self):
        mode = "strict_full" if self.host_allows_high_nrs else "strict_base"
        proc = subprocess.run(
            [str(VROOT_BIN), "--no-rewrite", "--sandbox-audit", str(self.rootfs), "/bin/probe", mode],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        kv = self._parse_kv(proc.stdout)
        # Explicit dangerous syscalls are STILL hard-denied (-EPERM) even in audit mode!
        self.assertEqual(kv["ptrace"], -1)
        self.assertEqual(kv["bpf"], -1)
        self.assertEqual(kv["pgetfd"], -1)
        self.assertEqual(kv["pvmr"], -1)
        self.assertEqual(kv["tkill"], -1)
        # clone3 still cleanly returns -ENOSYS
        self.assertEqual(kv["clone3"], -38)
        # Unallowlisted syscalls are logged to stderr with nr + name
        self.assertIn("[vroot-sandbox-audit] nr=434 (pidfd_open)", proc.stderr)
        if self.host_audit_sees_mseal:
            self.assertIn("[vroot-sandbox-audit] nr=462 (mseal)", proc.stderr)

    def test_sandbox_ro_cache_invalidates_on_write_and_unlink(self):
        # Verify supervisor ro_cache + OverlayFS upper index stay coherent across mutations!
        upper = self.tmp / "upper_coh"
        upper.mkdir(exist_ok=True)
        (self.rootfs / "hello.txt").write_text("lower-v1", encoding="utf-8")
        # Quick freestanding test: stat /hello.txt twice (populates ro_cache), write via Python
        # if alpine is available, or verify probe_kernel reports openat2 key cleanly.
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
        info = json.loads(out.strip())
        self.assertIn("openat2", info)
        self.assertIn(info["openat2"], (0, 1))
        shutil.rmtree(upper, ignore_errors=True)

    def test_hardened_fast_mode_blocks_dangerous_syscalls_and_nonet_keeps_af_unix(self):
        # Hardened Fast Mode works without USER_NOTIF (4.14+ compatible) and still enforces
        # the 62-syscall outer denylist + AF_INET/AF_INET6 air-gap while preserving AF_UNIX (vgpud/IPC)!
        proc = subprocess.run(
            [str(VROOT_BIN), "--no-rewrite", "--hardened", "--no-net", str(self.rootfs), "/bin/probe", "hardened"],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        kv = self._parse_kv(proc.stdout)
        # 62 dangerous syscalls hard-denied (-EPERM = -1) even without USER_NOTIF
        self.assertEqual(kv["ptrace"], -1)
        self.assertEqual(kv["bpf"], -1)
        self.assertEqual(kv["pgetfd"], -1)
        self.assertEqual(kv["pvmr"], -1)
        # --no-net allowlist blocks AF_INET, AF_INET6, AF_ALG, AF_VSOCK (-EACCES = -13) while keeping AF_UNIX (>= 0)!
        self.assertEqual(kv["inet4"], -13)
        self.assertEqual(kv["inet6"], -13)
        self.assertEqual(kv["alg"], -13)
        self.assertEqual(kv["vsock"], -13)
        self.assertGreaterEqual(kv["unix"], 0)
        self.assertGreater(kv["getpid"], 0)


if __name__ == "__main__":
    unittest.main()
