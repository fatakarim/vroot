#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #5 Deep Audit Round 2 remediations.
# Run with: python3 -m unittest tests/test_issue5_hardening.py -v
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
import vrun

VROOT_BIN = REPO_ROOT / "vroot"
VGPUD_BIN = REPO_ROOT / "vgpud"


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


def _find_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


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

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void put_str(const char *s) { sc6(64, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char buf[32]; int i = 0;
    unsigned long u;
    if (v < 0) { put_str("-"); u = 0UL - (unsigned long)v; }
    else u = (unsigned long)v;
    if (u == 0) { put_str("0"); return; }
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) sc6(64, 1, (long)&buf[--i], 1, 0, 0, 0);
}

struct sf { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
struct fp { uint16_t len; uint16_t pad[3]; struct sf *filter; };
struct su { uint16_t fam; char path[108]; };

static volatile long g_sigsys_hits = 0;
static volatile long g_sigsys_pid = -1;
static volatile uint64_t g_sigsys_ip = 0;

struct k_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    uint64_t mask;
};

static void my_sigsys_handler(int sig, void *info, void *uctx) {
    (void)sig; (void)uctx;
    g_sigsys_hits++;
    // Read si_call_addr at offset 16 of siginfo_t on AArch64 Linux
    uint64_t call_addr = 0;
    const uint8_t *raw = (const uint8_t *)info;
    for (int i = 0; i < 8; i++) call_addr |= ((uint64_t)raw[16 + i]) << (i * 8);
    g_sigsys_ip = call_addr;
    // Invoke a vroot-trapped syscall INSIDE guest SIGSYS handler (must NOT self-kill!)
    g_sigsys_pid = sc6(172 /* getpid */, 0, 0, 0, 0, 0, 0);
}

int probe_main(long argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "c01_unix_symlink")) {
        int fd = (int)sc6(198 /* socket */, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
        struct su a;
        for (unsigned i = 0; i < sizeof(a); i++) ((char *)&a)[i] = 0;
        a.fam = 1;
        const char *p = "/tmp/escape.sock";
        int n = slen(p);
        for (int i = 0; i <= n; i++) a.path[i] = p[i];
        long cr = (fd >= 0) ? sc6(203 /* connect */, fd, (long)&a, 2 + n + 1, 0, 0, 0) : fd;
        if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
        put_str("cr="); put_i64(cr); put_str("\n");
        return 0;
    }

    if (streq(mode, "c02_linkat_copyup")) {
        long lr = sc6(37 /* linkat */, -100, (long)"/base.txt", -100, (long)"/linked.txt", 0, 0);
        int fd = (int)sc6(56 /* openat */, -100, (long)"/linked.txt", 1 /* O_WRONLY */ | 01000 /* O_TRUNC */, 0, 0, 0);
        long wr = -1;
        if (fd >= 0) {
            wr = sc6(64, fd, (long)"MODIFIED", 8, 0, 0, 0);
            sc6(57, fd, 0, 0, 0, 0, 0);
        }
        put_str("lr="); put_i64(lr); put_str(" wr="); put_i64(wr); put_str("\n");
        return 0;
    }

    if (streq(mode, "c02_ro_shm")) {
        long lr = sc6(37 /* linkat */, -100, (long)"/base.txt", -100, (long)"/linked.txt", 0, 0);
        long sid = sc6(194 /* shmget */, 0 /* IPC_PRIVATE */, 4096, 0600 | 01000, 0, 0, 0);
        long rmid = (sid >= 0) ? sc6(195 /* shmctl */, sid, 0 /* IPC_RMID */, 0, 0, 0, 0) : -1;
        put_str("lr="); put_i64(lr); put_str(" sid="); put_i64(sid); put_str(" rmid="); put_i64(rmid); put_str("\n");
        return 0;
    }

    if (streq(mode, "c04_dev_pts")) {
        long r = sc6(56 /* openat */, -100, (long)"/dev/pts/999", 0, 0, 0, 0);
        long r0 = sc6(56 /* openat */, -100, (long)"/dev/pts/0", 0, 0, 0, 0);
        put_str("r999="); put_i64(r); put_str(" r0="); put_i64(r0); put_str("\n");
        return 0;
    }

    if (streq(mode, "c05_sidecar")) {
        long r1 = sc6(56 /* openat */, -100, (long)"/.vroot_meta", 0102 /* O_RDWR|O_CREAT */, 0600, 0, 0);
        long r2 = sc6(56 /* openat */, -100, (long)"/.wh..wh..shm", 0102 /* O_RDWR|O_CREAT */, 0600, 0, 0);
        put_str("r1="); put_i64(r1); put_str(" r2="); put_i64(r2); put_str("\n");
        return 0;
    }

    if (streq(mode, "c07_dev_traversal")) {
        long r1 = sc6(56 /* openat */, -100, (long)"/dev/../outside_marker", 0, 0, 0, 0);
        long r2 = sc6(56 /* openat */, -100, (long)"/dev/./nonexistent_host_dev", 0, 0, 0, 0);
        put_str("r1="); put_i64(r1); put_str(" r2="); put_i64(r2); put_str("\n");
        return 0;
    }

    if (streq(mode, "c08_h02_syscalls")) {
        uint64_t oh[3] = {0, 0, 0};
        long r_oa2 = sc6(437 /* openat2 */, -100, (long)"/base.txt", (long)oh, sizeof(oh), 0, 0);
        long r_tk = sc6(130 /* tkill */, 1, 0, 0, 0, 0, 0);
        uint64_t rl[2] = {0, 0};
        long r_pl = sc6(261 /* prlimit64 */, 1, 7 /* RLIMIT_NOFILE */, 0, (long)rl, 0, 0);
        put_str("oa2="); put_i64(r_oa2);
        put_str(" tk="); put_i64(r_tk);
        put_str(" pl="); put_i64(r_pl);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "c10_direct_ro_and_bind")) {
        long wr = sc6(56 /* openat */, -100, (long)"/base.txt", 1 | 01000, 0, 0, 0);
        long ul = sc6(35 /* unlinkat */, -100, (long)"/base.txt", 0, 0, 0, 0);
        put_str("wr="); put_i64(wr); put_str(" ul="); put_i64(ul); put_str("\n");
        return 0;
    }

    if (streq(mode, "c10_bind_no_truncate")) {
        int fd = (int)sc6(198 /* socket */, 1, 1, 0, 0, 0, 0);
        struct su a;
        for (unsigned i = 0; i < sizeof(a); i++) ((char *)&a)[i] = 0;
        a.fam = 1;
        const char *p = "/base.txt";
        int n = slen(p);
        for (int i = 0; i <= n; i++) a.path[i] = p[i];
        long br = (fd >= 0) ? sc6(200 /* bind */, fd, (long)&a, 2 + n + 1, 0, 0, 0) : fd;
        if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
        put_str("br="); put_i64(br); put_str("\n");
        return 0;
    }

    if (streq(mode, "c12_h14_submount")) {
        char exe[128];
        long rl = sc6(78 /* readlinkat */, -100, (long)"/proc/self/exe", (long)exe, sizeof(exe) - 1, 0, 0);
        if (rl >= 0) exe[rl] = '\0'; else exe[0] = '\0';
        long ok_fd = sc6(56 /* openat */, -100, (long)"/data/ok.txt", 0101 /* O_WRONLY|O_CREAT */, 0644, 0, 0);
        if (ok_fd >= 0) sc6(57, ok_fd, 0, 0, 0, 0, 0);
        long ro_fd = sc6(56 /* openat */, -100, (long)"/data/secret/hack.txt", 0101, 0644, 0, 0);
        if (ro_fd >= 0) sc6(57, ro_fd, 0, 0, 0, 0, 0);
        put_str("exe="); put_str(exe);
        put_str(" ok="); put_i64(ok_fd >= 0 ? 0 : ok_fd);
        put_str(" ro="); put_i64(ro_fd);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h03_fd_mutators_ro")) {
        int fd = (int)sc6(56 /* openat */, -100, (long)"/base.txt", 0 /* O_RDONLY */, 0, 0, 0);
        long fc = (fd >= 0) ? sc6(52 /* fchmod */, fd, 0777, 0, 0, 0, 0) : fd;
        long ut = (fd >= 0) ? sc6(88 /* utimensat */, fd, 0, 0, 0, 0, 0) : fd;
        if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
        put_str("fd="); put_i64(fd >= 0 ? 0 : fd);
        put_str(" fc="); put_i64(fc);
        put_str(" ut="); put_i64(ut);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "h06_truncate_fifo")) {
        long tr = sc6(45 /* truncate */, (long)"/test.fifo", 0, 0, 0, 0, 0);
        put_str("tr="); put_i64(tr); put_str("\n");
        return 0;
    }

    if (streq(mode, "h10_h12_overlay")) {
        long rn = sc6(276 /* renameat2 */, -100, (long)"/new.txt", -100, (long)"/base.txt", 1 /* RENAME_NOREPLACE */, 0);
        long ex = sc6(56 /* openat */, -100, (long)"/dangling", 0301 /* O_WRONLY|O_CREAT|O_EXCL */, 0644, 0, 0);
        long bd = sc6(56 /* openat */, 999, (long)"base.txt", 0, 0, 0, 0);
        put_str("rn="); put_i64(rn);
        put_str(" ex="); put_i64(ex);
        put_str(" bd="); put_i64(bd);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "c13_vseccomp_trap")) {
        struct k_sigaction sa;
        sa.handler = (void *)my_sigsys_handler;
        sa.flags = 4 /* SA_SIGINFO */;
        sa.restorer = 0;
        sa.mask = 0;
        long sr = sc6(134 /* rt_sigaction */, 31 /* SIGSYS */, (long)&sa, 0, 8, 0, 0);
        long nnp = sc6(167 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        // Trap __NR_getuid (174) with SECCOMP_RET_TRAP (0x00030000), allow everything else
        struct sf f[4] = {
            { 0x20, 0, 0, 0 },           // ld seccomp_data.nr
            { 0x15, 0, 1, 174 },         // jeq __NR_getuid -> next, else skip
            { 0x06, 0, 0, 0x00030000U }, // ret SECCOMP_RET_TRAP
            { 0x06, 0, 0, 0x7fff0000U }, // ret SECCOMP_RET_ALLOW
        };
        struct fp prog = { 4, {0, 0, 0}, f };
        long sc = sc6(277 /* seccomp */, 1 /* SET_MODE_FILTER */, 0, (long)&prog, 0, 0, 0);
        (void)sc6(174 /* getuid */, 0, 0, 0, 0, 0, 0);
        put_str("sr="); put_i64(sr);
        put_str(" nnp="); put_i64(nnp);
        put_str(" sc="); put_i64(sc);
        put_str(" hits="); put_i64(g_sigsys_hits);
        put_str(" pid="); put_i64(g_sigsys_pid);
        put_str(" ip_nz="); put_i64(g_sigsys_ip != 0 ? 1 : 0);
        put_str("\n");
        return 0;
    }

    return 3;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #93\n"
    "  svc #0\n"
);
"""


def _parse_kv(s):
    out = {}
    for tok in s.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


class TestIssue5Hardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_issue5_"))
        cls.rootfs = cls.td / "rootfs"
        for d in ("tmp", "etc", "dev", "proc", "data"):
            (cls.rootfs / d).mkdir(parents=True, exist_ok=True)
        (cls.rootfs / "base.txt").write_text("LOWER_INTACT")
        (cls.rootfs / "new.txt").write_text("NEW_CONTENT")
        os.symlink("/nonexistent_target", cls.rootfs / "dangling")
        os.mkfifo(cls.rootfs / "test.fifo", 0o600)

        cls.probe_bin = cls.rootfs / "probe"
        cc = _find_cc()
        if cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(PROBE_C)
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
        else:
            cls.probe_bin = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_probe(self, mode, extra_args=None, timeout=15):
        if not self.probe_bin or not VROOT_BIN.exists():
            self.skipTest("vroot binary or compiler unavailable")
        cmd = [str(VROOT_BIN)] + list(extra_args or []) + [str(self.rootfs), "/probe", mode]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def test_c01_af_unix_symlink_blocked_in_sandbox(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        host_sock = self.td / "host_secret.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(host_sock))
            srv.listen(1)
            link = self.rootfs / "tmp" / "escape.sock"
            if link.exists() or link.is_symlink():
                link.unlink()
            os.symlink(str(host_sock), link)
            r = self._run_probe("c01_unix_symlink", ["--sandbox-strict"])
            self.assertEqual(r.returncode, 0, r.stderr)
            kv = _parse_kv(r.stdout)
            self.assertLess(int(kv["cr"]), 0, f"AF_UNIX symlink escape unexpectedly succeeded: {r.stdout}")
        finally:
            srv.close()

    def test_c02_linkat_copyup_and_readonly_shmget(self):
        upper = self.td / "upper_c02"
        upper.mkdir(exist_ok=True)
        r = self._run_probe("c02_linkat_copyup", ["--upper", str(upper)])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["lr"]), 0, r.stdout)
        self.assertEqual(int(kv["wr"]), 8, r.stdout)
        # Lower base file MUST stay intact (copy-up broke hardlink sharing!)
        self.assertEqual((self.rootfs / "base.txt").read_text(), "LOWER_INTACT")

        # Under --read-only: linkat must return -EROFS (-30), while shmget still succeeds in g_sock_dir!
        r2 = self._run_probe("c02_ro_shm", ["--read-only"])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        kv2 = _parse_kv(r2.stdout)
        self.assertEqual(int(kv2["lr"]), -30, r2.stdout)
        self.assertGreaterEqual(int(kv2["sid"]), 0, r2.stdout)
        self.assertEqual(int(kv2["rmid"]), 0, r2.stdout)

    def test_c04_dev_pts_host_blocked_in_sandbox(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        r = self._run_probe("c04_dev_pts", ["--sandbox-strict"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        # Neither unattached /dev/pts/999 nor /dev/pts/0 (since stdio are pipes!) may be opened
        self.assertLess(int(kv["r999"]), 0, r.stdout)
        self.assertIn(int(kv["r0"]), (-1, -13, -2), r.stdout)

    def test_c05_sidecar_blocked_and_vrun_confined_helpers(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        upper = self.td / "upper_c05"
        upper.mkdir(exist_ok=True)
        r = self._run_probe("c05_sidecar", ["--upper", str(upper), "--sandbox-strict"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["r1"]), -13, r.stdout)
        self.assertEqual(int(kv["r2"]), -13, r.stdout)

        # vrun confined helpers must reject symlinked parent dirs
        outside = self.td / "outside_dir"
        outside.mkdir(exist_ok=True)
        base = self.td / "confined_base"
        base.mkdir(exist_ok=True)
        os.symlink(str(outside), base / "evil")
        with self.assertRaises(RuntimeError):
            vrun._safe_mkdir_confined(base, ("evil", "sub"))
        with self.assertRaises(RuntimeError):
            vrun._safe_write_confined_text(base, ("evil", "pwn.txt"), "x")

    def test_c06_vrun_safe_host_exec_env_strips_dangerous_vars(self):
        poison = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp",
            "LD_PRELOAD": "/evil.so",
            "LD_LIBRARY_PATH": "/evil",
            "PYTHONPATH": "/evil_py",
            "VROOT_VGPU_SOCK": "/evil.sock",
            "VK_ICD_FILENAMES": "/evil.json",
            "BASH_ENV": "/evil.sh",
            "APP_OK": "1",
        }
        cleaned = vrun._safe_host_exec_env(poison)
        for bad in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "VROOT_VGPU_SOCK", "VK_ICD_FILENAMES", "BASH_ENV"):
            self.assertNotIn(bad, cleaned)
        self.assertEqual(cleaned.get("APP_OK"), "1")

    def test_c07_dev_passthrough_traversal_blocked(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        r = self._run_probe("c07_dev_traversal", ["--sandbox-strict"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertLess(int(kv["r1"]), 0, r.stdout)
        self.assertLess(int(kv["r2"]), 0, r.stdout)

    def test_c08_h02_openat2_tkill_prlimit_blocked(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        r = self._run_probe("c08_h02_syscalls", ["--sandbox-strict"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertIn(int(kv["oa2"]), (-38, -1), r.stdout)
        self.assertEqual(int(kv["tk"]), -1, r.stdout)
        self.assertIn(int(kv["pl"]), (-1, -3, -13), r.stdout)

    def test_c10_direct_mode_readonly_and_bind_no_truncate(self):
        # Direct mode (no --upper) with --read-only
        r = self._run_probe("c10_direct_ro_and_bind", ["--read-only"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["wr"]), -30, r.stdout)
        self.assertEqual(int(kv["ul"]), -30, r.stdout)
        self.assertEqual((self.rootfs / "base.txt").read_text(), "LOWER_INTACT")

        # bind(AF_UNIX, "/base.txt") must fail with -EADDRINUSE (-98) and NOT truncate base.txt!
        r2 = self._run_probe("c10_bind_no_truncate")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        kv2 = _parse_kv(r2.stdout)
        self.assertEqual(int(kv2["br"]), -98, r2.stdout)
        self.assertEqual((self.rootfs / "base.txt").read_text(), "LOWER_INTACT")

    def test_c12_h14_proc_exe_and_nested_ro_submount(self):
        host_rw = self.td / "host_rw"
        host_ro = self.td / "host_ro"
        host_rw.mkdir(exist_ok=True)
        host_ro.mkdir(exist_ok=True)
        (host_rw / "secret").mkdir(exist_ok=True)
        args = ["--bind", f"{host_rw}:/data", "--bind", f"{host_ro}:/data/secret:ro"]
        if _sandbox_supported():
            args.append("--sandbox-strict")
        r = self._run_probe("c12_h14_submount", args)
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertEqual(kv["exe"], "/probe", r.stdout)
        self.assertEqual(int(kv["ok"]), 0, r.stdout)
        self.assertIn(int(kv["ro"]), (-30, -13), r.stdout)
        self.assertTrue((host_rw / "ok.txt").exists())
        self.assertFalse((host_ro / "hack.txt").exists())

    def test_h03_fchmod_and_utimensat_null_blocked_when_ro(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        os.chmod(self.rootfs / "base.txt", 0o644)
        r = self._run_probe("h03_fd_mutators_ro", ["--read-only", "--sandbox-strict"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["fd"]), 0, r.stdout)
        self.assertLess(int(kv["fc"]), 0, r.stdout)
        self.assertLess(int(kv["ut"]), 0, r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(self.rootfs / "base.txt").st_mode), 0o644)

    def test_h06_truncate_fifo_does_not_deadlock(self):
        if not _sandbox_supported():
            self.skipTest("sandbox unsupported")
        t0 = time.monotonic()
        r = self._run_probe("h06_truncate_fifo", ["--sandbox-strict"], timeout=10)
        elapsed = time.monotonic() - t0
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(elapsed, 5.0)
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["tr"]), -22, r.stdout)  # -EINVAL

    def test_h10_h12_overlay_noreplace_excl_and_bad_dirfd(self):
        upper = self.td / "upper_h10"
        upper.mkdir(exist_ok=True)
        r = self._run_probe("h10_h12_overlay", ["--upper", str(upper)])
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv["rn"]), -17, r.stdout)  # -EEXIST on RENAME_NOREPLACE against lower
        self.assertEqual(int(kv["ex"]), -17, r.stdout)  # -EEXIST on O_CREAT|O_EXCL dangling symlink
        self.assertEqual(int(kv["bd"]), -9, r.stdout)   # -EBADF on invalid dirfd
        self.assertEqual((self.rootfs / "base.txt").read_text(), "LOWER_INTACT")

    def test_c13_vseccomp_trap_ip_and_nested_syscall(self):
        for extra in ([], ["--no-rewrite"]):
            r = self._run_probe("c13_vseccomp_trap", extra)
            self.assertEqual(r.returncode, 0, f"extra={extra} err={r.stderr}")
            kv = _parse_kv(r.stdout)
            self.assertEqual(int(kv["sr"]), 0, r.stdout)
            self.assertEqual(int(kv["nnp"]), 0, r.stdout)
            self.assertEqual(int(kv["sc"]), 0, r.stdout)
            self.assertEqual(int(kv["hits"]), 1, f"extra={extra} out={r.stdout}")
            self.assertGreater(int(kv["pid"]), 0, f"extra={extra} out={r.stdout}")
            self.assertEqual(int(kv["ip_nz"]), 1, f"extra={extra} out={r.stdout}")

    def test_h15_vrun_whiteout_redirect_and_delta_bomb(self):
        # 1. apply_upper_to_rootfs rejects ".wh..." / ".wh.."
        rf = self.td / "rf_wh"
        up = self.td / "up_wh"
        rf.mkdir(exist_ok=True)
        up.mkdir(exist_ok=True)
        (rf / "keep.txt").write_text("ok")
        (up / ".wh...").write_text("")
        (up / ".wh..").write_text("")
        vrun.apply_upper_to_rootfs(up, rf)
        self.assertTrue((rf / "keep.txt").exists())

        # 2. _SafeAuthRedirectHandler strips Authorization on cross-host redirect
        handler = vrun._SafeAuthRedirectHandler()
        orig = urllib.request.Request(
            "https://registry-1.docker.io/v2/x",
            headers={"Authorization": "Bearer secret", "Accept": "*/*"},
        )
        new_req = handler.redirect_request(orig, None, 307, "Temp", {}, "https://evil.example.com/blob")
        self.assertNotIn("Authorization", {k.title() for k in new_req.headers})
        self.assertNotIn("Authorization", {k.title() for k in new_req.unredirected_hdrs})

        # 3. Bounded delta decompression rejects > limit zip bomb
        bomb = zlib.compress(b"\x00" * (2 * 1024 * 1024))
        old_cap = vrun.MAX_DELTA_DECOMP_BYTES
        try:
            vrun.MAX_DELTA_DECOMP_BYTES = 1024 * 1024
            with self.assertRaises(ValueError):
                vrun._decompress_delta_bounded(bomb)
        finally:
            vrun.MAX_DELTA_DECOMP_BYTES = old_cap

    def test_c15_vgpud_preauth_rejects_bad_token(self):
        if not VGPUD_BIN.exists():
            self.skipTest("vgpud binary missing")
        sock_path = self.td / "vgpud_c15.sock"
        tok_path = self.td / "vgpud_c15.tok"
        tok_path.write_bytes(b"A" * 32)
        env = dict(os.environ)
        env["VGPU_FORCE_SW"] = "1"
        proc = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock_path), "--token-file", str(tok_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )
        try:
            deadline = time.monotonic() + 5.0
            while not sock_path.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    self.skipTest("vgpud could not initialize Vulkan on this host")
                time.sleep(0.05)
            if not sock_path.exists():
                self.skipTest("vgpud socket did not appear")

            # Send invalid-token HELLO -> must be rejected cleanly without crashing vgpud
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(3.0)
                s.connect(str(sock_path))
                # struct vgpu_vk_hdr { magic, opcode, payload_len, status } + vgpu_vk_hello_auth_req
                magic = 0x564B5634  # "VKV4"
                op_hello = 0x0100
                payload = struct.pack("<II32s", 2, 1, b"B" * 32)
                hdr = struct.pack("<IIIi", magic, op_hello, len(payload), 0)
                s.sendall(hdr + payload)
                resp = s.recv(16)
            self.assertEqual(len(resp), 16)
            rmagic, rop, rlen, rstatus = struct.unpack("<IIIi", resp)
            self.assertEqual(rmagic, magic)
            self.assertEqual(rop, op_hello)
            self.assertNotEqual(rstatus, 0)
            self.assertIsNone(proc.poll(), "vgpud exited after bad-token HELLO")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    unittest.main()
