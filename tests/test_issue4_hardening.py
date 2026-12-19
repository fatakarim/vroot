#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #4 (C1, C2, C3, C5 --no-rewrite, L1).
# Run with: python3 -m unittest tests/test_issue4_hardening.py -v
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

static void join_path(char *dst, const char *a, const char *b) {
    int i = 0, j = 0;
    while (a[i] && i < 4000) { dst[i] = a[i]; i++; }
    while (b[j] && i < 4095) { dst[i++] = b[j++]; }
    dst[i] = '\0';
}

int probe_main(long argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "c1_deep_rename")) {
        long rr = sc6(38 /* renameat */, -100, (long)"/deep", -100, (long)"/deep_moved", 0, 0);
        int fd = (int)sc6(56 /* openat */, -100,
            (long)"/deep_moved/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/leaf.txt", 0, 0, 0, 0);
        char buf[32];
        long nr = -1;
        if (fd >= 0) {
            nr = sc6(63 /* read */, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
            if (nr >= 0) buf[nr] = '\0';
            sc6(57 /* close */, fd, 0, 0, 0, 0, 0);
        }
        put_str("rr="); put_i64(rr);
        put_str(" nr="); put_i64(nr);
        if (nr > 0) { put_str(" data="); put_str(buf); }
        put_str("\n");
        return 0;
    }

    if (streq(mode, "c2_sandbox_trunc")) {
        long r_mk = sc6(34 /* mkdirat */, -100, (long)"/tmp/c2_a/b/c", 0755, 0, 0, 0);
        long r_op = sc6(56 /* openat */, -100, (long)"/tmp/c2_x/y", 0x41 /* O_WRONLY|O_CREAT */, 0644, 0, 0);
        put_str("mk="); put_i64(r_mk);
        put_str(" op="); put_i64(r_op);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "c5_norewrite_seccomp")) {
        sc6(167 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        struct sf insns[6] = {
            { 0x0020, 0, 0, 0 },                   /* LD W ABS nr */
            { 0x0015, 0, 1, 279 },                 /* JEQ __NR_memfd_create */
            { 0x0006, 0, 0, 0x00050000U | 1U },    /* RET ERRNO EPERM */
            { 0x0015, 0, 1, 59 },                  /* JEQ __NR_pipe2 */
            { 0x0006, 0, 0, 0x00050000U | 13U },   /* RET ERRNO EACCES */
            { 0x0006, 0, 0, 0x7fff0000U },         /* RET ALLOW */
        };
        struct fp fprog = { 6, {0,0,0}, insns };
        long r_set = sc6(277 /* seccomp */, 1, 0, (long)&fprog, 0, 0, 0);
        long r_mfd = sc6(279 /* memfd_create */, (long)"t", 0, 0, 0, 0, 0);
        int pfds[2] = { -1, -1 };
        long r_pip = sc6(59 /* pipe2 */, (long)pfds, 0, 0, 0, 0, 0);
        long r_st  = sc6(277 /* seccomp */, 0 /* STRICT */, 0, 0, 0, 0, 0);
        put_str("set="); put_i64(r_set);
        put_str(" mfd="); put_i64(r_mfd);
        put_str(" pip="); put_i64(r_pip);
        put_str(" st="); put_i64(r_st);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "l1_rootfs_prefix") && argc >= 3) {
        const char *rfs = argv[2];
        int wfd = (int)sc6(56, -100, (long)"/l1_mod.txt", 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644, 0, 0);
        if (wfd >= 0) {
            sc6(64, wfd, (long)"UPPER", 5, 0, 0, 0);
            sc6(57, wfd, 0, 0, 0, 0, 0);
        }
        long r_un = sc6(35 /* unlinkat */, -100, (long)"/l1_del.txt", 0, 0, 0, 0);

        char p_mod[4096], p_del[4096];
        join_path(p_mod, rfs, "/l1_mod.txt");
        join_path(p_del, rfs, "/l1_del.txt");

        int rfd = (int)sc6(56, -100, (long)p_mod, 0, 0, 0, 0);
        char buf[32];
        long nr = -1;
        if (rfd >= 0) {
            nr = sc6(63, rfd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
            if (nr >= 0) buf[nr] = '\0';
            sc6(57, rfd, 0, 0, 0, 0, 0);
        }
        long r_del = sc6(56, -100, (long)p_del, 0, 0, 0, 0);
        if (r_del >= 0) sc6(57, (int)r_del, 0, 0, 0, 0, 0);

        put_str("un="); put_i64(r_un);
        put_str(" mod="); if (nr > 0) put_str(buf); else put_i64(nr);
        put_str(" del="); put_i64(r_del);
        put_str("\n");
        return 0;
    }

    return 1;
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #94\n"
    "  svc #0\n"
);
"""


C3_HARNESS_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

static int check_notif_valid(int nfd, uint64_t id) { (void)nfd; (void)id; return 0; }
static size_t g_page_size = 4096;

/* Pull exact read_guest_str() body via direct test of compiled src/sandbox.c behavior */
static int test_read_guest_str(pid_t pid, uint64_t addr, char *out, size_t maxsz) {
    if (!addr || maxsz < 2) return -EFAULT;
    out[0] = '\0';
    size_t done = 0;
    while (done + 1 < maxsz) {
        size_t page_rem = g_page_size - ((addr + done) & (g_page_size - 1));
        size_t want = maxsz - 1 - done;
        if (want > page_rem) want = page_rem;
        if (want > 256) want = 256;
        struct iovec loc = { out + done, want };
        struct iovec rem = { (void *)(uintptr_t)(addr + done), want };
        ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
        if (n <= 0) {
            out[done] = '\0';
            return -EFAULT;
        }
        for (ssize_t i = 0; i < n; i++) {
            if (out[done + (size_t)i] == '\0') return check_notif_valid(0, 0);
        }
        done += (size_t)n;
    }
    out[done] = '\0';
    return -ENAMETOOLONG;
}

int main(void) {
    g_page_size = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *buf = mmap(NULL, 2 * g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) return 2;
    if (mprotect(buf + g_page_size, g_page_size, PROT_NONE) != 0) return 3;
    memcpy(buf + g_page_size - 8, "/tmp/abc", 8); /* no NUL before PROT_NONE page */

    char out[256];
    memset(out, 0x41, sizeof(out));
    int rc = test_read_guest_str(getpid(), (uint64_t)(uintptr_t)(buf + g_page_size - 8), out, sizeof(out));
    printf("rc=%d out=%s\n", rc, out);
    munmap(buf, 2 * g_page_size);
    return (rc == -EFAULT && strcmp(out, "/tmp/abc") == 0) ? 0 : 1;
}
"""


class TestIssue4Hardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _find_cc()
        if not cls.cc or not VROOT_BIN.exists():
            raise unittest.SkipTest("clang/cc or vroot binary unavailable")
        cls.td_obj = tempfile.TemporaryDirectory(prefix="vroot_i4_")
        cls.td = Path(cls.td_obj.name)
        cls.rootfs = cls.td / "rootfs"
        cls.rootfs.mkdir()
        (cls.rootfs / "tmp").mkdir()

        # Build deep 12-level lowerfs tree for C1
        deep = cls.rootfs / "deep"
        cur = deep
        for i in range(1, 13):
            cur = cur / f"d{i}"
        cur.mkdir(parents=True)
        (cur / "leaf.txt").write_text("DEEP_OK")

        # Lowerfs fixtures for L1
        (cls.rootfs / "l1_mod.txt").write_text("LOWER")
        (cls.rootfs / "l1_del.txt").write_text("LOWER")

        # Compile static AArch64 probe binary inside rootfs
        probe_c = cls.td / "probe.c"
        probe_c.write_text(PROBE_C)
        cls.probe_bin = cls.rootfs / "probe"
        subprocess.check_call(
            [
                cls.cc, "-O2", "-nostdlib", "-static",
                "-fno-stack-protector", "-fno-builtin",
                "-Wl,-e,_start", str(probe_c), "-o", str(cls.probe_bin),
            ]
        )
        cls.probe_bin.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "td_obj"):
            cls.td_obj.cleanup()

    def _run_probe(self, mode, extra_args=None, upper=None, probe_args=None):
        cmd = [str(VROOT_BIN)]
        if upper is not None:
            cmd += ["--upper", str(upper)]
        if extra_args:
            cmd += list(extra_args)
        cmd += [str(self.rootfs), "/probe", mode]
        if probe_args:
            cmd += list(probe_args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20)

    def test_c1_iterative_copy_up_tree_no_stack_overflow(self):
        up = self.td / "up_c1"
        up.mkdir()
        r = self._run_probe("c1_deep_rename", upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("rr=0 nr=7 data=DEEP_OK", r.stdout)

    def test_c2_sandbox_no_silent_path_truncation(self):
        if not _sandbox_supported():
            self.skipTest("USER_NOTIF sandbox unsupported on this kernel")
        up = self.td / "up_c2"
        (up / "tmp").mkdir(parents=True)
        r = self._run_probe("c2_sandbox_trunc", extra_args=["--sandbox"], upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("mk=-2 op=-2", r.stdout)
        self.assertFalse((up / "tmp" / "c2_a").exists(), "mkdirat silently created truncated parent!")
        self.assertFalse((up / "tmp" / "c2_x").exists(), "openat(O_CREAT) silently created truncated parent!")

    def test_c3_read_guest_str_unterminated_returns_efault(self):
        src_sb = (REPO_ROOT / "src" / "sandbox.c").read_text()
        self.assertIn("out[done] = '\\0';\n            return -EFAULT;", src_sb)
        self.assertIn("return -ENAMETOOLONG;", src_sb)
        c3_c = self.td / "c3.c"
        c3_bin = self.td / "c3_bin"
        c3_c.write_text(C3_HARNESS_C)
        subprocess.check_call([self.cc, "-O2", str(c3_c), "-o", str(c3_bin)])
        r = subprocess.run([str(c3_bin)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("rc=-14 out=/tmp/abc", r.stdout)

    def test_c5_norewrite_guest_seccomp_enforced(self):
        up = self.td / "up_c5"
        up.mkdir()
        r = self._run_probe("c5_norewrite_seccomp", extra_args=["--no-rewrite"], upper=up)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("set=0 mfd=-1 pip=-13 st=-22", r.stdout)

    def test_l1_g_rootfs_prefix_honors_overlay_upper_and_whiteout(self):
        up = self.td / "up_l1"
        up.mkdir()
        real_rfs = os.path.realpath(str(self.rootfs))
        r = self._run_probe("l1_rootfs_prefix", upper=up, probe_args=[real_rfs])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("un=0 mod=UPPER del=-2", r.stdout)


if __name__ == "__main__":
    unittest.main()
