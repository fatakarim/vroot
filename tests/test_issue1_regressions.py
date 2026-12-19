#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #1 (Debian 12 / Android Linux 5.10 audit):
#   1. execve >255 argv / >255 envp / >64KB strings + -E2BIG instead of silent truncation
#   2. execve non-ELF / no-#! / 0-byte files return -ENOEXEC before committing trampoline
#   3. Path-based *xattr translation + Android security.selinux suppression
#   4. inotify_add_watch on absolute container paths in Fast Mode & --sandbox
#   5. mknodat S_IFIFO (mkfifo) allowed in Fast/--hardened/--sandbox, S_IFCHR denied (-EPERM)
#   6. POSIX container umask 0022 + /tmp (1777) & / (0755) vmeta defaults under host umask 0077
#
# Run with: python3 -m unittest tests/test_issue1_regressions.py -v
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

static long slen(const char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}

/* Minimal stat layout for aarch64 linux (st_mode is at offset 16, uint32_t) */
struct kstat {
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
    int64_t  st_atime_s;
    int64_t  st_atime_ns;
    int64_t  st_mtime_s;
    int64_t  st_mtime_ns;
    int64_t  st_ctime_s;
    int64_t  st_ctime_ns;
    uint32_t __unused[2];
};

static char g_big_env[131072 + 16];
static char *g_argv[600];
static char *g_envp[400];
static char g_env_pool[400][32];
static char g_arg_pool[600][16];

static void fmt_kv(char *dst, const char *pfx, int idx) {
    int p = 0;
    while (pfx[p]) { dst[p] = pfx[p]; p++; }
    char tmp[16];
    int t = 0;
    if (idx == 0) tmp[t++] = '0';
    else { int x = idx; while (x > 0) { tmp[t++] = (char)('0' + (x % 10)); x /= 10; } }
    while (t > 0) dst[p++] = tmp[--t];
    dst[p] = 0;
}

void c_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    const char *mode = (argc >= 2) ? argv[1] : "basic";

    if (streq(mode, "echo_counts")) {
        long envc = 0;
        long big_len = -1;
        while (envp[envc]) {
            if (envp[envc][0] == 'B' && envp[envc][1] == 'I' && envp[envc][2] == 'G' && envp[envc][3] == '=') {
                big_len = slen(envp[envc] + 4);
            }
            envc++;
        }
        put_str("argc="); put_i64(argc);
        put_str(" last="); put_str(argv[argc - 1]);
        put_str(" envc="); put_i64(envc);
        put_str(" big="); put_i64(big_len);
        put_str("\n");
        sc6(94 /* exit_group */, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "exec_large")) {
        g_argv[0] = "/probe";
        g_argv[1] = "echo_counts";
        for (int i = 0; i < 500; i++) {
            fmt_kv(g_arg_pool[i], "arg", i);
            g_argv[2 + i] = g_arg_pool[i];
        }
        g_argv[502] = (char *)0;

        for (int i = 0; i < 320; i++) {
            fmt_kv(g_env_pool[i], "K", i);
            int l = (int)slen(g_env_pool[i]);
            g_env_pool[i][l] = '=';
            g_env_pool[i][l + 1] = '1';
            g_env_pool[i][l + 2] = 0;
            g_envp[i] = g_env_pool[i];
        }
        g_big_env[0] = 'B'; g_big_env[1] = 'I'; g_big_env[2] = 'G'; g_big_env[3] = '=';
        for (int i = 0; i < 131072; i++) g_big_env[4 + i] = 'A';
        g_big_env[4 + 131072] = 0;
        g_envp[320] = g_big_env;
        g_envp[321] = (char *)0;

        long rc = sc6(221 /* execve */, (long)"/probe", (long)g_argv, (long)g_envp, 0, 0, 0);
        put_str("exec_failed="); put_i64(rc); put_str("\n");
        sc6(94, 1, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "exec_e2big")) {
        /* Map a 3 MiB single env string (> EXEC_STRBUF_MAX = 2 MiB) -> must return -E2BIG (-7) */
        long mem = sc6(222 /* mmap */, 0, 3 * 1024 * 1024, 3 /* RW */, 0x22 /* PRIV|ANON */, -1, 0);
        if (mem < 0) sc6(94, 2, 0, 0, 0, 0, 0);
        char *huge = (char *)mem;
        huge[0] = 'H'; huge[1] = '=';
        for (int i = 2; i < 3 * 1024 * 1024 - 1; i++) huge[i] = 'Z';
        huge[3 * 1024 * 1024 - 1] = 0;
        char *av[3] = { "/probe", "echo_counts", (char *)0 };
        char *ev[2] = { huge, (char *)0 };
        long rc = sc6(221 /* execve */, (long)"/probe", (long)av, (long)ev, 0, 0, 0);
        put_str("e2big="); put_i64(rc); put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "exec_enoexec")) {
        char *av1[2] = { "/noshebang.sh", (char *)0 };
        char *ev[1] = { (char *)0 };
        long r1 = sc6(221 /* execve */, (long)"/noshebang.sh", (long)av1, (long)ev, 0, 0, 0);
        char *av2[2] = { "/empty.sh", (char *)0 };
        long r2 = sc6(221 /* execve */, (long)"/empty.sh", (long)av2, (long)ev, 0, 0, 0);
        put_str("nosh="); put_i64(r1);
        put_str(" empty="); put_i64(r2);
        put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "exec_shebang")) {
        char *av[2] = { "/good.sh", (char *)0 };
        char *ev[1] = { (char *)0 };
        long rc = sc6(221 /* execve */, (long)"/good.sh", (long)av, (long)ev, 0, 0, 0);
        put_str("shebang_fail="); put_i64(rc); put_str("\n");
        sc6(94, 1, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "xattr_inotify_mknod_umask")) {
        char buf[128];
        long r_lget_root = sc6(9 /* lgetxattr */, (long)"/", (long)"security.selinux", (long)buf, sizeof(buf), 0, 0);
        long r_get_tmp   = sc6(8 /* getxattr */, (long)"/tmp", (long)"security.selinux", (long)buf, sizeof(buf), 0, 0);
        long r_lget_miss = sc6(9 /* lgetxattr */, (long)"/nonexistent_vroot", (long)"security.selinux", (long)buf, sizeof(buf), 0, 0);
        long r_llist     = sc6(12 /* llistxattr */, (long)"/", (long)buf, sizeof(buf), 0, 0, 0);
        long r_lset      = sc6(6 /* lsetxattr */, (long)"/tmp", (long)"security.selinux", (long)"x", 1, 0, 0);

        long infd = sc6(26 /* inotify_init1 */, 0, 0, 0, 0, 0, 0);
        long wd_tmp = (infd >= 0) ? sc6(27 /* inotify_add_watch */, infd, (long)"/tmp", 0xfff, 0, 0, 0) : -1;
        long wd_sub = (infd >= 0) ? sc6(27 /* inotify_add_watch */, infd, (long)"/sub", 0xfff, 0, 0, 0) : -1;
        if (infd >= 0) sc6(57 /* close */, infd, 0, 0, 0, 0, 0);

        long r_fifo = sc6(33 /* mknodat */, -100 /* AT_FDCWD */, (long)"/tmp/t.fifo", 0010644 /* S_IFIFO|0644 */, 0, 0, 0);
        struct kstat st_fifo;
        long r_st_fifo = sc6(79 /* newfstatat */, -100, (long)"/tmp/t.fifo", (long)&st_fifo, 0x100 /* AT_SYMLINK_NOFOLLOW */, 0, 0);
        sc6(35 /* unlinkat */, -100, (long)"/tmp/t.fifo", 0, 0, 0, 0);

        long r_chr = sc6(33 /* mknodat */, -100, (long)"/tmp/bad.chr", 0020666 /* S_IFCHR|0666 */, 0, 0, 0);
        if (r_chr == 0) sc6(35 /* unlinkat */, -100, (long)"/tmp/bad.chr", 0, 0, 0, 0);

        long cur_umask = sc6(166 /* umask */, 0022, 0, 0, 0, 0, 0);
        /* Verify default umask 0022 applies to actual mkdirat (0777 -> 0755) even in --sandbox under host umask 0077! */
        sc6(34 /* mkdirat */, -100, (long)"/tmp/deb_dir", 0777, 0, 0, 0);
        struct kstat st_deb, st_priv;
        long r_st_deb = sc6(79 /* newfstatat */, -100, (long)"/tmp/deb_dir", (long)&st_deb, 0, 0, 0);
        sc6(35 /* unlinkat */, -100, (long)"/tmp/deb_dir", 0x200 /* AT_REMOVEDIR */, 0, 0, 0);
        /* Also verify explicit guest umask(0077) is honored by --sandbox supervisor (0777 -> 0700)! */
        sc6(166 /* umask */, 0077, 0, 0, 0, 0, 0);
        sc6(34 /* mkdirat */, -100, (long)"/tmp/priv_dir", 0777, 0, 0, 0);
        long r_st_priv = sc6(79 /* newfstatat */, -100, (long)"/tmp/priv_dir", (long)&st_priv, 0, 0, 0);
        sc6(35 /* unlinkat */, -100, (long)"/tmp/priv_dir", 0x200 /* AT_REMOVEDIR */, 0, 0, 0);
        sc6(166 /* umask */, 0022, 0, 0, 0, 0, 0);

        struct kstat st_tmp, st_root;
        long r_st_tmp  = sc6(79 /* newfstatat */, -100, (long)"/tmp", (long)&st_tmp, 0, 0, 0);
        long r_st_root = sc6(79 /* newfstatat */, -100, (long)"/", (long)&st_root, 0, 0, 0);

        put_str("lget_root="); put_i64(r_lget_root);
        put_str(" get_tmp="); put_i64(r_get_tmp);
        put_str(" lget_miss="); put_i64(r_lget_miss);
        put_str(" llist="); put_i64(r_llist);
        put_str(" lset="); put_i64(r_lset);
        put_str(" wd_tmp="); put_i64(wd_tmp);
        put_str(" wd_sub="); put_i64(wd_sub);
        put_str(" fifo="); put_i64(r_fifo);
        put_str(" fifo_type="); put_i64((r_st_fifo == 0) ? (long)(st_fifo.st_mode & 0170000) : -1);
        put_str(" chr="); put_i64(r_chr);
        put_str(" umask="); put_i64(cur_umask);
        put_str(" deb_mode="); put_i64((r_st_deb == 0) ? (long)(st_deb.st_mode & 0777) : -1);
        put_str(" priv_mode="); put_i64((r_st_priv == 0) ? (long)(st_priv.st_mode & 0777) : -1);
        put_str(" tmp_mode="); put_i64((r_st_tmp == 0) ? (long)(st_tmp.st_mode & 07777) : -1);
        put_str(" root_mode="); put_i64((r_st_root == 0) ? (long)(st_root.st_mode & 07777) : -1);
        put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    /* Default (e.g. invoked via #!/probe echo_counts): echo argv */
    put_str("argv0="); put_str(argv[0]);
    if (argc >= 2) { put_str(" argv1="); put_str(argv[1]); }
    put_str("\n");
    sc6(94, 0, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl c_main\n"
    "  mov x8, #94\n"
    "  mov x0, #0\n"
    "  svc #0\n"
);
"""


def _parse_kv(line: str) -> dict:
    out = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


class Issue1RegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not VROOT_BIN.exists():
            raise unittest.SkipTest("vroot binary not built")
        cls.cc = _has_cc()
        if not cls.cc:
            raise unittest.SkipTest("no C compiler available")
        cls.has_sandbox = _sandbox_supported()
        cls.td = tempfile.TemporaryDirectory(prefix="vroot-issue1-")
        cls.root = Path(cls.td.name) / "rootfs"
        cls.upper = Path(cls.td.name) / "upper"
        cls.root.mkdir(mode=0o700)
        (cls.root / "tmp").mkdir(mode=0o700)
        (cls.root / "sub").mkdir(mode=0o755)
        cls.upper.mkdir(mode=0o700)

        src = Path(cls.td.name) / "probe.c"
        src.write_text(PROBE_C, encoding="utf-8")
        cls.probe_bin = cls.root / "probe"
        subprocess.check_call([
            cls.cc, "-O2", "-nostdlib", "-static", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", str(src), "-o", str(cls.probe_bin),
        ])
        cls.probe_bin.chmod(0o755)

        nosh = cls.root / "noshebang.sh"
        nosh.write_text("echo hello\n", encoding="utf-8")
        nosh.chmod(0o755)

        empty = cls.root / "empty.sh"
        empty.write_bytes(b"")
        empty.chmod(0o755)

        good = cls.root / "good.sh"
        good.write_text("#!/probe\n", encoding="utf-8")
        good.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "td"):
            cls.td.cleanup()

    def _run_vroot(self, args, extra_flags=None, host_umask=0o077):
        with tempfile.TemporaryDirectory(prefix="vroot-i1-up-", dir=self.td.name) as up_dir:
            os.chmod(up_dir, 0o700)
            cmd = [str(VROOT_BIN), "--upper", up_dir]
            if extra_flags:
                cmd.extend(extra_flags)
            cmd.append(str(self.root))
            cmd.extend(args)

            def _preexec():
                os.umask(host_umask)

            return subprocess.run(cmd, capture_output=True, text=True, timeout=30, preexec_fn=_preexec)

    def _modes(self, include_hardened=False):
        modes = [("fast", [])]
        if include_hardened:
            modes.append(("hardened", ["--hardened"]))
        if self.has_sandbox:
            modes.append(("sandbox", ["--sandbox"]))
        return modes

    def test_1_execve_large_argv_envp_and_e2big(self):
        for name, flags in self._modes():
            with self.subTest(mode=name):
                p = self._run_vroot(["/probe", "exec_large"], flags)
                self.assertEqual(p.returncode, 0, f"{name} stderr={p.stderr}")
                kv = _parse_kv(p.stdout)
                self.assertEqual(int(kv["argc"]), 502)
                self.assertEqual(kv["last"], "arg499")
                self.assertEqual(int(kv["envc"]), 321)
                self.assertEqual(int(kv["big"]), 131072)

                p2 = self._run_vroot(["/probe", "exec_e2big"], flags)
                self.assertEqual(p2.returncode, 0, f"{name} stderr={p2.stderr}")
                kv2 = _parse_kv(p2.stdout)
                # -E2BIG == -7 on Linux ARM64
                self.assertEqual(int(kv2["e2big"]), -7, f"{name} expected -E2BIG, got {kv2}")

    def test_2_execve_no_shebang_and_empty_return_enoexec(self):
        for name, flags in self._modes():
            with self.subTest(mode=name):
                p = self._run_vroot(["/probe", "exec_enoexec"], flags)
                self.assertEqual(p.returncode, 0, f"{name} stderr={p.stderr}")
                kv = _parse_kv(p.stdout)
                # -ENOEXEC == -8 on Linux ARM64
                self.assertEqual(int(kv["nosh"]), -8, f"{name} noshebang={kv}")
                self.assertEqual(int(kv["empty"]), -8, f"{name} empty={kv}")
                # Must never leak host backing path
                self.assertNotIn(str(self.root), p.stderr)

                p2 = self._run_vroot(["/probe", "exec_shebang"], flags)
                self.assertEqual(p2.returncode, 0, f"{name} stderr={p2.stderr}")
                kv2 = _parse_kv(p2.stdout)
                self.assertEqual(kv2["argv0"], "/probe")
                self.assertEqual(kv2["argv1"], "/good.sh")

    def test_3_4_5_6_xattr_inotify_mknodat_umask_and_tmp_mode(self):
        for name, flags in self._modes(include_hardened=True):
            with self.subTest(mode=name):
                p = self._run_vroot(["/probe", "xattr_inotify_mknod_umask"], flags, host_umask=0o077)
                self.assertEqual(p.returncode, 0, f"{name} stderr={p.stderr}")
                kv = _parse_kv(p.stdout)

                # #3: xattr translated & security.selinux suppressed (-ENODATA=-61, -ENOENT=-2, -EOPNOTSUPP=-95)
                self.assertEqual(int(kv["lget_root"]), -61, f"{name} lget_root={kv}")
                self.assertEqual(int(kv["get_tmp"]), -61, f"{name} get_tmp={kv}")
                self.assertEqual(int(kv["lget_miss"]), -2, f"{name} lget_miss={kv}")
                self.assertEqual(int(kv["llist"]), 0, f"{name} llist={kv}")
                self.assertEqual(int(kv["lset"]), -95, f"{name} lset={kv}")

                # #4: inotify_add_watch on absolute container paths succeeds
                self.assertGreaterEqual(int(kv["wd_tmp"]), 0, f"{name} wd_tmp={kv}")
                self.assertGreaterEqual(int(kv["wd_sub"]), 0, f"{name} wd_sub={kv}")

                # #5: mknodat S_IFIFO succeeds; S_IFCHR denied with -EPERM (-1) in hardened/sandbox
                self.assertEqual(int(kv["fifo"]), 0, f"{name} fifo={kv}")
                self.assertEqual(int(kv["fifo_type"]), 0o010000, f"{name} fifo_type={kv}")
                if name in ("hardened", "sandbox"):
                    self.assertEqual(int(kv["chr"]), -1, f"{name} S_IFCHR must return -EPERM, got {kv}")

                # #6: POSIX umask 0022, mkdir 0755 (and guest umask 0077 -> 0700), /tmp 1777, / 0755 even when host umask was 0077
                self.assertEqual(int(kv["umask"]), 0o022, f"{name} umask={kv}")
                self.assertEqual(int(kv["deb_mode"]), 0o755, f"{name} deb_mode={kv}")
                self.assertEqual(int(kv["priv_mode"]), 0o700, f"{name} priv_mode={kv}")
                self.assertEqual(int(kv["tmp_mode"]), 0o1777, f"{name} tmp_mode={kv}")
                self.assertEqual(int(kv["root_mode"]), 0o755, f"{name} root_mode={kv}")


if __name__ == "__main__":
    unittest.main()
