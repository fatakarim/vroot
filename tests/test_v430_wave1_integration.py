#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Wave 1 cross-feature regression tests (Exp #8 virtual hardlinks + v4.2.6 hardening + Exp #15 --anon-exec)."""
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"

PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef long ssize_t;

#define __NR_linkat     37
#define __NR_fchmod     52
#define __NR_fchmodat   53
#define __NR_openat     56
#define __NR_close      57
#define __NR_read       63
#define __NR_write      64
#define __NR_pread64    67
#define __NR_newfstatat 79
#define __NR_fstat      80
#define __NR_utimensat  88
#define __NR_exit_group 94
#define __NR_fchmodat2  452

#define AT_FDCWD        (-100)
#define AT_EMPTY_PATH   0x1000
#define O_RDONLY        0
#define O_RDWR          2
#define O_CREAT         0100
#define O_TRUNC         01000
#define O_DIRECTORY     0200000

struct k_timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct k_stat {
    u64 st_dev;
    u64 st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u64 __pad1;
    i64 st_size;
    int st_blksize;
    int __pad2;
    i64 st_blocks;
    i64 st_atime_sec;
    i64 st_atime_nsec;
    i64 st_mtime_sec;
    i64 st_mtime_nsec;
    i64 st_ctime_sec;
    i64 st_ctime_nsec;
    u32 __unused[2];
};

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
        : "memory", "cc");
    return x0;
}

static long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }
static long sc5(long n, long a0, long a1, long a2, long a3, long a4) { return sc6(n, a0, a1, a2, a3, a4, 0); }

static int k_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static u64 k_slen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void w_str(const char *s) {
    (void)sc3(__NR_write, 1, (long)s, (long)k_slen(s));
}

static void w_i64(long v) {
    char buf[32];
    int pos = 0;
    u64 uv;
    if (v < 0) {
        buf[pos++] = '-';
        uv = (u64)(-v);
    } else {
        uv = (u64)v;
    }
    char rev[24];
    int rp = 0;
    if (uv == 0) rev[rp++] = '0';
    while (uv > 0) {
        rev[rp++] = (char)('0' + (uv % 10));
        uv /= 10;
    }
    while (rp > 0) buf[pos++] = rev[--rp];
    (void)sc3(__NR_write, 1, (long)buf, pos);
}

static void w_kv(const char *k, long v) {
    w_str(k);
    w_str("=");
    w_i64(v);
    w_str("\n");
}

static int k_contains(const char *hay, const char *ned) {
    u64 nl = k_slen(ned);
    if (nl == 0) return 1;
    for (u64 i = 0; hay[i]; i++) {
        u64 j = 0;
        while (j < nl && hay[i + j] == ned[j]) j++;
        if (j == nl) return 1;
    }
    return 0;
}

static void main_entry(long *sp);

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)&sp[1];
    const char *mode = (argc >= 2) ? argv[1] : "";

    if (k_streq(mode, "fast_lower")) {
        int old_fd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/lower_hl.txt", O_RDONLY, 0);
        w_kv("old_fd_ok", old_fd >= 0 ? 1 : 0);
        if (old_fd < 0) sc1(__NR_exit_group, 2);

        long lr = sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/lower_hl.txt", AT_FDCWD, (long)"/tmp/alias_hl.txt", 0);
        w_kv("lr", lr);
        if (lr != 0) sc1(__NR_exit_group, 3);

        long fc_old = sc2(__NR_fchmod, old_fd, 0640);
        w_kv("fc_old", fc_old);

        struct k_stat stb;
        long sr_b = sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/alias_hl.txt", (long)&stb, 0);
        w_kv("sr_b", sr_b);
        w_kv("mode_b_after_old", (sr_b == 0) ? (long)(stb.st_mode & 07777U) : -1);

        struct k_timespec ts[2] = {{1700000100LL, 0}, {1700000200LL, 0}};
        long ut_old = sc4(__NR_utimensat, old_fd, 0, (long)ts, 0);
        w_kv("ut_old", ut_old);
        sr_b = sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/alias_hl.txt", (long)&stb, 0);
        w_kv("mtime_b_after_old", (sr_b == 0) ? (long)stb.st_mtime_sec : -1);

        int fd_b = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/alias_hl.txt", O_RDWR, 0);
        long fc2_b = -999;
        if (fd_b >= 0) {
            fc2_b = sc4(__NR_fchmodat2, fd_b, (long)"", 0644, AT_EMPTY_PATH);
            sc1(__NR_close, fd_b);
        }
        w_kv("fc2_b", fc2_b);

        struct k_stat sta;
        long sr_a = sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/lower_hl.txt", (long)&sta, 0);
        w_kv("sr_a", sr_a);
        w_kv("mode_a_after_fc2", (sr_a == 0) ? (long)(sta.st_mode & 07777U) : -1);

        sc1(__NR_close, old_fd);
        sc1(__NR_exit_group, 0);
    }

    if (k_streq(mode, "sbx_vhl")) {
        int fd_a = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/sbx_a", O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (fd_a < 0) sc1(__NR_exit_group, 10);
        (void)sc3(__NR_write, fd_a, (long)"SBX_VHL", 7);
        sc1(__NR_close, fd_a);

        long lr = sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/sbx_a", AT_FDCWD, (long)"/tmp/sbx_b", 0);
        w_kv("lr", lr);
        if (lr != 0) sc1(__NR_exit_group, 11);

        struct k_stat sta, stb;
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_a", (long)&sta, 0);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_b", (long)&stb, 0);
        w_kv("ino_eq", sta.st_ino == stb.st_ino ? 1 : 0);
        w_kv("nlink_a", (long)sta.st_nlink);

        long r_fchmodat = sc4(__NR_fchmodat, AT_FDCWD, (long)"/tmp/sbx_b", 0640, 0);
        w_kv("r_fchmodat", r_fchmodat);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_a", (long)&sta, 0);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_b", (long)&stb, 0);
        w_kv("mode1_a", (long)(sta.st_mode & 07777U));
        w_kv("mode1_b", (long)(stb.st_mode & 07777U));

        fd_a = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/sbx_a", O_RDONLY, 0);
        long r_fchmod = (fd_a >= 0) ? sc2(__NR_fchmod, fd_a, 0644) : -999;
        if (fd_a >= 0) sc1(__NR_close, fd_a);
        w_kv("r_fchmod", r_fchmod);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_a", (long)&sta, 0);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_b", (long)&stb, 0);
        w_kv("mode2_a", (long)(sta.st_mode & 07777U));
        w_kv("mode2_b", (long)(stb.st_mode & 07777U));

        int fd_b = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/sbx_b", O_RDONLY, 0);
        long r_fc2 = (fd_b >= 0) ? sc4(__NR_fchmodat2, fd_b, (long)"", 0600, AT_EMPTY_PATH) : -999;
        if (fd_b >= 0) sc1(__NR_close, fd_b);
        w_kv("r_fc2", r_fc2);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_a", (long)&sta, 0);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/sbx_b", (long)&stb, 0);
        w_kv("mode3_a", (long)(sta.st_mode & 07777U));
        w_kv("mode3_b", (long)(stb.st_mode & 07777U));

        long op_hl = sc4(__NR_openat, AT_FDCWD, (long)"/.vroot_hl", O_RDONLY | O_DIRECTORY, 0);
        w_kv("op_hl", op_hl);
        if (op_hl >= 0) sc1(__NR_close, op_hl);
        sc1(__NR_exit_group, 0);
    }

    if (k_streq(mode, "sbx_hldir")) {
        int b_hldir = (int)sc4(__NR_openat, AT_FDCWD, (long)"/host_vhl", O_RDONLY | O_DIRECTORY, 0);
        w_kv("b_hldir_ok", b_hldir >= 0 ? 1 : 0);
        if (b_hldir >= 0) {
            long fc_dir = sc2(__NR_fchmod, b_hldir, 0777);
            long fc2_dir = sc4(__NR_fchmodat2, b_hldir, (long)"", 0777, AT_EMPTY_PATH);
            w_kv("fc_hldir", fc_dir);
            w_kv("fc2_hldir", fc2_dir);
            sc1(__NR_close, b_hldir);
        }
        sc1(__NR_exit_group, 0);
    }

    if (k_streq(mode, "anon_vhl")) {
        int mfd = (int)sc4(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
        int anon_rx = 0;
        int file_rx_probe = 0;
        if (mfd >= 0) {
            char buf[4096], line[512];
            u64 lp = 0;
            for (;;) {
                long nr = sc3(__NR_read, mfd, (long)buf, sizeof(buf));
                if (nr <= 0) break;
                for (long i = 0; i < nr; i++) {
                    char c = buf[i];
                    if (c == '\n') {
                        line[lp] = '\0';
                        if (k_contains(line, " r-xp ")) {
                            if (k_contains(line, "/bin/probe")) {
                                file_rx_probe = 1;
                            } else if (!k_contains(line, "/")) {
                                anon_rx++;
                            }
                        }
                        lp = 0;
                    } else if (lp + 1 < sizeof(line)) {
                        line[lp++] = c;
                    }
                }
            }
            sc1(__NR_close, mfd);
        }
        w_kv("anon_rx", anon_rx);
        w_kv("file_rx_probe", file_rx_probe);

        int fda = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/ae_a", O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fda < 0) sc1(__NR_exit_group, 20);
        (void)sc3(__NR_write, fda, (long)"FIRST_", 6);
        sc1(__NR_close, fda);

        long lr = sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/ae_a", AT_FDCWD, (long)"/tmp/ae_b", 0);
        w_kv("lr", lr);
        if (lr != 0) sc1(__NR_exit_group, 21);

        struct k_stat sta, stb;
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/ae_a", (long)&sta, 0);
        sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/ae_b", (long)&stb, 0);
        w_kv("ino_eq", sta.st_ino == stb.st_ino ? 1 : 0);
        w_kv("nlink_a", (long)sta.st_nlink);
        w_kv("nlink_b", (long)stb.st_nlink);

        int fda2 = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/ae_a", O_RDWR, 0);
        if (fda2 >= 0) {
            (void)sc3(__NR_write, fda2, (long)"SHARED_W", 8);
            sc1(__NR_close, fda2);
        }
        int fdb = (int)sc4(__NR_openat, AT_FDCWD, (long)"/tmp/ae_b", O_RDONLY, 0);
        char rbuf[16];
        for (int i = 0; i < 16; i++) rbuf[i] = 0;
        long rr = (fdb >= 0) ? sc4(__NR_pread64, fdb, (long)rbuf, 8, 0) : -1;
        if (fdb >= 0) sc1(__NR_close, fdb);
        w_kv("shared_ok", (rr == 8 && k_streq(rbuf, "SHARED_W")) ? 1 : 0);
        sc1(__NR_exit_group, 0);
    }

    sc1(__NR_exit_group, 1);
}
"""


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


def _parse_kv(stdout: str):
    res = {}
    for ln in stdout.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            res[k.strip()] = v.strip()
    return res


class TestV430Wave1Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vroot_w1_test_")
        cls.td = Path(cls._td.name)
        cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cc or not VROOT_BIN.exists():
            raise RuntimeError("Missing compiler or vroot binary")
        cls.probe_bin = cls.td / "probe"
        src = cls.td / "probe.c"
        src.write_text(PROBE_C, encoding="utf-8")
        subprocess.check_call(
            [cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector",
             "-Wl,-z,max-page-size=16384", str(src), "-o", str(cls.probe_bin)],
            timeout=20,
        )

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _make_env_dirs(self, prefix: str):
        base = Path(tempfile.mkdtemp(dir=str(self.td), prefix=prefix))
        rf = base / "rootfs"
        up = base / "upper"
        md = base / "meta"
        (rf / "bin").mkdir(parents=True)
        (rf / "tmp").mkdir(parents=True)
        up.mkdir(parents=True)
        md.mkdir(parents=True)
        shutil.copy2(self.probe_bin, rf / "bin" / "probe")
        os.chmod(rf / "bin" / "probe", 0o755)
        return base, rf, up, md

    def test_vhl_v426_fchmod_fchmodat2_and_lower_copyup(self):
        # 1. Fast Mode: open lower file -> link(a, b) -> fchmod/utimensat on old lower FD + fchmodat2(AT_EMPTY_PATH) on alias
        base, rf, up, md = self._make_env_dirs("fast_")
        try:
            lo_file = rf / "tmp" / "lower_hl.txt"
            lo_file.write_bytes(b"LOWER_VHL_BODY\n")
            os.chmod(lo_file, 0o600)
            os.utime(lo_file, ns=(1600000000_000000000, 1600000000_000000000))
            lo_st_before = lo_file.stat()

            env = os.environ.copy()
            env["VROOT_FORCE_VHL"] = "1"
            r = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(md),
                 "--hostname", "w1-fast", str(rf), "/bin/probe", "fast_lower"],
                capture_output=True, text=True, env=env, timeout=20,
            )
            self.assertEqual(r.returncode, 0, f"fast_lower failed: {r.stderr}\n{r.stdout}")
            kv = _parse_kv(r.stdout)
            self.assertEqual(int(kv["old_fd_ok"]), 1, kv)
            self.assertEqual(int(kv["lr"]), 0, kv)
            self.assertEqual(int(kv["fc_old"]), 0, kv)
            self.assertEqual(int(kv["mode_b_after_old"]), 0o640, kv)
            self.assertEqual(int(kv["ut_old"]), 0, kv)
            self.assertEqual(int(kv["mtime_b_after_old"]), 1700000200, kv)
            self.assertEqual(int(kv["fc2_b"]), 0, kv)
            self.assertEqual(int(kv["mode_a_after_fc2"]), 0o644, kv)

            # Lower file on host rootfs must stay untouched (F-03 + vk_fd_prepare_lower_copyup VHL fix)
            lo_st_after = lo_file.stat()
            self.assertEqual(stat.S_IMODE(lo_st_after.st_mode), stat.S_IMODE(lo_st_before.st_mode))
            self.assertEqual(lo_st_after.st_mtime_ns, lo_st_before.st_mtime_ns)
        finally:
            shutil.rmtree(base, ignore_errors=True)

        # 2. --sandbox on all supported backends (USER_NOTIF & ptrace)
        backends = _sandbox_backends()
        self.assertTrue(len(backends) >= 1, "Expected at least one sandbox backend")
        for backend in backends:
            base, rf, up, md = self._make_env_dirs(f"sbx_{backend}_")
            try:
                (up / ".vroot_hl").mkdir(mode=0o700, exist_ok=True)
                hl_dir_mode_before = stat.S_IMODE((up / ".vroot_hl").stat().st_mode)
                env = os.environ.copy()
                env["VROOT_FORCE_VHL"] = "1"
                env["VROOT_SANDBOX_BACKEND"] = backend
                r = subprocess.run(
                    [str(VROOT_BIN), "--sandbox",
                     "--upper", str(up), "--meta-dir", str(md),
                     "--hostname", f"w1-{backend}",
                     str(rf), "/bin/probe", "sbx_vhl"],
                    capture_output=True, text=True, env=env, timeout=25,
                )
                self.assertEqual(r.returncode, 0, f"[{backend}] sbx_vhl failed: {r.stderr}\n{r.stdout}")
                kv = _parse_kv(r.stdout)
                self.assertEqual(int(kv["lr"]), 0, (backend, kv))
                self.assertEqual(int(kv["ino_eq"]), 1, (backend, kv))
                self.assertEqual(int(kv["nlink_a"]), 2, (backend, kv))
                self.assertEqual(int(kv["r_fchmodat"]), 0, (backend, kv))
                self.assertEqual(int(kv["mode1_a"]), 0o640, (backend, kv))
                self.assertEqual(int(kv["mode1_b"]), 0o640, (backend, kv))
                self.assertEqual(int(kv["r_fchmod"]), 0, (backend, kv))
                self.assertEqual(int(kv["mode2_a"]), 0o644, (backend, kv))
                self.assertEqual(int(kv["mode2_b"]), 0o644, (backend, kv))
                self.assertEqual(int(kv["r_fc2"]), 0, (backend, kv))
                self.assertEqual(int(kv["mode3_a"]), 0o600, (backend, kv))
                self.assertEqual(int(kv["mode3_b"]), 0o600, (backend, kv))
                self.assertLess(int(kv["op_hl"]), 0, (backend, kv))

                r2 = subprocess.run(
                    [str(VROOT_BIN), "--sandbox",
                     "--upper", str(up), "--meta-dir", str(md),
                     "--bind", f"{up / '.vroot_hl'}:/host_vhl:rw",
                     "--hostname", f"w1-dir-{backend}",
                     str(rf), "/bin/probe", "sbx_hldir"],
                    capture_output=True, text=True, env=env, timeout=25,
                )
                self.assertEqual(r2.returncode, 0, f"[{backend}] sbx_hldir failed: {r2.stderr}\n{r2.stdout}")
                kv2 = _parse_kv(r2.stdout)
                self.assertEqual(int(kv2["b_hldir_ok"]), 1, (backend, kv2))
                self.assertEqual(int(kv2["fc_hldir"]), -13, (backend, kv2))
                self.assertEqual(int(kv2["fc2_hldir"]), -13, (backend, kv2))
                hl_dir_mode_after = stat.S_IMODE((up / ".vroot_hl").stat().st_mode)
                self.assertEqual(hl_dir_mode_after, hl_dir_mode_before, (backend, kv))
            finally:
                shutil.rmtree(base, ignore_errors=True)

    def test_vhl_combined_with_anon_exec_sandbox_strict(self):
        backends = _sandbox_backends()
        self.assertTrue(len(backends) >= 1, "Expected at least one sandbox backend")
        for backend in backends:
            base, rf, up, md = self._make_env_dirs(f"ae_{backend}_")
            try:
                env = os.environ.copy()
                env["VROOT_FORCE_VHL"] = "1"
                env["VROOT_SANDBOX_BACKEND"] = backend
                r = subprocess.run(
                    [str(VROOT_BIN), "--sandbox-strict", "--anon-exec",
                     "--upper", str(up), "--meta-dir", str(md),
                     "--hostname", f"w1-ae-{backend}",
                     str(rf), "/bin/probe", "anon_vhl"],
                    capture_output=True, text=True, env=env, timeout=25,
                )
                self.assertEqual(r.returncode, 0, f"[{backend}] anon_vhl failed: {r.stderr}\n{r.stdout}")
                kv = _parse_kv(r.stdout)
                self.assertGreaterEqual(int(kv["anon_rx"]), 1, (backend, kv))
                self.assertEqual(int(kv["file_rx_probe"]), 0, (backend, kv))
                self.assertEqual(int(kv["lr"]), 0, (backend, kv))
                self.assertEqual(int(kv["ino_eq"]), 1, (backend, kv))
                self.assertEqual(int(kv["nlink_a"]), 2, (backend, kv))
                self.assertEqual(int(kv["nlink_b"]), 2, (backend, kv))
                self.assertEqual(int(kv["shared_ok"]), 1, (backend, kv))
            finally:
                shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
