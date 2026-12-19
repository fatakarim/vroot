#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for v4.2.0 supervisor-only POSIX non-EINTR retry allowlist:
#   1. test_sandbox_kill_tgkill_no_spurious_eintr
#   2. test_sandbox_non_eintr_stat_meta_under_signals
#   3. test_sandbox_blocking_fifo_open_still_interruptible
# Run with: python3 -m unittest tests/test_v420_hardening.py -v
import json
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

/* AArch64 Linux syscall numbers */
#define NR_mknodat      33
#define NR_mkdirat      34
#define NR_unlinkat     35
#define NR_symlinkat    36
#define NR_statfs       43
#define NR_faccessat    48
#define NR_fchmodat     53
#define NR_openat       56
#define NR_close        57
#define NR_write        64
#define NR_readlinkat   78
#define NR_newfstatat   79
#define NR_utimensat    88
#define NR_exit         93
#define NR_exit_group   94
#define NR_nanosleep    101
#define NR_setitimer    103
#define NR_kill         129
#define NR_tgkill       131
#define NR_rt_sigaction 134
#define NR_getpid       172
#define NR_gettid       178
#define NR_clone        220
#define NR_wait4        260
#define NR_renameat2    276
#define NR_statx        291

#define AT_FDCWD            (-100L)
#define AT_SYMLINK_NOFOLLOW 0x100L
#define O_RDONLY            0L
#define O_WRONLY            1L
#define O_CREAT             0100L
#define O_TRUNC             01000L
#define S_IFIFO             0010000L
#define EINTR               4L
#define EEXIST              17L
#define SIGUSR1             10L
#define SIGALRM             14L
#define SIGCHLD             17L
#define SIGKILL             9L
#define ITIMER_REAL         0L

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
static void put_str(const char *s) { (void)sc6(NR_write, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char buf[32]; int i = 0;
    unsigned long u;
    if (v < 0) { put_str("-"); u = 0UL - (unsigned long)v; }
    else u = (unsigned long)v;
    if (u == 0) { put_str("0"); return; }
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) (void)sc6(NR_write, 1, (long)&buf[--i], 1, 0, 0, 0);
}

struct k_sigaction {
    void (*sa_handler)(int);
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    uint64_t sa_mask;
};

struct k_timeval {
    long tv_sec;
    long tv_usec;
};

struct k_itimerval {
    struct k_timeval it_interval;
    struct k_timeval it_value;
};

struct k_timespec {
    long tv_sec;
    long tv_nsec;
};

static volatile long g_alrm_cnt = 0;
static volatile long g_usr1_cnt = 0;

static void on_alrm(int sig) {
    (void)sig;
    g_alrm_cnt++;
}

static void on_usr1(int sig) {
    (void)sig;
    g_usr1_cnt++;
}

static long install_sig_no_restart(long sig, void (*handler)(int)) {
    struct k_sigaction sa;
    sa.sa_handler = handler;
    sa.sa_flags = 0; /* Explicitly NO SA_RESTART so kernel returns EINTR on interruptible waits */
    sa.sa_restorer = 0;
    sa.sa_mask = 0;
    return sc6(NR_rt_sigaction, sig, (long)&sa, 0, 8, 0, 0);
}

static void start_timer_us(long interval_us, long initial_us) {
    struct k_itimerval it;
    it.it_interval.tv_sec = interval_us / 1000000L;
    it.it_interval.tv_usec = interval_us % 1000000L;
    it.it_value.tv_sec = initial_us / 1000000L;
    it.it_value.tv_usec = initial_us % 1000000L;
    (void)sc6(NR_setitimer, ITIMER_REAL, (long)&it, 0, 0, 0, 0);
}

static void sleep_ms(long ms) {
    struct k_timespec req;
    req.tv_sec = ms / 1000L;
    req.tv_nsec = (ms % 1000L) * 1000000L;
    (void)sc6(NR_nanosleep, (long)&req, 0, 0, 0, 0, 0);
}

static void spawn_supervisor_hammer_workers(long *pids, int count) {
    for (int i = 0; i < count; i++) {
        long p = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (p == 0) {
            /* Child worker: continuously hit USER_NOTIF supervisor queue until killed */
            unsigned char stbuf[256];
            for (;;) {
                (void)sc6(NR_newfstatat, AT_FDCWD, (long)"/tmp", (long)stbuf, 0, 0, 0);
                (void)sc6(NR_faccessat, AT_FDCWD, (long)"/tmp", 0, 0, 0, 0);
                (void)sc6(NR_newfstatat, AT_FDCWD, (long)"/probe", (long)stbuf, 0, 0, 0);
            }
            sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
        }
        pids[i] = p;
    }
}

static void stop_workers(long *pids, int count) {
    for (int i = 0; i < count; i++) {
        if (pids[i] > 0) (void)sc6(NR_kill, pids[i], SIGKILL, 0, 0, 0, 0);
    }
    for (int i = 0; i < count; i++) {
        if (pids[i] > 0) {
            int st = 0;
            while (sc6(NR_wait4, pids[i], (long)&st, 0, 0, 0, 0) == -EINTR) {}
        }
    }
}

int probe_main(long argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "kill_tgkill_eintr")) {
        if (install_sig_no_restart(SIGALRM, on_alrm) != 0) return 10;
        if (install_sig_no_restart(SIGUSR1, on_usr1) != 0) return 11;

        long workers[4] = {0, 0, 0, 0};
        spawn_supervisor_hammer_workers(workers, 4);
        start_timer_us(2000, 2000); /* 500 Hz SIGALRM without SA_RESTART */

        long pid = sc6(NR_getpid, 0, 0, 0, 0, 0, 0);
        long tid = sc6(NR_gettid, 0, 0, 0, 0, 0, 0);
        long eintr_kill = 0, eintr_tgkill = 0, other_err = 0;

        for (int i = 0; i < 80; i++) {
            long r1 = sc6(NR_kill, pid, SIGUSR1, 0, 0, 0, 0);
            if (r1 == -EINTR) eintr_kill++;
            else if (r1 != 0) other_err++;

            long r2 = sc6(NR_tgkill, pid, tid, SIGUSR1, 0, 0, 0);
            if (r2 == -EINTR) eintr_tgkill++;
            else if (r2 != 0) other_err++;

            if ((i & 3) == 0) sleep_ms(5);
        }

        start_timer_us(0, 0);
        stop_workers(workers, 4);

        put_str("alrm="); put_i64(g_alrm_cnt);
        put_str(" usr1="); put_i64(g_usr1_cnt);
        put_str(" eintr_kill="); put_i64(eintr_kill);
        put_str(" eintr_tgkill="); put_i64(eintr_tgkill);
        put_str(" err="); put_i64(other_err);
        put_str("\n");

        return (g_alrm_cnt >= 5 && g_usr1_cnt >= 40 && eintr_kill == 0 && eintr_tgkill == 0 && other_err == 0) ? 0 : 1;
    }

    if (streq(mode, "meta_eintr")) {
        if (install_sig_no_restart(SIGALRM, on_alrm) != 0) return 10;

        /* Seed a regular file in /tmp */
        long fd = sc6(NR_openat, AT_FDCWD, (long)"/tmp/mseed", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
        if (fd < 0) return 12;
        (void)sc6(NR_close, fd, 0, 0, 0, 0, 0);

        long workers[4] = {0, 0, 0, 0};
        spawn_supervisor_hammer_workers(workers, 4);
        start_timer_us(2000, 2000); /* 500 Hz SIGALRM without SA_RESTART */

        unsigned char stbuf[256];
        unsigned char sfsbuf[256];
        char lbuf[256];
        long eintr_meta = 0, other_err = 0;

        for (int i = 0; i < 60; i++) {
            long r;
            r = sc6(NR_newfstatat, AT_FDCWD, (long)"/tmp/mseed", (long)stbuf, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_statx, AT_FDCWD, (long)"/tmp/mseed", 0, 0x7ff, (long)stbuf, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_faccessat, AT_FDCWD, (long)"/tmp/mseed", 0, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_statfs, (long)"/tmp", (long)sfsbuf, 0, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_fchmodat, AT_FDCWD, (long)"/tmp/mseed", 0644, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_utimensat, AT_FDCWD, (long)"/tmp/mseed", 0, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_mkdirat, AT_FDCWD, (long)"/tmp/mdir_a", 0755, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_renameat2, AT_FDCWD, (long)"/tmp/mdir_a", AT_FDCWD, (long)"/tmp/mdir_b", 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_symlinkat, (long)"/tmp/mseed", AT_FDCWD, (long)"/tmp/mlink", 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_readlinkat, AT_FDCWD, (long)"/tmp/mlink", (long)lbuf, sizeof(lbuf) - 1, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r <= 0) other_err++;

            r = sc6(NR_unlinkat, AT_FDCWD, (long)"/tmp/mlink", 0, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;

            r = sc6(NR_unlinkat, AT_FDCWD, (long)"/tmp/mdir_b", 0x200 /* AT_REMOVEDIR */, 0, 0, 0);
            if (r == -EINTR) eintr_meta++; else if (r != 0) other_err++;
        }

        start_timer_us(0, 0);
        stop_workers(workers, 4);

        put_str("alrm="); put_i64(g_alrm_cnt);
        put_str(" eintr_meta="); put_i64(eintr_meta);
        put_str(" err="); put_i64(other_err);
        put_str("\n");

        return (g_alrm_cnt >= 5 && eintr_meta == 0 && other_err == 0) ? 0 : 1;
    }

    if (streq(mode, "fifo_open_interruptible")) {
        if (install_sig_no_restart(SIGALRM, on_alrm) != 0) return 10;

        long mr = sc6(NR_mknodat, AT_FDCWD, (long)"/tmp/blk.fifo", S_IFIFO | 0600, 0, 0, 0);
        if (mr != 0 && mr != -EEXIST) {
            put_str("mknodat_rc="); put_i64(mr); put_str("\n");
            return 11;
        }

        /* One-shot 150ms SIGALRM without SA_RESTART; blocking FIFO openat MUST return -EINTR */
        start_timer_us(0, 150000);
        long ofd = sc6(NR_openat, AT_FDCWD, (long)"/tmp/blk.fifo", O_RDONLY, 0, 0, 0);
        start_timer_us(0, 0);
        if (ofd >= 0) (void)sc6(NR_close, ofd, 0, 0, 0, 0, 0);

        put_str("open_rc="); put_i64(ofd);
        put_str(" alrm="); put_i64(g_alrm_cnt);
        put_str("\n");

        return (ofd == -EINTR && g_alrm_cnt >= 1) ? 0 : 1;
    }

    return 99;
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


class TestV420Hardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _find_cc()
        if not cls.cc or not VROOT_BIN.exists():
            raise unittest.SkipTest("clang/cc or vroot binary unavailable")
        if not _sandbox_supported():
            raise unittest.SkipTest("Host kernel lacks --sandbox (USER_NOTIF+ADDFD+pidfd_getfd)")
        cls.td_obj = tempfile.TemporaryDirectory(prefix="vroot_v420_")
        cls.td = Path(cls.td_obj.name)
        cls.rootfs = cls.td / "rootfs"
        cls.rootfs.mkdir()
        (cls.rootfs / "tmp").mkdir()

        probe_c = cls.td / "probe.c"
        probe_c.write_text(PROBE_C)
        cls.probe_bin = cls.rootfs / "probe"
        subprocess.check_call(
            [
                cls.cc, "-O2", "-nostdlib", "-static",
                "-fno-stack-protector", "-fno-builtin", "-mno-outline-atomics",
                "-Wl,-e,_start", str(probe_c), "-o", str(cls.probe_bin),
            ]
        )
        cls.probe_bin.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "td_obj"):
            cls.td_obj.cleanup()

    def _run_probe(self, mode, extra_args=None, timeout=30):
        upper = self.td / f"upper_{mode}"
        if upper.exists():
            shutil.rmtree(upper)
        upper.mkdir()
        cmd = [str(VROOT_BIN), "--upper", str(upper)]
        if extra_args:
            cmd.extend(extra_args)
        cmd.extend([str(self.rootfs), "/probe", mode])
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def test_sandbox_kill_tgkill_no_spurious_eintr(self):
        """Supervisor-only -EINTR retry: kill/tgkill under 500 Hz non-SA_RESTART SIGALRM returns 0 EINTR."""
        r = self._run_probe("kill_tgkill_eintr", ["--sandbox-strict"])
        self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        self.assertIn("eintr_kill=0", r.stdout)
        self.assertIn("eintr_tgkill=0", r.stdout)
        self.assertIn("err=0", r.stdout)

    def test_sandbox_non_eintr_stat_meta_under_signals(self):
        """Supervisor-only -EINTR retry: stat/statx/access/statfs/chmod/utimens/mkdir/rename/symlink/readlink/unlink return 0 EINTR."""
        r = self._run_probe("meta_eintr", ["--sandbox-strict"])
        self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        self.assertIn("eintr_meta=0", r.stdout)
        self.assertIn("err=0", r.stdout)

    def test_sandbox_blocking_fifo_open_still_interruptible(self):
        """Excluded syscall openat() on a blocking FIFO MUST still return -EINTR on SIGALRM."""
        r = self._run_probe("fifo_open_interruptible", ["--sandbox-strict"], timeout=15)
        self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        self.assertIn("open_rc=-4", r.stdout)


if __name__ == "__main__":
    unittest.main()
