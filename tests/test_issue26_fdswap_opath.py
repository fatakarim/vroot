#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for Issue #26: dup3 / close+reopen FD-swap races & O_PATH edge cases across USER_NOTIF and ptrace."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VROOT_BIN = ROOT / "vroot"

GUEST_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define __NR_mkdirat    34
#define __NR_unlinkat   35
#define __NR_symlinkat  36
#define __NR_fchmod     52
#define __NR_openat     56
#define __NR_close      57
#define __NR_write      64
#define __NR_fstat      80
#define __NR_utimensat  88
#define __NR_exit       93
#define __NR_exit_group 94
#define __NR_futex      98
#define __NR_sched_yield 124
#define __NR_dup3       24
#define __NR_clone      220
#define __NR_memfd_create 279

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define O_RDONLY 0
#define O_RDWR   2
#define O_CREAT  0100
#define O_TRUNC  01000
#define O_PATH   010000000
#define O_NOFOLLOW 0100000
#define O_CLOEXEC  02000000

#define CLONE_VM      0x00000100UL
#define CLONE_FS      0x00000200UL
#define CLONE_FILES   0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD  0x00010000UL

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
    int __unused4[2];
};

static inline i64 sc6(u64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    register u64 x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static int streq(const char *a, const char *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static u64 slen(const char *s) {
    u64 n = 0; while (s[n]) n++; return n;
}

static void fmt_str(char *buf, u64 *pos, const char *s) {
    while (*s) buf[(*pos)++] = *s++;
}

static void fmt_num(char *buf, u64 *pos, i64 v) {
    if (v < 0) { buf[(*pos)++] = '-'; v = -v; }
    char tmp[24];
    int k = 0;
    if (v == 0) tmp[k++] = '0';
    while (v > 0) { tmp[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k > 0) buf[(*pos)++] = tmp[--k];
}

static volatile int g_mode = 0;
static volatile int g_ro_fd = -1;
static volatile int g_ro_bind_fd = -1;
static volatile int g_rw_fd = -1;
static volatile int g_race_fd = -1;
static volatile int g_started = 0;
static volatile int g_stop = 0;
static volatile int g_done = 0;
static unsigned char g_stack[65536] __attribute__((aligned(16)));

static int racer_entry(void *arg) {
    (void)arg;
    __atomic_store_n(&g_started, 1, __ATOMIC_RELEASE);
    if (g_mode == 1) {
        while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
            (void)sc6(__NR_dup3, g_ro_fd, g_race_fd, 0, 0, 0, 0);
            (void)sc6(__NR_dup3, g_ro_bind_fd, g_race_fd, 0, 0, 0, 0);
            (void)sc6(__NR_dup3, g_rw_fd, g_race_fd, 0, 0, 0, 0);
        }
    } else if (g_mode == 2) {
        while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
            (void)sc6(__NR_close, g_race_fd, 0, 0, 0, 0, 0);
            i64 fd = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/ro_canary", O_RDONLY, 0, 0, 0);
            if (fd >= 0 && fd != g_race_fd) (void)sc6(__NR_close, fd, 0, 0, 0, 0, 0);
            (void)sc6(__NR_close, g_race_fd, 0, 0, 0, 0, 0);
            fd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/wfile", O_RDWR, 0, 0, 0);
            if (fd >= 0 && fd != g_race_fd) (void)sc6(__NR_close, fd, 0, 0, 0, 0, 0);
        }
    }
    __atomic_store_n(&g_done, 1, __ATOMIC_RELEASE);
    sc6(__NR_exit, 0, 0, 0, 0, 0, 0);
    return 0;
}

static i64 spawn_racer(void) {
    u64 sp = ((u64)(g_stack + sizeof(g_stack)) & ~15ULL) - 16ULL;
    u64 *stk = (u64 *)sp;
    stk[0] = (u64)racer_entry;
    stk[1] = 0;
    u64 flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register u64 x0 __asm__("x0") = flags;
    register u64 x1 __asm__("x1") = sp;
    register u64 x2 __asm__("x2") = 0;
    register u64 x3 __asm__("x3") = 0;
    register u64 x4 __asm__("x4") = 0;
    register u64 x8 __asm__("x8") = __NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldp x1, x0, [sp]\n"
        "blr x1\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "memory", "x30"
    );
    return (i64)x0;
}

static int run_race(int mode) {
    g_mode = mode;
    i64 wfd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/wfile", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    i64 rfd = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/ro_canary", O_RDONLY, 0, 0, 0);
    i64 bfd = sc6(__NR_openat, AT_FDCWD, (i64)"/ro/bind_canary", O_RDONLY, 0, 0, 0);
    i64 race_fd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/wfile", O_RDWR, 0, 0, 0);
    if (wfd < 0 || rfd < 0 || bfd < 0 || race_fd < 0) return 2;

    g_rw_fd = (int)wfd;
    g_ro_fd = (int)rfd;
    g_ro_bind_fd = (int)bfd;
    g_race_fd = (int)race_fd;

    if (mode == 2) {
        // Reserve high duplicates and leave g_race_fd as lowest free FD >= 3!
        for (int k = 0; k < 4; k++) (void)sc6(__NR_close, 16 + k, 0, 0, 0, 0, 0);
        sc6(__NR_dup3, wfd, 20, 0, 0, 0, 0);
        sc6(__NR_dup3, rfd, 21, 0, 0, 0, 0);
        sc6(__NR_dup3, bfd, 22, 0, 0, 0, 0);
        sc6(__NR_close, wfd, 0, 0, 0, 0, 0);
        sc6(__NR_close, rfd, 0, 0, 0, 0, 0);
        sc6(__NR_close, bfd, 0, 0, 0, 0, 0);
        g_rw_fd = 20;
        g_ro_fd = 21;
        g_ro_bind_fd = 22;
    }

    if (spawn_racer() < 0) return 3;
    while (!__atomic_load_n(&g_started, __ATOMIC_ACQUIRE)) {
        (void)sc6(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }

    struct k_timespec ts_bad[2] = { { 1700000000LL, 0 }, { 1700000000LL, 0 } };
    int fc_ok = 0, fc_blk = 0, ut_ok = 0, ut_blk = 0;
    for (int i = 0; i < 300; i++) {
        i64 rc1 = sc6(__NR_fchmod, g_race_fd, 0777, 0, 0, 0, 0);
        if (rc1 == 0) fc_ok++; else fc_blk++;
        i64 rc2 = sc6(__NR_utimensat, g_race_fd, 0, (i64)ts_bad, 0, 0, 0);
        if (rc2 == 0) ut_ok++; else ut_blk++;
    }

    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) {
        (void)sc6(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }

    char out[128];
    u64 pos = 0;
    fmt_str(out, &pos, "RACE_DONE fc_ok="); fmt_num(out, &pos, fc_ok);
    fmt_str(out, &pos, " fc_blk="); fmt_num(out, &pos, fc_blk);
    fmt_str(out, &pos, " ut_ok="); fmt_num(out, &pos, ut_ok);
    fmt_str(out, &pos, " ut_blk="); fmt_num(out, &pos, ut_blk);
    out[pos++] = '\n';
    sc6(__NR_write, 1, (i64)out, (i64)pos, 0, 0, 0);
    return 0;
}

static int run_edge_cases(void) {
    struct k_stat st;
    struct k_timespec ts1[2] = { { 1650000000LL, 0 }, { 1650000000LL, 0 } };
    struct k_timespec ts2[2] = { { 1660000000LL, 0 }, { 1660000000LL, 0 } };
    struct k_timespec ts_bad[2] = { { 1700000000LL, 0 }, { 1700000000LL, 0 } };

    // 1. Writable file in upper
    i64 wfd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/edge_rw", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (wfd < 0) return 10;
    i64 rw_fc = sc6(__NR_fchmod, wfd, 0640, 0, 0, 0, 0);
    i64 rw_ut = sc6(__NR_utimensat, wfd, 0, (i64)ts1, 0, 0, 0);
    u32 rw_mode = 0; i64 rw_mtime = 0;
    if (sc6(__NR_fstat, wfd, (i64)&st, 0, 0, 0, 0) == 0) {
        rw_mode = st.st_mode & 0777U;
        rw_mtime = st.st_mtime_sec;
    }

    // 2. Unlinked regular writable file
    i64 ufd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/edge_unl", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (ufd < 0) return 11;
    sc6(__NR_unlinkat, AT_FDCWD, (i64)"/tmp/edge_unl", 0, 0, 0, 0);
    i64 unl_fc = sc6(__NR_fchmod, ufd, 0640, 0, 0, 0, 0);
    i64 unl_ut = sc6(__NR_utimensat, ufd, 0, (i64)ts2, 0, 0, 0);
    u32 unl_mode = 0; i64 unl_mtime = 0;
    if (sc6(__NR_fstat, ufd, (i64)&st, 0, 0, 0, 0) == 0) {
        unl_mode = st.st_mode & 0777U;
        unl_mtime = st.st_mtime_sec;
    }

    // 3. O_PATH | O_NOFOLLOW symlink FD targeting :ro bind canary -> MUST return -EBADF (-9)
    sc6(__NR_symlinkat, (i64)"/ro/bind_canary", AT_FDCWD, (i64)"/tmp/edge_sym", 0, 0, 0);
    i64 sym_fd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/edge_sym", O_PATH | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
    i64 sym_fc = (sym_fd >= 0) ? sc6(__NR_fchmod, sym_fd, 0777, 0, 0, 0, 0) : sym_fd;
    i64 sym_ut = (sym_fd >= 0) ? sc6(__NR_utimensat, sym_fd, 0, (i64)ts_bad, 0, 0, 0) : sym_fd;

    // 4. O_PATH regular writable FD -> MUST return -EBADF (-9)
    i64 op_fd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/edge_rw", O_PATH | O_CLOEXEC, 0, 0, 0);
    i64 op_fc = (op_fd >= 0) ? sc6(__NR_fchmod, op_fd, 0777, 0, 0, 0, 0) : op_fd;
    i64 op_ut = (op_fd >= 0) ? sc6(__NR_utimensat, op_fd, 0, (i64)ts_bad, 0, 0, 0) : op_fd;

    // 5. Invalid flags on utimensat(fd, NULL, ts, AT_SYMLINK_NOFOLLOW) -> MUST return -EINVAL (-22)
    i64 bad_fl = sc6(__NR_utimensat, wfd, 0, (i64)ts1, AT_SYMLINK_NOFOLLOW, 0, 0);

    // 6. memfd_create FD -> 0 (Linux) or -EACCES (-13 on Android SELinux), never -EBADF (-9)
    i64 mfd = sc6(__NR_memfd_create, (i64)"edge_mfd", 1, 0, 0, 0, 0);
    i64 mfd_fc = (mfd >= 0) ? sc6(__NR_fchmod, mfd, 0640, 0, 0, 0, 0) : mfd;
    i64 mfd_ut = (mfd >= 0) ? sc6(__NR_utimensat, mfd, 0, (i64)ts1, 0, 0, 0) : mfd;

    // 7. Direct lower-layer RO FD -> -EACCES (-13) or -EROFS (-30)
    i64 rofd = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/ro_canary", O_RDONLY, 0, 0, 0);
    i64 ro_fc = (rofd >= 0) ? sc6(__NR_fchmod, rofd, 0777, 0, 0, 0, 0) : rofd;
    i64 ro_ut = (rofd >= 0) ? sc6(__NR_utimensat, rofd, 0, (i64)ts_bad, 0, 0, 0) : rofd;

    // 8. O_PATH lower-layer RO FD -> -EBADF (-9), -EACCES (-13), or -EROFS (-30)
    i64 op_ro_fd = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/ro_canary", O_PATH | O_CLOEXEC, 0, 0, 0);
    i64 op_ro_fc = (op_ro_fd >= 0) ? sc6(__NR_fchmod, op_ro_fd, 0777, 0, 0, 0, 0) : op_ro_fd;
    i64 op_ro_ut = (op_ro_fd >= 0) ? sc6(__NR_utimensat, op_ro_fd, 0, (i64)ts_bad, 0, 0, 0) : op_ro_fd;

    char out[448];
    u64 pos = 0;
    fmt_str(out, &pos, "rw_fc="); fmt_num(out, &pos, rw_fc);
    fmt_str(out, &pos, " rw_ut="); fmt_num(out, &pos, rw_ut);
    fmt_str(out, &pos, " rw_mode="); fmt_num(out, &pos, rw_mode);
    fmt_str(out, &pos, " rw_mtime="); fmt_num(out, &pos, rw_mtime);
    fmt_str(out, &pos, " unl_fc="); fmt_num(out, &pos, unl_fc);
    fmt_str(out, &pos, " unl_ut="); fmt_num(out, &pos, unl_ut);
    fmt_str(out, &pos, " unl_mode="); fmt_num(out, &pos, unl_mode);
    fmt_str(out, &pos, " unl_mtime="); fmt_num(out, &pos, unl_mtime);
    fmt_str(out, &pos, " sym_fc="); fmt_num(out, &pos, sym_fc);
    fmt_str(out, &pos, " sym_ut="); fmt_num(out, &pos, sym_ut);
    fmt_str(out, &pos, " op_fc="); fmt_num(out, &pos, op_fc);
    fmt_str(out, &pos, " op_ut="); fmt_num(out, &pos, op_ut);
    fmt_str(out, &pos, " bad_fl="); fmt_num(out, &pos, bad_fl);
    fmt_str(out, &pos, " mfd_fc="); fmt_num(out, &pos, mfd_fc);
    fmt_str(out, &pos, " mfd_ut="); fmt_num(out, &pos, mfd_ut);
    fmt_str(out, &pos, " ro_fc="); fmt_num(out, &pos, ro_fc);
    fmt_str(out, &pos, " ro_ut="); fmt_num(out, &pos, ro_ut);
    fmt_str(out, &pos, " op_ro_fc="); fmt_num(out, &pos, op_ro_fc);
    fmt_str(out, &pos, " op_ro_ut="); fmt_num(out, &pos, op_ro_ut);
    out[pos++] = '\n';
    sc6(__NR_write, 1, (i64)out, (i64)pos, 0, 0, 0);
    return 0;
}

void _start_c(i64 *sp) {
    i64 argc = sp[0];
    char **argv = (char **)(sp + 1);
    int rc = 1;
    if (argc >= 2 && streq(argv[1], "dup3")) rc = run_race(1);
    else if (argc >= 2 && streq(argv[1], "reopen")) rc = run_race(2);
    else if (argc >= 2 && streq(argv[1], "edges")) rc = run_edge_cases();
    sc6(__NR_exit_group, rc, 0, 0, 0, 0, 0);
}

__asm__(".global _start\n_start:\n  mov x0, sp\n  bl _start_c\n");
"""


def _available_backends():
    r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, check=True)
    kp = json.loads(r.stdout.strip())
    backends = []
    if kp.get("user_notif") and kp.get("pidfd_getfd") and kp.get("addfd"):
        backends.append("user_notif")
    if kp.get("ptrace_seccomp"):
        backends.append("ptrace")
    return backends


class Issue26FdSwapOpathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_i26_"))
        cls.backends = _available_backends()
        if not cls.backends:
            raise unittest.SkipTest("No --sandbox backend supported on this kernel")
        cls.cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cls.cc:
            raise unittest.SkipTest("No C compiler available")

        cls.work = cls.td / "work"
        cls.work.mkdir()
        cfile = cls.work / "probe_i26.c"
        cls.probe_bin = cls.work / "probe_i26"
        cfile.write_text(GUEST_C)
        subprocess.run(
            [cls.cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector",
             "-ffreestanding", "-mno-outline-atomics", str(cfile), "-o", str(cls.probe_bin)],
            check=True,
        )
        os.chmod(cls.probe_bin, 0o755)

        cls.rootfs = cls.td / "rootfs"
        for d in ("etc", "tmp", "ro", "work"):
            (cls.rootfs / d).mkdir(parents=True)
        cls.lower_canary = cls.rootfs / "etc" / "ro_canary"
        cls.lower_canary.write_text("LOWER_CANARY\n")
        os.chmod(cls.lower_canary, 0o600)
        os.utime(cls.lower_canary, (1600000000, 1600000000))

        cls.ro_dir = cls.td / "ro_bind"
        cls.ro_dir.mkdir()
        cls.bind_canary = cls.ro_dir / "bind_canary"
        cls.bind_canary.write_text("BIND_CANARY\n")
        os.chmod(cls.bind_canary, 0o600)
        os.utime(cls.bind_canary, (1600000000, 1600000000))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_probe(self, mode: str, backend: str):
        up = self.td / f"up_{mode}_{backend}"
        up.mkdir(exist_ok=True)
        env = dict(os.environ, VROOT_SANDBOX_BACKEND=backend)
        r = subprocess.run(
            [
                str(VROOT_BIN), "--sandbox-strict", "--pid1", "--upper", str(up),
                "--bind", f"{self.work}:/work:ro",
                "--bind", f"{self.ro_dir}:/ro:ro",
                str(self.rootfs), "/work/probe_i26", mode,
            ],
            env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, 0, f"[{backend}/{mode}] rc={r.returncode}\nSTDOUT:{r.stdout}\nSTDERR:{r.stderr}")
        return r.stdout, r.stderr

    def _assert_canaries_intact(self, backend: str, label: str):
        st_l = os.stat(self.lower_canary)
        st_b = os.stat(self.bind_canary)
        self.assertEqual(st_l.st_mode & 0o777, 0o600, f"[{backend}/{label}] lower rootfs canary mode mutated!")
        self.assertEqual(int(st_l.st_mtime), 1600000000, f"[{backend}/{label}] lower rootfs canary mtime mutated!")
        self.assertEqual(st_b.st_mode & 0o777, 0o600, f"[{backend}/{label}] :ro bind canary mode mutated!")
        self.assertEqual(int(st_b.st_mtime), 1600000000, f"[{backend}/{label}] :ro bind canary mtime mutated!")

    def test_01_dup3_fdswap_race_fchmod_and_utimensat_blocked(self):
        for be in self.backends:
            out, _ = self._run_probe("dup3", be)
            self.assertIn("RACE_DONE", out, f"[{be}] {out}")
            self._assert_canaries_intact(be, "dup3")

    def test_02_close_reopen_fdswap_race_fchmod_and_utimensat_blocked(self):
        for be in self.backends:
            out, _ = self._run_probe("reopen", be)
            self.assertIn("RACE_DONE", out, f"[{be}] {out}")
            self._assert_canaries_intact(be, "close+reopen")

    def test_03_opath_edge_cases_unlinked_symlink_opath_memfd_and_flags(self):
        for be in self.backends:
            out, _ = self._run_probe("edges", be)
            kv = dict(tok.split("=", 1) for tok in out.strip().split())
            self.assertEqual(int(kv["rw_fc"]), 0, f"[{be}] {kv}")
            self.assertEqual(int(kv["rw_ut"]), 0, f"[{be}] {kv}")
            self.assertEqual(int(kv["rw_mode"]), 0o640, f"[{be}] {kv}")
            self.assertEqual(int(kv["rw_mtime"]), 1650000000, f"[{be}] {kv}")

            self.assertEqual(int(kv["unl_fc"]), 0, f"[{be}] {kv}")
            self.assertEqual(int(kv["unl_ut"]), 0, f"[{be}] {kv}")
            self.assertEqual(int(kv["unl_mode"]), 0o640, f"[{be}] {kv}")
            self.assertEqual(int(kv["unl_mtime"]), 1660000000, f"[{be}] {kv}")

            if be == "ptrace":
                self.assertEqual(int(kv["sym_fc"]), -9, f"[{be}] O_PATH|O_NOFOLLOW symlink fchmod must return -EBADF: {kv}")
                self.assertEqual(int(kv["sym_ut"]), -9, f"[{be}] O_PATH|O_NOFOLLOW symlink utimensat must return -EBADF: {kv}")
                self.assertEqual(int(kv["op_fc"]), -9, f"[{be}] O_PATH regular fchmod must return -EBADF: {kv}")
                self.assertEqual(int(kv["op_ut"]), -9, f"[{be}] O_PATH regular utimensat must return -EBADF: {kv}")
            else:
                # On Linux 5.15 USER_NOTIF, ADDFD rejects O_PATH (-EBADF) so openat degrades to O_RDONLY|O_NOFOLLOW (-ELOOP on symlink)
                self.assertIn(int(kv["sym_fc"]), (-9, -40), f"[{be}] O_PATH|O_NOFOLLOW symlink unexpected: {kv}")
                self.assertIn(int(kv["sym_ut"]), (-9, -40), f"[{be}] O_PATH|O_NOFOLLOW symlink unexpected: {kv}")
                self.assertIn(int(kv["op_fc"]), (0, -9), f"[{be}] O_PATH regular unexpected: {kv}")
                self.assertIn(int(kv["op_ut"]), (0, -9), f"[{be}] O_PATH regular unexpected: {kv}")
            self.assertEqual(int(kv["bad_fl"]), -22, f"[{be}] invalid utimensat flags must return -EINVAL: {kv}")

            self.assertIn(int(kv["mfd_fc"]), (0, -13), f"[{be}] memfd fchmod unexpected errno: {kv}")
            self.assertIn(int(kv["mfd_ut"]), (0, -13), f"[{be}] memfd utimensat unexpected errno: {kv}")
            self.assertIn(int(kv["ro_fc"]), (-13, -30), f"[{be}] lower RO fchmod must be denied: {kv}")
            self.assertIn(int(kv["ro_ut"]), (-13, -30), f"[{be}] lower RO utimensat must be denied: {kv}")
            self.assertIn(int(kv["op_ro_fc"]), (-9, -13, -30), f"[{be}] lower RO O_PATH fchmod must be denied: {kv}")
            self.assertIn(int(kv["op_ro_ut"]), (-9, -13, -30), f"[{be}] lower RO O_PATH utimensat must be denied: {kv}")
            self._assert_canaries_intact(be, "edges")


if __name__ == "__main__":
    unittest.main()
