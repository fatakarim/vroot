#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression & integration tests for Mini-CRIU v6 core:
#   1. Guest rt_sigaction dispositions (custom SIGUSR1 handler + SIGPIPE SIG_IGN)
#   2. timerfd + epoll survival across live checkpoint & restore
#   3. Unlinked regular file ("(deleted)") + anonymous memfd survival with exact lseek offsets
#   4. Expanded capacity: >512 distinct VMAs (600) + high guest FD >=256 (FD 350)
#   5. Supervisor-mediated live checkpoint & restore under --sandbox-strict (both USER_NOTIF & ptrace)
#      including strict pre/post one-shot denial of host ckpt.ctl
#   6. Delta checkpoint layout parsing & materialization on ckpt=v6 images
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402

PROBE_C = r"""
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
static long sc0(long n) { return sc6(n, 0, 0, 0, 0, 0, 0); }
static long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }

enum {
    NR_epoll_create1 = 20,
    NR_epoll_ctl = 21,
    NR_epoll_pwait = 22,
    NR_dup3 = 24,
    NR_unlinkat = 35,
    NR_openat = 56,
    NR_close = 57,
    NR_lseek = 62,
    NR_read = 63,
    NR_write = 64,
    NR_fstat = 80,
    NR_timerfd_create = 85,
    NR_timerfd_settime = 86,
    NR_exit_group = 94,
    NR_nanosleep = 101,
    NR_kill = 129,
    NR_rt_sigaction = 134,
    NR_getpid = 172,
    NR_mmap = 222,
    NR_mprotect = 226,
    NR_memfd_create = 279,
};

struct k_sigaction {
    void (*sa_handler)(int);
    unsigned long sa_flags;
    void *sa_restorer;
    uint64_t sa_mask;
};

struct k_timespec {
    long tv_sec;
    long tv_nsec;
};

struct k_itimerspec {
    struct k_timespec it_interval;
    struct k_timespec it_value;
};

struct k_epoll_event {
    uint32_t events;
    uint32_t _pad;
    uint64_t data;
};

struct k_stat_aarch64 {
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
    int64_t  st_atime_s, st_atime_ns;
    int64_t  st_mtime_s, st_mtime_ns;
    int64_t  st_ctime_s, st_ctime_ns;
    uint32_t __unused[2];
};

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int memeq(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) if (p[i] != q[i]) return 0;
    return 1;
}
static void put_str(const char *s) { (void)sc3(NR_write, 1, (long)s, (long)slen(s)); }
static void put_i64(long v) {
    char buf[32]; int i = 0; unsigned long u;
    if (v < 0) { put_str("-"); u = 0UL - (unsigned long)v; } else u = (unsigned long)v;
    if (u == 0) { put_str("0"); return; }
    while (u) { buf[i++] = (char)('0' + (u % 10)); u /= 10; }
    while (i > 0) (void)sc3(NR_write, 1, (long)&buf[--i], 1);
}

static void sleep_ms(long ms) {
    struct k_timespec ts = { ms / 1000L, (ms % 1000L) * 1000000L };
    (void)sc2(NR_nanosleep, (long)&ts, 0);
}

static void signal_ready_and_wait_go(const char *ready_path, const char *go_path) {
    long fd = sc4(NR_openat, -100, (long)ready_path, 01 | 0100 | 01000, 0644);
    if (fd >= 0) {
        (void)sc3(NR_write, fd, (long)"READY\n", 6);
        (void)sc1(NR_close, fd);
    }
    for (int i = 0; i < 600; i++) {
        long g = sc4(NR_openat, -100, (long)go_path, 0, 0);
        if (g >= 0) {
            (void)sc1(NR_close, g);
            return;
        }
        sleep_ms(10);
    }
}

static volatile int g_usr1_cnt = 0;
static void usr1_handler(int sig) {
    (void)sig;
    g_usr1_cnt++;
}

static long raw_unrewritten_openat(const char *host_path, long flags) {
    // Emit a tiny dynamic svc #0; ret trampoline in anonymous RX memory so we bypass
    // vroot's static ELF rewriter and hit the out-of-process --sandbox supervisor directly!
    long m = sc6(NR_mmap, 0, 4096, 3 /* RW */, 0x22 /* PRIVATE|ANON */, -1, 0);
    if (m < 0 && m > -4096) return m;
    uint32_t *insns = (uint32_t *)m;
    insns[0] = 0xd4000001U; // svc #0
    insns[1] = 0xd65f03c0U; // ret
    __asm__ volatile(
        "dc cvau, %0\n"
        "dsb ish\n"
        "ic ivau, %0\n"
        "dsb ish\n"
        "isb\n"
        :: "r"(m) : "memory"
    );
    (void)sc3(NR_mprotect, m, 4096, 5 /* PROT_READ | PROT_EXEC */);
    typedef long (*fn_t)(long, long, long, long);
    register long x8 __asm__("x8") = NR_openat;
    register long x0 __asm__("x0") = -100;
    register long x1 __asm__("x1") = (long)host_path;
    register long x2 __asm__("x2") = flags;
    register long x3 __asm__("x3") = 0;
    __asm__ volatile("blr %[fn]"
                     : "+r"(x0)
                     : [fn] "r"((fn_t)m), "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "x30", "memory", "cc");
    return x0;
}

__attribute__((used)) static int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "sigaction")) {
        struct k_sigaction sa = { usr1_handler, 0x10000000UL /* SA_RESTART */, 0, 0 };
        struct k_sigaction sa_ign = { (void (*)(int))1UL /* SIG_IGN */, 0, 0, 0 };
        if (sc4(NR_rt_sigaction, 10 /* SIGUSR1 */, (long)&sa, 0, 8) != 0) return 10;
        if (sc4(NR_rt_sigaction, 13 /* SIGPIPE */, (long)&sa_ign, 0, 8) != 0) return 11;
        long pid = sc0(NR_getpid);
        (void)sc2(NR_kill, pid, 10);
        int before = g_usr1_cnt;
        signal_ready_and_wait_go("/tmp/v6_ready", "/tmp/v6_go");
        pid = sc0(NR_getpid);
        (void)sc2(NR_kill, pid, 10);
        (void)sc2(NR_kill, pid, 10);
        (void)sc2(NR_kill, pid, 13 /* SIGPIPE -> must be ignored! */);
        put_str("before="); put_i64(before);
        put_str(" after="); put_i64(g_usr1_cnt);
        put_str(" sigpipe_ok=1\n");
        return 0;
    }

    if (streq(mode, "timerfd")) {
        long tfd = sc2(NR_timerfd_create, 1 /* CLOCK_MONOTONIC */, 02000000 /* TFD_CLOEXEC */);
        if (tfd < 0) return 20;
        struct k_itimerspec its;
        its.it_value.tv_sec = 0;
        its.it_value.tv_nsec = 150000000L; // 150ms
        its.it_interval.tv_sec = 0;
        its.it_interval.tv_nsec = 50000000L; // 50ms periodic
        if (sc4(NR_timerfd_settime, tfd, 0, (long)&its, 0) != 0) return 21;
        long ep = sc1(NR_epoll_create1, 02000000 /* EPOLL_CLOEXEC */);
        if (ep < 0) return 22;
        struct k_epoll_event ev;
        ev.events = 1 /* EPOLLIN */;
        ev._pad = 0;
        ev.data = 0x1122334455667788ULL;
        if (sc4(NR_epoll_ctl, ep, 1 /* EPOLL_CTL_ADD */, tfd, (long)&ev) != 0) return 23;
        signal_ready_and_wait_go("/tmp/v6_ready", "/tmp/v6_go");
        struct k_epoll_event out;
        out.events = 0; out._pad = 0; out.data = 0;
        long nfds = sc6(NR_epoll_pwait, ep, (long)&out, 1, 2000, 0, 8);
        uint64_t exps = 0;
        long rn = (nfds == 1) ? sc3(NR_read, tfd, (long)&exps, 8) : -1;
        put_str("nfds="); put_i64(nfds);
        put_str(" tag_ok="); put_i64(out.data == 0x1122334455667788ULL ? 1 : 0);
        put_str(" rn="); put_i64(rn);
        put_str(" exps="); put_i64((long)exps);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "unlinked_memfd")) {
        const char *u_data = "UNLINKED_HELLO_WORLD_1234"; // len 25
        const char *m_data = "MEMFD_PAYLOAD_ABCD";        // len 18
        long ufd = sc4(NR_openat, -100, (long)"/tmp/ephem.dat", 02 | 0100 | 01000, 0600);
        if (ufd < 0) return 30;
        if (sc3(NR_write, ufd, (long)u_data, 25) != 25) return 31;
        if (sc3(NR_unlinkat, -100, (long)"/tmp/ephem.dat", 0) != 0) return 32;
        if (sc3(NR_lseek, ufd, 9, 0 /* SEEK_SET */) != 9) return 33;

        long mfd = sc2(NR_memfd_create, (long)"v6test", 0);
        if (mfd < 0) return 34;
        if (sc3(NR_write, mfd, (long)m_data, 18) != 18) return 35;
        if (sc3(NR_lseek, mfd, 6, 0 /* SEEK_SET */) != 6) return 36;

        signal_ready_and_wait_go("/tmp/v6_ready", "/tmp/v6_go");

        char ub[64], mb[64];
        long ur = sc3(NR_read, ufd, (long)ub, sizeof(ub) - 1);
        long mr = sc3(NR_read, mfd, (long)mb, sizeof(mb) - 1);
        struct k_stat_aarch64 ust, mst;
        long us = sc2(NR_fstat, ufd, (long)&ust);
        long ms = sc2(NR_fstat, mfd, (long)&mst);
        int u_ok = (ur == 16 && memeq(ub, "HELLO_WORLD_1234", 16) && us == 0 && ust.st_size == 25);
        int m_ok = (mr == 12 && memeq(mb, "PAYLOAD_ABCD", 12) && ms == 0 && mst.st_size == 18);
        put_str("u_ok="); put_i64(u_ok);
        put_str(" m_ok="); put_i64(m_ok);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "capacity")) {
        // Allocate 600 distinct VMAs (alternating RW / RO so Linux never merges them!) > old 512 cap
        // AND place an open memfd on FD 350 (>= 256 old cap, < 512 new cap)!
        static uint64_t *ptrs[600];
        for (int i = 0; i < 600; i++) {
            long m = sc6(NR_mmap, 0, 4096, 3 /* RW */, 0x22 /* PRIVATE|ANON */, -1, 0);
            if (m < 0 && m > -4096) return 40;
            ptrs[i] = (uint64_t *)m;
            ptrs[i][0] = 0xA5A50000ULL + (uint64_t)i;
            ptrs[i][511] = 0x5A5A0000ULL + (uint64_t)i;
            if ((i & 1) == 1) {
                (void)sc3(NR_mprotect, m, 4096, 1 /* PROT_READ */);
            }
        }
        long mfd = sc2(NR_memfd_create, (long)"highfd", 0);
        if (mfd < 0) return 41;
        if (sc3(NR_write, mfd, (long)"FD350_INTACT", 12) != 12) return 42;
        if (sc3(NR_lseek, mfd, 0, 0) != 0) return 43;
        if (sc3(NR_dup3, mfd, 350, 0) != 350) return 44;
        (void)sc1(NR_close, mfd);

        signal_ready_and_wait_go("/tmp/v6_ready", "/tmp/v6_go");

        int vma_ok = 0;
        for (int i = 0; i < 600; i++) {
            if (ptrs[i][0] == 0xA5A50000ULL + (uint64_t)i &&
                ptrs[i][511] == 0x5A5A0000ULL + (uint64_t)i) {
                vma_ok++;
            }
        }
        char buf[32];
        long rn = sc3(NR_read, 350, (long)buf, 12);
        int fd_ok = (rn == 12 && memeq(buf, "FD350_INTACT", 12));
        put_str("vma_ok="); put_i64(vma_ok);
        put_str(" fd350_ok="); put_i64(fd_ok);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "sandbox_ckpt")) {
        // argv[2] = host ckpt.ctl path (must be DENIED both before & after checkpoint window!)
        if (argc < 3) return 50;
        const char *ctl_path = argv[2];
        // Hostile raw svc #0 openat on existing host ckpt.ctl before checkpoint MUST fail with -EACCES (-13)
        long pre_open = raw_unrewritten_openat(ctl_path, 0 | 0400000 /* O_NOFOLLOW */);

        struct k_sigaction sa = { usr1_handler, 0x10000000UL, 0, 0 };
        if (sc4(NR_rt_sigaction, 10, (long)&sa, 0, 8) != 0) return 51;
        long mfd = sc2(NR_memfd_create, (long)"sbx_mfd", 0);
        if (mfd < 0) return 52;
        if (sc3(NR_write, mfd, (long)"SBX_OK_V6", 9) != 9) return 53;
        if (sc3(NR_lseek, mfd, 0, 0) != 0) return 54;

        // Signal ready; wait for either /tmp/v6_post_check (original proc after dump) or /tmp/v6_go (restored proc)
        long rfd = sc4(NR_openat, -100, (long)"/tmp/v6_ready", 01 | 0100 | 01000, 0644);
        if (rfd >= 0) { (void)sc3(NR_write, rfd, (long)"READY\n", 6); (void)sc1(NR_close, rfd); }

        for (int i = 0; i < 800; i++) {
            long pc = sc4(NR_openat, -100, (long)"/tmp/v6_post_check", 0, 0);
            if (pc >= 0) {
                (void)sc1(NR_close, pc);
                long post_open = raw_unrewritten_openat(ctl_path, 0 | 0400000 /* O_NOFOLLOW */);
                put_str("pre_open="); put_i64(pre_open);
                put_str(" post_open="); put_i64(post_open);
                put_str("\n");
                return 0;
            }
            long go = sc4(NR_openat, -100, (long)"/tmp/v6_go", 0, 0);
            if (go >= 0) {
                (void)sc1(NR_close, go);
                long pid = sc0(NR_getpid);
                (void)sc2(NR_kill, pid, 10);
                char mb[16];
                long mr = sc3(NR_read, mfd, (long)mb, 9);
                long post_open = raw_unrewritten_openat(ctl_path, 0 | 0400000 /* O_NOFOLLOW */);
                put_str("restored=1 pre_open="); put_i64(pre_open);
                put_str(" post_open="); put_i64(post_open);
                put_str(" usr1="); put_i64(g_usr1_cnt);
                put_str(" mfd_ok="); put_i64(mr == 9 && memeq(mb, "SBX_OK_V6", 9) ? 1 : 0);
                put_str("\n");
                return 0;
            }
            sleep_ms(10);
        }
        return 59;
    }

    return 3;
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "ldr x0, [sp]\n"
        "add x1, sp, #8\n"
        "bl run_main\n"
        "mov x8, #94\n"
        "svc #0\n"
    );
}
"""


def _parse_kv(text: str) -> dict:
    out = {}
    for tok in text.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _compile_probe(out_path: Path) -> bool:
    src = out_path.with_suffix(".c")
    src.write_text(PROBE_C, encoding="utf-8")
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        return False
    r = subprocess.run(
        [
            cc, "-O2", "-nostdlib", "-static", "-ffreestanding",
            "-fno-stack-protector", "-fno-builtin",
            str(src), "-o", str(out_path),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"probe compile failed: {r.stderr}")
    os.chmod(out_path, 0o755)
    return True


def _trigger_checkpoint(pid: int, ctl: Path, img: Path) -> str:
    done = Path(str(ctl) + ".done")
    status_line = ""
    for _ in range(30):
        done.unlink(missing_ok=True)
        ctl.write_text(str(img) + "\n", encoding="utf-8")
        os.kill(pid, 63)  # VROOT_CKPT_SIG
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            if done.exists():
                txt = done.read_text(encoding="utf-8").strip()
                if txt:
                    status_line = txt
                    break
            time.sleep(0.01)
        if status_line.startswith("OK"):
            break
        if status_line.startswith("RETRY"):
            time.sleep(0.01)
            continue
        break
    return status_line


class MiniCriuV6Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot-criu-v6-"))
        cls.rootfs = cls.td / "rootfs"
        (cls.rootfs / "tmp").mkdir(parents=True)
        cls.probe_bin = cls.rootfs / "probe"
        if not VROOT_BIN.exists() or not _compile_probe(cls.probe_bin):
            cls.probe_bin = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _clean_markers(self):
        for name in ("v6_ready", "v6_go", "v6_post_check", "ephem.dat"):
            (self.rootfs / "tmp" / name).unlink(missing_ok=True)

    def _run_ckpt_restore(self, mode: str, extra_args=None, probe_args=None):
        self._clean_markers()
        ctl = self.td / f"{mode}.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / f"{mode}.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("preexisting\n", encoding="utf-8")
        extra_args = list(extra_args or [])
        probe_args = list(probe_args or [])
        cmd = [str(VROOT_BIN), "--ckpt-ctl", str(ctl)] + extra_args + [str(self.rootfs), "/probe", mode] + probe_args
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = self.rootfs / "tmp" / "v6_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"probe exited before ready rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), f"{mode}: probe never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertTrue(status.startswith("OK"), f"{mode}: checkpoint failed: {status!r}")
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        (self.rootfs / "tmp" / "v6_go").write_text("GO\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rcmd = [str(VROOT_BIN), "--restore", str(img)] + extra_args + [str(self.rootfs), "/probe", mode] + probe_args
            rest = subprocess.run(rcmd, capture_output=True, text=True, timeout=12)
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(
            rest.returncode, 0,
            f"{mode}: restore failed rc={rest.returncode} out={rest.stdout!r} err={rest.stderr!r}",
        )
        return status, rest.stdout, img

    def test_v6_rt_sigaction_survives_checkpoint_restore(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        status, out, _img = self._run_ckpt_restore("sigaction")
        skv = _parse_kv(status[3:])
        self.assertGreaterEqual(int(skv.get("sigs", 0)), 2, status)
        kv = _parse_kv(out)
        self.assertEqual(int(kv.get("before", -1)), 1, out)
        self.assertEqual(int(kv.get("after", -1)), 3, out)
        self.assertEqual(int(kv.get("sigpipe_ok", -1)), 1, out)

    def test_v6_timerfd_and_epoll_survive_checkpoint_restore(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        status, out, _img = self._run_ckpt_restore("timerfd")
        skv = _parse_kv(status[3:])
        self.assertGreaterEqual(int(skv.get("timers", 0)), 1, status)
        self.assertGreaterEqual(int(skv.get("epolls", 0)), 1, status)
        kv = _parse_kv(out)
        self.assertEqual(int(kv.get("nfds", -1)), 1, out)
        self.assertEqual(int(kv.get("tag_ok", -1)), 1, out)
        self.assertEqual(int(kv.get("rn", -1)), 8, out)
        self.assertGreaterEqual(int(kv.get("exps", 0)), 1, out)

    def test_v6_unlinked_file_and_memfd_survive_checkpoint_restore(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        status, out, _img = self._run_ckpt_restore("unlinked_memfd")
        skv = _parse_kv(status[3:])
        self.assertGreaterEqual(int(skv.get("memfds", 0)), 2, status)
        kv = _parse_kv(out)
        self.assertEqual(int(kv.get("u_ok", -1)), 1, out)
        self.assertEqual(int(kv.get("m_ok", -1)), 1, out)

    def test_v6_high_fd_and_many_vmas_capacity(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        status, out, _img = self._run_ckpt_restore("capacity")
        skv = _parse_kv(status[3:])
        self.assertGreaterEqual(int(skv.get("vmas", 0)), 600, status)
        kv = _parse_kv(out)
        self.assertEqual(int(kv.get("vma_ok", -1)), 600, out)
        self.assertEqual(int(kv.get("fd350_ok", -1)), 1, out)

    def test_v6_sandbox_strict_live_checkpoint_and_restore(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        probe_k = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        info = json.loads(probe_k.stdout)
        if not (info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd")) and not info.get("ptrace_seccomp"):
            self.skipTest("--sandbox not supported on this kernel")

        self._clean_markers()
        ctl = self.td / "sbx_v6.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "sbx_v6.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        ctl.write_text("preexisting\n", encoding="utf-8")
        cmd = [
            str(VROOT_BIN), "--sandbox-strict", "--ckpt-ctl", str(ctl),
            str(self.rootfs), "/probe", "sandbox_ckpt", str(ctl),
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = self.rootfs / "tmp" / "v6_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"sandbox_ckpt exited before ready rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "sandbox_ckpt never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertTrue(status.startswith("OK"), f"sandbox-strict checkpoint failed: {status!r}")
            # Verify original sandboxed guest is STILL denied ckpt.ctl after checkpoint auto-disarms!
            (self.rootfs / "tmp" / "v6_post_check").write_text("CHK\n", encoding="utf-8")
            orig_out, orig_err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, f"orig guest failed rc={proc.returncode} err={orig_err!r}")
            okv = _parse_kv(orig_out)
            self.assertIn(int(okv.get("pre_open", 0)), (-2, -13), f"pre-ckpt ctl open unexpectedly succeeded: {orig_out!r}")
            self.assertIn(int(okv.get("post_open", 0)), (-2, -13), f"post-ckpt ctl open unexpectedly succeeded: {orig_out!r}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)

        # Now restore inside --sandbox-strict and verify RAM, rt_sigaction, memfd, and ckpt.ctl denial!
        (self.rootfs / "tmp" / "v6_post_check").unlink(missing_ok=True)
        (self.rootfs / "tmp" / "v6_go").write_text("GO\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rcmd = [
                str(VROOT_BIN), "--sandbox-strict", "--ckpt-ctl", str(ctl), "--restore", str(img),
                str(self.rootfs), "/probe", "sandbox_ckpt", str(ctl),
            ]
            rest = subprocess.run(rcmd, capture_output=True, text=True, timeout=12)
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(rest.returncode, 0, f"sandbox-strict restore failed rc={rest.returncode} out={rest.stdout!r} err={rest.stderr!r}")
        rkv = _parse_kv(rest.stdout)
        self.assertEqual(int(rkv.get("restored", 0)), 1, rest.stdout)
        self.assertIn(int(rkv.get("pre_open", 0)), (-2, -13), rest.stdout)
        self.assertIn(int(rkv.get("post_open", 0)), (-2, -13), rest.stdout)
        self.assertEqual(int(rkv.get("usr1", 0)), 1, rest.stdout)
        self.assertEqual(int(rkv.get("mfd_ok", 0)), 1, rest.stdout)

    def test_v6_delta_checkpoint_layout_and_materialize(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        _st1, _out1, img1 = self._run_ckpt_restore("unlinked_memfd")
        _st2, _out2, img2 = self._run_ckpt_restore("sigaction")
        raw1 = img1.read_bytes()
        raw2 = img2.read_bytes()
        pfx1, vmas1, off1 = vrun.parse_ckpt_v5_layout(raw1)
        self.assertEqual(len(pfx1), off1)
        self.assertEqual(off1 + sum(v[2] for v in vmas1), len(raw1))

        # Build parent + delta directories and verify byte-exact materialization on ckpt=v6!
        ckroot = self.td / "delta_ckpts"
        pdir = ckroot / "p1"
        cdir = ckroot / "c2"
        pdir.mkdir(parents=True, exist_ok=True)
        cdir.mkdir(parents=True, exist_ok=True)
        (pdir / "ckpt.img").write_bytes(raw1)
        (pdir / "ckpt.json").write_text(json.dumps({"id": "p1", "parent": ""}), encoding="utf-8")
        old_ckdir = vrun.CHECKPOINTS_DIR
        try:
            vrun.CHECKPOINTS_DIR = ckroot
            delta_path = cdir / "ckpt.delta"
            info = vrun.create_delta_ckpt(pdir, img2, delta_path)
            self.assertGreater(info["total_pages"], 0)
            (cdir / "ckpt.json").write_text(json.dumps({"id": "c2", "parent": "p1"}), encoding="utf-8")
            mat = self.td / "materialized_v6.img"
            vrun.materialize_delta_ckpt(cdir, mat)
            self.assertEqual(mat.read_bytes(), raw2, "materialized v6 delta image does not match original")
        finally:
            vrun.CHECKPOINTS_DIR = old_ckdir


if __name__ == "__main__":
    unittest.main()
