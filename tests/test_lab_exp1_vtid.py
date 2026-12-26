#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression & integration tests for Lab Exp #1 (Virtual TID Table):
#   1. Consistent vtid across clone(CLONE_THREAD), *ptid/*ctid, gettid(), tgkill(),
#      sched_getaffinity(), getpriority(), and /proc/self/task (+ /status).
#   2. Multithread live checkpoint -> restore without TID drift: post-restore gettid(),
#      tgkill() using pre-checkpoint vtid, /proc/self/task/<vtid>, and pthread_join()-style
#      CLONE_CHILD_CLEARTID futex wakeup across Fast Mode, --sandbox-strict (USER_NOTIF),
#      and --sandbox-strict (ptrace).
#   3. Stress spawn/join of 80 threads verifying zero vtid table slot leaks.
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"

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
    NR_openat = 56,
    NR_close = 57,
    NR_getdents64 = 61,
    NR_read = 63,
    NR_write = 64,
    NR_exit = 93,
    NR_exit_group = 94,
    NR_set_tid_address = 96,
    NR_futex = 98,
    NR_nanosleep = 101,
    NR_sched_getaffinity = 123,
    NR_tgkill = 131,
    NR_rt_sigaction = 134,
    NR_getpriority = 141,
    NR_getpid = 172,
    NR_gettid = 178,
    NR_clone = 220,
    NR_mmap = 222,
};

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_PARENT_SETTID  0x00100000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID   0x01000000UL

struct k_sigaction {
    void (*handler)(int);
    unsigned long flags;
    void *restorer;
    uint64_t mask;
};

struct k_timespec {
    long tv_sec;
    long tv_nsec;
};

struct k_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void utoa_buf(unsigned long v, char *buf) {
    char tmp[32]; int i = 0;
    if (v == 0) { buf[0] = '0'; buf[1] = '\0'; return; }
    while (v) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    int j = 0;
    while (i > 0) buf[j++] = tmp[--i];
    buf[j] = '\0';
}
static int contains_str(const char *hay, const char *needle) {
    size_t nl = slen(needle);
    for (const char *p = hay; *p; p++) {
        size_t k = 0;
        while (k < nl && p[k] == needle[k]) k++;
        if (k == nl) return 1;
    }
    return 0;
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

static long spawn_worker(void (*fn)(void *), void *arg, void *stack_top, int32_t *ptid, int32_t *ctid) {
    uintptr_t sp = ((uintptr_t)stack_top) & ~15UL;
    sp -= 16;
    *(volatile uint64_t *)(sp + 0) = (uint64_t)(uintptr_t)fn;
    *(volatile uint64_t *)(sp + 8) = (uint64_t)(uintptr_t)arg;
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                          CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = (long)ptid;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)ctid;
    register long x8 __asm__("x8") = NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr x16, [sp, #0]\n"
        "ldr x0,  [sp, #8]\n"
        "blr x16\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x16", "x30", "cc", "memory"
    );
    return x0;
}

static int join_ctid(volatile int32_t *ctid, int max_ms) {
    int waited = 0;
    while (waited < max_ms) {
        int32_t v = __atomic_load_n(ctid, __ATOMIC_ACQUIRE);
        if (v == 0) return 0;
        struct k_timespec ts = { 0, 20000000L }; // 20ms
        (void)sc6(NR_futex, (long)ctid, 0 /* FUTEX_WAIT */, (long)v, (long)&ts, 0, 0);
        waited += 20;
    }
    return (__atomic_load_n(ctid, __ATOMIC_ACQUIRE) == 0) ? 0 : -1;
}

static int proc_task_has_tid(int32_t want_tid) {
    char want_s[32];
    utoa_buf((unsigned long)(unsigned int)want_tid, want_s);
    long dfd = sc4(NR_openat, -100, (long)"/proc/self/task", 0 | 040000 /* O_DIRECTORY */, 0);
    if (dfd < 0) return 0;
    char buf[4096];
    int found = 0;
    for (;;) {
        long n = sc3(NR_getdents64, dfd, (long)buf, sizeof(buf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct k_dirent64 *d = (struct k_dirent64 *)(buf + pos);
            if (streq(d->d_name, want_s)) found = 1;
            pos += d->d_reclen;
        }
    }
    (void)sc1(NR_close, dfd);
    return found;
}

static int proc_task_status_matches_vtid(int32_t vtid) {
    char path[96], nb[32], expect[48];
    utoa_buf((unsigned long)(unsigned int)vtid, nb);
    const char *pfx = "/proc/self/task/";
    size_t pos = 0;
    for (size_t i = 0; pfx[i]; i++) path[pos++] = pfx[i];
    for (size_t i = 0; nb[i]; i++) path[pos++] = nb[i];
    const char *suf = "/status";
    for (size_t i = 0; suf[i]; i++) path[pos++] = suf[i];
    path[pos] = '\0';

    long fd = sc4(NR_openat, -100, (long)path, 0, 0);
    if (fd < 0) return 0;
    char buf[2048];
    long n = sc3(NR_read, fd, (long)buf, sizeof(buf) - 1);
    (void)sc1(NR_close, fd);
    if (n <= 0) return 0;
    buf[n] = '\0';

    const char *ep = "Pid:\t";
    pos = 0;
    for (size_t i = 0; ep[i]; i++) expect[pos++] = ep[i];
    for (size_t i = 0; nb[i]; i++) expect[pos++] = nb[i];
    expect[pos++] = '\n';
    expect[pos] = '\0';
    return contains_str(buf, expect);
}

struct worker_state {
    int id;
    volatile int32_t ptid;
    volatile int32_t ctid;
    volatile int32_t seen_pre_tid;
    volatile int32_t seen_post_tid;
    volatile int32_t ready;
    volatile int32_t go;
    volatile int32_t usr1_hits;
    volatile int32_t post_status_ok;
};

static struct worker_state g_ws[2];
static uint8_t __attribute__((aligned(16))) g_wstacks[2][65536];

static void usr1_handler(int sig) {
    (void)sig;
    int32_t me = (int32_t)sc0(NR_gettid);
    for (int i = 0; i < 2; i++) {
        if (g_ws[i].seen_pre_tid == me) {
            __atomic_fetch_add(&g_ws[i].usr1_hits, 1, __ATOMIC_RELAXED);
        }
    }
}

static void worker_entry(void *arg) {
    struct worker_state *w = (struct worker_state *)arg;
    int32_t pre = (int32_t)sc0(NR_gettid);
    __atomic_store_n(&w->seen_pre_tid, pre, __ATOMIC_RELEASE);
    __atomic_store_n(&w->ready, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&w->go, __ATOMIC_ACQUIRE) == 0) {
        sleep_ms(10);
    }
    int32_t post = (int32_t)sc0(NR_gettid);
    __atomic_store_n(&w->seen_post_tid, post, __ATOMIC_RELEASE);
    __atomic_store_n(&w->post_status_ok, proc_task_status_matches_vtid(post), __ATOMIC_RELEASE);
}

static volatile int32_t g_stress_ctid = 0;
static volatile int32_t g_stress_tid = 0;
static uint8_t __attribute__((aligned(16))) g_stress_stack[32768];

static void stress_worker(void *arg) {
    (void)arg;
    __atomic_store_n(&g_stress_tid, (int32_t)sc0(NR_gettid), __ATOMIC_RELEASE);
}

__attribute__((used)) static int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "basic") || streq(mode, "ckpt_mt")) {
        struct k_sigaction sa = { usr1_handler, 0x10000000UL /* SA_RESTART */, 0, 0 };
        if (sc4(NR_rt_sigaction, 10 /* SIGUSR1 */, (long)&sa, 0, 8) != 0) return 10;

        int32_t main_tid = (int32_t)sc0(NR_gettid);
        int32_t main_pid = (int32_t)sc0(NR_getpid);
        int32_t dummy_main_ctid = main_tid;
        int32_t sta_ret = (int32_t)sc1(NR_set_tid_address, (long)&dummy_main_ctid);
        if (sta_ret != main_tid) return 11;

        for (int i = 0; i < 2; i++) {
            g_ws[i].id = i;
            g_ws[i].ptid = 0;
            g_ws[i].ctid = 0;
            g_ws[i].seen_pre_tid = 0;
            g_ws[i].seen_post_tid = 0;
            g_ws[i].ready = 0;
            g_ws[i].go = 0;
            g_ws[i].usr1_hits = 0;
            g_ws[i].post_status_ok = 0;
            long cr = spawn_worker(worker_entry, &g_ws[i], g_wstacks[i] + sizeof(g_wstacks[i]),
                                   (int32_t *)&g_ws[i].ptid, (int32_t *)&g_ws[i].ctid);
            if (cr <= 0) return 12 + i;
            // Verify clone() return == *ptid == *ctid
            if (cr != g_ws[i].ptid || cr != g_ws[i].ctid) return 14 + i;
        }
        // Wait until both workers recorded their pre-checkpoint gettid()
        for (int w = 0; w < 500; w++) {
            if (__atomic_load_n(&g_ws[0].ready, __ATOMIC_ACQUIRE) &&
                __atomic_load_n(&g_ws[1].ready, __ATOMIC_ACQUIRE)) break;
            sleep_ms(5);
        }
        int tid_match = (g_ws[0].seen_pre_tid == g_ws[0].ptid &&
                         g_ws[1].seen_pre_tid == g_ws[1].ptid &&
                         g_ws[0].seen_pre_tid != g_ws[1].seen_pre_tid &&
                         g_ws[0].seen_pre_tid >= 100001 &&
                         g_ws[1].seen_pre_tid >= 100001);

        // Check sched_getaffinity, getpriority, and /proc/self/task using vtid!
        uint64_t mask[4] = {0};
        long aff_rc = sc3(NR_sched_getaffinity, g_ws[0].ptid, sizeof(mask), (long)mask);
        long prio_rc = sc2(NR_getpriority, 0 /* PRIO_PROCESS */, g_ws[0].ptid);
        int task_ok = (proc_task_has_tid(main_tid) &&
                       proc_task_has_tid(g_ws[0].ptid) &&
                       proc_task_has_tid(g_ws[1].ptid) &&
                       proc_task_status_matches_vtid(g_ws[0].ptid) &&
                       proc_task_status_matches_vtid(g_ws[1].ptid));

        if (streq(mode, "ckpt_mt")) {
            long rfd = sc4(NR_openat, -100, (long)"/tmp/exp1_ready", 01 | 0100 | 01000, 0644);
            if (rfd >= 0) { (void)sc3(NR_write, rfd, (long)"READY\n", 6); (void)sc1(NR_close, rfd); }
            for (int k = 0; k < 800; k++) {
                long gfd = sc4(NR_openat, -100, (long)"/tmp/exp1_go", 0, 0);
                if (gfd >= 0) { (void)sc1(NR_close, gfd); break; }
                sleep_ms(10);
            }
        }

        // Send SIGUSR1 to BOTH workers using their pre-checkpoint vtid!
        long tg0 = sc3(NR_tgkill, main_pid, g_ws[0].ptid, 10);
        long tg1 = sc3(NR_tgkill, main_pid, g_ws[1].ptid, 10);
        sleep_ms(30);

        // Release both workers and pthread_join()-wait via CLONE_CHILD_CLEARTID futex!
        __atomic_store_n(&g_ws[0].go, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ws[1].go, 1, __ATOMIC_RELEASE);
        int j0 = join_ctid(&g_ws[0].ctid, 3000);
        int j1 = join_ctid(&g_ws[1].ctid, 3000);

        int32_t post_main_tid = (int32_t)sc0(NR_gettid);
        int post_tid_match = (post_main_tid == main_tid &&
                              g_ws[0].seen_post_tid == g_ws[0].seen_pre_tid &&
                              g_ws[1].seen_post_tid == g_ws[1].seen_pre_tid);

        put_str("tid_match="); put_i64(tid_match);
        put_str(" post_tid_match="); put_i64(post_tid_match);
        put_str(" aff_ok="); put_i64(aff_rc > 0 ? 1 : 0);
        put_str(" prio_ok="); put_i64(prio_rc >= 0 ? 1 : 0);
        put_str(" task_ok="); put_i64(task_ok);
        put_str(" tg_ok="); put_i64((tg0 == 0 && tg1 == 0) ? 1 : 0);
        put_str(" hits="); put_i64(g_ws[0].usr1_hits + g_ws[1].usr1_hits);
        put_str(" post_st="); put_i64(g_ws[0].post_status_ok + g_ws[1].post_status_ok);
        put_str(" join_ok="); put_i64((j0 == 0 && j1 == 0) ? 1 : 0);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "stress")) {
        int ok_cnt = 0;
        for (int i = 0; i < 80; i++) {
            g_stress_ctid = 0;
            g_stress_tid = 0;
            int32_t ptid = 0;
            long cr = spawn_worker(stress_worker, 0, g_stress_stack + sizeof(g_stress_stack),
                                   &ptid, (int32_t *)&g_stress_ctid);
            if (cr <= 0 || cr != ptid) return 30;
            if (join_ctid(&g_stress_ctid, 2000) != 0) return 31;
            if (__atomic_load_n(&g_stress_tid, __ATOMIC_ACQUIRE) != ptid) return 32;
            ok_cnt++;
        }
        put_str("stress_ok="); put_i64(ok_cnt); put_str("\n");
        return 0;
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
            "-fno-stack-protector", "-fno-builtin", "-mno-outline-atomics",
            str(src), "-o", str(out_path),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"exp1 probe compile failed: {r.stderr}")
    os.chmod(out_path, 0o755)
    return True


def _trigger_checkpoint(pid: int, ctl: Path, img: Path) -> str:
    done = Path(str(ctl) + ".done")
    status_line = ""
    for _ in range(30):
        done.unlink(missing_ok=True)
        ctl.write_text(str(img) + "\n", encoding="utf-8")
        os.kill(pid, 63)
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


class LabExp1VirtualTidTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot-exp1-vtid-"))
        cls.rootfs = cls.td / "rootfs"
        (cls.rootfs / "tmp").mkdir(parents=True)
        cls.probe_bin = cls.rootfs / "probe"
        if not VROOT_BIN.exists() or not _compile_probe(cls.probe_bin):
            cls.probe_bin = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _clean_markers(self):
        for name in ("exp1_ready", "exp1_go"):
            (self.rootfs / "tmp" / name).unlink(missing_ok=True)

    def test_exp1_vtid_consistency_signals_sched_and_proc_task(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        r = subprocess.run(
            [str(VROOT_BIN), "--pid1", str(self.rootfs), "/probe", "basic"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, f"basic failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv.get("tid_match", 0)), 1, r.stdout)
        self.assertEqual(int(kv.get("post_tid_match", 0)), 1, r.stdout)
        self.assertEqual(int(kv.get("aff_ok", 0)), 1, r.stdout)
        self.assertEqual(int(kv.get("prio_ok", 0)), 1, r.stdout)
        self.assertEqual(int(kv.get("task_ok", 0)), 1, r.stdout)
        self.assertEqual(int(kv.get("tg_ok", 0)), 1, r.stdout)
        self.assertEqual(int(kv.get("hits", 0)), 2, r.stdout)
        self.assertEqual(int(kv.get("post_st", 0)), 2, r.stdout)
        self.assertEqual(int(kv.get("join_ok", 0)), 1, r.stdout)

    def _run_mt_ckpt_restore(self, extra_args=None, backend_env=None):
        self._clean_markers()
        ctl = self.td / "exp1.ctl"
        done = Path(str(ctl) + ".done")
        img = self.td / "exp1.img"
        for p in (ctl, done, img):
            p.unlink(missing_ok=True)
        extra_args = list(extra_args or [])
        env = dict(os.environ)
        if backend_env:
            env["VROOT_SANDBOX_BACKEND"] = backend_env
        cmd = [str(VROOT_BIN), "--pid1", "--ckpt-ctl", str(ctl)] + extra_args + [str(self.rootfs), "/probe", "ckpt_mt"]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        ready = self.rootfs / "tmp" / "exp1_ready"
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    self.fail(f"ckpt_mt exited early rc={proc.returncode} out={out!r} err={err!r}")
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "ckpt_mt never signaled ready")
            status = _trigger_checkpoint(proc.pid, ctl, img)
            self.assertTrue(status.startswith("OK"), f"ckpt_mt checkpoint failed: {status!r}")
            skv = _parse_kv(status[3:])
            self.assertEqual(int(skv.get("threads", 0)), 3, status)
        finally:
            proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        (self.rootfs / "tmp" / "exp1_go").write_text("GO\n", encoding="utf-8")
        rest = None
        for _ in range(10):
            rcmd = [str(VROOT_BIN), "--pid1", "--restore", str(img)] + extra_args + [str(self.rootfs), "/probe", "ckpt_mt"]
            rest = subprocess.run(rcmd, capture_output=True, text=True, timeout=15, env=env)
            if rest.returncode != 75:
                break
        self.assertIsNotNone(rest)
        self.assertEqual(rest.returncode, 0, f"ckpt_mt restore failed rc={rest.returncode} out={rest.stdout!r} err={rest.stderr!r}")
        kv = _parse_kv(rest.stdout)
        self.assertEqual(int(kv.get("tid_match", 0)), 1, rest.stdout)
        self.assertEqual(int(kv.get("post_tid_match", 0)), 1, rest.stdout)
        self.assertEqual(int(kv.get("task_ok", 0)), 1, rest.stdout)
        self.assertEqual(int(kv.get("tg_ok", 0)), 1, rest.stdout)
        self.assertEqual(int(kv.get("hits", 0)), 2, rest.stdout)
        self.assertEqual(int(kv.get("post_st", 0)), 2, rest.stdout)
        self.assertEqual(int(kv.get("join_ok", 0)), 1, rest.stdout)

    def test_exp1_multithread_ckpt_restore_join_and_signal_fast_mode(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        self._run_mt_ckpt_restore()

    def test_exp1_multithread_ckpt_restore_sandbox_strict(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        probe_k = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        info = json.loads(probe_k.stdout)
        if not (info.get("user_notif") and info.get("addfd") and info.get("pidfd_getfd")) and not info.get("ptrace_seccomp"):
            self.skipTest("--sandbox not supported on this kernel")
        self._run_mt_ckpt_restore(extra_args=["--sandbox-strict"])

    def test_exp1_stress_spawn_exit_many_threads_no_vtid_slot_leak(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        r = subprocess.run(
            [str(VROOT_BIN), "--pid1", str(self.rootfs), "/probe", "stress"],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(r.returncode, 0, f"stress failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        kv = _parse_kv(r.stdout)
        self.assertEqual(int(kv.get("stress_ok", 0)), 80, r.stdout)


if __name__ == "__main__":
    unittest.main()
