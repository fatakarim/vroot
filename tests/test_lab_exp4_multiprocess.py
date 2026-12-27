#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Lab Exp #4 regression & integration suite (Multi-Process Tree CRIU):
#   1. Virtual PID Table (vpid <-> host_pid), kill/wait4 translation, /proc/<vpid>/status
#      & /proc getdents64 across 3-level process tree (Zero-SIGSYS & --no-rewrite).
#   2. Multi-process tree (vpid 1 -> 2 -> 3) live checkpoint -> stop (0 B RAM) -> restore:
#      - Inherited pipe2 with unread in-flight bytes + post-restore bidirectional flow
#      - Inherited socketpair(AF_UNIX, SOCK_STREAM) with unread bytes + epoll tag preservation
#      - Inherited mmap(MAP_SHARED | MAP_ANONYMOUS) memfd-backed shared memory across all 3 PIDs
#      - Post-restore kill(vpid, SIGUSR1) + wait4(vpid) across both Gen 1 and Gen 2 freezes
#      - vrun.parse_ckpt_v5_layout(), check_ckpt_va_compat(), and --parent rejection on mtree
#   3. Sandbox parity: --sandbox-strict (USER_NOTIF) & --sandbox-strict (VROOT_SANDBOX_BACKEND=ptrace).
#   4. Freeze-barrier safety under concurrent fork churn.
import json
import os
import shutil
import signal
import struct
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


PROBE_MP_C = r"""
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
static long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }
static long sc5(long n, long a0, long a1, long a2, long a3, long a4) { return sc6(n, a0, a1, a2, a3, a4, 0); }

enum {
    NR_epoll_create1 = 20,
    NR_epoll_ctl = 21,
    NR_epoll_pwait = 22,
    NR_openat = 56,
    NR_close = 57,
    NR_pipe2 = 59,
    NR_getdents64 = 61,
    NR_read = 63,
    NR_write = 64,
    NR_exit_group = 94,
    NR_nanosleep = 101,
    NR_kill = 129,
    NR_rt_sigaction = 134,
    NR_getpid = 172,
    NR_getppid = 173,
    NR_socketpair = 199,
    NR_clone = 220,
    NR_mmap = 222,
    NR_wait4 = 260,
};

enum {
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_WRONLY = 1,
    O_CREAT = 0100,
    O_TRUNC = 01000,
    O_DIRECTORY = 040000,
    EPOLL_CLOEXEC = 02000000,
    EPOLL_CTL_ADD = 1,
    EPOLLIN = 1,
    SIGCHLD = 17,
    SIGUSR1 = 10,
    SA_RESTART = 0x10000000,
    AF_UNIX = 1,
    SOCK_STREAM = 1,
    PROT_READ = 1,
    PROT_WRITE = 2,
    MAP_SHARED = 0x01,
    MAP_ANONYMOUS = 0x20,
};

struct timespec_k { long tv_sec; long tv_nsec; };
struct epoll_event_k { uint32_t events; uint32_t _pad; uint64_t data; };
struct sigaction_k { void (*handler)(int); unsigned long flags; void *restorer; uint64_t mask; };
struct dirent64_k { uint64_t d_ino; int64_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[]; };

static volatile int g_got_usr1 = 0;
static void on_usr1(int sig) {
    (void)sig;
    g_got_usr1++;
}

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int contains(const char *hay, long hlen, const char *nd) {
    long nl = 0;
    while (nd[nl]) nl++;
    if (nl == 0) return 1;
    for (long i = 0; i + nl <= hlen; i++) {
        long k = 0;
        while (k < nl && hay[i + k] == nd[k]) k++;
        if (k == nl) return 1;
    }
    return 0;
}

static char *put_str(char *dst, const char *s) { while (*s) *dst++ = *s++; return dst; }
static char *put_u64(char *dst, uint64_t v) {
    char t[32]; int k = 0;
    if (v == 0) { *dst++ = '0'; return dst; }
    while (v) { t[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k > 0) *dst++ = t[--k];
    return dst;
}

static void write_str(int fd, const char *s) {
    long n = 0; while (s[n]) n++;
    (void)sc3(NR_write, fd, (long)s, n);
}

static void sleep_ms(int ms) {
    struct timespec_k ts = { ms / 1000, (ms % 1000) * 1000000L };
    sc2(NR_nanosleep, (long)&ts, 0);
}

static int file_exists(const char *p) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)p, O_RDONLY, 0);
    if (fd >= 0) { sc1(NR_close, fd); return 1; }
    return 0;
}

static void touch_file(const char *p, const char *txt) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { write_str(fd, txt); sc1(NR_close, fd); }
}

static void wait_file(const char *p) {
    while (!file_exists(p)) sleep_ms(5);
}

static long do_fork(void) {
    return sc5(NR_clone, SIGCHLD, 0, 0, 0, 0);
}

static int read_exact(int fd, char *buf, int n) {
    int got = 0;
    while (got < n) {
        long r = sc3(NR_read, fd, (long)(buf + got), (long)(n - got));
        if (r <= 0) return -1;
        got += (int)r;
    }
    buf[got] = '\0';
    return got;
}

static void mode_lineage(void) {
    struct sigaction_k sa;
    sa.handler = on_usr1; sa.flags = SA_RESTART; sa.restorer = 0; sa.mask = 0;
    sc4(NR_rt_sigaction, SIGUSR1, (long)&sa, 0, 8);

    int sync_p[2] = { -1, -1 };
    if (sc2(NR_pipe2, (long)sync_p, 0) < 0) sc1(NR_exit_group, 10);

    long c1 = do_fork();
    if (c1 < 0) sc1(NR_exit_group, 11);
    if (c1 == 0) {
        long p2 = sc1(NR_getpid, 0);
        long pp2 = sc1(NR_getppid, 0);
        long c2 = do_fork();
        if (c2 < 0) sc1(NR_exit_group, 12);
        if (c2 == 0) {
            long p3 = sc1(NR_getpid, 0);
            long pp3 = sc1(NR_getppid, 0);
            wait_file("/tmp/lin_go");
            sc1(NR_exit_group, (p3 == 3 && pp3 == 2) ? 33 : 91);
        }
        wait_file("/tmp/lin_go");
        while (g_got_usr1 == 0) sleep_ms(2);
        int st3 = 0;
        long w3 = sc4(NR_wait4, c2, (long)&st3, 0, 0);
        int ok = (p2 == 2 && pp2 == 1 && c2 == 3 && w3 == 3 && ((st3 >> 8) & 0xff) == 33 && g_got_usr1 == 1);
        sc1(NR_exit_group, ok ? 22 : 92);
    }

    long p1 = sc1(NR_getpid, 0);
    long pp1 = sc1(NR_getppid, 0);
    sleep_ms(30);

    /* Inspect /proc/<vpid2>/status and /proc/<vpid3>/status and /proc/ getdents64 */
    char st2_buf[1024], st3_buf[1024];
    long fd2 = sc4(NR_openat, AT_FDCWD, (long)"/proc/2/status", O_RDONLY, 0);
    long n2 = (fd2 >= 0) ? sc3(NR_read, fd2, (long)st2_buf, sizeof(st2_buf) - 1) : -1;
    if (fd2 >= 0) sc1(NR_close, fd2);
    if (n2 > 0) st2_buf[n2] = '\0';

    long fd3 = sc4(NR_openat, AT_FDCWD, (long)"/proc/3/status", O_RDONLY, 0);
    long n3 = (fd3 >= 0) ? sc3(NR_read, fd3, (long)st3_buf, sizeof(st3_buf) - 1) : -1;
    if (fd3 >= 0) sc1(NR_close, fd3);
    if (n3 > 0) st3_buf[n3] = '\0';

    int proc_ok = (n2 > 0 && contains(st2_buf, n2, "Pid:\t2\n") && contains(st2_buf, n2, "PPid:\t1\n") &&
                   n3 > 0 && contains(st3_buf, n3, "Pid:\t3\n") && contains(st3_buf, n3, "PPid:\t2\n")) ? 1 : 0;

    int seen1 = 0, seen2 = 0, seen3 = 0;
    long pfd = sc4(NR_openat, AT_FDCWD, (long)"/proc", O_RDONLY | O_DIRECTORY, 0);
    if (pfd >= 0) {
        char dbuf[4096];
        for (;;) {
            long dn = sc3(NR_getdents64, pfd, (long)dbuf, sizeof(dbuf));
            if (dn <= 0) break;
            long pos = 0;
            while (pos < dn) {
                struct dirent64_k *d = (struct dirent64_k *)(dbuf + pos);
                if (streq(d->d_name, "1")) seen1 = 1;
                if (streq(d->d_name, "2")) seen2 = 1;
                if (streq(d->d_name, "3")) seen3 = 1;
                pos += d->d_reclen;
            }
        }
        sc1(NR_close, pfd);
    }
    int dents_ok = (seen1 && seen2 && seen3) ? 1 : 0;

    touch_file("/tmp/lin_go", "1\n");
    sc2(NR_kill, c1, SIGUSR1);
    int st2 = 0;
    long w2 = sc4(NR_wait4, c1, (long)&st2, 0, 0);
    int code2 = (st2 >> 8) & 0xff;

    char obuf[256];
    char *o = obuf;
    o = put_str(o, "p1="); o = put_u64(o, (uint64_t)p1);
    o = put_str(o, " pp1="); o = put_u64(o, (uint64_t)pp1);
    o = put_str(o, " c1="); o = put_u64(o, (uint64_t)c1);
    o = put_str(o, " w2="); o = put_u64(o, (uint64_t)w2);
    o = put_str(o, " code2="); o = put_u64(o, (uint64_t)code2);
    o = put_str(o, " proc_ok="); o = put_u64(o, (uint64_t)proc_ok);
    o = put_str(o, " dents_ok="); o = put_u64(o, (uint64_t)dents_ok);
    *o++ = '\n'; *o = '\0';
    write_str(1, obuf);
    sc1(NR_exit_group, (p1 == 1 && pp1 == 0 && w2 == 2 && code2 == 22 && proc_ok && dents_ok) ? 0 : 1);
}

static void mode_tree_criu(void) {
    struct sigaction_k sa;
    sa.handler = on_usr1; sa.flags = SA_RESTART; sa.restorer = 0; sa.mask = 0;
    sc4(NR_rt_sigaction, SIGUSR1, (long)&sa, 0, 8);

    int pfd[2] = { -1, -1 };
    if (sc2(NR_pipe2, (long)pfd, 0) < 0) sc1(NR_exit_group, 20);

    int sv[2] = { -1, -1 };
    if (sc4(NR_socketpair, AF_UNIX, SOCK_STREAM, 0, (long)sv) < 0) sc1(NR_exit_group, 21);

    long sh_raw = sc6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh_raw < 0 && sh_raw > -4096) sc1(NR_exit_group, 22);
    volatile uint64_t *shm = (volatile uint64_t *)(uintptr_t)sh_raw;
    shm[0] = 100;
    shm[1] = 0;
    shm[2] = (uint64_t)sh_raw;

    long c1 = do_fork();
    if (c1 < 0) sc1(NR_exit_group, 23);
    if (c1 == 0) {
        /* Child vpid 2 keeps pfd[0] (read) & sv[1] (socketpair + epoll) */
        sc1(NR_close, pfd[1]);
        sc1(NR_close, sv[0]);

        int epfd = (int)sc1(NR_epoll_create1, EPOLL_CLOEXEC);
        if (epfd < 0) sc1(NR_exit_group, 24);
        struct epoll_event_k ev;
        ev.events = EPOLLIN;
        ev.data = 0x504149520002ULL;
        if (sc4(NR_epoll_ctl, epfd, EPOLL_CTL_ADD, sv[1], (long)&ev) < 0) sc1(NR_exit_group, 25);

        long c2 = do_fork();
        if (c2 < 0) sc1(NR_exit_group, 26);
        if (c2 == 0) {
            /* Grandchild vpid 3 closes IPC ends, waits for post-restore signal + updates shm[1] */
            sc1(NR_close, pfd[0]);
            sc1(NR_close, sv[1]);
            sc1(NR_close, epfd);
            wait_file("/tmp/mp_go");
            while (g_got_usr1 == 0) sleep_ms(2);
            __atomic_store_n(&shm[1], 777, __ATOMIC_RELEASE);
            long my3 = sc1(NR_getpid, 0);
            long pp3 = sc1(NR_getppid, 0);
            sc1(NR_exit_group, (my3 == 3 && pp3 == 2 && g_got_usr1 >= 1) ? 44 : 81);
        }

        /* vpid 2 waits until Gen-1 checkpoint+restore completes! */
        wait_file("/tmp/mp_go");
        sc3(NR_write, sv[1], (long)"C2ACK", 5); /* signal parent we survived restore */

        char pb[32];
        if (read_exact(pfd[0], pb, 18) != 18) sc1(NR_exit_group, 82);

        struct epoll_event_k out_ev[2];
        long nf = sc5(NR_epoll_pwait, epfd, (long)out_ev, 2, 3000, 0);
        int tag_ok = (nf >= 1 && out_ev[0].data == 0x504149520002ULL) ? 1 : 0;

        char sb[32];
        if (read_exact(sv[1], sb, 20) != 20) sc1(NR_exit_group, 83);

        /* Wait until Gen-2 checkpoint+restore also finishes (or immediate if single gen) */
        wait_file("/tmp/mp_gen2");

        sc2(NR_kill, c2, SIGUSR1);
        int st3 = 0;
        long w3 = sc4(NR_wait4, c2, (long)&st3, 0, 0);
        __atomic_add_fetch(&shm[0], 22, __ATOMIC_ACQ_REL);

        int pipe_ok = streq(pb, "PIPE-PRE:PIPE-POST") ? 1 : 0;
        int sp_ok = (tag_ok && streq(sb, "SPAIR-PRE:SPAIR-POST")) ? 1 : 0;
        int ok = (w3 == 3 && ((st3 >> 8) & 0xff) == 44 && pipe_ok && sp_ok &&
                  sc1(NR_getpid, 0) == 2 && sc1(NR_getppid, 0) == 1);
        sc1(NR_exit_group, ok ? 55 : 84);
    }

    /* Leader vpid 1 writes unread PRE bytes into pipe & socketpair BEFORE Gen-1 freeze! */
    sc1(NR_close, pfd[0]);
    sc1(NR_close, sv[1]);
    sc3(NR_write, pfd[1], (long)"PIPE-PRE:", 9);
    sc3(NR_write, sv[0], (long)"SPAIR-PRE:", 10);
    sleep_ms(30); /* Give child 2 time to spawn grandchild 3 and enter wait_file */
    touch_file("/tmp/mp_ready", "1\n");

    wait_file("/tmp/mp_go");

    /* Verify child 2 survived Gen-1 restore via socketpair ack, then send POST bytes */
    char ack[16];
    if (read_exact(sv[0], ack, 5) != 5 || !streq(ack, "C2ACK")) sc1(NR_exit_group, 71);
    sc3(NR_write, pfd[1], (long)"PIPE-POST", 9);
    sc3(NR_write, sv[0], (long)"SPAIR-POST", 10);
    touch_file("/tmp/mp_mid_ok", "1\n");

    wait_file("/tmp/mp_gen2");
    int st2 = 0;
    long w2 = sc4(NR_wait4, c1, (long)&st2, 0, 0);
    int code2 = (st2 >> 8) & 0xff;

    uint64_t s0 = __atomic_load_n(&shm[0], __ATOMIC_ACQUIRE);
    uint64_t s1 = __atomic_load_n(&shm[1], __ATOMIC_ACQUIRE);
    uint64_t va_same = (shm[2] == (uint64_t)sh_raw) ? 1ULL : 0ULL;

    char obuf[256];
    char *o = obuf;
    o = put_str(o, "p1="); o = put_u64(o, (uint64_t)sc1(NR_getpid, 0));
    o = put_str(o, " w2="); o = put_u64(o, (uint64_t)w2);
    o = put_str(o, " code2="); o = put_u64(o, (uint64_t)code2);
    o = put_str(o, " shm0="); o = put_u64(o, s0);
    o = put_str(o, " shm1="); o = put_u64(o, s1);
    o = put_str(o, " va_same="); o = put_u64(o, va_same);
    *o++ = '\n'; *o = '\0';
    write_str(1, obuf);
    sc1(NR_exit_group, (w2 == 2 && code2 == 55 && s0 == 122 && s1 == 777 && va_same == 1) ? 0 : 1);
}

static void mode_fork_churn(void) {
    long c1 = do_fork();
    if (c1 < 0) sc1(NR_exit_group, 30);
    if (c1 == 0) {
        while (!file_exists("/tmp/stop_churn")) {
            long gc = do_fork();
            if (gc == 0) sc1(NR_exit_group, 0);
            if (gc > 0) {
                int st = 0;
                sc4(NR_wait4, gc, (long)&st, 0, 0);
            } else {
                sleep_ms(1);
            }
        }
        sc1(NR_exit_group, 66);
    }
    sleep_ms(20);
    touch_file("/tmp/churn_ready", "1\n");
    wait_file("/tmp/stop_churn");
    int st2 = 0;
    long w2 = sc4(NR_wait4, c1, (long)&st2, 0, 0);
    int code2 = (st2 >> 8) & 0xff;
    char obuf[128];
    char *o = obuf;
    o = put_str(o, "churn_w2="); o = put_u64(o, (uint64_t)w2);
    o = put_str(o, " code2="); o = put_u64(o, (uint64_t)code2);
    *o++ = '\n'; *o = '\0';
    write_str(1, obuf);
    sc1(NR_exit_group, (w2 == 2 && code2 == 66) ? 0 : 1);
}

static void main_entry(long *sp);
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}
__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    if (argc < 2) sc1(NR_exit_group, 2);
    if (streq(argv[1], "lineage")) mode_lineage();
    else if (streq(argv[1], "tree_criu")) mode_tree_criu();
    else if (streq(argv[1], "fork_churn")) mode_fork_churn();
    sc1(NR_exit_group, 3);
}
"""


def _compile_probe(out_bin: Path) -> bool:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists():
        return False
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(PROBE_MP_C, encoding="utf-8")
    cmd = [cc, "-O2", "-fno-builtin", "-mno-outline-atomics", "-nostdlib", "-static", "-fno-stack-protector", str(c_path), "-o", str(out_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    c_path.unlink(missing_ok=True)
    if r.returncode != 0:
        raise RuntimeError(f"probe compile failed: {r.stderr}")
    return out_bin.exists()


def _probe_kernel():
    try:
        r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        return json.loads(r.stdout.strip())
    except Exception:
        return {}


def _wait_file(path: Path, proc: subprocess.Popen = None, timeout: float = 6.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        if proc is not None and proc.poll() is not None:
            return False
        time.sleep(0.015)
    return False


def _trigger_ckpt(pid: int, ctl_path: Path, img_path: Path):
    done_path = Path(str(ctl_path) + ".done")
    status = ""
    for attempt in range(40):
        status = ""
        done_path.unlink(missing_ok=True)
        ctl_path.write_text(str(img_path) + "\n", encoding="utf-8")
        os.kill(pid, 63)  # VROOT_CKPT_SIG
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            if done_path.exists():
                txt = done_path.read_text(encoding="utf-8").strip()
                if txt:
                    status = txt
                    break
            time.sleep(0.01)
        if status.startswith("OK"):
            break
        if status.startswith("RETRY"):
            time.sleep(0.007 + 0.003 * (attempt % 5))
            continue
        break
    done_path.unlink(missing_ok=True)
    return status


def _kill_proc_group(p: subprocess.Popen):
    if p is None:
        return
    try:
        pgid = os.getpgid(p.pid)
    except OSError:
        pgid = p.pid
    if p.poll() is None:
        try:
            os.kill(p.pid, signal.SIGTERM)
            p.wait(timeout=1.5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass
    if p.poll() is None:
        try:
            p.kill()
        except OSError:
            pass
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass


def _spawn_restore_with_retry(cmd, env):
    p = None
    for _ in range(10):
        p = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=env, start_new_session=True,
        )
        deadline = time.monotonic() + 0.50
        while time.monotonic() < deadline:
            rc = p.poll()
            if rc is not None:
                break
            time.sleep(0.02)
        if p.poll() == 75:
            _kill_proc_group(p)
            for s in (p.stdout, p.stderr):
                if s is not None:
                    s.close()
            continue
        return p
    return p


def _run_restore_communicate_with_retry(cmd, env, timeout=10, max_attempts=10):
    p = None
    out = ""
    err = ""
    for _ in range(max_attempts):
        p = _spawn_restore_with_retry(cmd, env)
        out, err = p.communicate(timeout=timeout)
        if p.returncode == 75:
            _kill_proc_group(p)
            for s in (p.stdout, p.stderr):
                if s is not None:
                    s.close()
            continue
        return p, out, err
    return p, out, err


class TestLabExp4Multiprocess(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_class = tempfile.TemporaryDirectory(prefix="vroot_exp4_bin_")
        cls.probe_bin = Path(cls._tmp_class.name) / "probe_mp"
        cls.has_probe = _compile_probe(cls.probe_bin)

    @classmethod
    def tearDownClass(cls):
        cls._tmp_class.cleanup()

    def _mk_root(self, td: Path):
        rootfs = td / "rootfs"
        upper = td / "upper"
        meta = td / "meta"
        rw_tmp = td / "rw_tmp"
        (rootfs / "tmp").mkdir(parents=True, exist_ok=True)
        (rootfs / "proc").mkdir(parents=True, exist_ok=True)
        upper.mkdir(parents=True, exist_ok=True)
        meta.mkdir(parents=True, exist_ok=True)
        rw_tmp.mkdir(parents=True, exist_ok=True)
        os.chmod(meta, 0o700)
        shutil.copy2(self.probe_bin, rootfs / "probe")
        os.chmod(rootfs / "probe", 0o755)
        return rootfs, upper, meta, rw_tmp

    def test_vpid_table_and_proc_lineage(self):
        if not self.has_probe:
            self.skipTest("vroot or clang unavailable")
        for extra_flags in ([], ["--no-rewrite"]):
            with tempfile.TemporaryDirectory(prefix="vroot_exp4_lin_") as td_s:
                td = Path(td_s)
                rootfs, upper, meta, rw_tmp = self._mk_root(td)
                cmd = [
                    str(VROOT_BIN), "--pid1", "--upper", str(upper), "--meta-dir", str(meta),
                    "--bind", f"{rw_tmp}:/tmp", *extra_flags, str(rootfs), "/probe", "lineage",
                ]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 0, f"flags={extra_flags} rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
                self.assertIn("p1=1 pp1=0 c1=2 w2=2 code2=22 proc_ok=1 dents_ok=1", r.stdout)

    def _run_tree_criu(self, sandbox_strict: bool = False, backend: str = "", multi_gen: bool = False):
        if not self.has_probe:
            self.skipTest("vroot or clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp4_criu_") as td_s:
            td = Path(td_s)
            rootfs, upper, meta, rw_tmp = self._mk_root(td)
            ctl = td / "ckpt.ctl"
            img1 = td / "tree1.img"
            img2 = td / "tree2.img"
            env = dict(os.environ)
            if backend:
                env["VROOT_SANDBOX_BACKEND"] = backend

            base_flags = [
                "--pid1", "--upper", str(upper), "--meta-dir", str(meta),
                "--ckpt-ctl", str(ctl), "--bind", f"{rw_tmp}:/tmp",
            ]
            if sandbox_strict:
                base_flags.append("--sandbox-strict")

            p0 = subprocess.Popen(
                [str(VROOT_BIN), *base_flags, str(rootfs), "/probe", "tree_criu"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=env, start_new_session=True,
            )
            rp1 = None
            rp2 = None
            try:
                self.assertTrue(_wait_file(rw_tmp / "mp_ready", p0, 6.0), "tree_criu never reached mp_ready")
                st1 = _trigger_ckpt(p0.pid, ctl, img1)
                self.assertTrue(st1.startswith("OK procs=3 "), f"unexpected tree ckpt status: {st1!r}")

                # Verify vrun layout parser, VA check, and multi-proc delta rejection
                raw1 = img1.read_bytes()
                self.assertEqual(struct.unpack_from("<Q", raw1, 0)[0], vrun.CKPT_MTREE_MAGIC)
                pfx, vmas, doff = vrun.parse_ckpt_v5_layout(raw1)
                self.assertEqual(len(pfx), doff)
                self.assertGreater(len(vmas), 0)
                vrun.check_ckpt_va_compat(img1)
                pdir = td / "fake_parent"
                pdir.mkdir()
                (pdir / "ckpt.json").write_text("{}", encoding="utf-8")
                (pdir / "ckpt.img").write_bytes(raw1)
                with self.assertRaises(ValueError):
                    vrun.create_delta_ckpt(pdir, img1, td / "out.delta")

                # Stop entire process tree (0 B RAM!) BEFORE restoring!
                _kill_proc_group(p0)

                (rw_tmp / "mp_go").write_text("1\n", encoding="utf-8")
                if not multi_gen:
                    (rw_tmp / "mp_gen2").write_text("1\n", encoding="utf-8")

                restore1_cmd = [str(VROOT_BIN), "--restore", str(img1), *base_flags, str(rootfs)]
                if multi_gen:
                    mid_ok = False
                    for _ in range(10):
                        rp1 = _spawn_restore_with_retry(restore1_cmd, env)
                        if _wait_file(rw_tmp / "mp_mid_ok", rp1, 8.0):
                            mid_ok = True
                            break
                        if rp1.poll() == 75:
                            _kill_proc_group(rp1)
                            for s in (rp1.stdout, rp1.stderr):
                                if s is not None:
                                    s.close()
                            continue
                        break
                    self.assertTrue(mid_ok, "Gen-1 restored tree failed pipe/spair exchange")
                    st2 = _trigger_ckpt(rp1.pid, ctl, img2)
                    self.assertTrue(st2.startswith("OK procs=3 "), f"unexpected Gen-2 status: {st2!r}")
                    _kill_proc_group(rp1)
                    (rw_tmp / "mp_gen2").write_text("1\n", encoding="utf-8")
                    rp2, out, err = _run_restore_communicate_with_retry(
                        [str(VROOT_BIN), "--restore", str(img2), *base_flags, str(rootfs)], env,
                    )
                    rc = rp2.returncode
                else:
                    rp1, out, err = _run_restore_communicate_with_retry(restore1_cmd, env)
                    rc = rp1.returncode

                self.assertEqual(rc, 0, f"restored tree failed rc={rc} out={out!r} err={err!r}")
                self.assertIn("p1=1 w2=2 code2=55 shm0=122 shm1=777 va_same=1", out)
            finally:
                for p in (p0, rp1, rp2):
                    if p is not None:
                        _kill_proc_group(p)
                        for s in (p.stdout, p.stderr):
                            if s is not None:
                                s.close()

    def test_multiprocess_criu_fast_and_gen2(self):
        self._run_tree_criu(sandbox_strict=False, multi_gen=True)

    def test_multiprocess_criu_sandbox_strict_unotif(self):
        pk = _probe_kernel()
        if not (pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd")):
            self.skipTest("SECCOMP_RET_USER_NOTIF unsupported on this kernel")
        self._run_tree_criu(sandbox_strict=True, backend="unotif", multi_gen=False)

    def test_multiprocess_criu_sandbox_strict_ptrace(self):
        pk = _probe_kernel()
        if not pk.get("ptrace_seccomp"):
            self.skipTest("SECCOMP_RET_TRACE + PTRACE_SEIZE unsupported on this kernel")
        self._run_tree_criu(sandbox_strict=True, backend="ptrace", multi_gen=False)

    def test_multiprocess_freeze_barrier_blocks_concurrent_fork(self):
        if not self.has_probe:
            self.skipTest("vroot or clang unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp4_churn_") as td_s:
            td = Path(td_s)
            rootfs, upper, meta, rw_tmp = self._mk_root(td)
            ctl = td / "ckpt.ctl"
            img = td / "churn.img"
            cmd = [
                str(VROOT_BIN), "--pid1", "--upper", str(upper), "--meta-dir", str(meta),
                "--ckpt-ctl", str(ctl), "--bind", f"{rw_tmp}:/tmp",
                str(rootfs), "/probe", "fork_churn",
            ]
            p0 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            rp = None
            try:
                self.assertTrue(_wait_file(rw_tmp / "churn_ready", p0, 6.0))
                time.sleep(0.05)
                st = _trigger_ckpt(p0.pid, ctl, img)
                self.assertTrue(st.startswith("OK procs="), f"freeze barrier failed under fork churn: {st!r}")
                _kill_proc_group(p0)

                (rw_tmp / "stop_churn").write_text("1\n", encoding="utf-8")
                rp, out, err = _run_restore_communicate_with_retry(
                    [
                        str(VROOT_BIN), "--restore", str(img), "--pid1",
                        "--upper", str(upper), "--meta-dir", str(meta),
                        "--ckpt-ctl", str(ctl), "--bind", f"{rw_tmp}:/tmp", str(rootfs),
                    ],
                    dict(os.environ),
                )
                self.assertEqual(rp.returncode, 0, f"churn restore failed rc={rp.returncode} out={out!r} err={err!r}")
                self.assertIn("churn_w2=2 code2=66", out)
            finally:
                for p in (p0, rp):
                    if p is not None:
                        _kill_proc_group(p)
                        for s in (p.stdout, p.stderr):
                            if s is not None:
                                s.close()


if __name__ == "__main__":
    unittest.main()
