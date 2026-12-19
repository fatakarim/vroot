#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
import errno
import fcntl
import json
import os
import pty
import select
import shutil
import signal
import subprocess
import tempfile
import termios
import time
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


TTY_PROBE_C = r"""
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

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void put_str(const char *s) { sc6(64, 1, (long)s, slen(s), 0, 0, 0); }
static void put_i64(long v) {
    char b[32]; int i = 31; b[i] = 0;
    if (v == 0) { put_str("0"); return; }
    unsigned long u = (v < 0) ? (unsigned long)(-v) : (unsigned long)v;
    while (u > 0) { b[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) b[--i] = '-';
    put_str(b + i);
}
static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static int run_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *m = argv[1];
    if (streq(m, "jobctl")) {
        long pid = sc6(172, 0, 0, 0, 0, 0, 0);
        long pg0 = sc6(155, 0, 0, 0, 0, 0, 0);
        long pg1 = sc6(155, 1, 0, 0, 0, 0, 0);
        long spg = sc6(154, 1, 1, 0, 0, 0, 0);
        long tfd = sc6(56, -100, (long)"/dev/tty", 2, 0, 0, 0);
        int fg = -1, one = 1;
        char c = 'x', buf[16];
        long gp = -99, sp = -99, ti = -99, rd = -99;
        buf[0] = 0;
        if (tfd >= 0) {
            gp = sc6(29, tfd, 0x540FL, (long)&fg, 0, 0, 0);
            sp = sc6(29, tfd, 0x5410L, (long)&one, 0, 0, 0);
            put_str("READY\n");
            rd = sc6(63, tfd, (long)buf, 15, 0, 0, 0);
            if (rd > 0) {
                while (rd > 0 && (buf[rd - 1] == '\n' || buf[rd - 1] == '\r')) rd--;
                buf[rd] = 0;
            }
            ti = sc6(29, tfd, 0x5412L, (long)&c, 0, 0, 0);
            sc6(57, tfd, 0, 0, 0, 0, 0);
        }
        put_str("pid="); put_i64(pid);
        put_str(" pg0="); put_i64(pg0);
        put_str(" pg1="); put_i64(pg1);
        put_str(" spg="); put_i64(spg);
        put_str(" gp="); put_i64(gp);
        put_str(" fg="); put_i64(fg);
        put_str(" sp="); put_i64(sp);
        put_str(" ti="); put_i64(ti);
        put_str(" buf="); put_str(buf);
        put_str("\n");
        return 0;
    }
    if (streq(m, "sleep_ctrlc")) {
        struct { long s; long ns; } ts = {10, 0};
        put_str("SLEEPING\n");
        sc6(101, (long)&ts, 0, 0, 0, 0, 0);
        return 0;
    }
    if (streq(m, "stop_then_term")) {
        struct { long s; long ns; } ts = {10, 0};
        put_str("STOPPING\n");
        sc6(129, 0, 19, 0, 0, 0, 0);
        sc6(101, (long)&ts, 0, 0, 0, 0, 0);
        return 0;
    }
    return 2;
}

void _start_c(long *sp) {
    int rc = run_main((int)sp[0], (char **)(sp + 1));
    sc6(94, rc, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(".global _start\n_start:\nmov x0, sp\nbl _start_c\n");
"""


def _read_until(fd, marker, timeout=8.0):
    buf = bytearray()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        rem = max(0.05, end - time.monotonic())
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
        if marker is not None and marker in buf:
            break
    return buf.decode("utf-8", errors="replace")


class TtyJobControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_tty_"))
        cls.rootfs = cls.td / "rootfs"
        cls.rootfs.mkdir()
        (cls.rootfs / "dev").mkdir()
        (cls.rootfs / "proc").mkdir()
        (cls.rootfs / "tmp").mkdir()
        cls.probe_ok = False
        cc = _has_cc()
        if cc and VROOT_BIN.exists():
            src = cls.td / "tty_probe.c"
            src.write_text(TTY_PROBE_C)
            out = cls.rootfs / "tty_probe"
            r = subprocess.run(
                [cc, "-O2", "-static", "-nostdlib", "-fno-stack-protector",
                 "-fno-builtin", "-Wl,-e,_start", str(src), "-o", str(out)],
                capture_output=True, text=True,
            )
            if r.returncode == 0:
                os.chmod(out, 0o755)
                cls.probe_ok = True
        cls.has_sandbox = _sandbox_supported()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_in_pty(self, vroot_args, mode, own_pgrp=False, on_ready=None, marker=b"READY"):
        if not self.probe_ok:
            self.skipTest("no C compiler or vroot binary")
        mfd, sfd = pty.openpty()
        mr, mw = os.pipe()
        cmd = [str(VROOT_BIN), "--pid1"] + list(vroot_args) + [str(self.rootfs), "/tty_probe", mode]
        hpid = os.fork()
        if hpid == 0:
            os.close(mfd)
            os.close(mr)
            try:
                os.setsid()
                fcntl.ioctl(sfd, termios.TIOCSCTTY, 0)
                for fd in (0, 1, 2):
                    os.dup2(sfd, fd)
                if sfd > 2:
                    os.close(sfd)
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                signal.signal(signal.SIGTTIN, signal.SIG_IGN)
                my_pg = os.getpgrp()
                sr, sw = os.pipe()
                vpid = os.fork()
                if vpid == 0:
                    os.close(mw)
                    os.close(sw)
                    if own_pgrp:
                        try:
                            os.setpgid(0, 0)
                        except OSError:
                            pass
                    os.read(sr, 1)
                    os.close(sr)
                    signal.signal(signal.SIGTTOU, signal.SIG_DFL)
                    signal.signal(signal.SIGTTIN, signal.SIG_DFL)
                    os.execv(cmd[0], cmd)
                    os._exit(127)
                os.close(sr)
                if own_pgrp:
                    try:
                        os.setpgid(vpid, vpid)
                    except OSError:
                        pass
                    os.tcsetpgrp(0, vpid)
                os.write(mw, f"VPID={vpid}\n".encode())
                os.write(sw, b"G")
                os.close(sw)
                _, st = os.waitpid(vpid, 0)
                fg_after = os.tcgetpgrp(0)
                fg_ok = 1 if (own_pgrp or fg_after == my_pg) else 0
                rc = os.waitstatus_to_exitcode(st)
                os.write(mw, f"RC={rc} FG_OK={fg_ok}\n".encode())
                os.close(mw)
            except BaseException:
                os._exit(126)
            os._exit(0)

        os.close(sfd)
        os.close(mw)
        try:
            meta_line = _read_until(mr, b"\n", timeout=5.0)
            vpid = int(meta_line.strip().split("VPID=")[1].splitlines()[0])
            out = _read_until(mfd, marker, timeout=8.0)
            if on_ready:
                on_ready(mfd, vpid)
            out += _read_until(mfd, None, timeout=8.0)
            rest = _read_until(mr, b"\n", timeout=8.0)
            os.waitpid(hpid, 0)
            kv = dict(tok.split("=", 1) for tok in rest.strip().split() if "=" in tok)
            return int(kv.get("RC", -999)), int(kv.get("FG_OK", 0)), out
        finally:
            try:
                os.kill(hpid, signal.SIGKILL)
                os.waitpid(hpid, 0)
            except OSError:
                pass
            for fd in (mfd, mr):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def test_fast_mode_pid1_tty_job_control(self):
        rc, _, out = self._run_in_pty(
            [], "jobctl", own_pgrp=True,
            on_ready=lambda mfd, _: os.write(mfd, b"ping\n"),
        )
        self.assertEqual(rc, 0, out)
        self.assertIn("pid=1 pg0=1 pg1=1 spg=0 gp=0 fg=1 sp=0", out)
        self.assertIn("buf=ping", out)

    def test_sandbox_tty_handover_restore_and_tiocsti_blocked(self):
        if not self.has_sandbox:
            self.skipTest("host kernel lacks --sandbox")
        for flag in ("--sandbox", "--sandbox-strict"):
            with self.subTest(mode=flag):
                rc, fg_ok, out = self._run_in_pty(
                    [flag], "jobctl", own_pgrp=False,
                    on_ready=lambda mfd, _: os.write(mfd, b"pong\n"),
                )
                self.assertEqual(rc, 0, out)
                self.assertEqual(fg_ok, 1, f"host fg TTY not restored: {out}")
                self.assertIn("pid=1 pg0=1 pg1=1 spg=0 gp=0 fg=1 sp=0 ti=-1", out)
                self.assertIn("buf=pong", out)

    def test_sandbox_ctrl_c_interrupts_foreground_guest(self):
        if not self.has_sandbox:
            self.skipTest("host kernel lacks --sandbox")
        t0 = time.monotonic()
        rc, fg_ok, out = self._run_in_pty(
            ["--sandbox"], "sleep_ctrlc", own_pgrp=False, marker=b"SLEEPING",
            on_ready=lambda mfd, _: (time.sleep(0.1), os.write(mfd, b"\x03")),
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0, f"Ctrl+C hung ({elapsed:.1f}s): {out}")
        self.assertEqual(fg_ok, 1, f"host fg TTY not restored: {out}")
        self.assertIn(rc, (130, -2), f"expected SIGINT exit, got rc={rc}: {out}")

    def test_sandbox_sigterm_wakes_stopped_guest(self):
        if not self.has_sandbox:
            self.skipTest("host kernel lacks --sandbox")
        t0 = time.monotonic()
        rc, fg_ok, out = self._run_in_pty(
            ["--sandbox"], "stop_then_term", own_pgrp=False, marker=b"STOPPING",
            on_ready=lambda _, vpid: (time.sleep(0.15), os.kill(vpid, signal.SIGTERM)),
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0, f"SIGTERM hung on stopped guest ({elapsed:.1f}s): {out}")
        self.assertEqual(fg_ok, 1, f"host fg TTY not restored: {out}")
        self.assertIn(rc, (143, -15), f"expected SIGTERM exit, got rc={rc}: {out}")


if __name__ == "__main__":
    unittest.main()
