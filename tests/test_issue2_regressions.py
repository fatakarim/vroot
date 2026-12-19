#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #2 (2nd Run Deep Compatibility Audit):
#   C1: MAX_PATH = 4096 (>1200B nested paths succeed) & >4096B returns -ENAMETOOLONG
#   C2: NAME_MAX = 255 (>255B filename returns -ENAMETOOLONG, never overwrites 255B file)
#   C3: execve on 0644 (non-+x) script & ELF returns -EACCES
#   H1: /proc/self/cmdline virtualized (NUL-delimited guest argv, zero host leak)
#   H2: trailing slash '/' semantics (reg.txt/ -> -ENOTDIR, O_CREAT -> -EISDIR, symdir/ -> S_IFDIR)
#   H3: AF_UNIX SOCK_DGRAM sendto() unconnected + getsockname/getpeername/recvfrom reverse-map
#   M1: fchmodat/fchmodat2(AT_SYMLINK_NOFOLLOW) on symlink -> -EOPNOTSUPP & target untouched
#   M2: chroot() returns -EPERM (no-op 0 removed)
#   M3: /dev/full returns zeros on read & -ENOSPC on write (incl. dup3 redirect)
#   M4: linkat(symlink, dst, 0) works even on dangling symlink
#
# Run with: python3 -m unittest tests/test_issue2_regressions.py -v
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

struct sun_addr {
    uint16_t sun_family;
    char     sun_path[108];
};

static char g_pbuf[5000];

void c_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = (argc >= 2) ? argv[1] : "all";

    if (streq(mode, "c1_c2_c3")) {
        /* C1: deep nested path > 1200 bytes succeeds */
        long pos = 0;
        const char *pfx = "/tmp/d";
        while (pfx[pos]) { g_pbuf[pos] = pfx[pos]; pos++; }
        g_pbuf[pos] = 0;
        sc6(34 /* mkdirat */, -100, (long)g_pbuf, 0755, 0, 0, 0);
        for (int i = 0; i < 15; i++) {
            g_pbuf[pos++] = '/';
            for (int j = 0; j < 78; j++) g_pbuf[pos++] = 'a';
            g_pbuf[pos++] = (char)('0' + (i / 10));
            g_pbuf[pos++] = (char)('0' + (i % 10));
            g_pbuf[pos] = 0;
            long mr = sc6(34 /* mkdirat */, -100, (long)g_pbuf, 0755, 0, 0, 0);
            if (mr < 0) { put_str("c1_mkdir_fail="); put_i64(mr); put_str("\n"); sc6(94, 1, 0, 0, 0, 0, 0); }
        }
        const char *leaf = "/leaf.txt";
        for (int k = 0; leaf[k]; k++) g_pbuf[pos++] = leaf[k];
        g_pbuf[pos] = 0;
        long dfd = sc6(56 /* openat */, -100, (long)g_pbuf, 0102 /* O_CREAT|O_RDWR */, 0644, 0, 0);
        long c1_ok = (dfd >= 0 && pos > 1200) ? 1 : dfd;
        if (dfd >= 0) sc6(57 /* close */, dfd, 0, 0, 0, 0, 0);

        /* C1 overflow > 4096 -> -ENAMETOOLONG (-36) */
        pos = 0;
        g_pbuf[pos++] = '/'; g_pbuf[pos++] = 't'; g_pbuf[pos++] = 'm'; g_pbuf[pos++] = 'p';
        for (int i = 0; i < 55; i++) {
            g_pbuf[pos++] = '/';
            for (int j = 0; j < 78; j++) g_pbuf[pos++] = 'b';
        }
        g_pbuf[pos] = 0;
        long c1_over = sc6(56 /* openat */, -100, (long)g_pbuf, 0102, 0644, 0, 0);

        /* C2: 255-byte filename succeeds, 256-byte filename returns -ENAMETOOLONG (-36) without overwriting */
        char n255[270], n256[270];
        const char *tp = "/tmp/";
        for (int i = 0; i < 5; i++) { n255[i] = tp[i]; n256[i] = tp[i]; }
        for (int i = 0; i < 255; i++) { n255[5 + i] = 'y'; n256[5 + i] = 'y'; }
        n255[260] = 0;
        n256[260] = 'y'; n256[261] = 0;
        long f255 = sc6(56, -100, (long)n255, 0102 | 01000 /* O_TRUNC */, 0644, 0, 0);
        if (f255 >= 0) { sc6(64, f255, (long)"ORIG", 4, 0, 0, 0); sc6(57, f255, 0, 0, 0, 0, 0); }
        long r256 = sc6(56, -100, (long)n256, 0102 | 01000, 0644, 0, 0);
        char rb[8] = {0};
        long rf = sc6(56, -100, (long)n255, 0, 0, 0, 0);
        if (rf >= 0) { sc6(63 /* read */, rf, (long)rb, 4, 0, 0, 0); sc6(57, rf, 0, 0, 0, 0, 0); }
        long c2_intact = streq(rb, "ORIG") ? 1 : 0;

        /* C3: execve on 0644 script AND 0644 ELF -> -EACCES (-13) */
        char *av1[2] = { "/nox_script.sh", (char *)0 };
        char *ev[1]  = { (char *)0 };
        long c3_scr = sc6(221 /* execve */, (long)"/nox_script.sh", (long)av1, (long)ev, 0, 0, 0);
        char *av2[2] = { "/nox_elf", (char *)0 };
        long c3_elf = sc6(221 /* execve */, (long)"/nox_elf", (long)av2, (long)ev, 0, 0, 0);

        put_str("c1_ok="); put_i64(c1_ok);
        put_str(" c1_over="); put_i64(c1_over);
        put_str(" c2_r256="); put_i64(r256);
        put_str(" c2_intact="); put_i64(c2_intact);
        put_str(" c3_scr="); put_i64(c3_scr);
        put_str(" c3_elf="); put_i64(c3_elf);
        put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "h1_h2_h3_m1_m2_m3_m4")) {
        /* H1: /proc/self/cmdline */
        char cmdbuf[256] = {0};
        long cfd = sc6(56, -100, (long)"/proc/self/cmdline", 0, 0, 0, 0);
        long cn = (cfd >= 0) ? sc6(63, cfd, (long)cmdbuf, sizeof(cmdbuf) - 1, 0, 0, 0) : -1;
        if (cfd >= 0) sc6(57, cfd, 0, 0, 0, 0, 0);
        long h1_ok = (cn > 0 && streq(cmdbuf, "/probe") && streq(cmdbuf + 7, "h1_h2_h3_m1_m2_m3_m4")) ? 1 : 0;

        /* H2: trailing slash */
        long rfd = sc6(56, -100, (long)"/tmp/reg.txt", 0102, 0644, 0, 0);
        if (rfd >= 0) sc6(57, rfd, 0, 0, 0, 0, 0);
        long h2_reg_open = sc6(56, -100, (long)"/tmp/reg.txt/", 0, 0, 0, 0);
        long h2_creat_sl = sc6(56, -100, (long)"/tmp/newdir_sl/", 0101 /* O_CREAT|O_WRONLY */, 0644, 0, 0);
        sc6(34, -100, (long)"/tmp/realdir", 0755, 0, 0, 0);
        sc6(36 /* symlinkat */, (long)"/tmp/realdir", -100, (long)"/tmp/symdir", 0, 0, 0);
        struct kstat st_nol, st_sl;
        sc6(79 /* newfstatat */, -100, (long)"/tmp/symdir", (long)&st_nol, 0x100 /* AT_SYMLINK_NOFOLLOW */, 0, 0);
        sc6(79 /* newfstatat */, -100, (long)"/tmp/symdir/", (long)&st_sl, 0x100 /* AT_SYMLINK_NOFOLLOW */, 0, 0);
        long h2_sym_nol = (long)(st_nol.st_mode & 0170000);
        long h2_sym_sl  = (long)(st_sl.st_mode & 0170000);

        /* H3: AF_UNIX SOCK_DGRAM sendto() unconnected + getsockname/getpeername/recvfrom reverse-map */
        long s1 = sc6(198 /* socket */, 1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        long s2 = sc6(198 /* socket */, 1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        struct sun_addr a1 = {0}, a2 = {0}, q = {0};
        a1.sun_family = 1; const char *sp1 = "/tmp/u_srv.sock";
        for (int i = 0; sp1[i]; i++) a1.sun_path[i] = sp1[i];
        a2.sun_family = 1; const char *sp2 = "/tmp/u_cli.sock";
        for (int i = 0; sp2[i]; i++) a2.sun_path[i] = sp2[i];
        sc6(200 /* bind */, s1, (long)&a1, 2 + slen(sp1) + 1, 0, 0, 0);
        sc6(200 /* bind */, s2, (long)&a2, 2 + slen(sp2) + 1, 0, 0, 0);
        uint32_t qlen = sizeof(q);
        sc6(204 /* getsockname */, s1, (long)&q, (long)&qlen, 0, 0, 0);
        long h3_gsn = streq(q.sun_path, sp1) ? 1 : 0;
        long h3_send = sc6(206 /* sendto */, s2, (long)"HI", 2, 0, (long)&a1, 2 + slen(sp1) + 1);
        char rbuf[8] = {0};
        struct sun_addr peer = {0};
        uint32_t plen = sizeof(peer);
        long h3_recv = sc6(207 /* recvfrom */, s1, (long)rbuf, 8, 0, (long)&peer, (long)&plen);
        long h3_peer = (h3_recv == 2 && rbuf[0] == 'H' && rbuf[1] == 'I' && streq(peer.sun_path, sp2)) ? 1 : 0;
        sc6(203 /* connect */, s2, (long)&a1, 2 + slen(sp1) + 1, 0, 0, 0);
        struct sun_addr gp = {0};
        uint32_t gplen = sizeof(gp);
        sc6(205 /* getpeername */, s2, (long)&gp, (long)&gplen, 0, 0, 0);
        long h3_gpn = streq(gp.sun_path, sp1) ? 1 : 0;
        sc6(57, s1, 0, 0, 0, 0, 0);
        sc6(57, s2, 0, 0, 0, 0, 0);

        /* M1: fchmodat & fchmodat2 (AT_SYMLINK_NOFOLLOW) on symlink -> -EOPNOTSUPP (-95) & target preserved */
        long m1fd = sc6(56, -100, (long)"/tmp/m1_tgt", 0102, 0600, 0, 0);
        if (m1fd >= 0) sc6(57, m1fd, 0, 0, 0, 0, 0);
        sc6(53 /* fchmodat */, -100, (long)"/tmp/m1_tgt", 0600, 0, 0, 0);
        sc6(36 /* symlinkat */, (long)"/tmp/m1_tgt", -100, (long)"/tmp/m1_sym", 0, 0, 0);
        long m1_rc = sc6(53 /* fchmodat */, -100, (long)"/tmp/m1_sym", 0777, 0x100, 0, 0);
        long m1_rc2 = sc6(452 /* fchmodat2 */, -100, (long)"/tmp/m1_sym", 0777, 0x100, 0, 0);
        struct kstat st_m1;
        sc6(79, -100, (long)"/tmp/m1_tgt", (long)&st_m1, 0, 0, 0);
        long m1_mode = (long)(st_m1.st_mode & 0777);

        /* M2: chroot() -> -EPERM (-1) */
        long m2_chroot = sc6(51 /* chroot */, (long)"/tmp", 0, 0, 0, 0, 0);

        /* M3: /dev/full -> read 0s, write & dup3'd write -> -ENOSPC (-28) */
        long ffd = sc6(56, -100, (long)"/dev/full", 2 /* O_RDWR */, 0, 0, 0);
        char zbuf[4] = {1, 2, 3, 4};
        long m3_rd = (ffd >= 0) ? sc6(63, ffd, (long)zbuf, 4, 0, 0, 0) : -1;
        long m3_zeros = (m3_rd == 4 && zbuf[0] == 0 && zbuf[1] == 0 && zbuf[2] == 0 && zbuf[3] == 0) ? 1 : 0;
        long m3_wr = (ffd >= 0) ? sc6(64, ffd, (long)"x", 1, 0, 0, 0) : -1;
        long dfd2 = (ffd >= 0) ? sc6(24 /* dup3 */, ffd, 42, 0, 0, 0, 0) : -1;
        long m3_dup_wr = (dfd2 == 42) ? sc6(64, 42, (long)"y", 1, 0, 0, 0) : -1;
        if (dfd2 >= 0) sc6(57, dfd2, 0, 0, 0, 0, 0);
        if (ffd >= 0) sc6(57, ffd, 0, 0, 0, 0, 0);

        /* M4: linkat(symlink, dst, 0) on dangling symlink succeeds */
        sc6(36, (long)"/dangling_m4", -100, (long)"/tmp/m4_sym", 0, 0, 0);
        long m4_rc = sc6(37 /* linkat */, -100, (long)"/tmp/m4_sym", -100, (long)"/tmp/m4_dst", 0, 0);
        char lrb[64] = {0};
        long m4_rl = sc6(78 /* readlinkat */, -100, (long)"/tmp/m4_dst", (long)lrb, sizeof(lrb) - 1, 0, 0);
        long m4_ok = (m4_rc == 0 && m4_rl > 0 && streq(lrb, "/dangling_m4")) ? 1 : 0;

        put_str("h1_ok="); put_i64(h1_ok);
        put_str(" h2_reg="); put_i64(h2_reg_open);
        put_str(" h2_creat="); put_i64(h2_creat_sl);
        put_str(" h2_nol="); put_i64(h2_sym_nol);
        put_str(" h2_sl="); put_i64(h2_sym_sl);
        put_str(" h3_gsn="); put_i64(h3_gsn);
        put_str(" h3_send="); put_i64(h3_send);
        put_str(" h3_peer="); put_i64(h3_peer);
        put_str(" h3_gpn="); put_i64(h3_gpn);
        put_str(" m1_rc="); put_i64(m1_rc);
        put_str(" m1_rc2="); put_i64(m1_rc2);
        put_str(" m1_mode="); put_i64(m1_mode);
        put_str(" m2_chroot="); put_i64(m2_chroot);
        put_str(" m3_zeros="); put_i64(m3_zeros);
        put_str(" m3_wr="); put_i64(m3_wr);
        put_str(" m3_dup_wr="); put_i64(m3_dup_wr);
        put_str(" m4_ok="); put_i64(m4_ok);
        put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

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


class Issue2RegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not VROOT_BIN.exists():
            raise unittest.SkipTest("vroot binary not built")
        cls.cc = _has_cc()
        if not cls.cc:
            raise unittest.SkipTest("no C compiler available")
        cls.has_sandbox = _sandbox_supported()
        cls.td = tempfile.TemporaryDirectory(prefix="vroot-issue2-")
        cls.root = Path(cls.td.name) / "rootfs"
        cls.root.mkdir(mode=0o755)
        (cls.root / "tmp").mkdir(mode=0o755)

        src = Path(cls.td.name) / "probe.c"
        src.write_text(PROBE_C, encoding="utf-8")
        cls.probe_bin = cls.root / "probe"
        subprocess.check_call([
            cls.cc, "-O2", "-nostdlib", "-static", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", str(src), "-o", str(cls.probe_bin),
        ])
        cls.probe_bin.chmod(0o755)

        # C3 fixtures: 0644 script & 0644 ELF copy
        nox_sh = cls.root / "nox_script.sh"
        nox_sh.write_text("#!/probe\n", encoding="utf-8")
        nox_sh.chmod(0o644)

        nox_elf = cls.root / "nox_elf"
        shutil.copyfile(cls.probe_bin, nox_elf)
        nox_elf.chmod(0o644)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "td"):
            cls.td.cleanup()

    def _run_vroot(self, args, extra_flags=None):
        with tempfile.TemporaryDirectory(prefix="vroot-i2-up-", dir=self.td.name) as up_dir:
            os.chmod(up_dir, 0o755)
            cmd = [str(VROOT_BIN), "--upper", up_dir]
            if extra_flags:
                cmd.extend(extra_flags)
            cmd.append(str(self.root))
            cmd.extend(args)
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    def _modes(self):
        modes = [("fast", []), ("hardened", ["--hardened"])]
        if self.has_sandbox:
            modes.append(("sandbox", ["--sandbox"]))
        return modes

    def test_c1_c2_c3_path_limits_and_execve_perm(self):
        for name, flags in self._modes():
            with self.subTest(mode=name):
                p = self._run_vroot(["/probe", "c1_c2_c3"], flags)
                self.assertEqual(p.returncode, 0, f"{name} stderr={p.stderr}")
                kv = _parse_kv(p.stdout)
                self.assertEqual(int(kv["c1_ok"]), 1, f"{name} c1={kv}")
                # -ENAMETOOLONG == -36, -EACCES == -13 on Linux ARM64
                self.assertEqual(int(kv["c1_over"]), -36, f"{name} c1_over={kv}")
                self.assertEqual(int(kv["c2_r256"]), -36, f"{name} c2_r256={kv}")
                self.assertEqual(int(kv["c2_intact"]), 1, f"{name} c2_intact={kv}")
                self.assertEqual(int(kv["c3_scr"]), -13, f"{name} c3_scr={kv}")
                self.assertEqual(int(kv["c3_elf"]), -13, f"{name} c3_elf={kv}")

    def test_h1_h2_h3_m1_m2_m3_m4_posix_compat(self):
        for name, flags in self._modes():
            with self.subTest(mode=name):
                p = self._run_vroot(["/probe", "h1_h2_h3_m1_m2_m3_m4"], flags)
                self.assertEqual(p.returncode, 0, f"{name} stderr={p.stderr}")
                kv = _parse_kv(p.stdout)
                # H1
                self.assertEqual(int(kv["h1_ok"]), 1, f"{name} h1={kv}")
                # H2: -ENOTDIR=-20, -EISDIR=-21, S_IFLNK=0120000, S_IFDIR=0040000
                self.assertEqual(int(kv["h2_reg"]), -20, f"{name} h2_reg={kv}")
                self.assertEqual(int(kv["h2_creat"]), -21, f"{name} h2_creat={kv}")
                self.assertEqual(int(kv["h2_nol"]), 0o120000, f"{name} h2_nol={kv}")
                self.assertEqual(int(kv["h2_sl"]), 0o040000, f"{name} h2_sl={kv}")
                # H3
                self.assertEqual(int(kv["h3_gsn"]), 1, f"{name} h3_gsn={kv}")
                self.assertEqual(int(kv["h3_send"]), 2, f"{name} h3_send={kv}")
                self.assertEqual(int(kv["h3_peer"]), 1, f"{name} h3_peer={kv}")
                self.assertEqual(int(kv["h3_gpn"]), 1, f"{name} h3_gpn={kv}")
                # M1: -EOPNOTSUPP=-95, target stays 0600
                self.assertEqual(int(kv["m1_rc"]), -95, f"{name} m1_rc={kv}")
                self.assertEqual(int(kv["m1_rc2"]), -95, f"{name} m1_rc2={kv}")
                self.assertEqual(int(kv["m1_mode"]), 0o600, f"{name} m1_mode={kv}")
                # M2: chroot -> -EPERM (-1)
                self.assertEqual(int(kv["m2_chroot"]), -1, f"{name} m2_chroot={kv}")
                # M3: /dev/full -> zeros + -ENOSPC (-28) on direct & dup3'd write
                self.assertEqual(int(kv["m3_zeros"]), 1, f"{name} m3_zeros={kv}")
                self.assertEqual(int(kv["m3_wr"]), -28, f"{name} m3_wr={kv}")
                self.assertEqual(int(kv["m3_dup_wr"]), -28, f"{name} m3_dup_wr={kv}")
                # M4: link(dangling_symlink, dst) succeeds
                self.assertEqual(int(kv["m4_ok"]), 1, f"{name} m4_ok={kv}")


if __name__ == "__main__":
    unittest.main()
