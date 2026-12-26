#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# E2E tests for Lab Exp #17: Save-State & Time-Travel Rewind (vrun savepoint / savepoints / rewind)
# Verifies synchronized RAM + open FD/offset + OverlayFS + whiteout + vmeta rewind,
# non-destructive double-rewind (branching timelines), fail-closed corruption checks,
# across Fast Mode and --sandbox-strict (USER_NOTIF & ptrace).
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
VRUN_PY = REPO_ROOT / "vrun.py"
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
static long sc1(long n, long a0) { return sc6(n, a0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }

enum {
    NR_mkdirat = 34,
    NR_unlinkat = 35,
    NR_symlinkat = 36,
    NR_fchmodat = 53,
    NR_fchownat = 54,
    NR_openat = 56,
    NR_close = 57,
    NR_lseek = 62,
    NR_read = 63,
    NR_write = 64,
    NR_readlinkat = 78,
    NR_newfstatat = 79,
    NR_exit_group = 94,
    NR_nanosleep = 101,
};

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR   2
#define O_CREAT  0100
#define O_TRUNC  01000
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

struct k_timespec {
    long tv_sec;
    long tv_nsec;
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
static void scopy(char *dst, const char *src, size_t cap) {
    size_t i = 0;
    while (i + 1 < cap && src[i]) { dst[i] = src[i]; i++; }
    if (cap > 0) dst[i] = '\0';
}
static void sappend(char *dst, const char *src, size_t cap) {
    size_t n = slen(dst);
    size_t i = 0;
    while (n + i + 1 < cap && src[i]) { dst[n + i] = src[i]; i++; }
    if (n + i < cap) dst[n + i] = '\0';
}
static void sappend_u64(char *dst, uint64_t v, size_t cap) {
    char tmp[32];
    int i = 0;
    if (v == 0) { sappend(dst, "0", cap); return; }
    while (v > 0 && i < 31) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    size_t n = slen(dst);
    while (i > 0 && n + 1 < cap) dst[n++] = tmp[--i];
    if (n < cap) dst[n] = '\0';
}
static void sappend_i64(char *dst, int64_t v, size_t cap) {
    if (v < 0) {
        sappend(dst, "-", cap);
        sappend_u64(dst, (uint64_t)(-(v + 1)) + 1ULL, cap);
    } else {
        sappend_u64(dst, (uint64_t)v, cap);
    }
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void sleep_ms(long ms) {
    struct k_timespec ts = { ms / 1000L, (ms % 1000L) * 1000000L };
    (void)sc2(NR_nanosleep, (long)&ts, 0);
}
static int write_file_str(const char *path, const char *txt, long mode) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return (int)fd;
    long n = (long)slen(txt);
    long wr = (n > 0) ? sc3(NR_write, fd, (long)txt, n) : 0;
    (void)sc1(NR_close, fd);
    return (wr == n) ? 0 : -1;
}
static long read_file_str(const char *path, char *buf, size_t cap) {
    long fd = sc4(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return fd;
    long n = sc3(NR_read, fd, (long)buf, (long)(cap - 1));
    (void)sc1(NR_close, fd);
    if (n < 0) return n;
    buf[n] = '\0';
    return n;
}
static void make_seq_path(char *out, size_t cap, const char *prefix, uint64_t seq) {
    scopy(out, prefix, cap);
    sappend_u64(out, seq, cap);
}

/* RAM state tracked across time-travel rewind */
static volatile uint64_t g_ram_counter = 1000ULL;
static volatile uint64_t g_cmd_seq = 1ULL;
static char g_ram_tag[64] = "TIMELINE_S1";
static long g_open_fd = -1;

static void write_inspect_report(const char *resp_path) {
    static char out[2048];
    static char tmp[256];
    struct k_stat_aarch64 st;

    scopy(out, "ram_counter=", sizeof(out));
    sappend_u64(out, g_ram_counter, sizeof(out));
    sappend(out, "\nram_tag=", sizeof(out));
    sappend(out, g_ram_tag, sizeof(out));

    long cur_off = sc3(NR_lseek, g_open_fd, 0, SEEK_CUR);
    sappend(out, "\nopen_off=", sizeof(out));
    sappend_i64(out, cur_off, sizeof(out));

    (void)sc3(NR_lseek, g_open_fd, 0, SEEK_SET);
    long rn = sc3(NR_read, g_open_fd, (long)tmp, sizeof(tmp) - 1);
    if (rn < 0) rn = 0;
    tmp[rn] = '\0';
    (void)sc3(NR_lseek, g_open_fd, cur_off, SEEK_SET);
    sappend(out, "\nopen_content=", sizeof(out));
    for (long i = 0; i < rn; i++) {
        if (tmp[i] == '\n') tmp[i] = '|';
    }
    sappend(out, tmp, sizeof(out));

    long mrc = read_file_str("/data/modify_me.txt", tmp, sizeof(tmp));
    sappend(out, "\nmod_content=", sizeof(out));
    sappend(out, (mrc >= 0) ? tmp : "ERR", sizeof(out));

    if (sc4(NR_newfstatat, AT_FDCWD, (long)"/data/modify_me.txt", (long)&st, 0) == 0) {
        sappend(out, "\nmod_uid=", sizeof(out)); sappend_u64(out, st.st_uid, sizeof(out));
        sappend(out, "\nmod_gid=", sizeof(out)); sappend_u64(out, st.st_gid, sizeof(out));
        sappend(out, "\nmod_mode=", sizeof(out)); sappend_u64(out, st.st_mode & 07777U, sizeof(out));
    } else {
        sappend(out, "\nmod_uid=-1\nmod_gid=-1\nmod_mode=-1", sizeof(out));
    }

    long oa = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/only_in_A.txt", (long)&st, 0);
    sappend(out, "\nonly_a_rc=", sizeof(out)); sappend_i64(out, oa, sizeof(out));
    long ob = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/only_in_B.txt", (long)&st, 0);
    sappend(out, "\nonly_b_rc=", sizeof(out)); sappend_i64(out, ob, sizeof(out));

    long bd = read_file_str("/etc/base_del.txt", tmp, sizeof(tmp));
    sappend(out, "\nbase_del=", sizeof(out));
    sappend(out, (bd >= 0) ? tmp : "ENOENT", sizeof(out));

    long bk = read_file_str("/etc/base_keep.txt", tmp, sizeof(tmp));
    sappend(out, "\nbase_keep=", sizeof(out));
    sappend(out, (bk >= 0) ? tmp : "ENOENT", sizeof(out));

    long pd = sc4(NR_newfstatat, AT_FDCWD, (long)"/etc/base_del_before_s1.txt", (long)&st, 0);
    sappend(out, "\npre_del_rc=", sizeof(out)); sappend_i64(out, pd, sizeof(out));

    long rl = sc4(NR_readlinkat, AT_FDCWD, (long)"/data/sym_s1", (long)tmp, sizeof(tmp) - 1);
    sappend(out, "\nsym_target=", sizeof(out));
    if (rl >= 0) { tmp[rl] = '\0'; sappend(out, tmp, sizeof(out)); }
    else { sappend(out, "ENOENT", sizeof(out)); }

    long es = sc4(NR_newfstatat, AT_FDCWD, (long)"/data/empty_s1", (long)&st, 0);
    sappend(out, "\nempty_size=", sizeof(out));
    sappend_i64(out, (es == 0) ? st.st_size : -1, sizeof(out));
    sappend(out, "\n", sizeof(out));

    (void)write_file_str(resp_path, out, 0644);
}

__attribute__((used)) static int run_main(int argc, char **argv) {
    (void)argc; (void)argv;
    (void)sc3(NR_mkdirat, AT_FDCWD, (long)"/data", 0755);

    g_open_fd = sc4(NR_openat, AT_FDCWD, (long)"/data/open_log.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (g_open_fd < 0) return 10;
    if (sc3(NR_write, g_open_fd, (long)"HEADER_S1\n", 10) != 10) return 11;

    if (write_file_str("/data/modify_me.txt", "V1_CONTENT", 0644) != 0) return 12;
    (void)sc6(NR_fchownat, AT_FDCWD, (long)"/data/modify_me.txt", 1000, 2000, 0, 0);
    (void)sc4(NR_fchmodat, AT_FDCWD, (long)"/data/modify_me.txt", 0640, 0);
    (void)sc3(NR_symlinkat, (long)"modify_me.txt", AT_FDCWD, (long)"/data/sym_s1");
    if (write_file_str("/data/empty_s1", "", 0644) != 0) return 13;
    (void)sc3(NR_unlinkat, AT_FDCWD, (long)"/etc/base_del_before_s1.txt", 0);

    if (write_file_str("/ctl/ready", "READY\n", 0644) != 0) return 14;

    char cmd_path[128], ack_path[128], resp_path[128], cmd_buf[64];
    for (;;) {
        make_seq_path(cmd_path, sizeof(cmd_path), "/ctl/cmd.", g_cmd_seq);
        long rn = read_file_str(cmd_path, cmd_buf, sizeof(cmd_buf));
        if (rn <= 0) {
            sleep_ms(10);
            continue;
        }
        while (rn > 0 && (cmd_buf[rn - 1] == '\n' || cmd_buf[rn - 1] == '\r')) {
            cmd_buf[--rn] = '\0';
        }
        uint64_t seq_now = g_cmd_seq;
        g_cmd_seq++;

        if (streq(cmd_buf, "MUTATE_A")) {
            g_ram_counter = 2222ULL;
            scopy(g_ram_tag, "TIMELINE_A", sizeof(g_ram_tag));
            (void)sc3(NR_write, g_open_fd, (long)"_MUT_A\n", 7);
            (void)write_file_str("/data/modify_me.txt", "V2_MUTATED_A", 0644);
            (void)sc6(NR_fchownat, AT_FDCWD, (long)"/data/modify_me.txt", 3000, 4000, 0, 0);
            (void)sc4(NR_fchmodat, AT_FDCWD, (long)"/data/modify_me.txt", 0600, 0);
            (void)write_file_str("/data/only_in_A.txt", "A_ONLY", 0644);
            (void)sc3(NR_unlinkat, AT_FDCWD, (long)"/etc/base_del.txt", 0);
            (void)sc3(NR_unlinkat, AT_FDCWD, (long)"/data/sym_s1", 0);
            (void)sc3(NR_unlinkat, AT_FDCWD, (long)"/data/empty_s1", 0);
            (void)write_file_str("/etc/base_del_before_s1.txt", "RESURRECTED_IN_A", 0644);
            make_seq_path(ack_path, sizeof(ack_path), "/ctl/ack.", seq_now);
            (void)write_file_str(ack_path, "OK_A\n", 0644);
        } else if (streq(cmd_buf, "MUTATE_B")) {
            g_ram_counter = 9999ULL;
            scopy(g_ram_tag, "TIMELINE_B", sizeof(g_ram_tag));
            (void)sc3(NR_write, g_open_fd, (long)"_BRANCH_B\n", 10);
            (void)write_file_str("/data/modify_me.txt", "V3_BRANCH_B", 0644);
            (void)sc6(NR_fchownat, AT_FDCWD, (long)"/data/modify_me.txt", 5555, 6666, 0, 0);
            (void)sc4(NR_fchmodat, AT_FDCWD, (long)"/data/modify_me.txt", 0644, 0);
            (void)write_file_str("/data/only_in_B.txt", "B_ONLY", 0644);
            (void)sc3(NR_unlinkat, AT_FDCWD, (long)"/etc/base_keep.txt", 0);
            make_seq_path(ack_path, sizeof(ack_path), "/ctl/ack.", seq_now);
            (void)write_file_str(ack_path, "OK_B\n", 0644);
        } else if (streq(cmd_buf, "INSPECT")) {
            make_seq_path(resp_path, sizeof(resp_path), "/ctl/resp.", seq_now);
            write_inspect_report(resp_path);
        } else if (streq(cmd_buf, "EXIT")) {
            make_seq_path(ack_path, sizeof(ack_path), "/ctl/ack.", seq_now);
            (void)write_file_str(ack_path, "BYE\n", 0644);
            return 0;
        }
    }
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
            "-Wl,-z,max-page-size=16384",
            str(src), "-o", str(out_path),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"probe compile failed: {r.stderr}")
    os.chmod(out_path, 0o755)
    return True


def _parse_kv_lines(text: str) -> dict:
    out = {}
    for line in text.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class LabExp17TimeTravelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot-exp17-"))
        cls.store = cls.td / "oci-store"
        cls.img_dir = cls.store / "images" / "library_ttprobe__v1"
        cls.rootfs = cls.img_dir / "rootfs"
        for sub in ("etc", "data", "tmp", "run", "ctl"):
            (cls.rootfs / sub).mkdir(parents=True, exist_ok=True)

        (cls.rootfs / "etc" / "base_keep.txt").write_text("BASE_KEEP", encoding="utf-8")
        (cls.rootfs / "etc" / "base_del.txt").write_text("BASE_ORIGINAL", encoding="utf-8")
        (cls.rootfs / "etc" / "base_del_before_s1.txt").write_text("TO_BE_DELETED_PRE_S1", encoding="utf-8")
        (cls.img_dir / "meta.json").write_text(
            json.dumps({"config": {"Cmd": ["/probe"], "WorkingDir": "/"}}),
            encoding="utf-8",
        )

        cls.probe_bin = cls.rootfs / "probe"
        if not VROOT_BIN.exists() or not _compile_probe(cls.probe_bin):
            cls.probe_bin = None

        probe_k = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        cls.kinfo = json.loads(probe_k.stdout) if probe_k.returncode == 0 else {}

    @classmethod
    def tearDownClass(cls):
        # Stop any lingering test containers cleanly before deleting temp store
        cdir_root = cls.store / "containers"
        if cdir_root.exists():
            env = dict(os.environ)
            env["VROOT_STORE_DIR"] = str(cls.store)
            for d in cdir_root.iterdir():
                if (d / "state.json").exists():
                    subprocess.run([sys.executable, str(VRUN_PY), "rm", "-f", d.name], env=env, capture_output=True)
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_vrun(self, argv, backend=None):
        env = dict(os.environ)
        env["VROOT_STORE_DIR"] = str(self.store)
        if backend is None:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        else:
            env["VROOT_SANDBOX_BACKEND"] = backend
        return subprocess.run(
            [sys.executable, str(VRUN_PY)] + list(argv),
            env=env, capture_output=True, text=True, timeout=30,
        )

    def _wait_file(self, path: Path, timeout_s: float = 8.0) -> str:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if path.exists():
                txt = path.read_text(encoding="utf-8")
                if txt:
                    return txt
            time.sleep(0.01)
        self.fail(f"Timed out waiting for {path}")

    def _clean_ctl_seq_files(self, ctl_dir: Path):
        for p in ctl_dir.iterdir():
            if p.name.startswith(("cmd.", "ack.", "resp.")):
                p.unlink(missing_ok=True)

    def _send_cmd_wait_ack(self, ctl_dir: Path, seq: int, cmd: str) -> str:
        ack = ctl_dir / f"ack.{seq}"
        ack.unlink(missing_ok=True)
        (ctl_dir / f"cmd.{seq}").write_text(cmd + "\n", encoding="utf-8")
        return self._wait_file(ack)

    def _inspect_state(self, ctl_dir: Path, seq: int) -> dict:
        resp = ctl_dir / f"resp.{seq}"
        resp.unlink(missing_ok=True)
        (ctl_dir / f"cmd.{seq}").write_text("INSPECT\n", encoding="utf-8")
        return _parse_kv_lines(self._wait_file(resp))

    def _assert_s1_state(self, kv: dict, label: str):
        self.assertEqual(kv.get("ram_counter"), "1000", f"{label}: {kv}")
        self.assertEqual(kv.get("ram_tag"), "TIMELINE_S1", f"{label}: {kv}")
        self.assertEqual(kv.get("open_off"), "10", f"{label}: {kv}")
        self.assertEqual(kv.get("open_content"), "HEADER_S1|", f"{label}: {kv}")
        self.assertEqual(kv.get("mod_content"), "V1_CONTENT", f"{label}: {kv}")
        self.assertEqual(kv.get("mod_uid"), "1000", f"{label}: {kv}")
        self.assertEqual(kv.get("mod_gid"), "2000", f"{label}: {kv}")
        self.assertEqual(kv.get("mod_mode"), str(0o640), f"{label}: {kv}")
        self.assertNotEqual(kv.get("only_a_rc"), "0", f"{label}: {kv}")
        self.assertNotEqual(kv.get("only_b_rc"), "0", f"{label}: {kv}")
        self.assertEqual(kv.get("base_del"), "BASE_ORIGINAL", f"{label}: {kv}")
        self.assertEqual(kv.get("base_keep"), "BASE_KEEP", f"{label}: {kv}")
        self.assertNotEqual(kv.get("pre_del_rc"), "0", f"{label}: {kv}")
        self.assertEqual(kv.get("sym_target"), "modify_me.txt", f"{label}: {kv}")
        self.assertEqual(kv.get("empty_size"), "0", f"{label}: {kv}")

    def _exercise_savepoint_and_double_rewind(self, tag: str, run_flags, backend=None):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        cname = f"tt-{tag}"
        sp_name = f"sp-{tag}"
        ctl_dir = self.td / f"ctl-{tag}"
        shutil.rmtree(ctl_dir, ignore_errors=True)
        ctl_dir.mkdir(parents=True, exist_ok=True)
        self._run_vrun(["rm", "-f", cname], backend=backend)
        self._run_vrun(["savepoints", "rm", sp_name], backend=backend)

        r = self._run_vrun(
            ["run", "-d", "--name", cname] + list(run_flags) + ["-v", f"{ctl_dir}:/ctl", "ttprobe:v1"],
            backend=backend,
        )
        self.assertEqual(r.returncode, 0, f"{tag} run failed: out={r.stdout!r} err={r.stderr!r}")
        self.assertEqual(self._wait_file(ctl_dir / "ready").strip(), "READY")

        # 1. Take synchronized Savepoint S1 while container is live
        sp_res = self._run_vrun(["savepoint", cname, sp_name, "-m", f"timeline-{tag}"], backend=backend)
        self.assertEqual(sp_res.returncode, 0, f"{tag} savepoint failed: out={sp_res.stdout!r} err={sp_res.stderr!r}")
        self.assertIn("held=1", sp_res.stdout, sp_res.stdout)

        # Verify manifest & bundle structure
        sp_dir = self.store / "savepoints" / sp_name
        self.assertTrue((sp_dir / "process.vckpt").is_file())
        self.assertTrue((sp_dir / "manifest.json").is_file())
        self.assertTrue((sp_dir / "upper" / "data" / "empty_s1").is_file())
        self.assertEqual((sp_dir / "upper" / "data" / "empty_s1").stat().st_size, 0)
        self.assertTrue((sp_dir / "upper" / "data" / "sym_s1").is_symlink())
        self.assertTrue((sp_dir / "upper" / "etc" / ".wh.base_del_before_s1.txt").exists())

        # Verify live-continue after savepoint: inspect S1, then mutate timeline A
        kv_live = self._inspect_state(ctl_dir, 1)
        self._assert_s1_state(kv_live, f"{tag}-live-after-savepoint")
        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 2, "MUTATE_A").strip(), "OK_A")
        kv_a = self._inspect_state(ctl_dir, 3)
        self.assertEqual(kv_a.get("ram_counter"), "2222")
        self.assertEqual(kv_a.get("ram_tag"), "TIMELINE_A")
        self.assertEqual(kv_a.get("open_off"), "17")
        self.assertEqual(kv_a.get("open_content"), "HEADER_S1|_MUT_A|")
        self.assertEqual(kv_a.get("mod_content"), "V2_MUTATED_A")
        self.assertEqual(kv_a.get("mod_uid"), "3000")
        self.assertEqual(kv_a.get("mod_gid"), "4000")
        self.assertEqual(kv_a.get("mod_mode"), str(0o600))
        self.assertEqual(kv_a.get("only_a_rc"), "0")
        self.assertEqual(kv_a.get("base_del"), "ENOENT")
        self.assertEqual(kv_a.get("pre_del_rc"), "0")
        self.assertEqual(kv_a.get("sym_target"), "ENOENT")
        self.assertEqual(kv_a.get("empty_size"), "-1")

        # 2. First Rewind -> S1 (verify RAM + open FD + OverlayFS + whiteouts + vmeta restored)
        self._clean_ctl_seq_files(ctl_dir)
        rew1 = self._run_vrun(["rewind", cname, sp_name], backend=backend)
        self.assertEqual(rew1.returncode, 0, f"{tag} rewind #1 failed: out={rew1.stdout!r} err={rew1.stderr!r}")
        kv_r1 = self._inspect_state(ctl_dir, 1)
        self._assert_s1_state(kv_r1, f"{tag}-after-rewind-1")

        # 3. Diverge onto Timeline B, then Double-Rewind -> S1 again!
        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 2, "MUTATE_B").strip(), "OK_B")
        kv_b = self._inspect_state(ctl_dir, 3)
        self.assertEqual(kv_b.get("ram_counter"), "9999")
        self.assertEqual(kv_b.get("ram_tag"), "TIMELINE_B")
        self.assertEqual(kv_b.get("mod_content"), "V3_BRANCH_B")
        self.assertEqual(kv_b.get("only_b_rc"), "0")
        self.assertEqual(kv_b.get("base_keep"), "ENOENT")

        self._clean_ctl_seq_files(ctl_dir)
        rew2 = self._run_vrun(["rewind", sp_name], backend=backend)
        self.assertEqual(rew2.returncode, 0, f"{tag} rewind #2 failed: out={rew2.stdout!r} err={rew2.stderr!r}")
        kv_r2 = self._inspect_state(ctl_dir, 1)
        self._assert_s1_state(kv_r2, f"{tag}-after-rewind-2")

        # 4. Verify savepoints list & cleanup
        ls_res = self._run_vrun(["savepoints", "--container", cname], backend=backend)
        self.assertEqual(ls_res.returncode, 0, ls_res.stderr)
        self.assertIn(sp_name, ls_res.stdout)

        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 2, "EXIT").strip(), "BYE")
        self._run_vrun(["rm", "-f", cname], backend=backend)
        rm_sp = self._run_vrun(["savepoints", "rm", sp_name], backend=backend)
        self.assertEqual(rm_sp.returncode, 0, rm_sp.stderr)

        m_sp = re.search(r"dump=([\d.]+)ms, fs=([\d.]+)ms, total=([\d.]+)ms", sp_res.stdout)
        m_rw = re.search(r"verify=([\d.]+)ms, swap=([\d.]+)ms, restore=([\d.]+)ms, total=([\d.]+)ms", rew1.stdout)
        print(
            f"\n[EXP17 {tag}] savepoint=({m_sp.group(0) if m_sp else '?'}) "
            f"rewind1=({m_rw.group(0) if m_rw else '?'})",
            flush=True,
        )

    def test_01_time_travel_fast_mode(self):
        self._exercise_savepoint_and_double_rewind("fast", [])

    def test_02_time_travel_sandbox_strict_user_notif(self):
        if not (self.kinfo.get("user_notif") and self.kinfo.get("addfd") and self.kinfo.get("pidfd_getfd")):
            self.skipTest("USER_NOTIF sandbox backend unavailable on this kernel")
        self._exercise_savepoint_and_double_rewind("sbx-unotif", ["--sandbox-strict"], backend="unotif")

    def test_03_time_travel_sandbox_strict_ptrace(self):
        if not self.kinfo.get("ptrace_seccomp"):
            self.skipTest("ptrace_seccomp sandbox backend unavailable on this kernel")
        self._exercise_savepoint_and_double_rewind("sbx-ptrace", ["--sandbox-strict"], backend="ptrace")

    def test_04_rewind_fail_closed_on_bundle_corruption(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        cname = "tt-corrupt"
        sp_name = "sp-corrupt"
        ctl_dir = self.td / "ctl-corrupt"
        shutil.rmtree(ctl_dir, ignore_errors=True)
        ctl_dir.mkdir(parents=True, exist_ok=True)
        self._run_vrun(["rm", "-f", cname])
        self._run_vrun(["savepoints", "rm", sp_name])

        r = self._run_vrun(["run", "-d", "--name", cname, "-v", f"{ctl_dir}:/ctl", "ttprobe:v1"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._wait_file(ctl_dir / "ready").strip(), "READY")
        sp_res = self._run_vrun(["savepoint", cname, sp_name])
        self.assertEqual(sp_res.returncode, 0, sp_res.stderr)

        # Mutate active container so we can verify active upper/ + live PID remain untouched on failed rewinds
        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 1, "MUTATE_A").strip(), "OK_A")
        st_before = json.loads((self.store / "containers" / cname / "state.json").read_text(encoding="utf-8"))
        live_pid = st_before["pid"]
        active_sentinel = self.store / "containers" / cname / "upper" / "data" / "only_in_A.txt"
        self.assertEqual(active_sentinel.read_text(encoding="utf-8"), "A_ONLY")

        sp_dir = self.store / "savepoints" / sp_name
        vckpt = sp_dir / "process.vckpt"
        mf = sp_dir / "manifest.json"
        up_file = sp_dir / "upper" / "data" / "modify_me.txt"

        # Case A: 1-byte flip in process.vckpt -> rejected, container untouched
        orig_vckpt = vckpt.read_bytes()
        bad_vckpt = bytearray(orig_vckpt)
        bad_vckpt[min(4096, len(bad_vckpt) - 1)] ^= 0x01
        vckpt.write_bytes(bytes(bad_vckpt))
        fail_a = self._run_vrun(["rewind", cname, sp_name])
        self.assertNotEqual(fail_a.returncode, 0)
        self.assertEqual(active_sentinel.read_text(encoding="utf-8"), "A_ONLY")
        os.kill(live_pid, 0)
        vckpt.write_bytes(orig_vckpt)

        # Case B: 1-byte tamper in savepoint upper/ file -> rejected, container untouched
        orig_up = up_file.read_bytes()
        up_file.write_bytes(b"X" + orig_up[1:])
        fail_b = self._run_vrun(["rewind", cname, sp_name])
        self.assertNotEqual(fail_b.returncode, 0)
        self.assertEqual(active_sentinel.read_text(encoding="utf-8"), "A_ONLY")
        os.kill(live_pid, 0)
        up_file.write_bytes(orig_up)

        # Case C: tamper manifest.json payload (still valid JSON, fails payload_sha256)
        orig_mf = mf.read_text(encoding="utf-8")
        m_obj = json.loads(orig_mf)
        m_obj["payload"]["note"] = "tampered-note"
        mf.write_text(json.dumps(m_obj), encoding="utf-8")
        fail_c = self._run_vrun(["rewind", cname, sp_name])
        self.assertNotEqual(fail_c.returncode, 0)
        self.assertEqual(active_sentinel.read_text(encoding="utf-8"), "A_ONLY")
        os.kill(live_pid, 0)

        # Case D: truncate/corrupt manifest.json -> rejected, container untouched
        mf.write_text(orig_mf[:-10], encoding="utf-8")
        fail_d = self._run_vrun(["rewind", cname, sp_name])
        self.assertNotEqual(fail_d.returncode, 0)
        self.assertEqual(active_sentinel.read_text(encoding="utf-8"), "A_ONLY")
        os.kill(live_pid, 0)

        # Restore manifest.json and verify rewind succeeds once uncorrupted!
        mf.write_text(orig_mf, encoding="utf-8")
        self._clean_ctl_seq_files(ctl_dir)
        ok_rew = self._run_vrun(["rewind", cname, sp_name])
        self.assertEqual(ok_rew.returncode, 0, ok_rew.stderr)
        kv_ok = self._inspect_state(ctl_dir, 1)
        self._assert_s1_state(kv_ok, "after-uncorrupted-rewind")

        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 2, "EXIT").strip(), "BYE")
        self._run_vrun(["rm", "-f", cname])
        self._run_vrun(["savepoints", "rm", sp_name])

    def test_05_savepoint_name_validation_anti_traversal(self):
        bad_names = [
            "", ".", "..", "../escape", "a/b", "a\\b", ".hidden",
            "_lead", "-dash", "a" * 65, "sp space", "sp$1", "sp..dot",
        ]
        for bad in bad_names:
            self.assertFalse(vrun.is_valid_savepoint_name(bad), f"Expected invalid savepoint name: {bad!r}")
            with self.assertRaises(RuntimeError):
                vrun._resolve_savepoint_dir(bad)

        good_names = ["S1", "snap-1.0_rc2", "a" * 64, "0sp"]
        for good in good_names:
            self.assertTrue(vrun.is_valid_savepoint_name(good), f"Expected valid savepoint name: {good!r}")

        # CLI must fail-closed before touching store/containers
        for bad in ("../escape", "a/b", ".hidden", "a" * 65, "bad$sp"):
            r_sp = self._run_vrun(["savepoint", "nonexistent-box", bad])
            self.assertNotEqual(r_sp.returncode, 0, f"savepoint accepted bad name {bad!r}")
            r_rw = self._run_vrun(["rewind", bad])
            self.assertNotEqual(r_rw.returncode, 0, f"rewind accepted bad name {bad!r}")
            r_rm = self._run_vrun(["savepoints", "rm", bad])
            self.assertNotEqual(r_rm.returncode, 0, f"savepoints rm accepted bad name {bad!r}")

    def test_06_savepoint_hold_timeout_fail_closed(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        cname = "tt-holdto"
        sp_name = "sp-holdto"
        ctl_dir = self.td / "ctl-holdto"
        shutil.rmtree(ctl_dir, ignore_errors=True)
        ctl_dir.mkdir(parents=True, exist_ok=True)
        self._run_vrun(["rm", "-f", cname])
        self._run_vrun(["savepoints", "rm", sp_name])

        r = self._run_vrun(["run", "-d", "--name", cname, "-v", f"{ctl_dir}:/ctl", "ttprobe:v1"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._wait_file(ctl_dir / "ready").strip(), "READY")

        # Run savepoint in an isolated subprocess with SAVEPOINT_HOLD_SAFE_SEC=0.0001
        # so fs_copy inevitably exceeds the safety margin -> must abort fail-closed!
        driver = (
            "import argparse, sys; sys.path.insert(0, sys.argv[1]); import vrun; "
            "vrun.SAVEPOINT_HOLD_SAFE_SEC = 0.0001; "
            "vrun.cmd_savepoint(argparse.Namespace(container=sys.argv[2], name=sys.argv[3], message='', stop=False))"
        )
        env = dict(os.environ)
        env["VROOT_STORE_DIR"] = str(self.store)
        to_res = subprocess.run(
            [sys.executable, "-c", driver, str(REPO_ROOT), cname, sp_name],
            env=env, capture_output=True, text=True, timeout=20,
        )
        self.assertNotEqual(to_res.returncode, 0, to_res.stdout)
        self.assertIn("HOLD timeout/skew", to_res.stderr)
        sp_root = self.store / "savepoints"
        self.assertFalse((sp_root / sp_name).exists())
        leftover_tmps = [p for p in sp_root.iterdir() if p.name.startswith(f".{sp_name}.tmp-")]
        self.assertEqual(leftover_tmps, [], f"Leftover staging dirs: {leftover_tmps}")
        self.assertFalse((self.store / "containers" / cname / "ckpt.ctl").exists())

        # Guest must have been released cleanly and still answer INSPECT!
        kv = self._inspect_state(ctl_dir, 1)
        self._assert_s1_state(kv, "live-after-aborted-hold-savepoint")
        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 2, "EXIT").strip(), "BYE")
        self._run_vrun(["rm", "-f", cname])

    def test_07_stop_ordering_cross_container_and_swap_rollback(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        cname = "tt-stopord"
        sp_name = "sp-stopord"
        ctl_dir = self.td / "ctl-stopord"
        shutil.rmtree(ctl_dir, ignore_errors=True)
        ctl_dir.mkdir(parents=True, exist_ok=True)
        self._run_vrun(["rm", "-f", cname])
        self._run_vrun(["savepoints", "rm", sp_name])

        # A. savepoint --stop kills quiesced guest BEFORE releasing ckpt.ctl
        r = self._run_vrun(["run", "-d", "--name", cname, "-v", f"{ctl_dir}:/ctl", "ttprobe:v1"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._wait_file(ctl_dir / "ready").strip(), "READY")
        sf = self.store / "containers" / cname / "state.json"
        old_pid = json.loads(sf.read_text(encoding="utf-8"))["pid"]

        sp_res = self._run_vrun(["savepoint", cname, sp_name, "--stop"])
        self.assertEqual(sp_res.returncode, 0, sp_res.stderr)
        self.assertFalse(vrun.pid_alive(old_pid), f"Container PID {old_pid} still alive after savepoint --stop")
        self.assertFalse((self.store / "containers" / cname / "ckpt.ctl").exists())
        self.assertTrue(json.loads(sf.read_text(encoding="utf-8")).get("stopped_by_user"))

        # Rewind wakes container cleanly back at S1
        self._clean_ctl_seq_files(ctl_dir)
        rew = self._run_vrun(["rewind", cname, sp_name])
        self.assertEqual(rew.returncode, 0, rew.stderr)
        self._assert_s1_state(self._inspect_state(ctl_dir, 1), "after-stop-then-rewind")

        # B. Cross-container & mismatched image/rootfs rejection (must leave live container untouched)
        cross = self._run_vrun(["rewind", "other-container", sp_name])
        self.assertNotEqual(cross.returncode, 0)
        self.assertIn("belongs to container", cross.stderr)

        orig_st_txt = sf.read_text(encoding="utf-8")
        bad_st = json.loads(orig_st_txt)
        live_pid = bad_st["pid"]
        bad_st["image"] = "other-image:evil"
        sf.write_text(json.dumps(bad_st), encoding="utf-8")
        mismatch = self._run_vrun(["rewind", cname, sp_name])
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertIn("image mismatch", mismatch.stderr)
        os.kill(live_pid, 0)
        sf.write_text(orig_st_txt, encoding="utf-8")

        self.assertEqual(self._send_cmd_wait_ack(ctl_dir, 2, "EXIT").strip(), "BYE")
        self._run_vrun(["rm", "-f", cname])
        self._run_vrun(["savepoints", "rm", sp_name])

        # C. Partial os.rename failure rollback on _atomic_swap_container_dirs (2nd & 3rd dirs)
        for fail_step in ("bak_meta", "inst_meta", "inst_rw"):
            with self.subTest(fail_step=fail_step):
                cdir = self.td / f"swap-{fail_step}"
                stdir = self.td / f"stage-{fail_step}"
                bkdir = self.td / f"bak-{fail_step}"
                shutil.rmtree(cdir, ignore_errors=True)
                shutil.rmtree(stdir, ignore_errors=True)
                shutil.rmtree(bkdir, ignore_errors=True)
                for nm in ("upper", "meta", "rw"):
                    (cdir / nm).mkdir(parents=True, exist_ok=True)
                    (cdir / nm / f"{nm}.orig").write_text(f"ORIG-{nm}", encoding="utf-8")
                    (stdir / nm).mkdir(parents=True, exist_ok=True)
                    (stdir / nm / f"{nm}.new").write_text(f"NEW-{nm}", encoding="utf-8")

                real_rename = os.rename

                def _flaky_rename(src, dst):
                    sp, dp = Path(src), Path(dst)
                    if fail_step == "bak_meta" and sp == cdir / "meta" and dp == bkdir / "meta":
                        raise OSError("simulated rename failure on bak/meta")
                    if fail_step == "inst_meta" and sp == stdir / "meta" and dp == cdir / "meta":
                        raise OSError("simulated rename failure on inst/meta")
                    if fail_step == "inst_rw" and sp == stdir / "rw" and dp == cdir / "rw":
                        raise OSError("simulated rename failure on inst/rw")
                    return real_rename(src, dst)

                with mock.patch("os.rename", side_effect=_flaky_rename):
                    with self.assertRaises(OSError):
                        vrun._atomic_swap_container_dirs(cdir, stdir, bkdir)

                for nm in ("upper", "meta", "rw"):
                    self.assertEqual((cdir / nm / f"{nm}.orig").read_text(encoding="utf-8"), f"ORIG-{nm}")
                    self.assertFalse((cdir / nm / f"{nm}.new").exists())


if __name__ == "__main__":
    unittest.main()
