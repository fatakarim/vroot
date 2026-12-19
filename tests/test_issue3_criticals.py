#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #3 Wave 1 (10 Critical Security Fixes C1-C10).
# Run with: python3 -m unittest tests/test_issue3_criticals.py -v
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
VROOT_BIN = REPO_ROOT / "vroot"

import vrun  # noqa: E402
import vswarm  # noqa: E402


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

/* Explicit static movz x8, #178; svc #0 so rewriter statically elides it before guest seccomp! */
static __attribute__((noinline)) long elided_gettid(void) {
    register long x0 __asm__("x0");
    __asm__ volatile(
        "movz x8, #178\n"
        "svc #0\n"
        : "=r"(x0)
        :
        : "x8", "memory"
    );
    return x0;
}

static void put_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc6(64, 1, (long)s, n, 0, 0, 0);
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

static void fmt_u(char *dst, long v) {
    char tmp[32];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    int p = 0;
    while (n > 0) dst[p++] = tmp[--n];
    dst[p] = 0;
}

struct sf { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct sfp { uint16_t len; struct sf *filter; };
struct sin4 { uint16_t fam; uint16_t port; uint32_t addr; uint8_t zero[8]; };
struct sun_a { uint16_t fam; char path[108]; };
struct iov { void *base; uint64_t len; };
struct mhdr {
    void *name; uint32_t namelen; uint32_t _p0;
    struct iov *iov; uint64_t iovlen;
    void *ctrl; uint64_t ctrllen;
    int flags; int _p1;
};

static char g_pbuf[4096];

void c_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = (argc >= 2) ? argv[1] : "echo";

    if (streq(mode, "c1_c2_sandbox")) {
        long tid = sc6(178 /* gettid */, 0, 0, 0, 0, 0, 0);
        char tb[32]; fmt_u(tb, tid);
        const char *tails[] = { "/root", "/mem", "/map_files" };
        long blocked = 0;
        for (int i = 0; i < 3; i++) {
            /* /proc/self/task/<tid><tail> */
            const char *p1 = "/proc/self/task/";
            int k = 0;
            for (int j = 0; p1[j]; j++) g_pbuf[k++] = p1[j];
            for (int j = 0; tb[j]; j++) g_pbuf[k++] = tb[j];
            for (int j = 0; tails[i][j]; j++) g_pbuf[k++] = tails[i][j];
            g_pbuf[k] = 0;
            long r = sc6(56 /* openat */, -100, (long)g_pbuf, 0, 0, 0, 0);
            if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
            if (r == -13 /* -EACCES */) blocked++;
        }
        /* /proc/thread-self/mem and /proc/thread-self/map_files */
        long r_tm = sc6(56, -100, (long)"/proc/thread-self/mem", 0, 0, 0, 0);
        if (r_tm >= 0) sc6(57, r_tm, 0, 0, 0, 0, 0);
        if (r_tm == -13) blocked++;
        long r_tmf = sc6(56, -100, (long)"/proc/thread-self/map_files", 0, 0, 0, 0);
        if (r_tmf >= 0) sc6(57, r_tmf, 0, 0, 0, 0, 0);
        if (r_tmf == -13) blocked++;

        /* L1 check: filename with ".." inside (foo..bar.txt) must succeed! */
        long fdot = sc6(56, -100, (long)"/tmp/foo..bar.txt", 0102, 0644, 0, 0);
        long l1_ok = (fdot >= 0) ? 1 : fdot;
        if (fdot >= 0) sc6(57, fdot, 0, 0, 0, 0, 0);

        /* C2: unconnected UDP sendto & sendmsg to 127.0.0.1:9 -> -EACCES (-13) */
        long ufd = sc6(198 /* socket */, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        struct sin4 dst = { 2, 0x0900 /* port 9 BE */, 0x0100007fU /* 127.0.0.1 */, {0} };
        long r_sto = (ufd >= 0) ? sc6(206 /* sendto */, ufd, (long)"x", 1, 0, (long)&dst, sizeof(dst)) : -99;
        struct iov iv = { (void *)"x", 1 };
        struct mhdr mh = { &dst, sizeof(dst), 0, &iv, 1, 0, 0, 0, 0 };
        long r_smsg = (ufd >= 0) ? sc6(211 /* sendmsg */, ufd, (long)&mh, 0, 0, 0, 0) : -99;
        if (ufd >= 0) sc6(57, ufd, 0, 0, 0, 0, 0);

        /* C2: unconnected AF_UNIX sendto to @abstract -> -EACCES (-13) */
        long xfd = sc6(198, 1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0, 0, 0, 0);
        struct sun_a abs_u = { 1, {0} };
        const char *an = "vroot_abs_test";
        abs_u.path[0] = 0;
        for (int i = 0; an[i]; i++) abs_u.path[1 + i] = an[i];
        long r_uabs = (xfd >= 0) ? sc6(206, xfd, (long)"x", 1, 0, (long)&abs_u, 2 + 15) : -99;
        if (xfd >= 0) sc6(57, xfd, 0, 0, 0, 0, 0);

        put_str("c1_blk="); put_i64(blocked);
        put_str(" l1_ok="); put_i64(l1_ok);
        put_str(" sto="); put_i64(r_sto);
        put_str(" smsg="); put_i64(r_smsg);
        put_str(" uabs="); put_i64(r_uabs);
        put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "c3_prefix") && argc >= 3) {
        long fd = sc6(56, -100, (long)argv[2], 0, 0, 0, 0);
        if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
        put_str("c3_rc="); put_i64(fd); put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "c5_bpf_ovf")) {
        /* BPF_LD|BPF_W|BPF_ABS (0x20) with k = 0xfffffffcU -> must return -EINVAL (-22) */
        struct sf f[2] = {
            { 0x20, 0, 0, 0xfffffffcU },
            { 0x06, 0, 0, 0x7fff0000U },
        };
        struct sfp p = { 2, f };
        sc6(167 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        long rc = sc6(167 /* prctl */, 22 /* PR_SET_SECCOMP */, 2, (long)&p, 0, 0, 0);
        put_str("c5_rc="); put_i64(rc); put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "c6_long_sb") && argc >= 3) {
        char *av[2] = { argv[2], (char *)0 };
        char *ev[1] = { (char *)0 };
        long rc = sc6(221 /* execve */, (long)argv[2], (long)av, (long)ev, 0, 0, 0);
        put_str("c6_exec_fail="); put_i64(rc); put_str("\n");
        sc6(94, 1, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "c7_elided_seccomp")) {
        long t_before = elided_gettid();
        /* Install guest seccomp returning EPERM (-1) for __NR_gettid (178) */
        struct sf f[4] = {
            { 0x20, 0, 0, 0 },           /* LD nr */
            { 0x15, 0, 1, 178 },         /* JEQ 178 -> +0 else +1 */
            { 0x06, 0, 0, 0x00050001U }, /* RET ERRNO|EPERM */
            { 0x06, 0, 0, 0x7fff0000U }, /* RET ALLOW */
        };
        struct sfp p = { 4, f };
        sc6(167, 38, 1, 0, 0, 0, 0);
        long src = sc6(167, 22, 2, (long)&p, 0, 0, 0);
        long t_after = elided_gettid();
        put_str("before="); put_i64(t_before > 0 ? 1 : 0);
        put_str(" src="); put_i64(src);
        put_str(" after="); put_i64(t_after);
        put_str("\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }

    /* Default echo for C6 shebang execution target */
    put_str("SB_OK argc="); put_i64(argc); put_str("\n");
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


class Issue3CriticalCTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not VROOT_BIN.exists():
            raise unittest.SkipTest("vroot binary not built")
        cls.cc = _has_cc()
        if not cls.cc:
            raise unittest.SkipTest("no C compiler available")
        cls.has_sandbox = _sandbox_supported()
        cls.td = tempfile.TemporaryDirectory(prefix="vroot-issue3-")
        cls.root = Path(cls.td.name) / "rootfs"
        cls.root.mkdir(mode=0o755)
        (cls.root / "tmp").mkdir(mode=0o755)
        cls.outside = Path(cls.td.name) / "host_secret.txt"
        cls.outside.write_text("SECRET", encoding="utf-8")

        src = Path(cls.td.name) / "probe.c"
        src.write_text(PROBE_C, encoding="utf-8")
        cls.probe_bin = cls.root / "probe"
        subprocess.check_call([
            cls.cc, "-O2", "-nostdlib", "-static", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", str(src), "-o", str(cls.probe_bin),
        ])
        cls.probe_bin.chmod(0o755)

        # C6: create a 2400-byte path to a #!/probe script (> old 2048B sb_buf!)
        deep = cls.root / "tmp"
        rel_parts = ["tmp"]
        for i in range(28):
            seg = f"s{i:02d}_" + ("x" * 76)
            deep = deep / seg
            deep.mkdir()
            rel_parts.append(seg)
        sb = deep / "long.sh"
        sb.write_text("#!/probe\n", encoding="utf-8")
        sb.chmod(0o755)
        cls.long_sb_guest = "/" + "/".join(rel_parts) + "/long.sh"
        assert len(cls.long_sb_guest) > 2200

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "td"):
            cls.td.cleanup()

    def _run_vroot(self, args, extra_flags=None):
        with tempfile.TemporaryDirectory(prefix="vroot-i3-up-", dir=self.td.name) as up_dir:
            cmd = [str(VROOT_BIN), "--upper", up_dir]
            if extra_flags:
                cmd.extend(extra_flags)
            cmd.append(str(self.root))
            cmd.extend(args)
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30)

    def test_c1_c2_sandbox_proc_task_and_sendto_sendmsg_blocked(self):
        if not self.has_sandbox:
            self.skipTest("--sandbox not supported on this kernel")
        for flags in (["--sandbox"], ["--sandbox-strict"]):
            with self.subTest(flags=flags):
                p = self._run_vroot(["/probe", "c1_c2_sandbox"], flags)
                self.assertEqual(p.returncode, 0, p.stderr)
                kv = _parse_kv(p.stdout)
                self.assertEqual(int(kv["c1_blk"]), 5, f"Expected all 5 /proc task/thread-self probes blocked: {kv}")
                self.assertEqual(int(kv["l1_ok"]), 1, f"foo..bar.txt should succeed: {kv}")
                self.assertEqual(int(kv["sto"]), -13, f"sendto 127.0.0.1 must return -EACCES: {kv}")
                self.assertEqual(int(kv["smsg"]), -13, f"sendmsg 127.0.0.1 must return -EACCES: {kv}")
                self.assertEqual(int(kv["uabs"]), -13, f"sendto @abstract must return -EACCES: {kv}")

    def test_c3_fast_mode_rootfs_prefix_dotdot_cannot_escape(self):
        escape_path = f"{self.root}/../host_secret.txt"
        p = self._run_vroot(["/probe", "c3_prefix", escape_path])
        self.assertEqual(p.returncode, 0, p.stderr)
        kv = _parse_kv(p.stdout)
        # Must normalize to /host_secret.txt inside rootfs (-ENOENT == -2), NOT open host_secret.txt!
        self.assertEqual(int(kv["c3_rc"]), -2, f"Expected -ENOENT, got {kv}")

    def test_c5_vseccomp_bpf_abs_overflow_rejected(self):
        p = self._run_vroot(["/probe", "c5_bpf_ovf"])
        self.assertEqual(p.returncode, 0, p.stderr)
        kv = _parse_kv(p.stdout)
        self.assertEqual(int(kv["c5_rc"]), -22, f"Expected -EINVAL, got {kv}")

    def test_c6_long_shebang_path_executes_without_overflow(self):
        p = self._run_vroot(["/probe", "c6_long_sb", self.long_sb_guest])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("SB_OK", p.stdout)

    def test_c7_elided_syscall_honors_guest_seccomp(self):
        p = self._run_vroot(["/probe", "c7_elided_seccomp"])
        self.assertEqual(p.returncode, 0, p.stderr)
        kv = _parse_kv(p.stdout)
        self.assertEqual(int(kv["before"]), 1, kv)
        self.assertEqual(int(kv["src"]), 0, kv)
        # After guest seccomp, statically elided gettid MUST return -EPERM (-1)!
        self.assertEqual(int(kv["after"]), -1, f"Elided gettid bypassed vseccomp: {kv}")


class Issue3CriticalPythonTests(unittest.TestCase):
    def test_c8_single_whiteout_under_symlink_parent_rejected(self):
        with tempfile.TemporaryDirectory(prefix="vroot-c8-") as td:
            tdp = Path(td)
            outside = tdp / "outside"
            outside.mkdir()
            victim = outside / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            rootfs = tdp / "rootfs"
            rootfs.mkdir()
            (rootfs / "linkdir").symlink_to(outside)

            blob = tdp / "layer.tar"
            with tarfile.open(blob, "w") as tf:
                ti = tarfile.TarInfo("linkdir/.wh.victim.txt")
                ti.size = 0
                tf.addfile(ti, io.BytesIO(b""))

            with self.assertRaises(RuntimeError):
                vrun.extract_oci_layer(blob, rootfs)
            self.assertTrue(victim.exists(), "Host file outside rootfs was deleted via whiteout symlink!")

    def test_c8_bundle_rw_tmp_symlink_rejected(self):
        with tempfile.TemporaryDirectory(prefix="vroot-c8b-") as td:
            tdp = Path(td)
            old_ckpts = vrun.CHECKPOINTS_DIR
            try:
                vrun.CHECKPOINTS_DIR = tdp / "ckpts"
                bundle = tdp / "bad.vckpt.tar.gz"
                with tarfile.open(bundle, "w:gz") as tf:
                    st_bytes = json.dumps({"name": "x", "image": "alpine:latest", "env": {}}).encode()
                    ti = tarfile.TarInfo("state.json")
                    ti.size = len(st_bytes)
                    tf.addfile(ti, io.BytesIO(st_bytes))
                    d = tarfile.TarInfo("rw")
                    d.type = tarfile.DIRTYPE
                    tf.addfile(d)
                    sym = tarfile.TarInfo("rw/tmp")
                    sym.type = tarfile.SYMTYPE
                    sym.linkname = "/tmp"
                    tf.addfile(sym)
                with self.assertRaises(RuntimeError):
                    vrun.unpack_checkpoint_bundle(bundle, "bad-c8")
            finally:
                vrun.CHECKPOINTS_DIR = old_ckpts

    def test_c9_sanitize_env_and_strip_imported_privileges(self):
        clean, dropped = vrun._sanitize_imported_env({
            "PATH": "/bin",
            "LD_CONFIG_FILE": "/tmp/evil",
            "VK_ICD_FILENAMES": "/tmp/evil.json",
            "VGPU_SOCK": "/tmp/evil.sock",
            "TMPDIR": "/tmp/x",
            "APP_ENV": "prod",
        })
        self.assertEqual(clean, {"PATH": "/bin", "APP_ENV": "prod"})
        self.assertEqual(set(dropped), {"LD_CONFIG_FILE", "VK_ICD_FILENAMES", "VGPU_SOCK", "TMPDIR"})

        st = {
            "vgpud_pid": 123,
            "vgpu_dir": "/tmp/vg-1",
            "gpu": True,
            "gpu_raw_kgsl": True,
            "allow_loopback": [8080],
            "ports": ["8080:80"],
            "no_rewrite": True,
            "ip": "127.10.1.1",
            "pid": 456,
        }
        vrun._strip_imported_runtime_state(st)
        self.assertFalse(st["gpu"])
        self.assertFalse(st["gpu_raw_kgsl"])
        self.assertEqual(st["allow_loopback"], [])
        self.assertEqual(st["ports"], [])
        self.assertFalse(st["no_rewrite"])
        self.assertNotIn("ip", st)
        self.assertNotIn("pid", st)

    def test_c10_vswarm_traversal_injection_and_ssrf_blocked(self):
        res_logs = vswarm.handle_agent_post("/agent/logs", {"name": "../../etc/passwd"})
        self.assertFalse(res_logs["ok"])

        res_run = vswarm.handle_agent_post("/agent/run", {"name": "ok", "image": "--privileged"})
        self.assertFalse(res_run["ok"])

        res_stop = vswarm.handle_agent_post("/agent/stop", {"name": "-f"})
        self.assertFalse(res_stop["ok"])

        mgr = vswarm.SwarmManagerState("mgr-1", "tok", "http://127.0.0.1:2377")
        with self.assertRaises(ValueError):
            mgr.register_node({"name": "mgr-1", "advertise_url": "http://127.0.0.1:2378"})
        with self.assertRaises(ValueError):
            mgr.register_node({"name": "w1", "advertise_url": "http://user@evil.local:80/steal"})
        mgr.register_node({"name": "w1", "role": "manager", "advertise_url": "http://127.0.0.1:2378"})
        self.assertEqual(mgr.nodes["w1"]["role"], "worker")


if __name__ == "__main__":
    unittest.main()
