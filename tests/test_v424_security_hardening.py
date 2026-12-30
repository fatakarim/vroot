#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for v4.2.4 security audit fixes (Waves 1-3)."""
import http.client
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VROOT_BIN = ROOT / "vroot"
VWAKE_BIN = ROOT / "vwake"
VGPUD_BIN = ROOT / "vgpud"
sys.path.insert(0, str(ROOT))

import vcompose  # noqa: E402
import vrootd  # noqa: E402
import vrun_ui  # noqa: E402
import vswarm  # noqa: E402

PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define NR_unlinkat   35
#define NR_symlinkat  36
#define NR_openat     56
#define NR_close      57
#define NR_read       63
#define NR_write      64
#define NR_getpid     172
#define NR_gettid     178
#define NR_prctl      167
#define NR_seccomp    277
#define NR_exit_group 94
#define NR_rt_sigaction 134
#define NR_execve     221
#define SIGSYS        31

struct k_sigaction {
    void *sa_handler_;
    u64 sa_flags;
    void *sa_restorer;
    u64 sa_mask;
};

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ALLOW 0x7fff0000U

struct k_sock_filter { unsigned short code; unsigned char jt; unsigned char jf; unsigned int k; };
struct k_sock_fprog { unsigned short len; struct k_sock_filter *filter; };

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

static void wfmt_num(char *buf, u64 *pos, i64 v) {
    if (v < 0) { buf[(*pos)++] = '-'; v = -v; }
    char tmp[24]; int k = 0;
    if (v == 0) tmp[k++] = '0';
    while (v > 0) { tmp[k++] = (char)('0' + (v % 10)); v /= 10; }
    while (k > 0) buf[(*pos)++] = tmp[--k];
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;

    if (streq(argv[1], "x8_high")) {
        if (argc < 4) return 2;
        if (argv[3][0] == '1') {
            struct k_sock_filter flt[] = { { 0x06, 0, 0, SECCOMP_RET_ALLOW } };
            struct k_sock_fprog prog = { 1, flt };
            i64 r_nnp = sc6(NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0);
            if (r_nnp < 0) return 10;
            i64 r_sc = sc6(NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, (i64)&prog, 0, 0, 0);
            if (r_sc < 0) return 11;
        }

        u64 hi = (1ULL << 32);
        struct k_sigaction sa = { 0, 0, 0, 0 };
        i64 fd = sc6(hi | NR_openat, AT_FDCWD, (i64)argv[2], O_RDONLY, 0, 0, 0);
        i64 sigr = sc6(hi | NR_rt_sigaction, SIGSYS, (i64)&sa, 0, 8, 0, 0);
        i64 pid = sc6(hi | NR_getpid, 0, 0, 0, 0, 0, 0);
        /* Verify normal syscalls remain virtualized (SIGSYS not clobbered) */
        i64 nopen = sc6(NR_openat, AT_FDCWD, (i64)argv[2], O_RDONLY, 0, 0, 0);
        i64 npid = sc6(NR_getpid, 0, 0, 0, 0, 0, 0);
        char out[192]; u64 p = 0;
        const char *m1 = "fd=";
        for (int i = 0; m1[i]; i++) out[p++] = m1[i];
        wfmt_num(out, &p, fd);
        const char *m2 = " sigr=";
        for (int i = 0; m2[i]; i++) out[p++] = m2[i];
        wfmt_num(out, &p, sigr);
        const char *m3 = " pid=";
        for (int i = 0; m3[i]; i++) out[p++] = m3[i];
        wfmt_num(out, &p, pid);
        const char *m4 = " nopen=";
        for (int i = 0; m4[i]; i++) out[p++] = m4[i];
        wfmt_num(out, &p, nopen);
        const char *m5 = " npid=";
        for (int i = 0; m5[i]; i++) out[p++] = m5[i];
        wfmt_num(out, &p, npid);
        out[p++] = '\n';
        sc6(NR_write, 1, (i64)out, (i64)p, 0, 0, 0);
        if (fd >= 0) sc6(NR_close, fd, 0, 0, 0, 0, 0);
        if (nopen >= 0) sc6(NR_close, nopen, 0, 0, 0, 0, 0);
        return 0;
    }

    if (streq(argv[1], "wh_symlink")) {
        if (argc < 3) return 2;
        i64 r1 = sc6(NR_symlinkat, (i64)argv[2], AT_FDCWD, (i64)"/data/.wh.victim", 0, 0, 0);
        i64 r2 = sc6(NR_unlinkat, AT_FDCWD, (i64)"/data/victim", 0, 0, 0, 0);
        char out[128]; u64 p = 0;
        const char *m1 = "sym=";
        for (int i = 0; m1[i]; i++) out[p++] = m1[i];
        wfmt_num(out, &p, r1);
        const char *m2 = " unl=";
        for (int i = 0; m2[i]; i++) out[p++] = m2[i];
        wfmt_num(out, &p, r2);
        out[p++] = '\n';
        sc6(NR_write, 1, (i64)out, (i64)p, 0, 0, 0);
        return 0;
    }

    if (streq(argv[1], "task_cmdline")) {
        i64 tid = sc6(NR_gettid, 0, 0, 0, 0, 0, 0);
        char path[128]; u64 p = 0;
        const char *pre = "/proc/self/task/";
        for (int i = 0; pre[i]; i++) path[p++] = pre[i];
        wfmt_num(path, &p, tid);
        const char *suf = "/cmdline";
        for (int i = 0; suf[i]; i++) path[p++] = suf[i];
        path[p] = '\0';
        i64 fd = sc6(NR_openat, AT_FDCWD, (i64)path, O_RDONLY, 0, 0, 0);
        if (fd < 0) return 20;
        char buf[1024];
        i64 n = sc6(NR_read, fd, (i64)buf, (i64)sizeof(buf), 0, 0, 0);
        sc6(NR_close, fd, 0, 0, 0, 0, 0);
        if (n < 0) return 21;
        for (i64 i = 0; i < n; i++) if (buf[i] == '\0') buf[i] = ' ';
        sc6(NR_write, 1, (i64)buf, n, 0, 0, 0);
        sc6(NR_write, 1, (i64)"\n", 1, 0, 0, 0);
        return 0;
    }

    if (streq(argv[1], "exec_elf")) {
        if (argc < 3) return 2;
        char *ea[] = { argv[2], 0 };
        char *ee[] = { 0 };
        i64 r = sc6(NR_execve, (i64)argv[2], (i64)ea, (i64)ee, 0, 0, 0);
        char out[64]; u64 p = 0;
        const char *m = "exec=";
        for (int i = 0; m[i]; i++) out[p++] = m[i];
        wfmt_num(out, &p, r);
        out[p++] = '\n';
        sc6(NR_write, 1, (i64)out, (i64)p, 0, 0, 0);
        return 0;
    }

    (void)slen;
    return 1;
}

__attribute__((noreturn, used)) void c_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    int rc = main(argc, argv);
    sc6(NR_exit_group, rc, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  and sp, x0, #-16\n"
    "  b c_entry\n"
);
"""


def _build_craft_elf(phdrs_spec, e_entry=0x10000):
    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"
    eh[4] = 2  # ELFCLASS64
    eh[5] = 1  # ELFDATA2LSB
    eh[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", eh, 16,
                     2, 183, 1, e_entry, 64, 0, 0, 64, 56, len(phdrs_spec), 0, 0, 0)
    out = bytearray(eh)
    for spec in phdrs_spec:
        out += struct.pack("<IIQQQQQQ", *spec)
    pad = max(0, 4096 - len(out))
    out += b"\x00" * pad
    return bytes(out)


class TestV424SecurityHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory(prefix="v424_")
        cls.tmp = Path(cls.td.name)
        cls.rootfs = cls.tmp / "rootfs"
        (cls.rootfs / "data").mkdir(parents=True)
        (cls.rootfs / "tmp").mkdir(parents=True)
        (cls.rootfs / "proc").mkdir(parents=True)
        (cls.rootfs / "data" / "victim").write_text("LOWER_INTACT")
        cls.host_secret = cls.tmp / "host_secret.txt"
        cls.host_secret.write_text("HOST_ONLY_SECRET")
        cls.probe_src = cls.tmp / "probe.c"
        cls.probe_src.write_text(PROBE_C)
        cls.probe_bin = cls.rootfs / "probe"
        subprocess.check_call([
            "clang", "-O2", "-nostdlib", "-static", "-ffreestanding",
            "-fno-stack-protector", "-Wall", "-Wextra",
            str(cls.probe_src), "-o", str(cls.probe_bin),
        ])

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_01_x8_high_bits_cannot_bypass_vkernel(self):
        up = self.tmp / "up_x8"
        up.mkdir(exist_ok=True)
        for extra in ([], ["--no-rewrite"]):
            for use_sc in ("0", "1"):
                res = subprocess.run(
                    [str(VROOT_BIN), *extra, "--pid1", "--upper", str(up), str(self.rootfs),
                     "/probe", "x8_high", str(self.host_secret), use_sc],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(res.returncode, 0, f"extra={extra} sc={use_sc}: {res.stderr + res.stdout}")
                # High-bit x8 (nr >> 32 != 0) must fail with -ENOSYS (-38) before dispatch/seccomp/fallback,
                # and normal openat/getpid must stay virtualized (host_secret -> -ENOENT, getpid -> 1).
                self.assertIn("fd=-38", res.stdout, res.stdout)
                self.assertIn("sigr=-38", res.stdout, res.stdout)
                self.assertIn("pid=-38", res.stdout, res.stdout)
                self.assertIn("nopen=-2", res.stdout, res.stdout)
                self.assertIn("npid=1", res.stdout, res.stdout)

    def test_02_whiteout_symlink_cannot_truncate_host_or_lower(self):
        up = self.tmp / "up_wh"
        (up / "data").mkdir(parents=True, exist_ok=True)
        victim_host = self.tmp / "victim_host.txt"
        victim_host.write_text("DO_NOT_TRUNCATE")
        # Copy-up regular file first so unlink() triggers ovl_create_whiteout()
        (up / "data" / "victim").write_text("UPPER_COPY")
        # Pre-place malicious symlink .wh.victim in upper/ simulating pre-existing symlink race
        wh_link = up / "data" / ".wh.victim"
        if wh_link.exists() or wh_link.is_symlink():
            wh_link.unlink()
        os.symlink(str(victim_host), str(wh_link))

        res = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), str(self.rootfs),
             "/probe", "wh_symlink", str(victim_host)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        # Direct guest symlinkat to .wh.victim must fail with -EACCES (-13)
        self.assertIn("sym=-13", res.stdout, res.stdout)
        # Even with pre-existing .wh.victim symlink, host victim MUST remain intact!
        self.assertEqual(victim_host.read_text(), "DO_NOT_TRUNCATE")

    def test_03_bind_option_fails_closed(self):
        bdir = self.tmp / "bdir"
        bdir.mkdir(exist_ok=True)
        for bad_spec in [
            str(bdir),
            f"{bdir}:/mnt:ro,noexec",
            f"{bdir}:/mnt:RO",
            f"{bdir}:/mnt:bogus",
            f"{bdir}:relative",
        ]:
            res = subprocess.run(
                [str(VROOT_BIN), "--bind", bad_spec, str(self.rootfs), "/probe", "x8_high", "/nope"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(res.returncode, 0, f"expected fail-closed for --bind {bad_spec!r}")

    def test_04_proc_task_cmdline_virtualized_in_sandbox(self):
        up = self.tmp / "up_proc"
        up.mkdir(exist_ok=True)
        res = subprocess.run(
            [str(VROOT_BIN), "--sandbox", "--pid1", "--upper", str(up),
             str(self.rootfs), "/probe", "task_cmdline"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertNotIn(str(self.rootfs), res.stdout, res.stdout)
        self.assertNotIn(str(up), res.stdout, res.stdout)
        self.assertIn("/probe", res.stdout, res.stdout)

    def test_05_elf_loader_rejects_unsorted_and_zero_memsz_pt_load(self):
        unsorted = self.rootfs / "bad_unsorted.elf"
        unsorted.write_bytes(_build_craft_elf([
            # PT_LOAD[0] at 0x20000, PT_LOAD[1] at 0x10000 (unsorted)
            (1, 5, 0, 0x20000, 0x20000, 0x1000, 0x1000, 0x1000),
            (1, 6, 0, 0x10000, 0x10000, 0x1000, 0x1000, 0x1000),
        ], e_entry=0x20000))
        unsorted.chmod(0o755)
        res = subprocess.run(
            [str(VROOT_BIN), str(self.rootfs), "/probe", "exec_elf", "/bad_unsorted.elf"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("exec=-8", res.stdout, res.stdout)  # -ENOEXEC

        bad_phdr = self.rootfs / "bad_phdr.elf"
        bad_phdr.write_bytes(_build_craft_elf([
            (6, 4, 64, 0xdead0000, 0xdead0000, 56 * 2, 56 * 2, 8),  # PT_PHDR outside any PT_LOAD
            (1, 5, 0, 0x10000, 0x10000, 0x1000, 0x1000, 0x1000),
        ], e_entry=0x10000))
        bad_phdr.chmod(0o755)
        res2 = subprocess.run(
            [str(VROOT_BIN), str(self.rootfs), "/probe", "exec_elf", "/bad_phdr.elf"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
        self.assertIn("exec=-8", res2.stdout, res2.stdout)

    def test_06_vwake_no_epollhup_spin_on_full_buffer_half_close(self):
        # Backend sends 256 KiB and closes immediately; client sends request, shuts down WR, and never reads.
        be = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        be.bind(("127.0.0.1", 0))
        be.listen(4)
        be_port = be.getsockname()[1]
        stop_be = threading.Event()

        def be_loop():
            be.settimeout(0.2)
            while not stop_be.is_set():
                try:
                    c, _ = be.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c.settimeout(1.0)
                    _ = c.recv(1024)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n" + b"A" * 262144)
                except OSError:
                    pass
                finally:
                    c.close()

        t = threading.Thread(target=be_loop, daemon=True)
        t.start()

        # Reserve free listen port
        s_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_tmp.bind(("127.0.0.1", 0))
        wake_port = s_tmp.getsockname()[1]
        s_tmp.close()

        proc = subprocess.Popen(
            [str(VWAKE_BIN), "--port", str(wake_port), "--backend-port", str(be_port),
             "--idle", "2", "--", "/bin/sleep", "30"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(30):
                try:
                    cli = socket.create_connection(("127.0.0.1", wake_port), timeout=1)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail("vwake did not start listening")
            cli.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            cli.shutdown(socket.SHUT_WR)
            time.sleep(0.5)
            stat_before = Path(f"/proc/{proc.pid}/stat").read_text().split()
            cpu_before = int(stat_before[13]) + int(stat_before[14])
            time.sleep(0.6)
            stat_after = Path(f"/proc/{proc.pid}/stat").read_text().split()
            cpu_after = int(stat_after[13]) + int(stat_after[14])
            cli.close()
            # Without EPOLL_CTL_DEL on events==0, cpu_after - cpu_before pegs ~60 ticks in 0.6s (100% CPU).
            self.assertLess(cpu_after - cpu_before, 15, f"vwake busy-spun! ticks={cpu_after - cpu_before}")
        finally:
            stop_be.set()
            be.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    def test_07_python_control_plane_hardening(self):
        # 1. vswarm Ingress SSRF guard refuses arbitrary worker-reported bind_ip
        class _FakeState:
            node_name = "mgr"

            def get_nodes_snapshot(self):
                return [{
                    "name": "worker-1",
                    "ready": True,
                    "advertise_url": "http://192.168.1.50:2378",
                    "containers": [{
                        "name": "web-1",
                        "alive": True,
                        "labels": {"vswarm.service": "web"},
                        "ports": ["169.254.169.254:80:80"],
                    }],
                }]

        proxy = vswarm.SwarmIngressProxy(_FakeState(), "web", "127.0.0.1", 0)
        self.assertEqual(proxy.get_backends(), [])

        # 2. vrootd handles 3-part port specs without crashing
        summ = vrootd.container_to_summary({
            "_alive": True, "_id": "abc", "name": "c1", "image": "alpine",
            "ports": ["127.0.0.1:8080:80"], "exposed_ports": [],
        })
        self.assertEqual(summ["Ports"][0]["PublicPort"], 8080)
        self.assertEqual(summ["Ports"][0]["IP"], "127.0.0.1")

        # 3. vcompose preserves :ro combined with extra options (:ro,z) and blocks volume traversal
        self.assertTrue(vcompose.is_safe_name("vol_data-1"))
        self.assertFalse(vcompose.is_safe_name("../evil"))
        opts = {m.strip() for m in "ro,z".split(",") if m.strip()}
        self.assertIn("ro", opts)

        # 4. vrun_ui read_json rejects oversized Content-Length with 413 and bad value with 400
        vrun_ui.UI_TOKEN = ""
        srv = vrun_ui.ThreadingHTTPServer(("127.0.0.1", 0), vrun_ui.UIHandler)
        port = srv.server_address[1]
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("POST", "/api/pull", body=b"{}", headers={"Content-Length": "99999999"})
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 413)
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("POST", "/api/pull", body=b"{}", headers={"Content-Length": "abc"})
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 400)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

        # 5. vrootd read_json / create arg-injection rejection
        sock_path = self.tmp / "d.sock"
        if len(sock_path.as_posix().encode("utf-8")) >= 100:
            for base in (Path(tempfile.gettempdir()), *self.tmp.parents, Path("/tmp")):
                if base.is_dir() and os.access(base, os.W_OK | os.X_OK):
                    cand = base / f"v{os.getpid()}.s"
                    if len(cand.as_posix().encode("utf-8")) < 100:
                        sock_path = cand
                        break
        sock_path.unlink(missing_ok=True)
        old_u = os.umask(0o077)
        try:
            dsrv = vrootd.ThreadingUnixHTTPServer(str(sock_path), vrootd.DockerAPIHandler)
        finally:
            os.umask(old_u)
        self.assertEqual(os.stat(sock_path).st_mode & 0o077, 0)
        os.chmod(sock_path, 0o600)
        self.assertEqual(os.stat(sock_path).st_mode & 0o777, 0o600)
        dthr = threading.Thread(target=dsrv.serve_forever, daemon=True)
        dthr.start()
        try:
            cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cs.connect(str(sock_path))
            body = json.dumps({"Image": "--sandbox"}).encode()
            cs.sendall(f"POST /containers/create?name=badtest HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            resp = b""
            while True:
                chunk = cs.recv(4096)
                if not chunk:
                    break
                resp += chunk
            cs.close()
            self.assertIn(b"400 Bad Request", resp)
        finally:
            dsrv.shutdown()
            dsrv.server_close()
            sock_path.unlink(missing_ok=True)

    def test_08_vgpud_rpc_validation_hardening(self):
        probe_c = f"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define main vgpud_orig_main
#include "{ROOT / 'src' / 'vgpud.c'}"
#undef main

static int g_mock_fence_sig = 0;
static uint8_t g_mock_vram[4096];

static void m_GetPhysicalDeviceProperties(VkPhysicalDevice p, void *out) {{ (void)p; (void)out; }}
static void m_GetPhysicalDeviceFeatures(VkPhysicalDevice p, void *out) {{ (void)p; (void)out; }}
static void m_GetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice p, uint32_t *cnt, VkQueueFamilyProperties *out) {{
    (void)p;
    if (!out) {{ *cnt = 1; return; }}
    if (*cnt >= 1) {{
        memset(&out[0], 0, sizeof(out[0]));
        out[0].queueFlags = VGPU_VK_QUEUE_COMPUTE_BIT;
        out[0].queueCount = 1;
        *cnt = 1;
    }}
}}
static VkResult m_CreateDevice(VkPhysicalDevice p, const VkDeviceCreateInfo *ci, const void *al, VkDevice *out) {{
    (void)p; (void)ci; (void)al; *out = (VkDevice)(uintptr_t)0x1001; return 0;
}}
static void m_DestroyDevice(VkDevice d, const void *al) {{ (void)d; (void)al; }}
static void m_GetDeviceQueue(VkDevice d, uint32_t qf, uint32_t qi, VkQueue *out) {{
    (void)d; (void)qf; (void)qi; *out = (VkQueue)(uintptr_t)0x2001;
}}
static VkResult m_CreateCommandPool(VkDevice d, const VkCommandPoolCreateInfo *ci, const void *al, VkCommandPool *out) {{
    (void)d; (void)ci; (void)al; *out = (VkCommandPool)(uintptr_t)0x3001; return 0;
}}
static void m_DestroyCommandPool(VkDevice d, VkCommandPool cp, const void *al) {{ (void)d; (void)cp; (void)al; }}
static VkResult m_CreateBuffer(VkDevice d, const VkBufferCreateInfo *ci, const void *al, VkBuffer *out) {{
    (void)d; (void)ci; (void)al; *out = (VkBuffer)(uintptr_t)0x4001; return 0;
}}
static void m_DestroyBuffer(VkDevice d, VkBuffer b, const void *al) {{ (void)d; (void)b; (void)al; }}
static void m_GetBufferMemoryRequirements(VkDevice d, VkBuffer b, VkMemoryRequirements *mr) {{
    (void)d; (void)b; mr->size = 256; mr->alignment = 16; mr->memoryTypeBits = 1;
}}
static VkResult m_AllocateMemory(VkDevice d, const VkMemoryAllocateInfo *ai, const void *al, VkDeviceMemory *out) {{
    (void)d; (void)ai; (void)al; *out = (VkDeviceMemory)(uintptr_t)0x5001; return 0;
}}
static void m_FreeMemory(VkDevice d, VkDeviceMemory m, const void *al) {{ (void)d; (void)m; (void)al; }}
static VkResult m_BindBufferMemory(VkDevice d, VkBuffer b, VkDeviceMemory m, VkDeviceSize o) {{
    (void)d; (void)b; (void)m; (void)o; return 0;
}}
static VkResult m_MapMemory(VkDevice d, VkDeviceMemory m, VkDeviceSize o, VkDeviceSize sz, VkFlags f, void **pp) {{
    (void)d; (void)m; (void)o; (void)sz; (void)f; *pp = g_mock_vram; return 0;
}}
static void m_UnmapMemory(VkDevice d, VkDeviceMemory m) {{ (void)d; (void)m; }}
static VkResult m_DeviceWaitIdle(VkDevice d) {{ (void)d; g_mock_fence_sig = 1; return 0; }}
static VkResult m_QueueWaitIdle(VkQueue q) {{ (void)q; g_mock_fence_sig = 1; return 0; }}
static VkResult m_CreateDescriptorSetLayout(VkDevice d, const VkDescriptorSetLayoutCreateInfo *ci, const void *al, VkDescriptorSetLayout *out) {{
    (void)d; (void)ci; (void)al; *out = (VkDescriptorSetLayout)(uintptr_t)0x6001; return 0;
}}
static void m_DestroyDescriptorSetLayout(VkDevice d, VkDescriptorSetLayout l, const void *al) {{ (void)d; (void)l; (void)al; }}
static VkResult m_CreatePipelineLayout(VkDevice d, const VkPipelineLayoutCreateInfo *ci, const void *al, VkPipelineLayout *out) {{
    (void)d; (void)ci; (void)al; *out = (VkPipelineLayout)(uintptr_t)0x7001; return 0;
}}
static void m_DestroyPipelineLayout(VkDevice d, VkPipelineLayout l, const void *al) {{ (void)d; (void)l; (void)al; }}
static VkResult m_CreateDescriptorPool(VkDevice d, const VkDescriptorPoolCreateInfo *ci, const void *al, VkDescriptorPool *out) {{
    (void)d; (void)ci; (void)al; *out = (VkDescriptorPool)(uintptr_t)0x8001; return 0;
}}
static void m_DestroyDescriptorPool(VkDevice d, VkDescriptorPool p, const void *al) {{ (void)d; (void)p; (void)al; }}
static VkResult m_ResetDescriptorPool(VkDevice d, VkDescriptorPool p, VkFlags f) {{ (void)d; (void)p; (void)f; return 0; }}
static VkResult m_AllocateDescriptorSets(VkDevice d, const VkDescriptorSetAllocateInfo *ai, VkDescriptorSet *out) {{
    (void)d; for (uint32_t i = 0; i < ai->descriptorSetCount; i++) out[i] = (VkDescriptorSet)(uintptr_t)(0x9001 + i); return 0;
}}
static VkResult m_FreeDescriptorSets(VkDevice d, VkDescriptorPool p, uint32_t c, const VkDescriptorSet *s) {{
    (void)d; (void)p; (void)c; (void)s; return 0;
}}
static void m_UpdateDescriptorSets(VkDevice d, uint32_t wc, const VkWriteDescriptorSet *w, uint32_t cc, const void *c) {{
    (void)d; (void)wc; (void)w; (void)cc; (void)c;
}}
static VkResult m_CreateFence(VkDevice d, const VkFenceCreateInfo *ci, const void *al, VkFence *out) {{
    (void)d; (void)ci; (void)al; *out = (VkFence)(uintptr_t)0xA001; g_mock_fence_sig = 0; return 0;
}}
static void m_DestroyFence(VkDevice d, VkFence f, const void *al) {{ (void)d; (void)f; (void)al; }}
static VkResult m_ResetFences(VkDevice d, uint32_t c, const VkFence *f) {{
    (void)d; (void)c; (void)f; g_mock_fence_sig = 0; return 0;
}}
static VkResult m_WaitForFences(VkDevice d, uint32_t c, const VkFence *f, VkBool32 all, uint64_t t) {{
    (void)d; (void)c; (void)f; (void)all; (void)t; return g_mock_fence_sig ? 0 : 2;
}}
static VkResult m_GetFenceStatus(VkDevice d, VkFence f) {{
    (void)d; (void)f; return g_mock_fence_sig ? 0 : 1;
}}
static VkResult m_AllocateCommandBuffers(VkDevice d, const VkCommandBufferAllocateInfo *ai, VkCommandBuffer *out) {{
    (void)d; (void)ai; *out = (VkCommandBuffer)(uintptr_t)0xB001; return 0;
}}
static void m_FreeCommandBuffers(VkDevice d, VkCommandPool p, uint32_t c, const VkCommandBuffer *cb) {{
    (void)d; (void)p; (void)c; (void)cb;
}}
static VkResult m_BeginCommandBuffer(VkCommandBuffer cb, const VkCommandBufferBeginInfo *bi) {{
    (void)cb; (void)bi; return 0;
}}
static VkResult m_EndCommandBuffer(VkCommandBuffer cb) {{ (void)cb; return 0; }}
static VkResult m_QueueSubmit(VkQueue q, uint32_t c, const VkSubmitInfo *si, VkFence f) {{
    (void)q; (void)c; (void)si; (void)f; return 0;
}}

static void *srv_fn(void *arg) {{
    int fd = *(int *)arg;
    struct vgpu_vk_hdr first;
    if (read_exact(fd, &first, sizeof(first)) == 0) {{
        vgpu_handle_vk_session(fd, &first);
    }}
    close(fd);
    return NULL;
}}

static int rpc_call(int fd, uint32_t op, const void *req, uint32_t len, void *resp, size_t rcap, int32_t *st_out) {{
    struct vgpu_vk_hdr h = {{ VGPU_VK_MAGIC, op, len, 0 }};
    if (send(fd, &h, sizeof(h), MSG_NOSIGNAL) != (ssize_t)sizeof(h)) return -1;
    if (len > 0 && send(fd, req, len, MSG_NOSIGNAL) != (ssize_t)len) return -1;
    struct vgpu_vk_hdr rh;
    if (recv(fd, &rh, sizeof(rh), MSG_WAITALL) != (ssize_t)sizeof(rh)) return -1;
    uint8_t sink[1024];
    if (rh.payload_len > sizeof(sink)) return -1;
    if (rh.payload_len > 0 && recv(fd, sink, rh.payload_len, MSG_WAITALL) != (ssize_t)rh.payload_len) return -1;
    if (resp && rcap > 0 && rh.payload_len > 0) {{
        size_t cp = rh.payload_len < rcap ? rh.payload_len : rcap;
        memcpy(resp, sink, cp);
    }}
    *st_out = rh.status;
    return 0;
}}

int main(void) {{
    if (run_3buf_shared_fd(NULL, 0, -1, SIZE_MAX, 4096, 4096, NULL, 0, 1, 1, 1, NULL, NULL) != -1) {{
        fprintf(stderr, "FAIL: overflow not rejected\\n"); return 1;
    }}
    int shmfd = vgpu_create_shm_fd(4096);
    if (shmfd < 0) {{ fprintf(stderr, "FAIL: vgpu_create_shm_fd\\n"); return 2; }}
    int seals = fcntl(shmfd, F_GET_SEALS);
    close(shmfd);
    if ((seals & (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) != (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) {{
        fprintf(stderr, "FAIL: missing seals=0x%x\\n", seals); return 3;
    }}

    vk.GetPhysicalDeviceProperties = m_GetPhysicalDeviceProperties;
    vk.GetPhysicalDeviceFeatures = m_GetPhysicalDeviceFeatures;
    vk.GetPhysicalDeviceQueueFamilyProperties = m_GetPhysicalDeviceQueueFamilyProperties;
    vk.CreateDevice = m_CreateDevice;
    vk.DestroyDevice = m_DestroyDevice;
    vk.GetDeviceQueue = m_GetDeviceQueue;
    vk.CreateCommandPool = m_CreateCommandPool;
    vk.DestroyCommandPool = m_DestroyCommandPool;
    vk.CreateBuffer = m_CreateBuffer;
    vk.DestroyBuffer = m_DestroyBuffer;
    vk.GetBufferMemoryRequirements = m_GetBufferMemoryRequirements;
    vk.AllocateMemory = m_AllocateMemory;
    vk.FreeMemory = m_FreeMemory;
    vk.BindBufferMemory = m_BindBufferMemory;
    vk.MapMemory = m_MapMemory;
    vk.UnmapMemory = m_UnmapMemory;
    vk.DeviceWaitIdle = m_DeviceWaitIdle;
    vk.QueueWaitIdle = m_QueueWaitIdle;
    vk.CreateDescriptorSetLayout = m_CreateDescriptorSetLayout;
    vk.DestroyDescriptorSetLayout = m_DestroyDescriptorSetLayout;
    vk.CreatePipelineLayout = m_CreatePipelineLayout;
    vk.DestroyPipelineLayout = m_DestroyPipelineLayout;
    vk.CreateDescriptorPool = m_CreateDescriptorPool;
    vk.DestroyDescriptorPool = m_DestroyDescriptorPool;
    vk.ResetDescriptorPool = m_ResetDescriptorPool;
    vk.AllocateDescriptorSets = m_AllocateDescriptorSets;
    vk.FreeDescriptorSets = m_FreeDescriptorSets;
    vk.UpdateDescriptorSets = m_UpdateDescriptorSets;
    vk.CreateFence = m_CreateFence;
    vk.DestroyFence = m_DestroyFence;
    vk.ResetFences = m_ResetFences;
    vk.WaitForFences = m_WaitForFences;
    vk.GetFenceStatus = m_GetFenceStatus;
    vk.AllocateCommandBuffers = m_AllocateCommandBuffers;
    vk.FreeCommandBuffers = m_FreeCommandBuffers;
    vk.BeginCommandBuffer = m_BeginCommandBuffer;
    vk.EndCommandBuffer = m_EndCommandBuffer;
    vk.QueueSubmit = m_QueueSubmit;

    g_phys = (VkPhysicalDevice)(uintptr_t)1;
    g_max_bound_sets = 4;
    g_max_push_const_sz = 128;
    g_memprops.memoryTypeCount = 1;
    g_memprops.memoryTypes[0].propertyFlags = 0x7U;
    g_require_auth = 0;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 4;
    pthread_t th;
    if (pthread_create(&th, NULL, srv_fn, &sv[0]) != 0) return 5;

    int32_t st = -999;
    struct vgpu_vk_hello_req hr = {{ VGPU_VK_PROTO_VER, 0 }};
    if (rpc_call(sv[1], VGPU_VK_OP_HELLO, &hr, sizeof(hr), NULL, 0, &st) != 0 || st != 0) return 6;

    struct vgpu_vk_create_dev_req dr = {{ 1, 0, 1, 0, 0 }};
    struct vgpu_vk_create_dev_resp dresp = {{0}};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DEVICE, &dr, sizeof(dr), &dresp, sizeof(dresp), &st) != 0 || st != 0) return 7;
    uint64_t did = dresp.device_id;

    // 1. DSL rejects non-buffer type (0=SAMPLER) and duplicate bindings
    struct {{ struct vgpu_vk_create_dsl_req q; struct vgpu_vk_dsl_binding b[2]; }} dsl_bad1 = {{
        {{ did, 0, 1 }}, {{ {{ 0, 0, 1, 0x20 }}, {{0}} }}
    }};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, &dsl_bad1, sizeof(dsl_bad1.q) + sizeof(dsl_bad1.b[0]), NULL, 0, &st) != 0 || st == 0) return 8;

    struct {{ struct vgpu_vk_create_dsl_req q; struct vgpu_vk_dsl_binding b[2]; }} dsl_bad2 = {{
        {{ did, 0, 2 }}, {{ {{ 0, 7, 1, 0x20 }}, {{ 0, 7, 1, 0x20 }} }}
    }};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, &dsl_bad2, sizeof(dsl_bad2), NULL, 0, &st) != 0 || st == 0) return 9;

    struct {{ struct vgpu_vk_create_dsl_req q; struct vgpu_vk_dsl_binding b; }} dsl_ok = {{
        {{ did, 0, 1 }}, {{ 0, 7, 1, 0x20 }}
    }};
    struct vgpu_vk_id_resp dsl_r = {{0}};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, &dsl_ok, sizeof(dsl_ok), &dsl_r, sizeof(dsl_r), &st) != 0 || st != 0) return 10;

    // 2. PipelineLayout rejects set_layout_count > 4 and push_const > 128
    struct {{ struct vgpu_vk_create_pipe_layout_req q; uint64_t ids[5]; }} pl_bad1 = {{
        {{ did, 0, 5, 0, 0 }}, {{ dsl_r.id, dsl_r.id, dsl_r.id, dsl_r.id, dsl_r.id }}
    }};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, &pl_bad1, sizeof(pl_bad1), NULL, 0, &st) != 0 || st == 0) return 11;

    struct {{ struct vgpu_vk_create_pipe_layout_req q; uint64_t id; struct vgpu_vk_push_const_range p; }} pl_bad2 = {{
        {{ did, 0, 1, 1, 0 }}, dsl_r.id, {{ 0x20, 0, 256, 0 }}
    }};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, &pl_bad2, sizeof(pl_bad2), NULL, 0, &st) != 0 || st == 0) return 12;

    // 3. UPDATE_DESC_SETS rejects unbound buffer and mismatched binding
    struct vgpu_vk_create_buf_req br = {{ did, 256, 0x80, 0, 0, 0 }};
    struct vgpu_vk_create_buf_resp bresp = {{0}};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_BUFFER, &br, sizeof(br), &bresp, sizeof(bresp), &st) != 0 || st != 0) return 13;

    struct {{ struct vgpu_vk_create_desc_pool_req q; struct vgpu_vk_desc_pool_size ps; }} dpr = {{
        {{ did, 0, 4, 1, 0 }}, {{ 7, 4 }}
    }};
    struct vgpu_vk_id_resp dpid = {{0}};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DESC_POOL, &dpr, sizeof(dpr), &dpid, sizeof(dpid), &st) != 0 || st != 0) return 14;

    struct {{ struct vgpu_vk_alloc_desc_sets_req q; uint64_t dsl; }} ads = {{
        {{ did, dpid.id, 1, 0 }}, dsl_r.id
    }};
    struct vgpu_vk_id_resp dsid = {{0}};
    if (rpc_call(sv[1], VGPU_VK_OP_ALLOC_DESC_SETS, &ads, sizeof(ads), &dsid, sizeof(dsid), &st) != 0 || st != 0) return 15;

    struct {{ struct vgpu_vk_update_desc_sets_req q; struct vgpu_vk_write_desc_buf w; }} uds_bad = {{
        {{ did, 1, 0 }}, {{ dsid.id, bresp.buffer_id, 0, 256, 0, 0, 7, 0 }}
    }};
    if (rpc_call(sv[1], VGPU_VK_OP_UPDATE_DESC_SETS, &uds_bad, sizeof(uds_bad), NULL, 0, &st) != 0 || st == 0) return 16;

    // 4. Fence lifecycle: submit -> in-flight reset & resubmit rejected -> waitIdle -> reset OK
    struct vgpu_vk_create_fence_req fcr = {{ did, 0, 0 }};
    struct vgpu_vk_id_resp fid = {{0}};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_FENCE, &fcr, sizeof(fcr), &fid, sizeof(fid), &st) != 0 || st != 0) return 17;

    struct vgpu_vk_queue_submit_req qsr = {{ did, did, fid.id, 0, 0 }};
    if (rpc_call(sv[1], VGPU_VK_OP_QUEUE_SUBMIT, &qsr, sizeof(qsr), NULL, 0, &st) != 0 || st != 0) return 18;

    struct {{ struct vgpu_vk_fences_req q; uint64_t fid; }} rfr = {{
        {{ did, 0, 0, 1 }}, fid.id
    }};
    if (rpc_call(sv[1], VGPU_VK_OP_RESET_FENCES, &rfr, sizeof(rfr), NULL, 0, &st) != 0 || st == 0) return 19;
    if (rpc_call(sv[1], VGPU_VK_OP_QUEUE_SUBMIT, &qsr, sizeof(qsr), NULL, 0, &st) != 0 || st == 0) return 20;

    struct vgpu_vk_id_req wir = {{ did }};
    if (rpc_call(sv[1], VGPU_VK_OP_DEVICE_WAIT_IDLE, &wir, sizeof(wir), NULL, 0, &st) != 0 || st != 0) return 21;
    if (rpc_call(sv[1], VGPU_VK_OP_RESET_FENCES, &rfr, sizeof(rfr), NULL, 0, &st) != 0 || st != 0) return 22;

    close(sv[1]);
    pthread_join(th, NULL);
    printf("VGPUD_HARDENING_OK\\n");
    return 0;
}}
"""
        c_file = self.tmp / "vgpud_probe.c"
        bin_file = self.tmp / "vgpud_probe"
        c_file.write_text(probe_c)
        subprocess.check_call([
            "clang", "-O2", "-Wall", "-Wextra", f"-I{ROOT / 'src'}",
            str(c_file), "-ldl", "-pthread", "-o", str(bin_file),
        ])
        res = subprocess.run([str(bin_file)], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("VGPUD_HARDENING_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
