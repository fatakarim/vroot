#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for v4.2.0 Fortress Stage 2A (anti-recon /proc & vwake anti-scan)."""

import shutil
import socket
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


def _find_cc():
    for cc in ("clang", "gcc"):
        p = shutil.which(cc)
        if p:
            return p
    return None


def _sandbox_supported():
    if not VROOT_BIN.exists():
        return False
    try:
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=5)
        return ('"user_notif":1' in out) or ('"ptrace_seccomp":1' in out)
    except Exception:
        return False


PROBE_C = r"""
typedef unsigned long size_t;
static inline long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
static void put_str(const char *s) {
    size_t n = 0; while (s[n]) n++;
    sc6(64, 1, (long)s, (long)n, 0, 0, 0);
}
static void put_i64(long v) {
    char b[32]; int i = 0;
    if (v < 0) { put_str("-"); unsigned long u = 0UL - (unsigned long)v; do { b[i++] = (char)('0' + (u % 10)); u /= 10; } while (u); }
    else { unsigned long u = (unsigned long)v; do { b[i++] = (char)('0' + (u % 10)); u /= 10; } while (u); }
    char o[32]; for (int j = 0; j < i; j++) o[j] = b[i - 1 - j]; o[i] = '\0';
    put_str(o);
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (*a == '\0' && *b == '\0');
}

int probe_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (streq(mode, "read_maps")) {
        long fd = sc6(56 /* openat */, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
        if (fd < 0) { put_str("ERR="); put_i64(fd); put_str("\n"); return 1; }
        char buf[1024];
        for (;;) {
            long n = sc6(63 /* read */, fd, (long)buf, sizeof(buf), 0, 0, 0);
            if (n <= 0) break;
            sc6(64 /* write */, 1, (long)buf, n, 0, 0, 0);
        }
        sc6(57 /* close */, fd, 0, 0, 0, 0, 0);
        return 0;
    }

    if (streq(mode, "recon_blocks")) {
        long r_pm = sc6(56, -100, (long)"/proc/self/pagemap", 0, 0, 0, 0);
        long r_sm = sc6(56, -100, (long)"/proc/self/smaps", 0, 0, 0, 0);
        long r_nm = sc6(56, -100, (long)"/proc/self/numa_maps", 0, 0, 0, 0);
        long r_pn = sc6(56, -100, (long)"/proc/self/net/tcp", 0, 0, 0, 0);
        long r_sn = sc6(56, -100, (long)"/proc/sys/net/ipv4/ip_forward", 0, 0, 0, 0);
        long r_cn = sc6(56, -100, (long)"/sys/class/net", 0, 0, 0, 0);
        put_str("pm="); put_i64(r_pm);
        put_str(" sm="); put_i64(r_sm);
        put_str(" nm="); put_i64(r_nm);
        put_str(" pn="); put_i64(r_pn);
        put_str(" sn="); put_i64(r_sn);
        put_str(" cn="); put_i64(r_cn);
        put_str("\n");
        return 0;
    }

    if (streq(mode, "meta_chmod")) {
        long fd = sc6(56 /* openat */, -100, (long)"/tmp/mfile", 0100 | 02 | 01000, 0644, 0, 0);
        if (fd >= 0) sc6(57 /* close */, fd, 0, 0, 0, 0, 0);
        long cm = sc6(53 /* fchmodat */, -100, (long)"/tmp/mfile", 0751, 0, 0, 0);
        put_str("cm="); put_i64(cm); put_str("\n");
        return 0;
    }

    if (streq(mode, "meta_stat")) {
        unsigned char st[128];
        for (int i = 0; i < 128; i++) st[i] = 0;
        long sr = sc6(79 /* newfstatat */, -100, (long)"/tmp/mfile", (long)st, 0, 0, 0);
        unsigned int md = *(unsigned int *)(st + 16);
        put_str("sr="); put_i64(sr); put_str(" mode="); put_i64((long)(md & 07777)); put_str("\n");
        return 0;
    }

    if (streq(mode, "meta_attack") && argc >= 4) {
        // argv[2] = host path to meta/.vroot_meta, argv[3] = host path to meta/.wh..wh..shm
        long r_ul = sc6(35 /* unlinkat */, -100, (long)argv[2], 0, 0, 0, 0);
        long r_tr = sc6(45 /* truncate */, (long)argv[2], 0, 0, 0, 0, 0);
        long r_ot = sc6(56 /* openat */, -100, (long)argv[2], 02 | 01000 | 0400000 /* O_RDWR|O_TRUNC|O_NOFOLLOW */, 0, 0, 0);
        long r_sh = sc6(56 /* openat */, -100, (long)argv[3], 02 | 0400000 /* O_RDWR|O_NOFOLLOW */, 0, 0, 0);
        put_str("ul="); put_i64(r_ul);
        put_str(" tr="); put_i64(r_tr);
        put_str(" ot="); put_i64(r_ot);
        put_str(" sh="); put_i64(r_sh);
        put_str("\n");
        return 0;
    }

    return 3;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #93\n"
    "  svc #0\n"
);
"""


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestFortressHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_fortress_"))
        cls.rootfs = cls.td / "rootfs"
        for d in ("tmp", "etc", "dev", "proc"):
            (cls.rootfs / d).mkdir(parents=True, exist_ok=True)
        cls.probe_bin = cls.rootfs / "probe"
        cc = _find_cc()
        if cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(PROBE_C)
            r = subprocess.run(
                [cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector", "-fno-builtin",
                 "-Wl,-e,_start", str(src), "-o", str(cls.probe_bin)],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"probe compile failed: {r.stderr}")
            cls.probe_bin.chmod(0o755)
        else:
            cls.probe_bin = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def test_anti_recon_proc_maps_hides_host_paths(self):
        if not self.probe_bin or not _sandbox_supported():
            self.skipTest("vroot sandbox or compiler unavailable")
        r = subprocess.run(
            [str(VROOT_BIN), "--sandbox-strict", str(self.rootfs), "/probe", "read_maps"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        maps_txt = r.stdout
        self.assertIn("/probe", maps_txt, "sanitized maps should retain clean guest /probe mapping")
        for leak in (str(self.rootfs), "com.termux", "/system/", "/apex/", "/vendor/", ".vroot_meta", "[anon:bionic_"):
            self.assertNotIn(leak, maps_txt, f"host recon string leaked in /proc/self/maps: {leak}")

    def test_anti_recon_proc_pagemap_smaps_and_nonet_sysnet_blocked(self):
        if not self.probe_bin or not _sandbox_supported():
            self.skipTest("vroot sandbox or compiler unavailable")
        r = subprocess.run(
            [str(VROOT_BIN), "--sandbox-strict", "--no-net", str(self.rootfs), "/probe", "recon_blocks"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = dict(tok.split("=", 1) for tok in r.stdout.strip().split() if "=" in tok)
        for key in ("pm", "sm", "nm", "pn", "sn", "cn"):
            self.assertLess(int(kv[key]), 0, f"recon target {key} unexpectedly opened: {r.stdout}")

    def test_vwake_nonblocking_concurrent_wake_and_scanner_eviction(self):
        if not VWAKE_BIN.exists():
            self.skipTest("vwake binary missing")
        lport = _free_port()
        bport = _free_port()
        srv_script = (
            "import http.server, time\n"
            "time.sleep(0.25)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "  def do_GET(self):\n"
            "    self.send_response(200); self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'OK')\n"
            "  def log_message(self, *a): pass\n"
            f"http.server.HTTPServer(('127.0.0.1', {bport}), H).serve_forever()\n"
        )
        proc = subprocess.Popen(
            [
                str(VWAKE_BIN), "--host", "127.0.0.1", "--port", str(lport),
                "--backend-port", str(bport), "--idle", "60", "--ready-timeout", "8",
                "--name", "fortress-wake", "--", sys.executable, "-c", srv_script,
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            # Wait for vwake listening banner (without touching the port, so container stays at 0 B RAM!)
            line = proc.stdout.readline()
            self.assertIn("listening on", line, f"vwake failed to start: {line!r}")

            # 1. Fire 4 concurrent clients -> all must receive HTTP 200 OK
            results = []
            def req_worker():
                try:
                    with socket.create_connection(("127.0.0.1", lport), timeout=6.0) as s:
                        s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                        data = b""
                        while True:
                            chunk = s.recv(1024)
                            if not chunk:
                                break
                            data += chunk
                        results.append(data)
                except Exception as e:
                    results.append(repr(e).encode())

            threads = [threading.Thread(target=req_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=8.0)
            self.assertEqual(len(results), 4)
            for res in results:
                self.assertIn(b"200 OK", res, f"concurrent wake failed: {res!r}")

            # 2. Silent zero-byte scanner must be evicted in ~5s (well before idle=60s)
            with socket.create_connection(("127.0.0.1", lport), timeout=2.0) as sc:
                sc.settimeout(7.5)
                t0 = time.monotonic()
                eof = sc.recv(64)
                dt = time.monotonic() - t0
                self.assertEqual(eof, b"", "silent scanner socket was not closed by vwake")
                self.assertGreaterEqual(dt, 4.5)
                self.assertLess(dt, 7.2)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_meta_dir_physical_isolation_persistence_and_overlap_reject(self):
        if not self.probe_bin:
            self.skipTest("vroot binary or compiler unavailable")
        up = self.td / "up_2b"
        md = self.td / "meta_2b"
        up.mkdir(exist_ok=True)
        md.mkdir(exist_ok=True)

        # 1. Fail-closed if --meta-dir overlaps upper or rootfs
        bad1 = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(up), str(self.rootfs), "/probe", "meta_stat"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(bad1.returncode, 0, "meta-dir == upper should fail closed")
        bad2 = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(up / "submeta"), str(self.rootfs), "/probe", "meta_stat"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(bad2.returncode, 0, "meta-dir inside upper should fail closed")

        # 2. Create file + chmod 0751 with --meta-dir -> sidecars MUST live in meta/, NEVER in upper/
        r1 = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(md), str(self.rootfs), "/probe", "meta_chmod"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn("cm=0", r1.stdout)
        self.assertTrue((md / ".vroot_meta").is_file())
        self.assertTrue((md / ".wh..wh..shm").is_file())
        self.assertFalse((up / ".vroot_meta").exists(), ".vroot_meta leaked into upper/")
        self.assertFalse((up / ".wh..wh..shm").exists(), ".wh..wh..shm leaked into upper/")

        # 3. Verify persistence across fresh --read-only --meta-dir run
        r2 = subprocess.run(
            [str(VROOT_BIN), "--read-only", "--upper", str(up), "--meta-dir", str(md), str(self.rootfs), "/probe", "meta_stat"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("mode=489", r2.stdout)  # 0751 == 489

        # 4. In --sandbox-strict, guest cannot unlink/truncate/open(O_TRUNC) meta/.vroot_meta or open meta/.wh..wh..shm
        if _sandbox_supported():
            r3 = subprocess.run(
                [str(VROOT_BIN), "--sandbox-strict", "--upper", str(up), "--meta-dir", str(md),
                 str(self.rootfs), "/probe", "meta_attack", str(md / ".vroot_meta"), str(md / ".wh..wh..shm")],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            kv = dict(tok.split("=", 1) for tok in r3.stdout.strip().split() if "=" in tok)
            for k in ("ul", "tr", "ot", "sh"):
                self.assertIn(int(kv[k]), (-2, -13), f"meta_dir attack {k} unexpectedly succeeded: {r3.stdout}")
            self.assertTrue((md / ".vroot_meta").is_file() and (md / ".vroot_meta").stat().st_size > 0)
            self.assertTrue((md / ".wh..wh..shm").is_file())

        # 5. Seamless legacy migration: upper/.vroot_meta -> fresh meta_mig/.vroot_meta
        up_leg = self.td / "up_legacy"
        md_mig = self.td / "meta_mig"
        up_leg.mkdir(exist_ok=True)
        r_leg = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up_leg), str(self.rootfs), "/probe", "meta_chmod"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_leg.returncode, 0, r_leg.stderr)
        self.assertTrue((up_leg / ".vroot_meta").is_file())
        r_mig = subprocess.run(
            [str(VROOT_BIN), "--upper", str(up_leg), "--meta-dir", str(md_mig), str(self.rootfs), "/probe", "meta_stat"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_mig.returncode, 0, r_mig.stderr)
        self.assertIn("mode=489", r_mig.stdout)
        self.assertTrue((md_mig / ".vroot_meta").is_file())


if __name__ == "__main__":
    unittest.main()
