#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Unit & integration tests for `vrun.py doctor [--json]`:
#   1. Copy-paste non-PII text report format, line cap, status tokens, <15s timing
#   2. JSON schema & machine-readable output
#   3. Strict non-PII sanitization (no home/repo path, username, hostname, serial, u0_a*)
#   4. Legacy kernel ptrace fallback status + recommendation
#   5. Unsupported sandbox fallback recommendation (--hardened / Fast Mode)
#   6. Exception isolation across every probe
#   7. ELF64 PT_LOAD 4K/16K alignment parser
import getpass
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
VRUN_PY = REPO_ROOT / "vrun.py"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
import vrun


class TestMultiDeviceDoctor(unittest.TestCase):
    def test_doctor_cli_text_format_and_bounds(self):
        t0 = time.monotonic()
        r = subprocess.run(
            [sys.executable, str(VRUN_PY), "doctor"],
            capture_output=True, text=True, timeout=15,
        )
        dt = time.monotonic() - t0
        self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        self.assertLess(dt, 15.0)
        out = r.stdout
        self.assertIn("=== VROOT DOCTOR REPORT ===", out)
        self.assertIn("=== END REPORT ===", out)
        block = out.split("=== VROOT DOCTOR REPORT ===", 1)[1].split("=== END REPORT ===", 1)[0].strip()
        lines = block.splitlines()
        self.assertLessEqual(len(lines), 20, f"doctor report exceeded ~20 lines ({len(lines)}):\n{out}")

        # Required compatibility markers (also checked by test_vroot.py)
        for marker in ("vrun doctor", "Kernel Core/Fast Mode", "Kernel --sandbox", "Summary:"):
            self.assertIn(marker, out)
        self.assertRegex(out, r"page=\d+K")
        if os.path.exists("/system/bin/getprop"):
            self.assertIn("Android PPK", out)
            self.assertIn("Android EXEC/targetSdk", out)
        for tok_line in lines[2:]:
            if "[" in tok_line and "]" in tok_line:
                st = tok_line.split("[", 1)[1].split("]", 1)[0].strip()
                self.assertIn(st, ("PASS", "FALLBACK", "FAIL", "UNSUPPORTED"))

    def test_doctor_cli_json_schema_and_non_pii(self):
        r = subprocess.run(
            [sys.executable, str(VRUN_PY), "doctor", "--json"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, f"rc={r.returncode} err={r.stderr!r}")
        data = json.loads(r.stdout)
        for key in ("version", "elapsed_ms", "environment", "binaries", "kernel", "smoke", "recommendations", "summary"):
            self.assertIn(key, data)
        for smk in ("fast_mode", "overlayfs_copy_up", "sandbox_strict", "mini_criu"):
            self.assertIn(data["smoke"][smk]["status"], ("PASS", "FALLBACK", "FAIL", "UNSUPPORTED"))

        # Check both JSON and text forms never expose PII
        txt = vrun.format_doctor_report(data)
        combined = r.stdout + "\n" + txt
        forbidden = [
            str(REPO_ROOT),
            str(vrun.STORE_DIR),
            "/data/data/com.termux/files/home",
            "ro.serialno",
        ]
        try:
            hs = str(Path.home())
            if len(hs) > 4:
                forbidden.append(hs)
        except Exception:
            pass
        user = getpass.getuser()
        if len(user) >= 3 and user not in ("root", "shell", "user"):
            forbidden.append(user)
        hname = socket.gethostname()
        if len(hname) >= 5 and hname not in ("localhost", "android"):
            forbidden.append(hname)

        for needle in forbidden:
            self.assertNotIn(needle, combined, f"PII leak detected: {needle!r}")
        self.assertIsNone(re.search(r"\bu\d+_a\d+\b", combined), f"App UID token leaked in:\n{combined}")

    def test_doctor_legacy_kernel_ptrace_fallback_recommendation(self):
        fake_env = {
            "is_android": True, "android_release": "9", "api_level": 28,
            "model": "LegacyPhone", "soc": "msm8953/qcom",
            "kernel_release": "4.9.186", "arch": "aarch64", "page_size": 4096,
            "selinux": "Enforcing", "runtime_context": "untrusted_app",
            "ppk_status": "PASS", "ppk_detail": "Android 9 (<12, no PPK)",
            "exec_status": "PASS", "exec_detail": "PROT_EXEC allowed",
            "gpu_status": "FALLBACK", "gpu_detail": "/dev/kgsl-3d0 (RW)",
        }
        fake_bins = {"status": "PASS", "detail": "4/4 present (16K ELF aligned)", "items": {"vroot": {"exists": True, "executable": True}}}
        fake_kern = {
            "probe_ok": True,
            "raw": {"trap": 1, "memfd": 1, "user_notif": 0, "ptrace_seccomp": 1, "page_size": 4096},
            "cfr": {"supported": False, "errno": 38},
            "core_status": "PASS", "core_detail": "page=4K seccomp=1 memfd=1 statx=0 faccessat2=0 cfr=0",
            "sandbox_status": "FALLBACK", "sandbox_detail": "SECCOMP_RET_TRACE+PTRACE_SEIZE ready",
        }
        fake_smoke = {
            "fast_mode": {"status": "PASS", "detail": "ok"},
            "overlayfs_copy_up": {"status": "PASS", "detail": "ok"},
            "sandbox_strict": {"status": "FALLBACK", "detail": "ptrace strict ok"},
            "mini_criu": {"status": "PASS", "detail": "ok"},
        }
        with mock.patch.object(vrun, "_doctor_probe_env", return_value=fake_env), \
             mock.patch.object(vrun, "_doctor_probe_binaries", return_value=fake_bins), \
             mock.patch.object(vrun, "_doctor_probe_kernel", return_value=fake_kern), \
             mock.patch.object(vrun, "_doctor_run_smoke", return_value=fake_smoke):
            rep = vrun.collect_doctor_report()
            txt = vrun.format_doctor_report(rep)
        self.assertEqual(rep["kernel"]["sandbox_status"], "FALLBACK")
        self.assertTrue(any("auto-falls back to ptrace" in r and "VROOT_SANDBOX_BACKEND=ptrace" in r for r in rep["recommendations"]))
        self.assertIn("auto-falls back to ptrace", txt)
        self.assertIn("VROOT_SANDBOX_BACKEND=ptrace", txt)

    def test_doctor_no_sandbox_kernel_recommendation(self):
        fake_env = {
            "is_android": True, "android_release": "8.1", "api_level": 27,
            "model": "OldPhone", "soc": "mt6750", "kernel_release": "3.18.91",
            "arch": "aarch64", "page_size": 4096, "selinux": "Enforcing",
            "runtime_context": "untrusted_app", "ppk_status": "PASS", "ppk_detail": "no PPK",
            "exec_status": "FAIL", "exec_detail": "PROT_EXEC blocked",
            "gpu_status": "UNSUPPORTED", "gpu_detail": "none detected",
        }
        fake_bins = {"status": "FAIL", "detail": "missing: vgpud", "items": {}}
        fake_kern = {
            "probe_ok": True, "raw": {"trap": 1, "memfd": 1}, "cfr": {"supported": False, "errno": 38},
            "core_status": "PASS", "core_detail": "page=4K seccomp=1 memfd=1 cfr=0",
            "sandbox_status": "UNSUPPORTED", "sandbox_detail": "NONE",
        }
        fake_smoke = {k: {"status": "UNSUPPORTED", "detail": "skipped"}
                      for k in ("fast_mode", "overlayfs_copy_up", "sandbox_strict", "mini_criu")}
        with mock.patch.object(vrun, "_doctor_probe_env", return_value=fake_env), \
             mock.patch.object(vrun, "_doctor_probe_binaries", return_value=fake_bins), \
             mock.patch.object(vrun, "_doctor_probe_kernel", return_value=fake_kern), \
             mock.patch.object(vrun, "_doctor_run_smoke", return_value=fake_smoke):
            rep = vrun.collect_doctor_report()
        self.assertEqual(rep["kernel"]["sandbox_status"], "UNSUPPORTED")
        joined = " | ".join(rep["recommendations"])
        self.assertIn("--hardened", joined)
        self.assertIn("make all", joined)
        self.assertIn("targetSdk<=28", joined)

    def test_doctor_probe_exception_resilience(self):
        home_leak = f"/home/{getpass.getuser()}/boom_u0_a999"
        with mock.patch.object(vrun, "_doctor_probe_env", side_effect=RuntimeError(home_leak)), \
             mock.patch.object(vrun, "_doctor_probe_binaries", side_effect=OSError("bin boom")), \
             mock.patch.object(vrun, "_doctor_probe_kernel", side_effect=ValueError("kern boom")), \
             mock.patch.object(vrun, "_doctor_run_smoke", side_effect=RuntimeError("smoke boom")):
            rep = vrun.collect_doctor_report()
            txt = vrun.format_doctor_report(rep)
        self.assertGreater(rep["summary"]["FAIL"], 0)
        self.assertIn("=== VROOT DOCTOR REPORT ===", txt)
        self.assertIn("=== END REPORT ===", txt)
        self.assertNotIn(getpass.getuser(), txt)
        self.assertNotIn("u0_a999", txt)

    def test_doctor_sanitize_text_underscore_adjacent_uid_and_user(self):
        for sample, bad in (
            ("<redacted>/boom_u0_a999", "u0_a999"),
            ("/tmp/boom_u0_a999_tail", "u0_a999"),
            ("err_u10_a42", "u10_a42"),
        ):
            out = vrun._doctor_sanitize_text(sample, 96)
            self.assertNotIn(bad, out)
            self.assertIn("app_uid", out)
        with mock.patch.dict(os.environ, {"USER": "testrunner", "LOGNAME": "testrunner"}):
            out_u = vrun._doctor_sanitize_text("/tmp/prefix_testrunner_suffix", 96)
        self.assertNotIn("testrunner", out_u)
        self.assertIn("<user>", out_u)
        self.assertEqual(vrun._doctor_sanitize_text("menu0_a1", 96), "menu0_a1")

    def test_doctor_elf_alignment_parser(self):
        with tempfile.TemporaryDirectory(prefix="vdoc_elf_") as td_s:
            td = Path(td_s)
            for align_val, exp_16k in ((16384, True), (4096, False)):
                p = td / f"bin_{align_val}"
                eh = struct.pack(
                    "<16sHHIQQQIHHHHHH",
                    b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 3, 183, 1,
                    120, 64, 0, 0, 64, 56, 1, 0, 0, 0,
                )
                ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 128, 128, align_val)
                p.write_bytes(eh + ph + b"\x00" * 8)
                os.chmod(p, 0o755)
                bi = vrun._doctor_inspect_elf(p, 16384)
                self.assertEqual(bi["align"], align_val)
                self.assertEqual(bi["ok_16k"], exp_16k)
                self.assertEqual(bi["ok_host_page"], exp_16k)


if __name__ == "__main__":
    unittest.main()
