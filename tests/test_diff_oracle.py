#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Differential Oracle & static type-checking verification tests."""
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import diff_oracle  # noqa: E402


class DifferentialOracleTests(unittest.TestCase):
    def test_differential_oracle_zero_drift_across_all_supported_modes(self):
        expected_modes = diff_oracle.detect_supported_modes()
        report = diff_oracle.run_oracle(modes=expected_modes, include_overlay=True)
        self.assertEqual(
            report["drift_count"],
            0,
            f"Differential Oracle surfaced unexpected semantic drifts: {report['drifts']}",
        )
        self.assertEqual(report["modes"], ["native"] + expected_modes)
        self.assertIn("fast", report["modes"])
        self.assertIn("sigsys", report["modes"])
        self.assertGreaterEqual(report["posix_probe_count"], 40)
        self.assertGreaterEqual(report["overlay_probe_count"], 9)

    def test_differential_oracle_detects_injected_rc_and_aux_drift(self):
        ProbeObs = diff_oracle.ProbeObs
        results = {
            "native": {
                "p_ok": ProbeObs(0, "abc"),
                "p_rc": ProbeObs(-17, "-"),
                "p_aux": ProbeObs(0, "alpha"),
                "p_allow": ProbeObs(0, "orig"),
                "p_ovr_ok": ProbeObs(0, "fast_val"),
                "p_ovr_bad": ProbeObs(0, "fast_val"),
                "fchmodat2_empty_path_atfdcwd": ProbeObs(0, "-"),
            },
            "fast": {
                "p_ok": ProbeObs(0, "abc"),
                "p_rc": ProbeObs(-13, "-"),       # injected rc drift
                "p_aux": ProbeObs(0, "beta"),    # injected aux drift
                "p_allow": ProbeObs(-38, "n/a"),
                "p_ovr_ok": ProbeObs(-13, "sandbox_val"),
                "p_ovr_bad": ProbeObs(-1, "wrong_sandbox_val"),
                "fchmodat2_empty_path_atfdcwd": ProbeObs(-9, "-"),
            },
        }
        drifts, expected_diffs = diff_oracle.compare_mode_results(
            results,
            baseline_mode="native",
            allowlist={("p_allow", "fast"): "documented allowance"},
            mode_overrides={
                ("p_ovr_ok", "fast"): (ProbeObs(-13, "sandbox_val"), "expected sandbox policy"),
                ("p_ovr_bad", "fast"): (ProbeObs(-13, "sandbox_val"), "expected sandbox policy"),
                ("fchmodat2_empty_path_atfdcwd", "fast"): (
                    ProbeObs(-9, "-"),
                    "F-02 hardening: vroot rejects fchmodat2(AT_FDCWD, '', ..., AT_EMPTY_PATH) with -EBADF (-9)",
                ),
            },
        )
        drift_probes = {d.probe for d in drifts}
        self.assertEqual(drift_probes, {"p_rc", "p_aux", "p_ovr_bad"})
        diff_probes = {e["probe"] for e in expected_diffs}
        self.assertEqual(diff_probes, {"p_allow", "p_ovr_ok", "fchmodat2_empty_path_atfdcwd"})

        bad_fc2 = {
            "native": {"fchmodat2_empty_path_atfdcwd": ProbeObs(0, "-")},
            "fast": {"fchmodat2_empty_path_atfdcwd": ProbeObs(0, "-")},
        }
        bad_drifts, _ = diff_oracle.compare_mode_results(
            bad_fc2,
            baseline_mode="native",
            mode_overrides={
                ("fchmodat2_empty_path_atfdcwd", "fast"): (ProbeObs(-9, "-"), "F-02 hardening"),
            },
        )
        self.assertEqual({d.probe for d in bad_drifts}, {"fchmodat2_empty_path_atfdcwd"})

    def test_mypy_catches_optional_str_in_cmd_list(self):
        if importlib.util.find_spec("mypy") is None:
            self.skipTest("mypy package not installed in this environment")
        snippet = (
            "def build_cmd(ip_arg: str | None, orig_ip: str | None) -> list[str]:\n"
            "    vnet_ip = ip_arg or orig_ip\n"
            "    cmd = ['vroot', '--ip', vnet_ip]\n"
            "    return cmd\n"
        )
        with tempfile.TemporaryDirectory(prefix="vroot_mypy_test_") as td:
            p = Path(td) / "repro_optional_ip.py"
            p.write_text(snippet, encoding="utf-8")
            r = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "mypy",
                    "--config-file",
                    str(REPO_ROOT / "pyproject.toml"),
                    str(p),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertNotEqual(r.returncode, 0, "mypy unexpectedly accepted Optional[str] inside list[str]")
        self.assertIn("str | None", r.stdout + r.stderr)
