#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for v4.0.1 digest image refs and vgpud cleanup on prune.
# Run with: python3 -m unittest discover -s tests -p 'test_*.py' -v
import argparse
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


class DigestImageRefTests(unittest.TestCase):
    def test_digest_ref_roundtrips_through_parser(self):
        tag = "sha256:" + "a" * 64
        stored = vrun.format_image_ref("library/alpine", tag)
        self.assertEqual(stored, f"library/alpine@{tag}")
        self.assertEqual(vrun.parse_image_ref(stored), ("library/alpine", tag))
        self.assertEqual(vrun.parse_image_ref(f"ghcr.io/acme/app@{tag}"), ("ghcr.io/acme/app", tag))

    def test_colon_joined_digest_is_not_a_valid_state_ref(self):
        """v4.0.1 stored library/alpine:sha256:<hex>, which parses as repo ...:sha256."""
        tag = "sha256:" + "b" * 64
        broken = f"library/alpine:{tag}"
        self.assertNotEqual(vrun.parse_image_ref(broken), ("library/alpine", tag))


class PruneVgpuCleanupTests(unittest.TestCase):
    def setUp(self):
        self.store = Path(tempfile.mkdtemp(prefix="vroot-v401-tests-"))
        for attr, sub in (
            ("STORE_DIR", self.store),
            ("BLOBS_DIR", self.store / "blobs"),
            ("CONTAINERS_DIR", self.store / "containers"),
            ("SNAPSHOTS_DIR", self.store / "snapshots"),
        ):
            p = mock.patch.object(vrun, attr, sub)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        shutil.rmtree(self.store, ignore_errors=True)

    def test_prune_removes_stale_vgpu_runtime_dir(self):
        cname = "prune-vgpu-test"
        cdir = vrun.CONTAINERS_DIR / cname
        cdir.mkdir(parents=True, exist_ok=True)
        vdir = Path(tempfile.mkdtemp(prefix="vg-", dir=tempfile.gettempdir()))
        (vdir / "token").write_text("stale", encoding="utf-8")
        (cdir / "state.json").write_text(json.dumps({
            "name": cname,
            "pid": 0,
            "vgpud_pid": 0,
            "vgpu_dir": str(vdir),
        }), encoding="utf-8")

        vrun.cmd_prune(argparse.Namespace(snapshots=False))

        self.assertFalse(cdir.exists())
        self.assertFalse(vdir.exists())


if __name__ == "__main__":
    unittest.main()
