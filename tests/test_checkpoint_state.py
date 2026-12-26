#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for untrusted checkpoint state injection (V13).
# Run with: python3 -m unittest discover -s tests -p 'test_*.py' -v
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


class CheckpointStateInjectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vroot-ckpt-state-"))
        self.store = self.tmp / "store"
        self.store.mkdir()
        p_store = mock.patch.object(vrun, "STORE_DIR", self.store)
        p_store.start()
        self.addCleanup(p_store.stop)
        self.images = self.tmp / "images"
        self.ckpts = self.tmp / "checkpoints"
        self.images.mkdir()
        self.ckpts.mkdir()
        (self.images / "rootfs").mkdir()
        self.victim = self.tmp / "victim"
        self.victim.mkdir()
        (self.victim / "keep.txt").write_text("keep", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _bundle(self, state):
        path = self.tmp / "evil.vckpt.tar.gz"
        payload = json.dumps(state).encode("utf-8")
        with tarfile.open(path, "w:gz") as tf:
            info = tarfile.TarInfo("state.json")
            info.size = len(payload)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
        return path

    def test_import_drops_vgpu_runtime_handles(self):
        state = {
            "image": "alpine:latest",
            "rootfs": str(self.images / "rootfs"),
            "pid": 4242,
            "watch_pid": 4243,
            "vgpud_pid": os.getpid(),
            "vgpu_dir": str(self.victim),
        }
        with mock.patch.object(vrun, "IMAGES_DIR", self.images), \
             mock.patch.object(vrun, "CHECKPOINTS_DIR", self.ckpts):
            ckdir = vrun.unpack_checkpoint_bundle(self._bundle(state), "evil")
        imported = json.loads((ckdir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(imported.get("vgpud_pid"), 0)
        self.assertEqual(imported.get("vgpu_dir"), "")
        self.assertNotIn("pid", imported)
        self.assertNotIn("watch_pid", imported)
        self.assertTrue((self.victim / "keep.txt").is_file())

    def test_cleanup_refuses_vgpu_dir_outside_host_runtime_roots(self):
        vrun._cleanup_container_vgpu({"vgpud_pid": 0, "vgpu_dir": str(self.victim)})
        self.assertTrue((self.victim / "keep.txt").is_file())

    def test_cleanup_removes_vgpu_dir_under_store(self):
        vdir = Path(tempfile.mkdtemp(prefix="vg-", dir=tempfile.gettempdir()))
        (vdir / "token").write_text("stale", encoding="utf-8")
        vrun._cleanup_container_vgpu({"vgpud_pid": 0, "vgpu_dir": str(vdir)})
        self.assertFalse(vdir.exists())

    def test_strip_imported_runtime_state(self):
        state = {
            "pid": 1,
            "watch_pid": 2,
            "vgpud_pid": 3,
            "vgpu_dir": "/tmp/x",
            "image": "alpine",
        }
        vrun._strip_imported_runtime_state(state)
        self.assertEqual(state["vgpud_pid"], 0)
        self.assertEqual(state["vgpu_dir"], "")
        self.assertNotIn("pid", state)
        self.assertNotIn("watch_pid", state)
        self.assertEqual(state["image"], "alpine")


if __name__ == "__main__":
    unittest.main()
