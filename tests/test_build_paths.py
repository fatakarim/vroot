#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for host-path containment during `vrun build`.
# Run with: python3 -m unittest discover -s tests -p 'test_*.py' -v
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_STORE = tempfile.mkdtemp(prefix="vroot-build-tests-")
os.environ["VROOT_STORE_DIR"] = TEST_STORE
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


class BuildPathTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="vroot-build-", dir=TEST_STORE))
        self.rootfs = self.base / "rootfs"
        self.rootfs.mkdir()
        self.ctx = self.base / "context"
        self.ctx.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.secret = self.outside / "secret.txt"
        self.secret.write_text("TOP SECRET")
        self.src = self.ctx / "app.txt"
        self.src.write_text("hello\n")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_destination_traversal_is_rejected(self):
        with self.assertRaises(RuntimeError):
            vrun.copy_into_rootfs(self.src, self.rootfs, "/../../outside/pwned.txt")
        self.assertFalse((self.outside / "pwned.txt").exists())

    def test_internal_dotdot_is_normalized_inside_rootfs(self):
        vrun.copy_into_rootfs(self.src, self.rootfs, "/app/../renamed.txt")
        self.assertEqual((self.rootfs / "renamed.txt").read_text(), "hello\n")

    def test_workdir_cannot_escape_rootfs(self):
        with self.assertRaises(RuntimeError):
            vrun._guest_host_path(self.rootfs, "/../../tmp", "WORKDIR")
        self.assertEqual(vrun._guest_host_path(self.rootfs, "/app/../work", "WORKDIR"), self.rootfs / "work")

    def test_context_source_escape_is_rejected(self):
        with self.assertRaises(RuntimeError):
            vrun._resolve_copy_source(self.ctx, "../outside/secret.txt", False)
        with self.assertRaises(RuntimeError):
            vrun._resolve_copy_source(self.ctx, "sub/../../outside/secret.txt", False)

    def test_stage_source_escape_is_rejected(self):
        with self.assertRaises(RuntimeError):
            vrun._resolve_copy_source(self.ctx, "../../etc/passwd", True)

    def test_regular_source_and_destination_still_work(self):
        sp = vrun._resolve_copy_source(self.ctx, "app.txt", False)
        vrun.copy_into_rootfs(sp, self.rootfs, "/opt/app/app.txt")
        self.assertEqual((self.rootfs / "opt" / "app" / "app.txt").read_text(), "hello\n")

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlink_source_is_copied_as_link_not_dereferenced(self):
        link = self.ctx / "secret-link"
        os.symlink(str(self.secret), link)
        sp = vrun._resolve_copy_source(self.ctx, "secret-link", False)
        vrun.copy_into_rootfs(sp, self.rootfs, "/opt/secret-link")
        copied = self.rootfs / "opt" / "secret-link"
        self.assertTrue(copied.is_symlink())
        self.assertEqual(os.readlink(copied), str(self.secret))

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlinked_destination_dir_cannot_redirect_copy(self):
        (self.rootfs / "app").symlink_to(self.outside, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            vrun.copy_into_rootfs(self.src, self.rootfs, "/app/pwned.txt")
        self.assertFalse((self.outside / "pwned.txt").exists())


def tearDownModule():
    shutil.rmtree(TEST_STORE, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
