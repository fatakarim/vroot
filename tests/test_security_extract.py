#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Security regression tests for untrusted OCI layers and checkpoint bundles.
# Run with: python3 -m unittest discover -s tests -p 'test_*.py' -v
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_STORE = tempfile.mkdtemp(prefix="vroot-sec-tests-")
os.environ["VROOT_STORE_DIR"] = TEST_STORE
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


def _add_member(tf, name, kind="file", data=b"", linkname="", mode=0o644):
    ti = tarfile.TarInfo(name)
    ti.mode = mode
    if kind == "file":
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    elif kind == "dir":
        ti.type = tarfile.DIRTYPE
        tf.addfile(ti)
    elif kind == "sym":
        ti.type = tarfile.SYMTYPE
        ti.linkname = linkname
        tf.addfile(ti)
    elif kind == "lnk":
        ti.type = tarfile.LNKTYPE
        ti.linkname = linkname
        tf.addfile(ti)
    elif kind == "fifo":
        ti.type = tarfile.FIFOTYPE
        tf.addfile(ti)
    else:
        raise AssertionError(f"unknown member kind: {kind}")


def _write_tar(path, entries, mode="w"):
    with tarfile.open(path, mode) as tf:
        for entry in entries:
            _add_member(tf, **entry)
    return path


class SafeTarPathTests(unittest.TestCase):
    def test_preserves_dotfiles_and_whiteouts(self):
        self.assertEqual(vrun._safe_tar_rel(".bashrc"), ".bashrc")
        self.assertEqual(vrun._safe_tar_rel("./.profile"), ".profile")
        self.assertEqual(vrun._safe_tar_rel(".wh.foo"), ".wh.foo")
        self.assertEqual(vrun._safe_tar_rel(".wh..wh..opq"), ".wh..wh..opq")
        self.assertEqual(vrun._safe_tar_rel("./etc/passwd"), "etc/passwd")

    def test_rejects_traversal_and_absolute_paths(self):
        for bad in ("../x", "/etc/passwd", "a/../../x", "a\\..\\x", "C:/x", "a\x00b"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                vrun._safe_tar_rel(bad)

    def test_path_within_requires_component_boundary(self):
        base = Path(tempfile.mkdtemp(prefix="vroot-within-", dir=TEST_STORE))
        try:
            root = base / "rootfs"
            root.mkdir()
            sibling = base / "rootfs-evil"
            sibling.mkdir()
            self.assertTrue(vrun._path_within(root, root / "usr"))
            self.assertFalse(vrun._path_within(root, sibling))
            self.assertFalse(vrun._path_within(root, base / ".." / "outside"))
        finally:
            shutil.rmtree(base, ignore_errors=True)


class OciLayerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="vroot-layer-", dir=TEST_STORE))
        self.rootfs = self.base / "rootfs"
        self.rootfs.mkdir()
        (self.rootfs / "usr").mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.secret = self.outside / "secret.txt"
        self.secret.write_text("TOP SECRET")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def layer(self, entries, name="layer.tar"):
        return _write_tar(self.base / name, entries)

    def test_whiteout_cannot_delete_outside_rootfs(self):
        canary = self.outside / "canary.txt"
        canary.write_text("keep")
        layer = self.layer([{"name": "usr/../../outside/.wh..wh..opq", "kind": "file"}])
        with self.assertRaises(RuntimeError):
            vrun.extract_oci_layer(layer, self.rootfs)
        self.assertTrue(canary.exists())
        self.assertTrue(self.secret.exists())

    def test_single_whiteout_cannot_delete_outside_rootfs(self):
        layer = self.layer([{"name": "usr/../../outside/.wh.secret.txt", "kind": "file"}])
        with self.assertRaises(RuntimeError):
            vrun.extract_oci_layer(layer, self.rootfs)
        self.assertTrue(self.secret.exists())

    def test_root_whiteout_is_applied_without_leaking_marker(self):
        (self.rootfs / "foo").write_text("old")
        layer = self.layer([{"name": ".wh.foo", "kind": "file"}])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.rootfs / "foo").exists())
        self.assertFalse((self.rootfs / "wh.foo").exists())

    def test_root_dotfile_keeps_its_name(self):
        layer = self.layer([{"name": ".bashrc", "kind": "file", "data": b"export X=1\n"}])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertTrue((self.rootfs / ".bashrc").exists())
        self.assertFalse((self.rootfs / "bashrc").exists())

    def test_root_opaque_whiteout_is_applied(self):
        (self.rootfs / "old").write_text("old")
        layer = self.layer([
            {"name": ".wh..wh..opq", "kind": "file"},
            {"name": "new", "kind": "file", "data": b"new"},
        ])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.rootfs / "old").exists())
        self.assertTrue((self.rootfs / "new").exists())
        self.assertFalse((self.rootfs / "wh..wh..opq").exists())

    def test_subdir_opaque_whiteout_is_applied(self):
        (self.rootfs / "dir").mkdir()
        (self.rootfs / "dir" / "old").write_text("old")
        layer = self.layer([
            {"name": "dir/.wh..wh..opq", "kind": "file"},
            {"name": "dir/new", "kind": "file", "data": b"new"},
        ])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.rootfs / "dir" / "old").exists())
        self.assertTrue((self.rootfs / "dir" / "new").exists())

    def test_hardlink_to_outside_is_rejected(self):
        layer = self.layer([
            {"name": "usr/leak.txt", "kind": "lnk", "linkname": "usr/../../outside/secret.txt"},
        ])
        with self.assertRaises(RuntimeError):
            vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.rootfs / "usr" / "leak.txt").exists())
        self.assertTrue(self.secret.exists())

    def test_hardlink_inside_rootfs_still_works(self):
        layer = self.layer([
            {"name": "usr/target.txt", "kind": "file", "data": b"payload"},
            {"name": "usr/link.txt", "kind": "lnk", "linkname": "usr/target.txt"},
        ])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertEqual((self.rootfs / "usr" / "link.txt").read_text(), "payload")

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlink_parent_cannot_redirect_write(self):
        layer = self.layer([
            {"name": "usr/escape", "kind": "sym", "linkname": str(self.outside)},
            {"name": "usr/escape/pwned.txt", "kind": "file", "data": b"pwned"},
        ])
        with self.assertRaises(RuntimeError):
            vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.outside / "pwned.txt").exists())

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_whiteout_can_remove_symlink_pointing_outside(self):
        os.symlink(str(self.outside), self.rootfs / "usr" / "link")
        layer = self.layer([{"name": "usr/.wh.link", "kind": "file"}])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.rootfs / "usr" / "link").exists())
        self.assertTrue(self.outside.exists())

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_directory_member_replaces_symlink_without_chmod_target(self):
        os.symlink(str(self.outside), self.rootfs / "usr" / "dirlink")
        before = stat.S_IMODE(self.outside.stat().st_mode)
        layer = self.layer([{"name": "usr/dirlink", "kind": "dir", "mode": 0o700}])
        vrun.extract_oci_layer(layer, self.rootfs)
        replacement = self.rootfs / "usr" / "dirlink"
        self.assertTrue(replacement.is_dir())
        self.assertFalse(replacement.is_symlink())
        self.assertEqual(stat.S_IMODE(self.outside.stat().st_mode), before)

    @unittest.skipIf(os.name == "nt", "POSIX mode bits only")
    def test_setuid_and_sticky_bits_are_preserved(self):
        layer = self.layer([
            {"name": "tmp", "kind": "dir", "mode": 0o1777},
            {"name": "bin/su", "kind": "file", "data": b"binary", "mode": 0o4755},
        ])
        vrun.extract_oci_layer(layer, self.rootfs)
        self.assertEqual(stat.S_IMODE((self.rootfs / "tmp").stat().st_mode), 0o1777)
        self.assertEqual(stat.S_IMODE((self.rootfs / "bin" / "su").stat().st_mode), 0o4755)

    def test_absolute_member_is_rejected(self):
        layer = self.layer([{"name": "/etc/passwd", "kind": "file", "data": b"x"}])
        with self.assertRaises(RuntimeError):
            vrun.extract_oci_layer(layer, self.rootfs)
        self.assertFalse((self.rootfs / "etc" / "passwd").exists())


class CheckpointBundleSecurityTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="vroot-bundle-", dir=TEST_STORE))
        self.checkpoints = self.base / "checkpoints"
        self.images = self.base / "images"
        self.checkpoints.mkdir()
        self.images.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.secret = self.outside / "secret.txt"
        self.secret.write_text("TOP SECRET")
        self._orig_ck = vrun.CHECKPOINTS_DIR
        self._orig_img = vrun.IMAGES_DIR
        vrun.CHECKPOINTS_DIR = self.checkpoints
        vrun.IMAGES_DIR = self.images

    def tearDown(self):
        vrun.CHECKPOINTS_DIR = self._orig_ck
        vrun.IMAGES_DIR = self._orig_img
        shutil.rmtree(self.base, ignore_errors=True)

    def bundle(self, entries, name="bundle.tar.gz"):
        return _write_tar(self.base / name, entries, mode="w:gz")

    def test_unsafe_member_name_is_rejected(self):
        bundle = self.bundle([{"name": "../evil", "kind": "file", "data": b"x"}])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-unsafe")
        self.assertFalse((self.base / "evil").exists())

    def test_hardlink_escape_is_rejected(self):
        bundle = self.bundle([
            {"name": "leak", "kind": "lnk", "linkname": "../outside/secret.txt"},
        ])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-hardlink")
        self.assertTrue(self.secret.exists())
        self.assertFalse((self.checkpoints / "ck-hardlink" / "leak").exists())

    def test_special_file_is_rejected(self):
        bundle = self.bundle([{"name": "pipe", "kind": "fifo"}])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-fifo")

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlink_parent_cannot_redirect_write(self):
        bundle = self.bundle([
            {"name": "sub", "kind": "sym", "linkname": str(self.outside)},
            {"name": "sub/pwned.txt", "kind": "file", "data": b"pwned"},
        ])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-symlink")
        self.assertFalse((self.outside / "pwned.txt").exists())

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_control_file_symlink_is_rejected(self):
        bundle = self.bundle([
            {"name": "state.json", "kind": "sym", "linkname": str(self.outside / "secret.txt")},
        ])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-state-link")
        self.assertEqual(self.secret.read_text(), "TOP SECRET")

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_control_dir_symlink_is_rejected(self):
        bundle = self.bundle([
            {"name": "upper", "kind": "sym", "linkname": str(self.outside)},
        ])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-upper-link")
        self.assertTrue(self.outside.is_dir())

    def test_regular_files_extract_inside_checkpoint_dir(self):
        bundle = self.bundle([
            {"name": "upper/etc/hello", "kind": "file", "data": b"hello\n"},
        ])
        ckdir = vrun.unpack_checkpoint_bundle(bundle, "ck-safe")
        self.assertEqual((ckdir / "upper" / "etc" / "hello").read_text(), "hello\n")

    def test_imported_bundle_drops_untrusted_host_binds(self):
        rf = self.images / "library_fake__latest" / "rootfs"
        rf.mkdir(parents=True)
        state = {
            "image": "fake:latest",
            "rootfs": str(rf),
            "user_volumes": ["/:/host", "/home:/home"],
            "volumes": ["/:/host"],
        }
        bundle = self.bundle([
            {"name": "state.json", "kind": "file", "data": json.dumps(state).encode()},
        ])
        ckdir = vrun.unpack_checkpoint_bundle(bundle, "ck-vols")
        st = json.loads((ckdir / "state.json").read_text())
        self.assertEqual(st["rootfs"], str(rf.resolve()))
        self.assertEqual(st["user_volumes"], [])
        self.assertEqual(st["volumes"], [])

    def test_imported_bundle_rejects_rootfs_outside_store(self):
        state = {"image": "", "rootfs": str(self.outside)}
        bundle = self.bundle([
            {"name": "state.json", "kind": "file", "data": json.dumps(state).encode()},
        ])
        with self.assertRaises(RuntimeError):
            vrun.unpack_checkpoint_bundle(bundle, "ck-rootfs")

    def test_imported_bundle_drops_loader_env(self):
        rf = self.images / "library_fake__latest" / "rootfs"
        rf.mkdir(parents=True)
        state = {
            "image": "fake:latest",
            "rootfs": str(rf),
            "env": {"LD_PRELOAD": "/tmp/evil.so", "PATH": "/bin", "APP_MODE": "prod"},
        }
        bundle = self.bundle([
            {"name": "state.json", "kind": "file", "data": json.dumps(state).encode()},
        ])
        ckdir = vrun.unpack_checkpoint_bundle(bundle, "ck-env")
        st = json.loads((ckdir / "state.json").read_text())
        self.assertEqual(st["env"], {"PATH": "/bin", "APP_MODE": "prod"})

    def test_imported_bundle_drops_malformed_env(self):
        rf = self.images / "library_fake__latest" / "rootfs"
        rf.mkdir(parents=True)
        state = {"image": "fake:latest", "rootfs": str(rf), "env": ["LD_PRELOAD=/tmp/x"]}
        bundle = self.bundle([
            {"name": "state.json", "kind": "file", "data": json.dumps(state).encode()},
        ])
        ckdir = vrun.unpack_checkpoint_bundle(bundle, "ck-bad-env")
        st = json.loads((ckdir / "state.json").read_text())
        self.assertNotIn("env", st)

    def test_sanitize_imported_env_unit(self):
        clean, dropped = vrun._sanitize_imported_env({
            "ld_preload": "/tmp/x",
            "HOME": "/root",
            "TMPDIR": "/home/user/.ssh",
        })
        self.assertEqual(clean, {"HOME": "/root"})
        self.assertEqual(sorted(dropped), ["TMPDIR", "ld_preload"])


def tearDownModule():
    shutil.rmtree(TEST_STORE, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
