#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Tests for PR #50: Cross-image storage deduplication & compact kernel-4.19 test helper."""

import argparse
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import test_419  # noqa: E402
import vrun  # noqa: E402

VROOT_BIN = REPO_ROOT / "vroot"


DEDUP_PROBE_C = r"""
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
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }

enum {
    AT_FDCWD = -100,
    AT_SYMLINK_NOFOLLOW = 0x100,
    NR_close = 57,
    NR_getdents64 = 61,
    NR_lseek = 62,
    NR_read = 63,
    NR_write = 64,
    NR_newfstatat = 79,
    NR_exit_group = 94,
    NR_nanosleep = 101,
    NR_munmap = 215,
    NR_mmap = 222,
    NR_openat = 56,
    O_RDONLY = 0,
    O_WRONLY = 1,
    O_CREAT = 0100,
    O_TRUNC = 01000,
    O_APPEND = 02000,
    O_DIRECTORY = 040000,
    SEEK_SET = 0,
    PROT_READ = 1,
    MAP_SHARED = 1,
    S_IFMT = 0170000,
    S_IFREG = 0100000,
    S_IFLNK = 0120000,
};

struct v_timespec_k {
    long tv_sec;
    long tv_nsec;
};

struct linux_dirent64_k {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

__attribute__((used)) static volatile const uint8_t k_dedup_pad[4096] = { 0x56, 0x52, 0x4f, 0x4f, 0x54 };

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == '\0' && *b == '\0';
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

static int check_fake_dir(const char *dpath, int base_err) {
    int dfd = (int)sc4(NR_openat, AT_FDCWD, (long)dpath, O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) return base_err;
    char dbuf[1024];
    int saw_fake_lnk = 0;
    for (;;) {
        long n = sc3(NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct linux_dirent64_k *d = (struct linux_dirent64_k *)(dbuf + pos);
            if (streq(d->d_name, "fake_ptr")) {
                if (d->d_type != 10 /* DT_LNK */) {
                    sc1(NR_close, dfd);
                    return base_err + 1;
                }
                saw_fake_lnk = 1;
            }
            pos += d->d_reclen;
        }
    }
    sc1(NR_close, dfd);
    return saw_fake_lnk ? 0 : (base_err + 2);
}

__attribute__((used)) static void main_entry(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = (argc >= 2) ? argv[1] : "check";
    if (k_dedup_pad[0] != 0x56) sc1(NR_exit_group, 19);

    if (streq(mode, "ro_write")) {
        int fd = (int)sc4(NR_openat, AT_FDCWD, (long)"/usr/share/data.bin", O_WRONLY | O_APPEND, 0);
        if (fd >= 0) {
            sc1(NR_close, fd);
            sc1(NR_exit_group, 20);
        }
        sc1(NR_exit_group, 0);
    }

    if (streq(mode, "check_fake_symlinks")) {
        const char *dedup_ptr = (argc >= 3) ? argv[2] : "";
        int dfd = (int)sc4(NR_openat, AT_FDCWD, (long)dedup_ptr, O_RDONLY, 0);
        if (dfd >= 0) {
            sc1(NR_close, dfd);
            sc1(NR_exit_group, 30);
        }
        int e1 = check_fake_dir("/bind_dir", 31);
        if (e1 != 0) sc1(NR_exit_group, e1);
        int e2 = check_fake_dir("/upper_only", 34);
        if (e2 != 0) sc1(NR_exit_group, e2);
        sc3(NR_write, 1, (long)"FAKE_SYM_OK\n", 12);
        sc1(NR_exit_group, 0);
    }

    if (streq(mode, "ckpt_dedup")) {
        const char *dedup_ptr = (argc >= 3) ? argv[2] : "";
        int dfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/usr/share/data.bin", O_RDONLY, 0);
        if (dfd < 0) sc1(NR_exit_group, 40);
        char pre[8];
        if (sc3(NR_read, dfd, (long)pre, 4) != 4 || pre[0] != 'D') sc1(NR_exit_group, 41);
        if (sc3(NR_lseek, dfd, 4096, SEEK_SET) != 4096) sc1(NR_exit_group, 42);
        long m = sc6(NR_mmap, 0, 8192, PROT_READ, MAP_SHARED, dfd, 0);
        if (m < 0 && m > -4096) sc1(NR_exit_group, 43);
        volatile const unsigned char *mp = (volatile const unsigned char *)(uintptr_t)m;
        if (mp[0] != 'D' || mp[4096] != 'D') sc1(NR_exit_group, 44);

        int rdy = (int)sc4(NR_openat, AT_FDCWD, (long)"/tmp/dedup_ckpt_ready", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (rdy < 0) sc1(NR_exit_group, 45);
        sc3(NR_write, rdy, (long)"1", 1);
        sc1(NR_close, rdy);

        struct v_timespec_k ts = { 0, 20000000L };
        for (;;) {
            int gfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/tmp/dedup_ckpt_go", O_RDONLY, 0);
            if (gfd >= 0) {
                sc1(NR_close, gfd);
                break;
            }
            sc3(NR_nanosleep, (long)&ts, 0, 0);
        }

        char post[8];
        if (sc3(NR_read, dfd, (long)post, 4) != 4 || post[0] != 'D' || post[3] != 'D') {
            sc1(NR_exit_group, 46);
        }
        if (mp[0] != 'D' || mp[4096] != 'D') sc1(NR_exit_group, 47);

        int bad_fd = (int)sc4(NR_openat, AT_FDCWD, (long)dedup_ptr, O_RDONLY, 0);
        if (bad_fd >= 0) {
            sc1(NR_close, bad_fd);
            sc1(NR_exit_group, 48);
        }
        sc3(NR_munmap, m, 8192, 0);
        sc1(NR_close, dfd);
        sc3(NR_write, 1, (long)"CKPT_DEDUP_OK\n", 14);
        sc1(NR_exit_group, 0);
    }

    uint8_t stbuf[128];
    if (sc4(NR_newfstatat, AT_FDCWD, (long)"/usr/share/data.bin", (long)stbuf, AT_SYMLINK_NOFOLLOW) != 0) {
        sc1(NR_exit_group, 11);
    }
    uint32_t st_mode = *(uint32_t *)(stbuf + 16);
    uint64_t st_size = *(uint64_t *)(stbuf + 48);
    if ((st_mode & S_IFMT) != S_IFREG || (st_mode & 0777) != 0644 || st_size != 8192) {
        sc1(NR_exit_group, 12);
    }

    int dfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/usr/share", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) sc1(NR_exit_group, 13);
    char dbuf[1024];
    int saw_data_reg = 0;
    for (;;) {
        long n = sc3(NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct linux_dirent64_k *d = (struct linux_dirent64_k *)(dbuf + pos);
            if (streq(d->d_name, "data.bin") && d->d_type == 8) {
                saw_data_reg = 1;
            }
            pos += d->d_reclen;
        }
    }
    sc1(NR_close, dfd);
    if (!saw_data_reg) sc1(NR_exit_group, 14);

    int wfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/usr/share/data.bin", O_WRONLY | O_APPEND, 0);
    if (wfd < 0) sc1(NR_exit_group, 15);
    sc3(NR_write, wfd, (long)"COW!", 4);
    sc1(NR_close, wfd);

    int rfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/usr/share/data.bin", O_RDONLY, 0);
    if (rfd < 0) sc1(NR_exit_group, 16);
    char tail[8];
    long total = 0;
    for (;;) {
        char buf[256];
        long nr = sc3(NR_read, rfd, (long)buf, sizeof(buf));
        if (nr <= 0) break;
        for (long i = 0; i < nr; i++) {
            if (total + i >= 8192 && (total + i - 8192) < 4) {
                tail[total + i - 8192] = buf[i];
            }
        }
        total += nr;
    }
    sc1(NR_close, rfd);
    if (total != 8196 || tail[0] != 'C' || tail[1] != 'O' || tail[2] != 'W' || tail[3] != '!') {
        sc1(NR_exit_group, 17);
    }
    sc3(NR_write, 1, (long)"DEDUP_OK\n", 9);
    sc1(NR_exit_group, 0);
}
"""


def _compile_probe(out_bin: Path) -> bool:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc or not VROOT_BIN.exists():
        return False
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(DEDUP_PROBE_C, encoding="utf-8")
    cmd = [cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector", str(c_path), "-o", str(out_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    c_path.unlink(missing_ok=True)
    return r.returncode == 0 and out_bin.exists()


def _make_layer_tar_gz(dest: Path, entries: list[tuple[str, bytes | str, int, str]]) -> str:
    """Create deterministic tar.gz layer where each entry is (arcname, data_or_link, mode, kind)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for arcname, payload, mode, kind in entries:
            ti = tarfile.TarInfo(name=arcname)
            ti.mode = mode
            if kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(payload)
                tf.addfile(ti)
            else:
                raw = payload if isinstance(payload, bytes) else payload.encode("utf-8")
                ti.type = tarfile.REGTYPE
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
    raw_tar = buf.getvalue()
    dest.write_bytes(raw_tar)
    return "sha256:" + hashlib.sha256(raw_tar).hexdigest()


class TestCrossImageStorageDedup(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="vr_dedup_"))
        self.store = self.td / "store"
        self.blobs = self.store / "blobs"
        self.images = self.store / "images"
        self.containers = self.store / "containers"
        self.snapshots = self.store / "snapshots"
        self.dedup = self.store / "dedup"
        for d in (self.blobs, self.images, self.containers, self.snapshots):
            d.mkdir(parents=True, exist_ok=True)
        self.patches = [
            mock.patch.object(vrun, "STORE_DIR", self.store),
            mock.patch.object(vrun, "BLOBS_DIR", self.blobs),
            mock.patch.object(vrun, "IMAGES_DIR", self.images),
            mock.patch.object(vrun, "CONTAINERS_DIR", self.containers),
            mock.patch.object(vrun, "SNAPSHOTS_DIR", self.snapshots),
            mock.patch.object(vrun, "DEDUP_DIR", self.dedup),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.td, ignore_errors=True)

    def _populate_image(self, repo: str, tag: str, extra_unique: bytes) -> Path:
        key = vrun.image_key(repo, tag)
        img_dir = self.images / key
        rf = img_dir / "rootfs"
        (rf / "usr" / "bin").mkdir(parents=True, exist_ok=True)
        (rf / "usr" / "share").mkdir(parents=True, exist_ok=True)
        (rf / "etc").mkdir(parents=True, exist_ok=True)

        shared_exec = b"\x7fELF" + b"A" * 8188  # 8192 B, 0755
        shared_data = b"SHARED_DATA_" * 1024    # 12288 B, 0644
        # Same content as shared_data but different mode (0755 vs 0644) -> must NOT share pool entry!
        (rf / "usr" / "bin" / "app").write_bytes(shared_exec)
        os.chmod(rf / "usr" / "bin" / "app", 0o755)
        (rf / "usr" / "share" / "shared.dat").write_bytes(shared_data)
        os.chmod(rf / "usr" / "share" / "shared.dat", 0o644)
        (rf / "usr" / "bin" / "shared_exec").write_bytes(shared_data)
        os.chmod(rf / "usr" / "bin" / "shared_exec", 0o755)
        # Small <4 KiB file -> must stay untouched
        (rf / "etc" / "tiny.conf").write_bytes(b"small=1\n" * 16)
        os.chmod(rf / "etc" / "tiny.conf", 0o644)
        # Image-unique large file -> freed only when this image is removed
        (rf / "usr" / "share" / "unique.dat").write_bytes(extra_unique)
        os.chmod(rf / "usr" / "share" / "unique.dat", 0o644)
        # Regular guest symlink -> preserved untouched
        os.symlink("/usr/bin/app", rf / "usr" / "bin" / "app-link")

        (img_dir / "meta.json").write_text(
            json.dumps({"ref": f"{repo}:{tag}", "config": {"Cmd": ["/usr/bin/app"]}}),
            encoding="utf-8",
        )
        return rf

    def test_cross_image_symlink_dedup_modes_idempotency_and_rmi_gc(self):
        rf_a = self._populate_image("library/app_a", "v1", b"UNIQUE_A_" * 1024)
        rf_b = self._populate_image("library/app_b", "v1", b"UNIQUE_B_" * 1024)

        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "symlink"}):
            # Dry-run must not mutate files or create pool entries
            dry_stats = vrun.deduplicate_all_images(dry_run=True)
            self.assertGreater(dry_stats["saved_bytes"], 0)
            self.assertFalse(self.dedup.exists())
            self.assertFalse((rf_a / "usr" / "bin" / "app").is_symlink())

            # Real prune --dedup deduplicates across both images
            vrun.cmd_prune(argparse.Namespace(snapshots=False, dedup=True, dry_run=False))
            self.assertTrue((rf_a / "usr" / "bin" / "app").is_symlink())
            self.assertTrue((rf_b / "usr" / "bin" / "app").is_symlink())
            tgt_a = os.readlink(rf_a / "usr" / "bin" / "app")
            tgt_b = os.readlink(rf_b / "usr" / "bin" / "app")
            self.assertEqual(tgt_a, tgt_b)
            self.assertTrue(tgt_a.startswith("/.vroot_dedup/"))

            # Permission separation: 0644 vs 0755 with identical bytes must map to distinct pool keys
            tgt_644 = os.readlink(rf_a / "usr" / "share" / "shared.dat")
            tgt_755 = os.readlink(rf_a / "usr" / "bin" / "shared_exec")
            self.assertNotEqual(tgt_644, tgt_755)
            self.assertTrue(tgt_644.endswith("_0644"))
            self.assertTrue(tgt_755.endswith("_0755"))
            rel_644 = vrun._parse_dedup_pointer(tgt_644)
            rel_755 = vrun._parse_dedup_pointer(tgt_755)
            assert rel_644 is not None and rel_755 is not None
            self.assertEqual(os.lstat(self.dedup / rel_644).st_mode & 0o7777, 0o644)
            self.assertEqual(os.lstat(self.dedup / rel_755).st_mode & 0o7777, 0o755)

            # Small file (< 4 KiB) and normal guest symlink must remain untouched
            self.assertFalse((rf_a / "etc" / "tiny.conf").is_symlink())
            self.assertTrue(stat.S_ISREG(os.lstat(rf_a / "etc" / "tiny.conf").st_mode))
            self.assertEqual(os.readlink(rf_a / "usr" / "bin" / "app-link"), "/usr/bin/app")

            # Idempotent re-run: 0 additional deduped files, 0 extra bytes saved
            second = vrun.deduplicate_all_images(dry_run=False)
            self.assertEqual(second["deduped_files"], 0)
            self.assertEqual(second["saved_bytes"], 0)
            self.assertGreaterEqual(second["already_deduped"], 8)

            # Remove image A: image A's unique pool entry is reclaimed, shared entries stay valid for image B!
            rel_uniq_a = vrun._parse_dedup_pointer(os.readlink(rf_a / "usr" / "share" / "unique.dat"))
            rel_uniq_b = vrun._parse_dedup_pointer(os.readlink(rf_b / "usr" / "share" / "unique.dat"))
            rel_shared = vrun._parse_dedup_pointer(tgt_b)
            assert rel_uniq_a and rel_uniq_b and rel_shared
            vrun.cmd_rmi(argparse.Namespace(names=["app_a:v1"], force=False))
            self.assertFalse((self.dedup / rel_uniq_a).exists())
            self.assertTrue((self.dedup / rel_uniq_b).exists())
            self.assertTrue((self.dedup / rel_shared).exists())

            # Remove image B: shared + unique B pool entries are all reclaimed
            vrun.cmd_rmi(argparse.Namespace(names=["app_b:v1"], force=False))
            self.assertFalse((self.dedup / rel_shared).exists())
            self.assertFalse((self.dedup / rel_uniq_b).exists())

    def test_hardlink_mode_when_supported_or_mocked(self):
        rf_a = self._populate_image("library/hl_a", "v1", b"HLA_" * 2048)
        rf_b = self._populate_image("library/hl_b", "v1", b"HLB_" * 2048)
        detected = vrun._detect_dedup_mode(self.dedup)
        if detected != "hardlink":
            self.skipTest("host filesystem/SELinux prohibits POSIX hardlinks; symlink mode tested separately")

        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "hardlink"}):
            stats = vrun.deduplicate_all_images(dry_run=False)
            self.assertGreater(stats["saved_bytes"], 0)
            st_a = os.lstat(rf_a / "usr" / "bin" / "app")
            st_b = os.lstat(rf_b / "usr" / "bin" / "app")
            self.assertTrue(stat.S_ISREG(st_a.st_mode))
            self.assertEqual(st_a.st_ino, st_b.st_ino)
            self.assertGreaterEqual(st_a.st_nlink, 3)

            # Distinct modes do NOT share inodes
            st_644 = os.lstat(rf_a / "usr" / "share" / "shared.dat")
            st_755 = os.lstat(rf_a / "usr" / "bin" / "shared_exec")
            self.assertNotEqual(st_644.st_ino, st_755.st_ino)
            self.assertEqual(st_644.st_mode & 0o777, 0o644)
            self.assertEqual(st_755.st_mode & 0o777, 0o755)

            # Remove image A: image B still valid (nlink >= 2)
            vrun.cmd_rmi(argparse.Namespace(names=["hl_a:v1"], force=False))
            self.assertTrue((rf_b / "usr" / "bin" / "app").exists())
            self.assertGreaterEqual(os.lstat(rf_b / "usr" / "bin" / "app").st_nlink, 2)
            vrun.cmd_rmi(argparse.Namespace(names=["hl_b:v1"], force=False))
            self.assertEqual(vrun.gc_dedup_store(dedup_dir=self.dedup, images_dir=self.images), (0, 0))

    def test_pull_image_auto_dedup_and_security_guards(self):
        layer_path = self.td / "layer.tar.gz"
        shared_payload = b"PULL_SHARED_PAYLOAD_" * 512
        layer_dig = _make_layer_tar_gz(
            layer_path,
            [
                ("usr/share/payload.bin", shared_payload, 0o644, "reg"),
                ("etc/small.txt", b"tiny", 0o644, "reg"),
            ],
        )
        cfg_obj = {"config": {"Cmd": ["/bin/sh"]}}
        cfg_raw = json.dumps(cfg_obj).encode("utf-8")
        cfg_dig = "sha256:" + hashlib.sha256(cfg_raw).hexdigest()
        manifest = {
            "config": {"digest": cfg_dig},
            "layers": [{"digest": layer_dig, "size": layer_path.stat().st_size}],
        }

        def fake_dl(_repo, dig, _auth, dest, registry="registry-1.docker.io"):
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dig == cfg_dig:
                dest.write_bytes(cfg_raw)
            else:
                shutil.copy2(layer_path, dest)

        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "symlink", "VROOT_DEDUP_ON_PULL": "1"}):
            with mock.patch.object(vrun, "_registry_auth_header", return_value=""):
                with mock.patch.object(vrun, "http_bytes", return_value=json.dumps(manifest).encode("utf-8")):
                    with mock.patch.object(vrun, "download_blob", side_effect=fake_dl):
                        img1, _ = vrun.pull_image("example.test/one:v1")
                        img2, _ = vrun.pull_image("example.test/two:v1")
        self.assertTrue((img1 / "rootfs" / "usr" / "share" / "payload.bin").is_symlink())
        self.assertTrue((img2 / "rootfs" / "usr" / "share" / "payload.bin").is_symlink())
        self.assertEqual(
            os.readlink(img1 / "rootfs" / "usr" / "share" / "payload.bin"),
            os.readlink(img2 / "rootfs" / "usr" / "share" / "payload.bin"),
        )

        # Malicious layer symlink targeting /.vroot_dedup/... must be rejected
        evil_layer = self.td / "evil.tar.gz"
        _make_layer_tar_gz(
            evil_layer,
            [("usr/bin/bad", "/.vroot_dedup/aa/" + ("a" * 64) + "_0755", 0o777, "sym")],
        )
        evil_rf = self.images / "evil" / "rootfs"
        evil_rf.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(RuntimeError):
            vrun.extract_oci_layer(evil_layer, evil_rf)

        # Symlinked rootfs / dedup_dir / escape must raise ValueError
        sym_rf = self.images / "sym_rf"
        os.symlink(self.td, sym_rf)
        with self.assertRaises(ValueError):
            vrun.deduplicate_rootfs(sym_rf, dedup_dir=self.dedup, store_root=self.images)

        outside = self.td / "outside_rootfs"
        outside.mkdir()
        with self.assertRaises(ValueError):
            vrun.deduplicate_rootfs(outside, dedup_dir=self.dedup, store_root=self.images)

        sym_dd = self.td / "sym_dd"
        os.symlink(self.dedup, sym_dd)
        with self.assertRaises(ValueError):
            vrun.deduplicate_rootfs(img1 / "rootfs", dedup_dir=sym_dd, store_root=self.images)

    def test_gc_retains_container_rootfs_refs_and_heals_corrupted_pool_blob(self):
        rf_a = self._populate_image("library/c_a", "v1", b"CONT_ONLY_" * 1024)
        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "symlink"}):
            vrun.deduplicate_rootfs(rf_a, dedup_dir=self.dedup, store_root=self.images)
            rel_ptr = vrun._parse_dedup_pointer(os.readlink(rf_a / "usr" / "share" / "unique.dat"))
            assert rel_ptr is not None
            pool_file = self.dedup / rel_ptr
            self.assertTrue(pool_file.exists())

            # Move/detach rootfs under a container state even when image dir is deleted
            cdir = self.containers / "ctr_hold"
            cdir.mkdir(parents=True, exist_ok=True)
            detached_rf = cdir / "rootfs"
            shutil.copytree(rf_a, detached_rf, symlinks=True)
            (cdir / "state.json").write_text(
                json.dumps({"name": "ctr_hold", "rootfs": str(detached_rf), "pid": 0}),
                encoding="utf-8",
            )
            shutil.rmtree(self.images / vrun.image_key("library/c_a", "v1"))

            removed, _ = vrun.gc_dedup_store(
                dedup_dir=self.dedup,
                images_dir=self.images,
                containers_dir=self.containers,
            )
            self.assertEqual(removed, 0)
            self.assertTrue(pool_file.exists())
            self.assertTrue((self.dedup / ".dedup.lock").exists())

            # Removing the container allows GC to reclaim the blob cleanly
            shutil.rmtree(cdir)
            removed2, _ = vrun.gc_dedup_store(
                dedup_dir=self.dedup,
                images_dir=self.images,
                containers_dir=self.containers,
            )
            self.assertGreaterEqual(removed2, 1)
            self.assertFalse(pool_file.exists())

            # Corrupted pool blob (same size & mode, wrong SHA-256) must be detected and healed
            rf_b = self._populate_image("library/c_b", "v1", b"GOOD_PAYLOAD_" * 512)
            good_bytes = (rf_b / "usr" / "share" / "unique.dat").read_bytes()
            good_dig = hashlib.sha256(good_bytes).hexdigest()
            rel_good = f"{good_dig[:2]}/{good_dig}_0644"
            corrupt_pool = self.dedup / rel_good
            corrupt_pool.parent.mkdir(parents=True, exist_ok=True)
            corrupt_pool.write_bytes(b"X" * len(good_bytes))
            os.chmod(corrupt_pool, 0o644)

            vrun.deduplicate_rootfs(rf_b, dedup_dir=self.dedup, store_root=self.images)
            self.assertTrue((rf_b / "usr" / "share" / "unique.dat").is_symlink())
            self.assertEqual(hashlib.sha256(corrupt_pool.read_bytes()).hexdigest(), good_dig)

    def test_concurrent_dedup_and_gc_locking(self):
        errors: list[BaseException] = []
        stop_gc = threading.Event()
        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "symlink"}):
            for idx in range(4):
                self._populate_image(f"library/conc_{idx}", "v1", (f"C_{idx}_".encode() * 1024))

            def gc_worker() -> None:
                try:
                    while not stop_gc.is_set():
                        vrun.gc_dedup_store(
                            dedup_dir=self.dedup,
                            images_dir=self.images,
                            containers_dir=self.containers,
                        )
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            def dedup_worker(img_idx: int) -> None:
                try:
                    rf = self.images / vrun.image_key(f"library/conc_{img_idx}", "v1") / "rootfs"
                    vrun.deduplicate_rootfs(rf, dedup_dir=self.dedup, store_root=self.images)
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            gc_t = threading.Thread(target=gc_worker)
            gc_t.start()
            workers = [threading.Thread(target=dedup_worker, args=(i,)) for i in range(4)]
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=15)
            stop_gc.set()
            gc_t.join(timeout=15)

            self.assertEqual(errors, [])
            for idx in range(4):
                rf = self.images / vrun.image_key(f"library/conc_{idx}", "v1") / "rootfs"
                for sub in ("usr/bin/app", "usr/share/shared.dat", "usr/share/unique.dat"):
                    p = rf / sub
                    self.assertTrue(p.is_symlink(), f"missing symlink {p}")
                    rel = vrun._parse_dedup_pointer(os.readlink(p))
                    assert rel is not None
                    self.assertTrue((self.dedup / rel).is_file(), f"dangling dedup target {rel}")


class TestDedupVrootRuntime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_dir = Path(tempfile.mkdtemp(prefix="vr_dd_bin_"))
        cls.probe_bin = cls.build_dir / "probe"
        cls.has_probe = _compile_probe(cls.probe_bin)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build_dir, ignore_errors=True)

    def test_deduped_binary_exec_stat_getdents_and_cow_isolation(self):
        if not self.has_probe:
            self.skipTest("vroot/clang unavailable")
        td = Path(tempfile.mkdtemp(prefix="vr_dd_rt_"))
        try:
            store = td / "store"
            images = store / "images"
            dedup = store / "dedup"
            data_bytes = b"D" * 8192
            for name in ("app1", "app2"):
                rf = images / vrun.image_key("test/" + name, "v1") / "rootfs"
                (rf / "usr" / "bin").mkdir(parents=True, exist_ok=True)
                (rf / "usr" / "share").mkdir(parents=True, exist_ok=True)
                (rf / "tmp").mkdir(parents=True, exist_ok=True)
                os.chmod(rf / "tmp", 0o777)
                shutil.copy2(self.probe_bin, rf / "usr" / "bin" / "probe")
                os.chmod(rf / "usr" / "bin" / "probe", 0o755)
                (rf / "usr" / "share" / "data.bin").write_bytes(data_bytes)
                os.chmod(rf / "usr" / "share" / "data.bin", 0o644)
                (rf.parent / "meta.json").write_text(
                    json.dumps({"ref": f"test/{name}:v1", "config": {"Cmd": ["/usr/bin/probe"]}}),
                    encoding="utf-8",
                )

            with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "symlink"}):
                stats = vrun.deduplicate_all_images(dedup_dir=dedup, images_dir=images, dry_run=False)
            self.assertGreater(stats["saved_bytes"], 0)

            rf2 = images / vrun.image_key("test/app2", "v1") / "rootfs"
            self.assertTrue((rf2 / "usr" / "bin" / "probe").is_symlink())
            self.assertTrue((rf2 / "usr" / "share" / "data.bin").is_symlink())
            data_rel = vrun._parse_dedup_pointer(os.readlink(rf2 / "usr" / "share" / "data.bin"))
            assert data_rel is not None
            pool_data = dedup / data_rel

            modes: list[list[str]] = [[]]
            pk_raw = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=5)
            pk = json.loads(pk_raw.stdout.strip()) if pk_raw.returncode == 0 and pk_raw.stdout.strip() else {}
            if pk.get("user_notif") or pk.get("ptrace_seccomp"):
                modes.append(["--sandbox"])
                modes.append(["--sandbox-strict"])

            for idx, extra_flags in enumerate(modes):
                up = td / f"upper_{idx}"
                meta = td / f"meta_{idx}"
                up.mkdir(parents=True, exist_ok=True)
                meta.mkdir(parents=True, exist_ok=True)
                os.chmod(meta, 0o700)
                cmd = [
                    str(VROOT_BIN),
                    *extra_flags,
                    "--pid1",
                    "--upper", str(up),
                    "--meta-dir", str(meta),
                    "--dedup-dir", str(dedup),
                    str(rf2),
                    "/usr/bin/probe",
                ]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                self.assertEqual(res.returncode, 0, f"flags={extra_flags}: out={res.stdout!r} err={res.stderr!r}")
                self.assertIn("DEDUP_OK", res.stdout)
                # CoW wrote to upper/, never mutating dedup pool or app1
                self.assertEqual((up / "usr" / "share" / "data.bin").stat().st_size, 8196)
                self.assertEqual(pool_data.stat().st_size, 8192)
                self.assertEqual(pool_data.read_bytes(), data_bytes)

            # Even without --upper (g_upper_len == 0), writing to dedup pool must be denied (-EROFS/-EACCES)
            ro_res = subprocess.run(
                [str(VROOT_BIN), "--pid1", "--dedup-dir", str(dedup), str(rf2), "/usr/bin/probe", "ro_write"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(ro_res.returncode, 0, f"ro_write failed: {ro_res.stdout!r} {ro_res.stderr!r}")
            self.assertEqual(pool_data.stat().st_size, 8192)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def _setup_rt_dedup_pair(self, td: Path) -> tuple[Path, Path, str, bytes]:
        store = td / "store"
        images = store / "images"
        dedup = store / "dedup"
        data_bytes = b"D" * 8192
        for name in ("app1", "app2"):
            rf = images / vrun.image_key("test/" + name, "v1") / "rootfs"
            (rf / "usr" / "bin").mkdir(parents=True, exist_ok=True)
            (rf / "usr" / "share").mkdir(parents=True, exist_ok=True)
            (rf / "tmp").mkdir(parents=True, exist_ok=True)
            os.chmod(rf / "tmp", 0o777)
            shutil.copy2(self.probe_bin, rf / "usr" / "bin" / "probe")
            os.chmod(rf / "usr" / "bin" / "probe", 0o755)
            (rf / "usr" / "share" / "data.bin").write_bytes(data_bytes)
            os.chmod(rf / "usr" / "share" / "data.bin", 0o644)
            (rf.parent / "meta.json").write_text(
                json.dumps({"ref": f"test/{name}:v1", "config": {"Cmd": ["/usr/bin/probe"]}}),
                encoding="utf-8",
            )
        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "symlink"}):
            vrun.deduplicate_all_images(dedup_dir=dedup, images_dir=images, dry_run=False)
        rf2 = images / vrun.image_key("test/app2", "v1") / "rootfs"
        data_ptr = os.readlink(rf2 / "usr" / "share" / "data.bin")
        return rf2, dedup, data_ptr, data_bytes

    def test_fake_dedup_symlinks_in_bind_and_upper_not_spoofed_in_getdents64(self):
        if not self.has_probe:
            self.skipTest("vroot/clang unavailable")
        td = Path(tempfile.mkdtemp(prefix="vr_dd_fake_"))
        try:
            rf2, dedup, data_ptr, _ = self._setup_rt_dedup_pair(td)
            bind_host = td / "bind_host"
            bind_host.mkdir()
            os.symlink(data_ptr, bind_host / "fake_ptr")
            (rf2 / "bind_dir").mkdir(exist_ok=True)

            modes: list[list[str]] = [[]]
            pk_raw = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=5)
            pk = json.loads(pk_raw.stdout.strip()) if pk_raw.returncode == 0 and pk_raw.stdout.strip() else {}
            if pk.get("user_notif") or pk.get("ptrace_seccomp"):
                modes.append(["--sandbox-strict"])

            for idx, extra_flags in enumerate(modes):
                up = td / f"upper_{idx}"
                meta = td / f"meta_{idx}"
                (up / "upper_only").mkdir(parents=True, exist_ok=True)
                os.symlink(data_ptr, up / "upper_only" / "fake_ptr")
                meta.mkdir(parents=True, exist_ok=True)
                os.chmod(meta, 0o700)
                res = subprocess.run(
                    [
                        str(VROOT_BIN),
                        *extra_flags,
                        "--pid1",
                        "--upper", str(up),
                        "--meta-dir", str(meta),
                        "--bind", f"{bind_host}:/bind_dir:ro",
                        "--dedup-dir", str(dedup),
                        str(rf2),
                        "/usr/bin/probe",
                        "check_fake_symlinks",
                        data_ptr,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(res.returncode, 0, f"flags={extra_flags}: out={res.stdout!r} err={res.stderr!r}")
                self.assertIn("FAKE_SYM_OK", res.stdout)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_checkpoint_restore_dedup_open_fd_and_mmap_shared_ro(self):
        if not self.has_probe:
            self.skipTest("vroot/clang unavailable")
        td = Path(tempfile.mkdtemp(prefix="vr_dd_ckpt_"))
        try:
            rf2, dedup, data_ptr, data_bytes = self._setup_rt_dedup_pair(td)
            data_rel = vrun._parse_dedup_pointer(data_ptr)
            assert data_rel is not None
            pool_data = dedup / data_rel

            modes: list[list[str]] = [[]]
            pk_raw = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=5)
            pk = json.loads(pk_raw.stdout.strip()) if pk_raw.returncode == 0 and pk_raw.stdout.strip() else {}
            if pk.get("user_notif"):
                modes.append(["--sandbox-strict"])

            for idx, extra_flags in enumerate(modes):
                up = td / f"upper_{idx}"
                meta = td / f"meta_{idx}"
                up.mkdir(parents=True, exist_ok=True)
                meta.mkdir(parents=True, exist_ok=True)
                os.chmod(meta, 0o700)
                ctl = td / f"ckpt_{idx}.ctl"
                done = td / f"ckpt_{idx}.ctl.done"
                img = td / f"ckpt_{idx}.vckpt"
                out_log = td / f"guest_{idx}.out"
                with open(out_log, "wb") as lf:
                    proc = subprocess.Popen(
                        [
                            str(VROOT_BIN),
                            *extra_flags,
                            "--upper", str(up),
                            "--meta-dir", str(meta),
                            "--dedup-dir", str(dedup),
                            "--ckpt-ctl", str(ctl),
                            str(rf2),
                            "/usr/bin/probe",
                            "ckpt_dedup",
                            data_ptr,
                        ],
                        stdout=lf,
                        stderr=subprocess.STDOUT,
                    )
                try:
                    dl = time.monotonic() + 5.0
                    while time.monotonic() < dl and not (up / "tmp" / "dedup_ckpt_ready").exists():
                        time.sleep(0.02)
                    self.assertTrue((up / "tmp" / "dedup_ckpt_ready").exists(), "guest never reached ready")
                    status_line = ""
                    for _ in range(30):
                        done.unlink(missing_ok=True)
                        ctl.write_text(f"{img}\n", encoding="utf-8")
                        os.kill(proc.pid, 63)
                        dl = time.monotonic() + 2.5
                        while time.monotonic() < dl:
                            if done.exists():
                                txt = done.read_text(encoding="utf-8").strip()
                                if txt:
                                    status_line = txt
                                    break
                            time.sleep(0.01)
                        if status_line.startswith("OK"):
                            break
                        if status_line.startswith("RETRY"):
                            time.sleep(0.01)
                            continue
                        break
                    self.assertTrue(
                        status_line.startswith("OK"),
                        status_line if status_line else "ckpt done missing",
                    )
                finally:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except Exception:
                        pass

                (up / "tmp" / "dedup_ckpt_go").write_text("1", encoding="utf-8")
                r_res = None
                for _ in range(6):
                    r_res = subprocess.run(
                        [
                            str(VROOT_BIN),
                            *extra_flags,
                            "--upper", str(up),
                            "--meta-dir", str(meta),
                            "--dedup-dir", str(dedup),
                            "--restore", str(img),
                            str(rf2),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if r_res.returncode != 75:
                        break
                assert r_res is not None
                self.assertEqual(
                    r_res.returncode,
                    0,
                    f"flags={extra_flags} restore rc={r_res.returncode} out={r_res.stdout!r} err={r_res.stderr!r}",
                )
                self.assertIn("CKPT_DEDUP_OK", r_res.stdout)
                self.assertEqual(pool_data.read_bytes(), data_bytes)
        finally:
            shutil.rmtree(td, ignore_errors=True)


class TestCompact419Helper(unittest.TestCase):
    def test_build_module_env_preserves_caller_store_and_alpine_rootfs(self):
        mod_tmp = Path("/tmp/m1")
        compact_store = Path("/tmp/cstore")
        base_set = {
            "VROOT_STORE_DIR": "/custom/store",
            "ALPINE_ROOTFS": "/custom/alpine",
        }
        env_set = test_419.build_module_env(base_set, mod_tmp=mod_tmp, compact_store=compact_store)
        self.assertEqual(env_set["VROOT_STORE_DIR"], "/custom/store")
        self.assertEqual(env_set["ALPINE_ROOTFS"], "/custom/alpine")
        self.assertEqual(env_set["TMPDIR"], str(mod_tmp))
        self.assertEqual(env_set["VROOT_TEST_COMPACT"], "1")

        env_unset = test_419.build_module_env({}, mod_tmp=mod_tmp, compact_store=compact_store)
        self.assertEqual(env_unset["VROOT_STORE_DIR"], str(compact_store))
        self.assertEqual(env_unset["VROOT_TEST_COMPACT"], "1")

    def test_test_419_runner_compact_smoke(self):
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "test_419.py"), "--compact", "--module", "tests.test_doc_sync_guard"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("[test-419] PASS (1/1 modules", res.stdout)


if __name__ == "__main__":
    unittest.main()
