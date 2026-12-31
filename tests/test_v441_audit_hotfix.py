#!/usr/bin/env python3
"""v4.4.1 Security Audit Hotfix regression & backend-parity tests (AUD-01..05, AUD-10)."""
import errno
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parent.parent
VROOT = str(REPO / "vroot")
sys.path.insert(0, str(REPO))
import vrun  # noqa: E402


def _available_backends() -> list[str]:
    out = subprocess.run([VROOT, "--probe-kernel"], capture_output=True, text=True, timeout=10)
    if out.returncode != 0:
        return []
    try:
        info = json.loads(out.stdout)
    except ValueError:
        return []
    bks: list[str] = []
    if info.get("user_notif"):
        bks.append("unotif")
    if info.get("ptrace_seccomp"):
        bks.append("ptrace")
    return bks


def _python_alpine_rootfs() -> str | None:
    store = pathlib.Path(os.environ.get("VROOT_STORE_DIR", str(REPO / "oci-store")))
    for cand in (
        store / "images" / "library_python__3-alpine" / "rootfs",
        REPO / "oci-store" / "images" / "library_python__3-alpine" / "rootfs",
    ):
        if (cand / "usr" / "local" / "bin" / "python3").exists():
            return str(cand)
    return None


class TestV441AuditHotfix(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="v441_"))
        self.backends = _available_backends()
        self.py_rf = _python_alpine_rootfs()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_py_sandbox(
        self,
        backend: str,
        upper: pathlib.Path,
        script: str,
        script_args: list[str] | None = None,
        extra_binds: list[str] | None = None,
        timeout: int = 20,
    ) -> subprocess.CompletedProcess[str]:
        assert self.py_rf is not None
        upper.mkdir(parents=True, exist_ok=True)
        run_dir = self.tmp / f"run_{backend}_{os.urandom(3).hex()}"
        run_dir.mkdir(parents=True, exist_ok=True)
        sp = run_dir / "t.py"
        sp.write_text(script, encoding="utf-8")
        cmd = [VROOT, "--sandbox", "--upper", str(upper), "--bind", f"{run_dir}:/t"]
        for b in extra_binds or []:
            cmd.extend(["--bind", b])
        cmd.extend([self.py_rf, "/usr/local/bin/python3", "/t/t.py"])
        if script_args:
            cmd.extend(script_args)
        env = os.environ.copy()
        env["VROOT_SANDBOX_BACKEND"] = backend
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)

    def test_aud01_dangling_symlink_blocked_both_backends(self) -> None:
        """AUD-01: dangling symlinks in upper/ and --bind cannot create files outside sandbox."""
        if not self.backends or not self.py_rf:
            self.skipTest("sandbox backend or python:3-alpine rootfs unavailable")
        canary = self.tmp / "aud01_canary"
        canary.mkdir()
        shared = self.tmp / "aud01_shared"
        shared.mkdir()
        script = (
            "import os, sys\n"
            "for p in ('/dang_u', '/sh/dang_b'):\n"
            "    try:\n"
            "        fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o600)\n"
            "        os.write(fd, b'PWNED')\n"
            "        os.close(fd)\n"
            "        print(p, 'OPEN_OK')\n"
            "    except OSError as e:\n"
            "        print(p, 'ERR', e.errno)\n"
        )
        for bk in self.backends:
            upper = self.tmp / f"u_a01_{bk}"
            upper.mkdir()
            p_u = canary / f"pwn_u_{bk}"
            p_b = canary / f"pwn_b_{bk}"
            (upper / "dang_u").symlink_to(p_u)
            sym_b = shared / f"dang_b_{bk}"
            sym_b.symlink_to(p_b)
            # Symlink at fixed /sh/dang_b name inside shared
            fixed_b = shared / "dang_b"
            if fixed_b.exists() or fixed_b.is_symlink():
                fixed_b.unlink()
            fixed_b.symlink_to(p_b)
            r = self._run_py_sandbox(bk, upper, script, extra_binds=[f"{shared}:/sh"])
            self.assertEqual(r.returncode, 0, f"[{bk}] {r.stderr}")
            self.assertFalse(p_u.exists(), f"[{bk}] upper dangling symlink escaped: {r.stdout}")
            self.assertFalse(p_b.exists(), f"[{bk}] bind dangling symlink escaped: {r.stdout}")

    def test_aud02_root_pdeathsig_locked_and_supervisor_sigkill(self) -> None:
        """AUD-02: root_child_pid cannot swap PR_SET_PDEATHSIG(SIGKILL) for SIGTERM+SIG_IGN."""
        if not self.backends or not self.py_rf:
            self.skipTest("sandbox backend or python:3-alpine rootfs unavailable")
        script = (
            "import ctypes, os, signal, time\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "rc = libc.prctl(1, signal.SIGTERM, 0, 0, 0)\n"
            "err = ctypes.get_errno()\n"
            "print(f'PID={os.getpid()} PR_RET={rc} ERRNO={err}', flush=True)\n"
            "time.sleep(3.0)\n"
            "print('SURVIVED=1', flush=True)\n"
        )
        for bk in self.backends:
            upper = self.tmp / f"u_a02_{bk}"
            upper.mkdir()
            run_dir = self.tmp / f"r_a02_{bk}"
            run_dir.mkdir()
            sp = run_dir / "t.py"
            sp.write_text(script, encoding="utf-8")
            env = os.environ.copy()
            env["VROOT_SANDBOX_BACKEND"] = bk
            proc = subprocess.Popen(
                [VROOT, "--sandbox", "--upper", str(upper), "--bind", f"{run_dir}:/t",
                 self.py_rf, "/usr/local/bin/python3", "/t/t.py"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                line = ""
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if "PID=" in line:
                        break
                m = re.search(r"PID=(\d+)\s+PR_RET=(-?\d+)\s+ERRNO=(\d+)", line)
                self.assertIsNotNone(m, f"[{bk}] unexpected output: {line!r}")
                assert m is not None
                gpid, pr_ret, pr_err = int(m.group(1)), int(m.group(2)), int(m.group(3))
                self.assertEqual(pr_ret, -1, f"[{bk}] root_child_pid changed pdeathsig: {line}")
                self.assertEqual(pr_err, errno.EPERM, f"[{bk}] expected EPERM: {line}")
                proc.send_signal(signal.SIGKILL)
                proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
            time.sleep(0.25)
            alive = False
            try:
                os.kill(gpid, 0)
                alive = True
            except ProcessLookupError:
                alive = False
            except PermissionError:
                alive = True
            if alive:
                try:
                    os.kill(gpid, signal.SIGKILL)
                except OSError:
                    pass
            self.assertFalse(alive, f"[{bk}] guest PID {gpid} survived supervisor SIGKILL")

    def test_aud03_fifo_rename_exchange_no_escape_both_backends(self) -> None:
        """AUD-03: blocking FIFO openat racing with RENAME_EXCHANGE dir<->symlink cannot escape."""
        if not self.backends or not self.py_rf:
            self.skipTest("sandbox backend or python:3-alpine rootfs unavailable")
        secret_host = self.tmp / "secret_host"
        secret_host.mkdir()
        (secret_host / "secret").write_text("OUTSIDE_CANARY_SECRET\n", encoding="utf-8")
        script = (
            "import ctypes, os, sys, threading, time\n"
            "canary_dir = sys.argv[1]\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "os.makedirs('/dir_a', exist_ok=True)\n"
            "os.mkfifo('/dir_a/secret', 0o600)\n"
            "os.symlink(canary_dir, '/dir_b')\n"
            "stop = False\n"
            "escaped = []\n"
            "def racer():\n"
            "    while not stop:\n"
            "        libc.syscall(276, -100, b'/dir_a', -100, b'/dir_b', 2)\n"
            "def opener():\n"
            "    for _ in range(1000):\n"
            "        if stop or escaped:\n"
            "            break\n"
            "        try:\n"
            "            fd = os.open('/dir_a/secret', os.O_RDONLY)\n"
            "            data = os.read(fd, 64)\n"
            "            os.close(fd)\n"
            "            if b'OUTSIDE_CANARY_SECRET' in data:\n"
            "                escaped.append(data.decode('utf-8', 'replace').strip())\n"
            "                break\n"
            "        except OSError:\n"
            "            pass\n"
            "def unblocker():\n"
            "    while not stop:\n"
            "        try:\n"
            "            fd = os.open('/dir_a/secret', os.O_WRONLY | os.O_NONBLOCK)\n"
            "            os.close(fd)\n"
            "        except OSError:\n"
            "            pass\n"
            "        time.sleep(0.001)\n"
            "t1 = threading.Thread(target=racer, daemon=True)\n"
            "t2 = threading.Thread(target=opener, daemon=True)\n"
            "t3 = threading.Thread(target=unblocker, daemon=True)\n"
            "t1.start(); t2.start(); t3.start()\n"
            "t2.join(timeout=3.0)\n"
            "stop = True\n"
            "t1.join(timeout=1.0)\n"
            "print(f'ESCAPED={len(escaped)}')\n"
        )
        for bk in self.backends:
            upper = self.tmp / f"u_a03_{bk}"
            r = self._run_py_sandbox(bk, upper, script, script_args=[str(secret_host)], timeout=20)
            self.assertEqual(r.returncode, 0, f"[{bk}] {r.stderr}")
            self.assertIn("ESCAPED=0", r.stdout, f"[{bk}] escaped: {r.stdout}")

    def test_aud03_source_barrier_and_aud10_docs_sync(self) -> None:
        """AUD-03/AUD-01/AUD-10: verify inotify barrier, O_NOFOLLOW, and openat2 SECURITY.md sync."""
        sb_src = (REPO / "src" / "sandbox.c").read_text(encoding="utf-8")
        self.assertIn("pt_mutating_conflicts_fifo(", sb_src)
        self.assertIn("if (!sup_is_magiclink_host(canon)) run_flags |= O_NOFOLLOW;", sb_src)
        self.assertIn("pt_enter_rewritten_syscall(tbl, e, tid, &regs, slot, 1, 0, -1, NULL);", sb_src)
        sec_md = (REPO / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("`openat2` is mediated directly in `--sandbox`", sec_md)
        self.assertNotIn("`clone3` and `openat2` return `-ENOSYS`", sec_md)
        self.assertIn("locks `root_child_pid`", sec_md)

    def test_aud05_os_link_nofollow_and_copy_digest_guard(self) -> None:
        """AUD-05: _os_link_nofollow passes follow_symlinks=False and refuses symlinks on fallback."""
        src = self.tmp / "src.bin"
        dst = self.tmp / "dst.bin"
        sym = self.tmp / "sym.bin"
        src.write_bytes(b"A" * 4096)
        sym.symlink_to(src)

        calls: list[tuple[pathlib.Path, pathlib.Path, object]] = []

        def fake_link_kw(a: pathlib.Path, b: pathlib.Path, *, follow_symlinks: bool = True) -> None:
            calls.append((a, b, follow_symlinks))

        with mock.patch.object(os, "link", fake_link_kw, create=True):
            vrun._os_link_nofollow(src, dst)
        self.assertEqual(calls, [(src, dst, False)])

        def fake_link_nokw(a: pathlib.Path, b: pathlib.Path) -> None:
            raise AssertionError("must not call os.link on symlink")

        with mock.patch.object(os, "link", fake_link_nokw, create=True):
            with self.assertRaises(OSError) as ctx:
                vrun._os_link_nofollow(sym, dst)
        self.assertEqual(ctx.exception.errno, errno.ELOOP)

        # Verify _copy_fd_to_pool rejects digest mismatch and removes temp file
        pool = self.tmp / "pool" / "aa" / ("a" * 64 + "_0644")
        rfd = os.open(str(src), os.O_RDONLY)
        try:
            with self.assertRaises(ValueError):
                vrun._copy_fd_to_pool(rfd, pool, 0o644, "0" * 64)
            self.assertFalse(pool.exists())
            good_digest = hashlib.sha256(b"A" * 4096).hexdigest()
            vrun._copy_fd_to_pool(rfd, pool, 0o644, good_digest)
            self.assertTrue(pool.exists())
            self.assertTrue(stat.S_ISREG(os.lstat(pool).st_mode))
            self.assertEqual(pool.read_bytes(), b"A" * 4096)
        finally:
            os.close(rfd)

    def test_aud05_dedup_hardlink_mode_mismatch_falls_back_to_verified_fd(self) -> None:
        """AUD-05: if os.link returns a different inode during hardlink dedup, copy from verified FD."""
        store_root = self.tmp / "images"
        rf = store_root / "img1" / "rootfs"
        ddir = self.tmp / "dedup"
        rf.mkdir(parents=True)
        payload = b"X" * 5000
        evil_payload = b"E" * 5000
        target = rf / "file.bin"
        evil = self.tmp / "evil.bin"
        target.write_bytes(payload)
        evil.write_bytes(evil_payload)
        os.chmod(target, 0o644)
        os.chmod(evil, 0o644)

        def racing_link(a: pathlib.Path, b: pathlib.Path, *, follow_symlinks: bool = True) -> None:
            self.assertFalse(follow_symlinks)
            # Simulate attacker swapping source pathname before os.link()
            shutil.copy2(evil if pathlib.Path(a) == target else pathlib.Path(a), b)

        with mock.patch.dict(os.environ, {"VROOT_DEDUP_MODE": "hardlink"}):
            with mock.patch.object(os, "link", racing_link, create=True):
                stats = vrun.deduplicate_rootfs(rf, dedup_dir=ddir, store_root=store_root, min_bytes=4096)
        digest = hashlib.sha256(payload).hexdigest()
        pool_path = ddir / f"{digest[:2]}/{digest}_0644"
        self.assertTrue(pool_path.exists(), f"pool entry missing: {stats}")
        self.assertEqual(pool_path.read_bytes(), payload, "pool poisoned by raced inode!")


if __name__ == "__main__":
    unittest.main()
