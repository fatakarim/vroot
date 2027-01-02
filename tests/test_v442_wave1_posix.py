#!/usr/bin/env python3
"""v4.4.2 Wave 1 POSIX & security regression tests (proc_02, ipc_05, cred_06, M08_pid1, vfs_01, proc_03)."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
VROOT = str(REPO / "vroot")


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


class TestV442Wave1Posix(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="v442w1_"))
        self.backends = _available_backends()
        self.py_rf = _python_alpine_rootfs()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_py(
        self,
        flags: list[str],
        script: str,
        backend: str | None = None,
        use_upper: bool = True,
        timeout: int = 20,
    ) -> subprocess.CompletedProcess[str]:
        assert self.py_rf is not None
        cmd = [VROOT, *flags]
        up_dir: pathlib.Path | None = None
        if use_upper:
            up_dir = pathlib.Path(tempfile.mkdtemp(prefix="u_", dir=self.tmp))
            cmd += ["--upper", str(up_dir)]
        cmd += [self.py_rf, "/usr/local/bin/python3", "-c", script]
        env = os.environ.copy()
        if backend is not None:
            env["VROOT_SANDBOX_BACKEND"] = backend
        try:
            return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
        finally:
            if up_dir is not None:
                shutil.rmtree(up_dir, ignore_errors=True)

    def test_proc_02_exe_no_host_leak_and_deleted_suffix(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import os, shutil, subprocess, tempfile
d = tempfile.mkdtemp(prefix="p02_", dir="/tmp")
try:
    self_exe = os.readlink("/proc/self/exe")
    assert self_exe.startswith("/usr/local/bin/python3"), f"self_exe={self_exe!r}"
    pid_exe = os.readlink(f"/proc/{os.getpid()}/exe")
    assert pid_exe == self_exe, f"pid_exe={pid_exe!r} self_exe={self_exe!r}"
    assert os.readlink("/proc//self/exe") == self_exe, "double-slash /proc//self/exe mismatch"
    assert os.readlink(f"/proc//{os.getpid()}/exe") == self_exe, "double-slash /proc//<pid>/exe mismatch"
    old_cwd = os.getcwd()
    try:
        os.chdir(f"/proc/{os.getpid()}")
        rel_exe = os.readlink("exe")
        assert rel_exe == self_exe, f"relative /proc/<pid> exe mismatch: {rel_exe!r}"
    finally:
        os.chdir(old_cwd)
    assert "vroot-exp" not in pid_exe and "/vroot" not in pid_exe, f"host leak: {pid_exe!r}"

    dst = os.path.join(d, "sh")
    shutil.copy2(os.path.realpath("/bin/sh"), dst)
    os.chmod(dst, 0o755)
    p = subprocess.Popen([dst, "-c", "while true; do :; done"])
    try:
        import time
        time.sleep(0.15)
        before = os.readlink(f"/proc/{p.pid}/exe")
        assert before == dst, f"before unlink expected={dst!r} got={before!r}"
        os.unlink(dst)
        after = os.readlink(f"/proc/{p.pid}/exe")
        assert after == f"{dst} (deleted)", f"after unlink expected={dst + ' (deleted)'!r} got={after!r}"
    finally:
        p.terminate()
        p.wait(timeout=5)
    # Also verify replaced-file (same path, different inode) triggers " (deleted)"
    shutil.copy2(os.path.realpath("/bin/sh"), dst)
    os.chmod(dst, 0o755)
    p2 = subprocess.Popen([dst, "-c", "while true; do :; done"])
    try:
        import time
        time.sleep(0.15)
        rep = os.path.join(d, "sh_new")
        shutil.copy2(os.path.realpath("/bin/sh"), rep)
        os.chmod(rep, 0o755)
        os.replace(rep, dst)
        after_rep = os.readlink(f"/proc/{p2.pid}/exe")
        assert after_rep == f"{dst} (deleted)", f"after replace expected={dst + ' (deleted)'!r} got={after_rep!r}"
    finally:
        p2.terminate()
        p2.wait(timeout=5)
    print("PROC02_OK")
finally:
    shutil.rmtree(d, ignore_errors=True)
"""
        cases: list[tuple[str, list[str], str | None, bool]] = [
            ("fast", [], None, False),
            ("upper", [], None, True),
            ("pid1", ["--pid1"], None, True),
            ("no_rewrite", ["--no-rewrite"], None, True),
        ]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk, True))
        for name, flags, bk, use_up in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk, use_upper=use_up)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("PROC02_OK", res.stdout)

    def test_proc_02_unknown_pid_exe_never_leaks_host(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        ppid = os.getpid()
        script = f"""
import errno, os
try:
    v = os.readlink("/proc/{ppid}/exe")
    raise AssertionError(f"host pid exe leaked: {{v!r}}")
except OSError as e:
    assert e.errno in (errno.ENOENT, errno.EACCES), f"unexpected errno={{e.errno}}"
print("NO_HOST_EXE_LEAK")
"""
        cases: list[tuple[str, list[str], str | None]] = [("upper", [], None)]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk))
        for name, flags, bk in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("NO_HOST_EXE_LEAK", res.stdout)

    def test_ipc_05_so_peercred_virtual_creds_and_vpid(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import os, shutil, socket, struct, tempfile, time
s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    pid, uid, gid = struct.unpack("iii", s2.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    assert (uid, gid) == (0, 0), f"expected (0,0) got ({pid},{uid},{gid})"
    assert pid == os.getpid(), f"expected pid={os.getpid()} got={pid}"
    assert os.geteuid() == 0 and os.getegid() == 0
finally:
    s1.close()
    s2.close()

# Cross-process SO_PEERCRED: child drops to virtual 1000:2000, connects to parent Unix socket
d = tempfile.mkdtemp(prefix="ipc5_", dir="/tmp")
sp = os.path.join(d, "s")
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    srv.bind(sp)
    srv.listen(1)
    cpid = os.fork()
    if cpid == 0:
        srv.close()
        os.setresgid(2000, 2000, 2000)
        os.setresuid(1000, 1000, 1000)
        cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        cli.connect(sp)
        time.sleep(0.2)
        cli.close()
        os._exit(0)
    conn, _ = srv.accept()
    try:
        p2, u2, g2 = struct.unpack("iii", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        assert (p2, u2, g2) == (cpid, 1000, 2000), f"cross-proc SO_PEERCRED expected ({cpid},1000,2000) got ({p2},{u2},{g2})"
    finally:
        conn.close()
    _, st = os.waitpid(cpid, 0)
    assert os.waitstatus_to_exitcode(st) == 0
    print("IPC05_OK")
finally:
    srv.close()
    shutil.rmtree(d, ignore_errors=True)
"""
        cases: list[tuple[str, list[str], str | None, bool]] = [
            ("fast", [], None, False),
            ("upper", [], None, True),
            ("pid1", ["--pid1"], None, True),
        ]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk, True))
        for name, flags, bk, use_up in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk, use_upper=use_up)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("IPC05_OK", res.stdout)

    def test_cred_06_chown_clears_suid_sgid_on_reg_preserves_dir_sgid(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import os, shutil, stat, tempfile
d = tempfile.mkdtemp(prefix="c06_", dir="/tmp")
try:
    f1 = os.path.join(d, "suid_sgid")
    open(f1, "w").write("x")
    os.chmod(f1, 0o6755)
    assert stat.S_IMODE(os.lstat(f1).st_mode) == 0o6755
    os.chown(f1, 1000, 1000)
    m1 = stat.S_IMODE(os.lstat(f1).st_mode)
    assert m1 == 0o0755, f"expected 0o0755 got {oct(m1)}"

    f2 = os.path.join(d, "sgid_no_xgrp")
    open(f2, "w").write("x")
    os.chmod(f2, 0o2644)
    os.chown(f2, 1000, 1000)
    m2 = stat.S_IMODE(os.lstat(f2).st_mode)
    assert m2 == 0o2644, f"expected 0o2644 got {oct(m2)}"

    sub = os.path.join(d, "sdir")
    os.mkdir(sub)
    os.chmod(sub, 0o2755)
    os.chown(sub, 1000, 1000)
    m3 = stat.S_IMODE(os.lstat(sub).st_mode)
    assert m3 == 0o2755, f"expected dir sgid 0o2755 got {oct(m3)}"
    print("CRED06_OK")
finally:
    shutil.rmtree(d, ignore_errors=True)
"""
        cases: list[tuple[str, list[str], str | None]] = [("upper", [], None)]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk))
        for name, flags, bk in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("CRED06_OK", res.stdout)

    def test_m08_pid1_pidfd_open_and_subprocess_wait(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import ctypes, errno, os, select, subprocess
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

# 1. Python 3.15 subprocess._wait_pidfd path under --pid1
p = subprocess.run(["/bin/echo", "PID1_ECHO_OK"], capture_output=True, text=True, timeout=5)
assert p.returncode == 0 and p.stdout.strip() == "PID1_ECHO_OK", f"sub={p.returncode} {p.stdout!r} {p.stderr!r}"

# 2. Explicit pidfd_open(child_vpid) + poll + waitid(P_PIDFD)
cpid = os.fork()
if cpid == 0:
    os._exit(37)
pfd = int(libc.syscall(434, cpid, 0))
if pfd < 0:
    err = ctypes.get_errno()
    if """ + ("err == errno.ENOSYS" if False else "os.environ.get('ALLOW_ENOSYS') == '1' and err == errno.ENOSYS") + r""":
        _, st = os.waitpid(cpid, 0)
        assert os.waitstatus_to_exitcode(st) == 37
        print("PID1_PIDFD_OK")
        raise SystemExit(0)
    raise AssertionError(f"pidfd_open({cpid}) failed: errno={err}")
try:
    rl, _, _ = select.select([pfd], [], [], 3.0)
    assert pfd in rl, "pidfd did not become readable on child exit"
    res = os.waitid(os.P_PIDFD, pfd, os.WEXITED)
    assert res is not None and res.si_pid == cpid and res.si_status == 37, f"bad waitid={res}"
finally:
    os.close(pfd)
print("PID1_PIDFD_OK")
"""
        cases: list[tuple[str, list[str], str | None]] = [("pid1", ["--pid1"], None)]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}_pid1", ["--sandbox", "--pid1"], bk))
        if "unotif" in self.backends:
            cases.append(("sandbox_strict_pid1", ["--sandbox-strict", "--pid1"], "unotif"))
        for name, flags, bk in cases:
            with self.subTest(mode=name):
                extra_flags = [*flags]
                sc = script
                if name == "sandbox_strict_pid1":
                    sc = sc.replace("os.environ.get('ALLOW_ENOSYS') == '1'", "True")
                res = self._run_py(extra_flags, sc, backend=bk, timeout=15)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("PID1_PIDFD_OK", res.stdout)

    def test_vfs_01_opath_nofollow_symlink_and_empty_readlinkat(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import ctypes, errno, os, shutil, stat, tempfile
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
O_PATH = getattr(os, "O_PATH", 0x200000)
d = tempfile.mkdtemp(prefix="v01_", dir="/tmp")
try:
    tgt = os.path.join(d, "target.txt")
    lnk = os.path.join(d, "lnk")
    open(tgt, "w").write("ok")
    os.symlink(tgt, lnk)

    fd = os.open(lnk, O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        buf = ctypes.create_string_buffer(512)
        n = int(libc.syscall(78, fd, b"", buf, 512))
        assert n >= 0, f"readlinkat(fd, '') errno={ctypes.get_errno()}"
        got = buf.raw[:n].decode()
        assert got == tgt, f"expected={tgt!r} got={got!r}"

        st = os.fstat(fd)
        assert stat.S_ISLNK(st.st_mode), f"expected S_IFLNK got {oct(st.st_mode)}"
        assert (st.st_uid, st.st_gid) == (0, 0), f"expected virtual (0,0) on fstat(vopath) got ({st.st_uid},{st.st_gid})"
        r_fc = int(libc.syscall(55, fd, 0, 0))
        e_fc = ctypes.get_errno() if r_fc == -1 else 0
        assert r_fc == -1 and e_fc == errno.EBADF, f"raw fchown on O_PATH symlink expected -EBADF got rc={r_fc} errno={e_fc}"
        r_fca = int(libc.syscall(54, fd, b"", 0, 0, 0x1000))
        e_fca = ctypes.get_errno() if r_fca == -1 else 0
        assert r_fca == -1 and e_fca == errno.EBADF, f"raw fchownat(AT_EMPTY_PATH) on O_PATH symlink expected -EBADF got rc={r_fca} errno={e_fca}"

        fd2 = os.dup(fd)
        try:
            n2 = int(libc.syscall(78, fd2, b"", buf, 512))
            assert n2 == n and buf.raw[:n2].decode() == tgt
        finally:
            os.close(fd2)
    finally:
        os.close(fd)

    # Normal O_RDONLY|O_NOFOLLOW still fails with ELOOP
    try:
        os.open(lnk, os.O_RDONLY | os.O_NOFOLLOW)
        raise AssertionError("O_RDONLY|O_NOFOLLOW unexpectedly succeeded")
    except OSError as e:
        assert e.errno == errno.ELOOP, f"expected ELOOP got {e.errno}"
    print("VFS01_OK")
finally:
    shutil.rmtree(d, ignore_errors=True)
"""
        cases: list[tuple[str, list[str], str | None, bool]] = [
            ("fast", [], None, False),
            ("upper", [], None, True),
        ]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk, True))
        if "unotif" in self.backends:
            cases.append(("sandbox_strict", ["--sandbox-strict"], "unotif", True))
        for name, flags, bk, use_up in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk, use_upper=use_up)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("VFS01_OK", res.stdout)

    def test_proc_03_sandbox_readlink_cwd_and_traversal_blocked(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import errno, os, shutil, tempfile
d = tempfile.mkdtemp(prefix="p03_", dir="/tmp")
old = os.getcwd()
try:
    os.chdir(d)
    assert os.readlink("/proc/self/cwd") == d
    try:
        assert os.readlink("/proc/self/root") == "/"
    except OSError as e:
        assert e.errno == errno.EACCES, f"unexpected /proc/self/root errno={e.errno}"
    assert not os.path.exists("/proc/self/cwd/../../../../../../../../system/build.prop")
    print("PROC03_OK")
finally:
    os.chdir(old)
    shutil.rmtree(d, ignore_errors=True)
"""
        cases: list[tuple[str, list[str], str | None]] = [("upper", [], None)]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk))
        if "unotif" in self.backends:
            cases.append(("sandbox_strict", ["--sandbox-strict"], "unotif"))
        for name, flags, bk in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("PROC03_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
