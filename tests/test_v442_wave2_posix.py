#!/usr/bin/env python3
"""v4.4.2 Wave 2 POSIX & compatibility regression tests.
Covers: ipc_06, proc_08, mnt_04, exec_04, NEW-3 (statfs/fstatfs), mnt_07,
dog_06 (noexec X_OK w/ --anon-exec), dog_04 (127.0.0.53 & --no-dns-remap), deb_05 (CLI validation).
"""
import errno
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import time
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


class TestV442Wave2Posix(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="v442w2_"))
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

    def test_ipc_06_scm_credentials_virtual_and_spoof_denied(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import errno, os, socket, struct
SO_PASSCRED = getattr(socket, "SO_PASSCRED", 16)
SCM_CREDENTIALS = getattr(socket, "SCM_CREDENTIALS", 2)

# 1. Fake-root (0,0) sends SCM_CREDENTIALS cleanly and receiver gets virtual (pid, 0, 0)
s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s2.setsockopt(socket.SOL_SOCKET, SO_PASSCRED, 1)
    cred = struct.pack("iii", os.getpid(), 0, 0)
    s1.sendmsg([b"c"], [(socket.SOL_SOCKET, SCM_CREDENTIALS, cred)])
    _, anc, _, _ = s2.recvmsg(16, socket.CMSG_SPACE(12))
    got = None
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == SCM_CREDENTIALS:
            got = struct.unpack("iii", data[:12])
    assert got == (os.getpid(), 0, 0), f"expected {(os.getpid(), 0, 0)} got {got}"
finally:
    s1.close()
    s2.close()

# 2. Non-root child spoofing uid=0 must be rejected with EPERM; plain sendmsg must NOT bleed root creds
p_r, p_w = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
p_r.setsockopt(socket.SOL_SOCKET, SO_PASSCRED, 1)
pid = os.fork()
if pid == 0:
    p_r.close()
    os.setresgid(2000, 2000, 2000)
    os.setresuid(1000, 1000, 1000)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            a.sendmsg([b"x"], [(socket.SOL_SOCKET, SCM_CREDENTIALS, struct.pack("iii", os.getpid(), 0, 0))])
            os._exit(2)
        except OSError as e:
            if e.errno != errno.EPERM:
                os._exit(10 + min(e.errno, 50))
        p_w.sendmsg([b"p"], [])
        os._exit(0)
    finally:
        a.close()
        b.close()
        p_w.close()
p_w.close()
_, panc, _, _ = p_r.recvmsg(16, socket.CMSG_SPACE(12))
p_r.close()
_, st = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(st) == 0, f"spoof check failed code={os.waitstatus_to_exitcode(st)}"
pgot = None
for lvl, typ, data in panc:
    if lvl == socket.SOL_SOCKET and typ == SCM_CREDENTIALS:
        pgot = struct.unpack("iii", data[:12])
assert pgot == (pid, 1000, 2000), f"plain sendmsg cred bleed: expected {(pid, 1000, 2000)} got {pgot}"

# 3. Oversized SCM_CREDENTIALS cmsg (> 4096B) via raw __NR_sendmsg must be rejected with EINVAL
#    (bypass musl's sendmsg() userland cmsg cap which fails with ENOMEM before the syscall).
o1, o2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    big_len = socket.CMSG_SPACE(4112)
    raw_cmsg = bytearray(big_len)
    struct.pack_into("Qii", raw_cmsg, 0, socket.CMSG_LEN(4112), socket.SOL_SOCKET, SCM_CREDENTIALS)
    struct.pack_into("iii", raw_cmsg, socket.CMSG_LEN(0), os.getpid(), 0, 0)
    dbuf = ctypes.create_string_buffer(b"z", 1)
    iov = (ctypes.c_uint64 * 2)(ctypes.addressof(dbuf), 1)
    cbuf = ctypes.create_string_buffer(bytes(raw_cmsg), len(raw_cmsg))
    class _MsgHdr(ctypes.Structure):
        _fields_ = [
            ("msg_name", ctypes.c_void_p), ("msg_namelen", ctypes.c_uint32), ("pad1", ctypes.c_uint32),
            ("msg_iov", ctypes.c_void_p), ("msg_iovlen", ctypes.c_uint64),
            ("msg_control", ctypes.c_void_p), ("msg_controllen", ctypes.c_uint64),
            ("msg_flags", ctypes.c_int), ("pad2", ctypes.c_int),
        ]
    mh = _MsgHdr(None, 0, 0, ctypes.addressof(iov), 1, ctypes.addressof(cbuf), len(raw_cmsg), 0, 0)
    rc_big = int(libc.syscall(211, o1.fileno(), ctypes.byref(mh), 0))
    assert rc_big == -1 and ctypes.get_errno() == errno.EINVAL, (
        f"oversized SCM_CREDENTIALS expected EINVAL got rc={rc_big} errno={ctypes.get_errno()}"
    )
finally:
    o1.close()
    o2.close()
print("IPC06_OK")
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
                self.assertIn("IPC06_OK", res.stdout)

    def test_proc_08_otmpfile_linkat_materialize(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import ctypes, errno, os, shutil, tempfile
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
O_TMPFILE = getattr(os, "O_TMPFILE", 0x404000)
d = tempfile.mkdtemp(prefix="p08_", dir="/tmp")
try:
    fd = int(libc.syscall(56, -100, d.encode(), O_TMPFILE | os.O_RDWR, 0o600))
    if fd < 0 and ctypes.get_errno() in (errno.EOPNOTSUPP, errno.EINVAL, errno.EISDIR):
        print("PROC08_SKIP")
        raise SystemExit(0)
    assert fd >= 0, f"O_TMPFILE open errno={ctypes.get_errno()}"
    try:
        os.write(fd, b"otmpfile_wave2_ok")
        os.lseek(fd, 3, os.SEEK_SET)
        out = os.path.join(d, "mat.txt")
        rc = int(libc.syscall(37, -100, f"/proc/self/fd/{fd}".encode(), -100, out.encode(), 0x400))
        assert rc == 0, f"linkat O_TMPFILE errno={ctypes.get_errno()}"
        assert open(out, "rb").read() == b"otmpfile_wave2_ok"
        assert os.lseek(fd, 0, os.SEEK_CUR) == 3, "linkat fallback disturbed src_fd seek offset"
    finally:
        os.close(fd)
    # Regular linked RO file (/etc/passwd) must NOT be copy-materialized via linkat /proc/self/fd/N
    ro_fd = os.open("/etc/passwd", os.O_RDONLY)
    no_copy = os.path.join(d, "no_copy")
    try:
        r_ro = int(libc.syscall(37, -100, f"/proc/self/fd/{ro_fd}".encode(), -100, no_copy.encode(), 0x400))
        assert r_ro != 0 and not os.path.exists(no_copy), f"ro fd unexpectedly materialized rc={r_ro}"
    finally:
        os.close(ro_fd)
    print("PROC08_OK")
finally:
    shutil.rmtree(d, ignore_errors=True)
"""
        cases: list[tuple[str, list[str], str | None, bool]] = [
            ("fast", [], None, False),
            ("upper", [], None, True),
        ]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk, True))
        for name, flags, bk, use_up in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk, use_upper=use_up)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertTrue("PROC08_OK" in res.stdout or "PROC08_SKIP" in res.stdout)

    def test_mnt_04_cross_bind_rename_and_linkat_exdev(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        b1 = self.tmp / "b1"
        b2 = self.tmp / "b2"
        b1.mkdir()
        b2.mkdir()
        (b1 / "src.txt").write_text("cross")
        script = r"""
import errno, os
try:
    os.rename("/mnt/b1/src.txt", "/mnt/b2/dst.txt")
    raise AssertionError("cross-bind rename unexpectedly succeeded")
except OSError as e:
    assert e.errno == errno.EXDEV, f"rename expected EXDEV got {e.errno}"
try:
    os.link("/mnt/b1/src.txt", "/mnt/b2/hl.txt")
    raise AssertionError("cross-bind link unexpectedly succeeded")
except OSError as e:
    assert e.errno == errno.EXDEV, f"link expected EXDEV got {e.errno}"
fd_b1 = os.open("/mnt/b1/src.txt", os.O_RDONLY)
try:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    r_fd = int(libc.syscall(37, -100, f"/proc/self/fd/{fd_b1}".encode(), -100, b"/mnt/b2/hl_fd.txt", 0x400))
    assert r_fd == -1 and ctypes.get_errno() == errno.EXDEV, f"fd cross-bind expected EXDEV got rc={r_fd} err={ctypes.get_errno()}"
    assert not os.path.exists("/mnt/b2/hl_fd.txt")
finally:
    os.close(fd_b1)
assert os.path.exists("/mnt/b1/src.txt")
print("MNT04_OK")
"""
        cases: list[tuple[str, list[str], str | None]] = [
            ("upper", ["--bind", f"{b1}:/mnt/b1", "--bind", f"{b2}:/mnt/b2"], None),
        ]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox", "--bind", f"{b1}:/mnt/b1", "--bind", f"{b2}:/mnt/b2"], bk))
        for name, flags, bk in cases:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("MNT04_OK", res.stdout)

    def test_exec_04_shebang_depth_5_ok_and_depth_6_eloop(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import errno, os, shutil, subprocess, tempfile
d = tempfile.mkdtemp(prefix="e04_", dir="/tmp")
try:
    r0 = os.path.join(d, "r0")
    open(r0, "w").write("#!/bin/sh\necho D4_OK\n")
    os.chmod(r0, 0o755)
    prev = r0
    for i in range(1, 6):
        cur = os.path.join(d, f"r{i}")
        open(cur, "w").write(f"#!{prev}\n")
        os.chmod(cur, 0o755)
        prev = cur
    p4 = subprocess.run([os.path.join(d, "r4")], capture_output=True, text=True, timeout=5)
    assert p4.returncode == 0 and "D4_OK" in p4.stdout, f"r4 failed: {p4.returncode} {p4.stdout!r} {p4.stderr!r}"
    try:
        subprocess.run([os.path.join(d, "r5")], capture_output=True, text=True, timeout=5)
        raise AssertionError("r5 (6 #! layers) unexpectedly succeeded")
    except OSError as e:
        assert e.errno == errno.ELOOP, f"r5 expected ELOOP got {e.errno}"
    print("EXEC04_OK")
finally:
    shutil.rmtree(d, ignore_errors=True)
"""
        for name, flags, bk in [("upper", [], None), *[
            (f"sandbox_{b}", ["--sandbox"], b) for b in self.backends
        ]]:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("EXEC04_OK", res.stdout)

    def test_new3_statfs_and_fstatfs_ro_flag(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        bro = self.tmp / "bro"
        bro.mkdir()
        (bro / "x").write_text("ro")
        script = r"""
import os
s = os.statvfs("/mnt/ro")
assert (s.f_flag & os.ST_RDONLY) != 0, f"statvfs /mnt/ro missing ST_RDONLY: {s.f_flag}"
fd = os.open("/mnt/ro", os.O_RDONLY)
try:
    sf = os.fstatvfs(fd)
    assert (sf.f_flag & os.ST_RDONLY) != 0, f"fstatvfs /mnt/ro missing ST_RDONLY: {sf.f_flag}"
finally:
    os.close(fd)
s_root = os.statvfs("/")
assert s_root.f_bsize > 0 and s_root.f_blocks > 0
print("STATFS_OK")
"""
        for name, flags, bk in [
            ("upper", ["--bind", f"{bro}:/mnt/ro:ro"], None),
            *[(f"sandbox_{b}", ["--sandbox", "--bind", f"{bro}:/mnt/ro:ro"], b) for b in self.backends],
        ]:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("STATFS_OK", res.stdout)

    def test_mnt_07_mountinfo_root_dev_matches_stat(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        script = r"""
import os
lines = open("/proc/self/mountinfo").read().splitlines()
root_line = next((ln.split() for ln in lines if len(ln.split()) >= 8 and ln.split()[4] == "/"), None)
assert root_line is not None and "-" in root_line, f"bad mountinfo: {lines}"
st = os.stat("/")
exp = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
assert root_line[2] == exp, f"expected {exp} got {root_line[2]} line={root_line}"
print("MNT07_OK")
"""
        for name, flags, bk, use_up in [
            ("fast", [], None, False),
            ("upper", [], None, True),
            *[(f"sandbox_{b}", ["--sandbox"], b, True) for b in self.backends],
        ]:
            with self.subTest(mode=name):
                res = self._run_py(flags, script, backend=bk, use_upper=use_up)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stdout} | {res.stderr}")
                self.assertIn("MNT07_OK", res.stdout)

    def test_dog_06_faccessat_x_ok_on_noexec_with_anon_exec(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        dl = pathlib.Path("/data/data/com.termux/files/home/storage/downloads")
        if not (dl.is_dir() and os.access(dl, os.W_OK)):
            self.skipTest("no writable Android noexec mount")
        pdir = pathlib.Path(tempfile.mkdtemp(prefix="vr_w2nx_", dir=dl))
        try:
            fx = pdir / "run.sh"
            fnx = pdir / "data.txt"
            fx.write_text("#!/bin/sh\necho OK\n")
            fnx.write_text("hi")
            os.chmod(fx, 0o755)
            os.chmod(fnx, 0o644)
            script = r"""
import ctypes, os
os.chmod("/mnt/nx/run.sh", 0o755)
os.chmod("/mnt/nx/data.txt", 0o644)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
r1 = int(libc.syscall(48, -100, b"/mnt/nx/run.sh", os.X_OK))
e1 = ctypes.get_errno() if r1 == -1 else 0
r2 = int(libc.syscall(439, -100, b"/mnt/nx/run.sh", os.X_OK, 0))
e2 = ctypes.get_errno() if r2 == -1 else 0
r3 = int(libc.syscall(48, -100, b"/mnt/nx/data.txt", os.X_OK))
e3 = ctypes.get_errno() if r3 == -1 else 0
r4 = int(libc.syscall(48, -100, b"/mnt/nx/run.sh", os.R_OK | os.X_OK))
e4 = ctypes.get_errno() if r4 == -1 else 0
print(f"{r1}:{e1} {r2}:{e2} {r3}:{e3} {r4}:{e4}")
"""
            # On Android FUSE (0660, host chmod ignored), guest without vmeta +x must stay EACCES
            if (os.stat(fx).st_mode & 0o111) == 0:
                res_nomode = self._run_py(
                    ["--anon-exec", "--bind", f"{pdir}:/mnt/nx"],
                    "import ctypes, os\nlibc=ctypes.CDLL(None,use_errno=True)\nlibc.syscall.restype=ctypes.c_long\n"
                    "r=int(libc.syscall(48,-100,b'/mnt/nx/run.sh',os.X_OK))\nprint(f'{r}:{ctypes.get_errno() if r==-1 else 0}')\n",
                )
                self.assertEqual(res_nomode.returncode, 0, res_nomode.stderr)
                self.assertEqual(res_nomode.stdout.strip(), f"-1:{errno.EACCES}")

            res_off = self._run_py(["--bind", f"{pdir}:/mnt/nx"], script)
            self.assertEqual(res_off.returncode, 0, res_off.stderr)
            self.assertEqual(
                res_off.stdout.strip(),
                f"-1:{errno.EACCES} -1:{errno.EACCES} -1:{errno.EACCES} -1:{errno.EACCES}",
            )

            res_on = self._run_py(["--anon-exec", "--bind", f"{pdir}:/mnt/nx"], script)
            self.assertEqual(res_on.returncode, 0, res_on.stderr)
            toks = res_on.stdout.strip().split()
            self.assertEqual(toks[0], "0:0", res_on.stdout)
            self.assertEqual(toks[1], "0:0", res_on.stdout)
            self.assertEqual(toks[2], f"-1:{errno.EACCES}", res_on.stdout)
            self.assertEqual(toks[3], "0:0", res_on.stdout)
        finally:
            shutil.rmtree(pdir, ignore_errors=True)

    def test_dog_04_dns_1270053_and_no_dns_remap(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", 10053))
        except OSError as e:
            sock.close()
            self.skipTest(f"UDP 127.0.0.1:10053 unavailable: {e}")
        sock.settimeout(0.2)
        seen: list[bytes] = []
        stop = threading.Event()

        def reader() -> None:
            while not stop.is_set():
                try:
                    data, _ = sock.recvfrom(64)
                    seen.append(data)
                except socket.timeout:
                    continue
                except OSError:
                    break

        thr = threading.Thread(target=reader, daemon=True)
        thr.start()
        try:
            # Default: 127.0.0.1:53 -> :10053, 127.0.0.53:53 NOT remapped
            res1 = self._run_py([], r"""
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"TAG_LB", ("127.0.0.1", 53))
s.sendto(b"TAG_53", ("127.0.0.53", 53))
s.close()
""")
            self.assertEqual(res1.returncode, 0, res1.stderr)
            time.sleep(0.25)
            self.assertIn(b"TAG_LB", seen)
            self.assertNotIn(b"TAG_53", seen)

            # With --no-dns-remap: 127.0.0.1:53 NOT remapped
            seen.clear()
            res2 = self._run_py(["--no-dns-remap"], r"""
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"TAG_OFF", ("127.0.0.1", 53))
s.close()
""")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            time.sleep(0.25)
            self.assertNotIn(b"TAG_OFF", seen)
        finally:
            stop.set()
            thr.join(timeout=1.0)
            sock.close()

    def test_deb_05_cli_validation_rejects_bad_args(self) -> None:
        if not self.py_rf:
            self.skipTest("python:3-alpine rootfs not available")
        bad_cases = [
            ["--pids-limit", "0"],
            ["--pids-limit", "-1"],
            ["--pids-limit", "abc"],
            ["--allow-loopback", "0"],
            ["--allow-loopback", "70000"],
            ["--allow-loopback", "abc"],
            ["--vwake-reattach", "0"],
            ["--map-port", "99999:99999"],
            ["--map-port", "80:0"],
            ["--map-port", "80:80:not_an_ip"],
            ["--map-port", "-1:80"],
            ["--map-port", "80:8080abc"],
            ["--map-port", "80:8080:"],
            ["--map-port", "80:8080:127.0.0.1:"],
            ["--map-port", "+80:8080"],
        ]
        for args in bad_cases:
            with self.subTest(args=args):
                p = subprocess.run([VROOT, *args, self.py_rf, "/bin/true"], capture_output=True, text=True, timeout=10)
                self.assertEqual(p.returncode, 1, f"expected rc=1 for {args}, got {p.returncode}: {p.stderr!r}")
                self.assertIn("invalid", p.stderr.lower())


if __name__ == "__main__":
    unittest.main()
