#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Lab Exp #15 regression & integration suite (`--anon-exec` / `VROOT_ANON_EXEC=1`):
#   1. Static AArch64 ELF: anonymous r-xp verification in /proc/self/maps + fork() CoW execution
#      across Fast Mode, --sandbox-strict (USER_NOTIF), and --sandbox-strict (ptrace).
#   2. Dynamic AArch64 ELF + DT_NEEDED (.so) + dlopen (.so): anonymous r-xp verification for both
#      main executable, PT_INTERP dynamic linker, and shared libraries (CLI flag + env var).
#   3. Alpine ld-musl dynamic workload under --sandbox-strict --anon-exec (when rootfs available).
#   4. Security & edge cases: --no-rewrite cBPF trap path, tail zero-fill past EOF, and
#      MAP_SHARED semantics untouched; default mode off preserves normal file-backed r-xp.
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402


def _find_alpine_rootfs():
    for cand_imgs in (vrun.IMAGES_DIR, REPO_ROOT / "oci-store" / "images", Path.home() / ".vrun" / "images"):
        rf = cand_imgs / "library_alpine__latest" / "rootfs"
        if rf.is_dir() and ((rf / "bin" / "busybox").is_file() or os.path.lexists(rf / "bin" / "sh")):
            return rf
    return None

STATIC_APP_C = r"""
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
    NR_openat = 56,
    NR_close = 57,
    NR_read = 63,
    NR_write = 64,
    NR_exit_group = 94,
    NR_clone = 220,
    NR_wait4 = 260,
    AT_FDCWD = -100,
    O_RDONLY = 0,
    SIGCHLD = 17,
};

static size_t slen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void w_str(const char *s) {
    (void)sc3(NR_write, 1, (long)s, (long)slen(s));
}

__attribute__((noinline)) static int child_code_check(int v) {
    return v * 3 + 7;
}

static void main_entry(long *sp);

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl main_entry\n");
}

__attribute__((used)) static void main_entry(long *sp) {
    (void)sp;
    w_str("STATIC_OK\n");

    long cpid = sc6(NR_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (cpid == 0) {
        int r = child_code_check(10);
        if (r == 37) w_str("FORK_CHILD_OK\n");
        sc1(NR_exit_group, (r == 37) ? 0 : 9);
    } else if (cpid > 0) {
        int wst = 0;
        (void)sc4(NR_wait4, cpid, (long)&wst, 0, 0);
        if (((wst >> 8) & 0xff) != 0) sc1(NR_exit_group, 8);
    } else {
        sc1(NR_exit_group, 7);
    }

    int mfd = (int)sc4(NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0);
    if (mfd >= 0) {
        char buf[4096], line[512];
        size_t lp = 0;
        for (;;) {
            long nr = sc3(NR_read, mfd, (long)buf, sizeof(buf));
            if (nr <= 0) break;
            for (long i = 0; i < nr; i++) {
                char c = buf[i];
                if (c == '\n') {
                    line[lp] = '\0';
                    int is_rx = 0;
                    for (size_t k = 0; k + 4 <= lp; k++) {
                        if (line[k] == 'r' && line[k+1] == '-' && line[k+2] == 'x' && line[k+3] == 'p') {
                            is_rx = 1;
                            break;
                        }
                    }
                    if (is_rx) {
                        w_str("RX_LINE ");
                        w_str(line);
                        w_str("\n");
                    }
                    lp = 0;
                } else if (lp + 1 < sizeof(line)) {
                    line[lp++] = c;
                }
            }
        }
        sc1(NR_close, mfd);
    }
    sc1(NR_exit_group, 0);
}
"""

DEMO_SO_C = r"""
int demo_compute(int a, int b) {
    return a * 3 + b + 60;
}
"""

DL_SO_C = r"""
int dl_magic(int x) {
    return x ^ 0x5A;
}
"""

DYN_APP_C = r"""
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int demo_compute(int a, int b);

int main(void) {
    int v1 = demo_compute(20, 22);
    void *h = dlopen("/lib/libexp15_dl.so", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 2;
    }
    int (*dl_magic)(int) = (int (*)(int))dlsym(h, "dl_magic");
    if (!dl_magic) return 3;
    int v2 = dl_magic(0xFF);
    printf("DYN_OK v1=%d v2=%d\n", v1, v2);
    fflush(stdout);

    pid_t pid = fork();
    if (pid == 0) {
        int cv1 = demo_compute(5, 7);
        int cv2 = dl_magic(0x10);
        printf("DYN_FORK_OK cv1=%d cv2=%d\n", cv1, cv2);
        fflush(stdout);
        _exit((cv1 == 82 && cv2 == 0x4A) ? 0 : 4);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 5;

    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 6;
    char ln[512];
    while (fgets(ln, sizeof(ln), f)) {
        if (strstr(ln, " r-xp ")) {
            printf("RX_LINE %s", ln);
        }
    }
    fclose(f);
    dlclose(h);
    return (v1 == 142 && v2 == 0xA5) ? 0 : 7;
}
"""

EDGE_APP_C = r"""
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    const char *p1 = "/tmp/tail_test.bin";
    int fd1 = open(p1, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd1 < 0) return 10;
    char fill[256];
    memset(fill, 'Z', sizeof(fill));
    if (write(fd1, fill, sizeof(fill)) != sizeof(fill)) return 11;

    long ps = sysconf(_SC_PAGESIZE);
    size_t mlen = (size_t)ps * 2U;
    void *m = mmap(NULL, mlen, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd1, 0);
    if (m == MAP_FAILED) return 12;
    const unsigned char *b = (const unsigned char *)m;
    for (int i = 0; i < 256; i++) {
        if (b[i] != 'Z') return 13;
    }
    for (size_t i = 256; i < mlen; i++) {
        if (b[i] != 0) return 14;
    }
    munmap(m, mlen);
    close(fd1);

    /* Ensure MAP_SHARED PROT_EXEC file mappings still propagate writes back to file! */
    const char *p2 = "/tmp/shared_test.bin";
    int fd2 = open(p2, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd2 < 0) return 15;
    if (ftruncate(fd2, ps) != 0) return 16;
    void *ms = mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, fd2, 0);
    if (ms == MAP_FAILED) return 17;
    memcpy(ms, "SHARED_KEEP_OK", 14);
    msync(ms, (size_t)ps, MS_SYNC);
    munmap(ms, (size_t)ps);
    char rb[32];
    memset(rb, 0, sizeof(rb));
    if (pread(fd2, rb, 14, 0) != 14 || memcmp(rb, "SHARED_KEEP_OK", 14) != 0) return 18;
    close(fd2);

    /* Also ensure MAP_SHARED_VALIDATE (0x03) with PROT_EXEC is NOT treated as MAP_PRIVATE! */
    const char *p3 = "/tmp/shared_val.bin";
    int fd3 = open(p3, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd3 < 0) return 20;
    if (ftruncate(fd3, ps) != 0) return 21;
    void *msv = mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE | PROT_EXEC, 0x03 /* MAP_SHARED_VALIDATE */, fd3, 0);
    if (msv != MAP_FAILED) {
        memcpy(msv, "SHARED_VAL_OK", 13);
        msync(msv, (size_t)ps, MS_SYNC);
        munmap(msv, (size_t)ps);
        memset(rb, 0, sizeof(rb));
        if (pread(fd3, rb, 13, 0) != 13 || memcmp(rb, "SHARED_VAL_OK", 13) != 0) return 22;
    }
    close(fd3);

    /* Ensure failed O_WRONLY fd validation BEFORE MAP_FIXED preserves existing guest VMA! */
    void *guard_pg = mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard_pg == MAP_FAILED) return 23;
    memcpy(guard_pg, "SENTINEL_VMA_OK", 15);
    int wfd = open("/tmp/wronly_test.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (wfd < 0) return 24;
    (void)write(wfd, "XXXX", 4);
    void *fail_fx = mmap(guard_pg, (size_t)ps, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, wfd, 0);
    if (fail_fx != MAP_FAILED) return 25;
    if (memcmp(guard_pg, "SENTINEL_VMA_OK", 15) != 0) return 26;
    close(wfd);
    munmap(guard_pg, (size_t)ps);

    /* Inspect edge_app's own /proc/self/maps */
    int has_self_path = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (f) {
        char ln[512];
        while (fgets(ln, sizeof(ln), f)) {
            if (strstr(ln, " r-xp ") && strstr(ln, "edge_app")) has_self_path = 1;
        }
        fclose(f);
    }
    printf("EDGE_OK self_file_rx=%d\n", has_self_path);
    return has_self_path ? 19 : 0;
}
"""


def _probe_kernel():
    try:
        r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
        return json.loads(r.stdout.strip())
    except Exception:
        return {}


def _rx_lines(stdout: str):
    return [ln[8:] for ln in stdout.splitlines() if ln.startswith("RX_LINE ")]


class TestLabExp15AnonExec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vroot_exp15_bins_")
        td = Path(cls._td.name)
        cc = shutil.which("clang") or shutil.which("gcc")
        cls.has_cc = bool(cc and VROOT_BIN.exists())
        if not cls.has_cc:
            return

        # 1. Static freestanding AArch64 binary
        cls.static_bin = td / "static_app"
        s_c = td / "static_app.c"
        s_c.write_text(STATIC_APP_C, encoding="utf-8")
        subprocess.check_call(
            [cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-fno-stack-protector",
             "-Wl,-z,max-page-size=16384", str(s_c), "-o", str(cls.static_bin)],
            timeout=20,
        )

        # 2. Shared libs + dynamic AArch64 binary
        cls.demo_so = td / "libexp15_demo.so"
        cls.dl_so = td / "libexp15_dl.so"
        cls.dyn_bin = td / "dyn_app"
        (td / "demo.c").write_text(DEMO_SO_C, encoding="utf-8")
        (td / "dl.c").write_text(DL_SO_C, encoding="utf-8")
        (td / "dyn.c").write_text(DYN_APP_C, encoding="utf-8")
        subprocess.check_call(
            [cc, "-O2", "-shared", "-fPIC", "-Wl,-z,max-page-size=16384",
             str(td / "demo.c"), "-o", str(cls.demo_so)],
            timeout=20,
        )
        subprocess.check_call(
            [cc, "-O2", "-shared", "-fPIC", "-Wl,-z,max-page-size=16384",
             str(td / "dl.c"), "-o", str(cls.dl_so)],
            timeout=20,
        )
        subprocess.check_call(
            [cc, "-O2", "-Wl,-z,max-page-size=16384",
             str(td / "dyn.c"), "-L" + str(td), "-lexp15_demo", "-ldl",
             "-Wl,-rpath,/lib", "-o", str(cls.dyn_bin)],
            timeout=20,
        )

        # 3. Edge case binary (tail EOF zero-fill & MAP_SHARED)
        cls.edge_bin = td / "edge_app"
        (td / "edge.c").write_text(EDGE_APP_C, encoding="utf-8")
        subprocess.check_call(
            [cc, "-O2", "-Wl,-z,max-page-size=16384", str(td / "edge.c"), "-o", str(cls.edge_bin)],
            timeout=20,
        )

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _make_rootfs(self, td: Path, include_dyn: bool = False):
        rf = td / "rootfs"
        up = td / "upper"
        meta = td / "meta"
        for d in (rf / "bin", rf / "lib", rf / "tmp", up, meta):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(meta, 0o700)
        shutil.copy2(self.static_bin, rf / "bin" / "static_app")
        shutil.copy2(self.edge_bin, rf / "bin" / "edge_app")
        if include_dyn:
            shutil.copy2(self.dyn_bin, rf / "bin" / "dyn_app")
            shutil.copy2(self.demo_so, rf / "lib" / "libexp15_demo.so")
            shutil.copy2(self.dl_so, rf / "lib" / "libexp15_dl.so")
            ld_glibc = Path("/lib/ld-linux-aarch64.so.1")
            if ld_glibc.exists():
                shutil.copy2(os.path.realpath(ld_glibc), rf / "lib" / "ld-linux-aarch64.so.1")
        return rf, up, meta

    def _run_vroot(self, rf: Path, up: Path, meta: Path, guest_args, extra_flags=(),
                   env_over=None, bind_host_sys: bool = False):
        cmd = [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta)]
        cmd.extend(extra_flags)
        if bind_host_sys:
            for d in ("/system", "/apex", "/lib64", "/usr", "/lib/aarch64-linux-gnu"):
                if os.path.isdir(d):
                    cmd.extend(["--bind", f"{os.path.realpath(d)}:{d}:ro"])
        cmd.append(str(rf))
        cmd.extend(guest_args)
        env = dict(os.environ)
        if env_over:
            env.update(env_over)
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20)

    def _run_static_suite(self, extra_flags, env_over=None, strict_all_anon=False):
        with tempfile.TemporaryDirectory(prefix="vroot_exp15_st_") as td_s:
            rf, up, meta = self._make_rootfs(Path(td_s))
            r = self._run_vroot(rf, up, meta, ["/bin/static_app"], extra_flags=extra_flags, env_over=env_over)
            self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            self.assertIn("STATIC_OK", r.stdout)
            self.assertIn("FORK_CHILD_OK", r.stdout)
            rxs = _rx_lines(r.stdout)
            self.assertGreater(len(rxs), 0, r.stdout)
            for ln in rxs:
                self.assertNotIn("static_app", ln, f"static_app remained file-backed: {ln}")
                if strict_all_anon:
                    self.assertNotIn(" /data/", ln, f"host /data path leaked in r-xp: {ln}")
                    self.assertNotIn(" /lib", ln, f"host /lib path leaked in r-xp: {ln}")

    def test_static_anon_exec_fast_mode(self):
        if not self.has_cc:
            self.skipTest("clang or vroot unavailable")
        self._run_static_suite(["--anon-exec"])

    def test_static_anon_exec_sandbox_strict_unotif(self):
        if not self.has_cc:
            self.skipTest("clang or vroot unavailable")
        pk = _probe_kernel()
        if not (pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd")):
            self.skipTest("USER_NOTIF unsupported")
        self._run_static_suite(["--anon-exec", "--sandbox-strict"],
                               env_over={"VROOT_SANDBOX_BACKEND": "unotif"},
                               strict_all_anon=True)

    def test_static_anon_exec_sandbox_strict_ptrace(self):
        if not self.has_cc:
            self.skipTest("clang or vroot unavailable")
        if not _probe_kernel().get("ptrace_seccomp"):
            self.skipTest("ptrace_seccomp unsupported")
        self._run_static_suite(["--anon-exec", "--sandbox-strict"],
                               env_over={"VROOT_SANDBOX_BACKEND": "ptrace"},
                               strict_all_anon=True)

    def _run_dynamic_suite(self, extra_flags, env_over=None, strict_all_anon=False):
        with tempfile.TemporaryDirectory(prefix="vroot_exp15_dyn_") as td_s:
            rf, up, meta = self._make_rootfs(Path(td_s), include_dyn=True)
            r = self._run_vroot(
                rf, up, meta, ["/bin/dyn_app"],
                extra_flags=extra_flags, env_over=env_over, bind_host_sys=True,
            )
            self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            self.assertIn("DYN_OK v1=142 v2=165", r.stdout)
            self.assertIn("DYN_FORK_OK cv1=82 cv2=74", r.stdout)
            rxs = _rx_lines(r.stdout)
            self.assertGreater(len(rxs), 0, r.stdout)
            for ln in rxs:
                for forbidden in ("dyn_app", "libexp15_demo.so", "libexp15_dl.so"):
                    self.assertNotIn(forbidden, ln, f"guest executable/lib '{forbidden}' still file-backed: {ln}")
                if strict_all_anon:
                    for host_or_sys in ("linker64", "ld-linux", "libc.so", " /data/", " /system/", " /apex/"):
                        self.assertNotIn(host_or_sys, ln, f"non-anonymous r-xp remained in sandbox-strict: {ln}")

    def test_dynamic_elf_and_shared_lib_anon_exec_all_modes(self):
        if not self.has_cc:
            self.skipTest("clang or vroot unavailable")
        # Fast Mode via CLI flag and via VROOT_ANON_EXEC=1
        self._run_dynamic_suite(["--anon-exec"])
        self._run_dynamic_suite([], env_over={"VROOT_ANON_EXEC": "1"})

        pk = _probe_kernel()
        if pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd"):
            self._run_dynamic_suite(["--anon-exec", "--sandbox-strict"],
                                    env_over={"VROOT_SANDBOX_BACKEND": "unotif"},
                                    strict_all_anon=True)
        if pk.get("ptrace_seccomp"):
            self._run_dynamic_suite(["--anon-exec", "--sandbox-strict"],
                                    env_over={"VROOT_SANDBOX_BACKEND": "ptrace"},
                                    strict_all_anon=True)

    def test_anon_exec_no_rewrite_and_mmap_guards(self):
        if not self.has_cc:
            self.skipTest("clang or vroot unavailable")
        for flags in (["--anon-exec"], ["--anon-exec", "--no-rewrite"]):
            with tempfile.TemporaryDirectory(prefix="vroot_exp15_edge_") as td_s:
                rf, up, meta = self._make_rootfs(Path(td_s), include_dyn=True)
                r = self._run_vroot(
                    rf, up, meta, ["/bin/edge_app"],
                    extra_flags=flags, bind_host_sys=True,
                )
                self.assertEqual(r.returncode, 0, f"flags={flags} rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
                self.assertIn("EDGE_OK self_file_rx=0", r.stdout)

    def test_default_mode_off_preserves_file_backed_rx(self):
        if not self.has_cc:
            self.skipTest("clang or vroot unavailable")
        with tempfile.TemporaryDirectory(prefix="vroot_exp15_off_") as td_s:
            rf, up, meta = self._make_rootfs(Path(td_s), include_dyn=True)
            env = dict(os.environ)
            env.pop("VROOT_ANON_EXEC", None)
            r = subprocess.run(
                [str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta), str(rf), "/bin/static_app"],
                capture_output=True, text=True, env=env, timeout=20,
            )
            self.assertEqual(r.returncode, 0, f"rc={r.returncode} err={r.stderr!r}")
            rxs = _rx_lines(r.stdout)
            self.assertTrue(any("static_app" in ln for ln in rxs), f"expected file-backed static_app when --anon-exec off: {rxs}")

    def test_alpine_musl_dynamic_anon_exec_sandbox_strict(self):
        alpine_rf = _find_alpine_rootfs()
        if not self.has_cc or alpine_rf is None:
            self.skipTest("Alpine rootfs unavailable")
        pk = _probe_kernel()
        if not (pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd")):
            self.skipTest("USER_NOTIF unsupported")
        with tempfile.TemporaryDirectory(prefix="vroot_exp15_alp_") as td_s:
            td = Path(td_s)
            up = td / "upper"
            meta = td / "meta"
            up.mkdir(parents=True)
            meta.mkdir(parents=True)
            os.chmod(meta, 0o700)
            r = self._run_vroot(
                alpine_rf, up, meta,
                ["/bin/sh", "-c", "echo ALP_ANON_OK && grep ' r-xp ' /proc/self/maps"],
                extra_flags=["--anon-exec", "--sandbox-strict"],
                env_over={"VROOT_SANDBOX_BACKEND": "unotif"},
            )
            self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            self.assertIn("ALP_ANON_OK", r.stdout)
            rx = [ln for ln in r.stdout.splitlines() if " r-xp " in ln]
            self.assertGreater(len(rx), 0, r.stdout)
            for ln in rx:
                for forbidden in ("busybox", "ld-musl", "/data/"):
                    self.assertNotIn(forbidden, ln, f"Alpine ELF/lib still file-backed in r-xp: {ln}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
