#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for ptrace cached /proc/<tgid>/mem fast path & fallbacks."""
import os
import resource
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"

GUEST_C = r"""
typedef long long s64;
typedef unsigned long long u64;
typedef unsigned int u32;

#define AT_FDCWD -100
#define AT_SYMLINK_NOFOLLOW 0x100
#define O_RDONLY 0
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define SIGCHLD 17
#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20

#define __NR_mkdirat 34
#define __NR_symlinkat 36
#define __NR_faccessat 48
#define __NR_openat 56
#define __NR_close 57
#define __NR_read 63
#define __NR_write 64
#define __NR_readlinkat 78
#define __NR_newfstatat 79
#define __NR_utimensat 88
#define __NR_exit 93
#define __NR_exit_group 94
#define __NR_futex 98
#define __NR_munmap 215
#define __NR_mmap 222
#define __NR_clone 220
#define __NR_mprotect 226
#define __NR_wait4 260

struct k_timespec { s64 tv_sec; s64 tv_nsec; };
struct k_stat {
    u64 st_dev, st_ino;
    u32 st_mode, st_nlink, st_uid, st_gid;
    u64 st_rdev, __pad1;
    s64 st_size;
    int st_blksize, __pad2;
    s64 st_blocks;
    s64 st_atime_sec, st_atime_nsec;
    s64 st_mtime_sec, st_mtime_nsec;
    s64 st_ctime_sec, st_ctime_nsec;
    u32 __unused[2];
};

static inline s64 sc5(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3, s64 a4) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    register s64 x2 __asm__("x2") = a2;
    register s64 x3 __asm__("x3") = a3;
    register s64 x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
    return x0;
}

static inline s64 sc6(s64 nr, s64 a0, s64 a1, s64 a2, s64 a3, s64 a4, s64 a5) {
    register s64 x8 __asm__("x8") = nr;
    register s64 x0 __asm__("x0") = a0;
    register s64 x1 __asm__("x1") = a1;
    register s64 x2 __asm__("x2") = a2;
    register s64 x3 __asm__("x3") = a3;
    register s64 x4 __asm__("x4") = a4;
    register s64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static int k_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static void put_s(const char *s) {
    s64 n = 0; while (s[n]) n++;
    sc5(__NR_write, 1, (s64)s, n, 0, 0);
}

static void build_path(char *out, const char *pfx, int id) {
    int p = 0;
    while (pfx[p]) { out[p] = pfx[p]; p++; }
    out[p++] = (char)('0' + (id / 10) % 10);
    out[p++] = (char)('0' + (id % 10));
    const char *suf = "_thread_long_filename_test_0123456789abcdef.txt";
    int q = 0;
    while (suf[q]) out[p++] = suf[q++];
    out[p] = '\0';
}

static volatile int g_th_done[4];
static volatile int g_th_err = 0;

__attribute__((used, noinline)) static void thread_entry(int tid) {
    char p[256];
    build_path(p, "/work/a_very_long_directory_name_segment_0123456789/nested_segment_abcdefghijklmnopqrstuvwxyz/t", tid);
    for (int i = 0; i < 12; i++) {
        s64 fd = sc5(__NR_openat, AT_FDCWD, (s64)p, O_CREAT | O_RDWR | O_TRUNC, 0644, 0);
        if (fd < 0) { __atomic_add_fetch(&g_th_err, 1, __ATOMIC_RELAXED); break; }
        if (sc5(__NR_write, fd, (s64)"TH_OK", 5, 0, 0) != 5) {
            __atomic_add_fetch(&g_th_err, 1, __ATOMIC_RELAXED);
        }
        sc5(__NR_close, fd, 0, 0, 0, 0);
        struct k_stat st;
        if (sc5(__NR_newfstatat, AT_FDCWD, (s64)p, (s64)&st, 0, 0) != 0 || st.st_size != 5) {
            __atomic_add_fetch(&g_th_err, 1, __ATOMIC_RELAXED);
        }
    }
    __atomic_store_n(&g_th_done[tid], 1, __ATOMIC_RELEASE);
    sc5(__NR_futex, (s64)&g_th_done[tid], FUTEX_WAKE, 1, 0, 0);
    sc5(__NR_exit, 0, 0, 0, 0, 0);
}

static s64 spawn_thread(int tid) {
    s64 sp = sc6(__NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (sp <= 0) return -1;
    s64 top = (sp + 65536) & ~15LL;
    register s64 x8 __asm__("x8") = __NR_clone;
    register s64 x0 __asm__("x0") = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register s64 x1 __asm__("x1") = top;
    register s64 x2 __asm__("x2") = 0;
    register s64 x3 __asm__("x3") = 0;
    register s64 x4 __asm__("x4") = 0;
    register s64 x19 __asm__("x19") = tid;
    register void (*fn)(int) __asm__("x20") = thread_entry;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x0, x19\n"
        "blr x20\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x19), "r"(fn)
        : "memory", "cc", "x30"
    );
    return x0;
}

static int run_parity(void) {
    sc5(__NR_mkdirat, AT_FDCWD, (s64)"/work/a_very_long_directory_name_segment_0123456789", 0755, 0, 0);
    sc5(__NR_mkdirat, AT_FDCWD, (s64)"/work/a_very_long_directory_name_segment_0123456789/nested_segment_abcdefghijklmnopqrstuvwxyz", 0755, 0, 0);

    const char *lp = "/work/a_very_long_directory_name_segment_0123456789/nested_segment_abcdefghijklmnopqrstuvwxyz/target_long_file_name_for_ptrace_mem_cache_parity_0123456789.txt";
    const char *symp = "/work/a_very_long_directory_name_segment_0123456789/nested_segment_abcdefghijklmnopqrstuvwxyz/sym_long_target_link";

    s64 fd = sc5(__NR_openat, AT_FDCWD, (s64)lp, O_CREAT | O_RDWR | O_TRUNC, 0644, 0);
    if (fd < 0) return 10;
    if (sc5(__NR_write, fd, (s64)"PARITY_DATA_XYZ", 15, 0, 0) != 15) return 11;
    sc5(__NR_close, fd, 0, 0, 0, 0);

    fd = sc5(__NR_openat, AT_FDCWD, (s64)lp, O_RDONLY, 0, 0);
    if (fd < 0) return 12;
    char rbuf[32] = {0};
    if (sc5(__NR_read, fd, (s64)rbuf, 15, 0, 0) != 15 || k_strcmp(rbuf, "PARITY_DATA_XYZ") != 0) return 13;
    sc5(__NR_close, fd, 0, 0, 0, 0);

    struct k_timespec ts[2];
    ts[0].tv_sec = 1700000100LL; ts[0].tv_nsec = 0;
    ts[1].tv_sec = 1700000555LL; ts[1].tv_nsec = 0;
    if (sc5(__NR_utimensat, AT_FDCWD, (s64)lp, (s64)ts, 0, 0) != 0) return 14;

    struct k_stat st;
    if (sc5(__NR_newfstatat, AT_FDCWD, (s64)lp, (s64)&st, 0, 0) != 0) return 15;
    if (st.st_size != 15 || st.st_mtime_sec != 1700000555LL) return 16;

    sc5(__NR_symlinkat, (s64)lp, AT_FDCWD, (s64)symp, 0, 0);
    char lbuf[256] = {0};
    s64 ln = sc5(__NR_readlinkat, AT_FDCWD, (s64)symp, (s64)lbuf, sizeof(lbuf) - 1, 0);
    if (ln <= 0 || k_strcmp(lbuf, lp) != 0) return 17;

    // Concurrent CLONE_THREAD workers sharing parent's tgid /proc/<tgid>/mem slot
    for (int i = 0; i < 4; i++) {
        g_th_done[i] = 0;
        if (spawn_thread(i) < 0) return 19;
    }
    for (int i = 0; i < 4; i++) {
        while (__atomic_load_n(&g_th_done[i], __ATOMIC_ACQUIRE) == 0) {
            sc5(__NR_futex, (s64)&g_th_done[i], FUTEX_WAIT, 0, 0, 0);
        }
    }
    if (g_th_err != 0) return 20;

    // Forked child process with its own tgid opening/verifying files
    s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (cpid < 0) return 21;
    if (cpid == 0) {
        s64 cfd = sc5(__NR_openat, AT_FDCWD, (s64)lp, O_RDONLY, 0, 0);
        if (cfd < 0) sc5(__NR_exit_group, 31, 0, 0, 0, 0);
        char cb[32] = {0};
        s64 rn = sc5(__NR_read, cfd, (s64)cb, 15, 0, 0);
        sc5(__NR_close, cfd, 0, 0, 0, 0);
        sc5(__NR_exit_group, (rn == 15 && k_strcmp(cb, "PARITY_DATA_XYZ") == 0) ? 0 : 32, 0, 0, 0, 0);
    }
    int wst = 0;
    if (sc5(__NR_wait4, cpid, (s64)&wst, 0, 0, 0) != cpid || (wst & 0xffff) != 0) return 22;

    // Page-boundary PROT_NONE guard test (32 KiB works cleanly on both 4K and 16K page hosts)
    s64 guard_base = sc6(__NR_mmap, 0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard_base <= 0) return 23;
    if (sc5(__NR_mprotect, guard_base + 16384, 16384, PROT_NONE, 0, 0) != 0) return 24;
    const char *edge_str = "/work/page_edge_ok.txt";
    char *edge_dst = (char *)(guard_base + 16384 - 23);
    for (int i = 0; i < 23; i++) edge_dst[i] = edge_str[i];
    s64 efd = sc5(__NR_openat, AT_FDCWD, (s64)edge_dst, O_CREAT | O_RDWR | O_TRUNC, 0644, 0);
    if (efd < 0) return 25;
    if (sc5(__NR_write, efd, (s64)"EDGE", 4, 0, 0) != 4) return 26;
    sc5(__NR_close, efd, 0, 0, 0, 0);
    struct k_stat est;
    if (sc5(__NR_newfstatat, AT_FDCWD, (s64)edge_dst, (s64)&est, 0, 0) != 0 || est.st_size != 4) return 27;
    sc5(__NR_munmap, guard_base, 32768, 0, 0, 0);

    put_s("PASS_PARITY\n");
    return 0;
}

static int run_churn(void) {
    const char *mp = "/work/churn_marker_file_for_fd_eviction_test.txt";
    s64 fd = sc5(__NR_openat, AT_FDCWD, (s64)mp, O_CREAT | O_RDWR | O_TRUNC, 0644, 0);
    if (fd < 0) return 40;
    if (sc5(__NR_write, fd, (s64)"CHURN_OK", 8, 0, 0) != 8) return 41;
    sc5(__NR_close, fd, 0, 0, 0, 0);

    for (int i = 0; i < 96; i++) {
        s64 cpid = sc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
        if (cpid < 0) return 42;
        if (cpid == 0) {
            s64 cfd = sc5(__NR_openat, AT_FDCWD, (s64)mp, O_RDONLY, 0, 0);
            if (cfd < 0) sc5(__NR_exit_group, 50, 0, 0, 0, 0);
            char cb[16] = {0};
            s64 rn = sc5(__NR_read, cfd, (s64)cb, 8, 0, 0);
            sc5(__NR_close, cfd, 0, 0, 0, 0);
            sc5(__NR_exit_group, (rn == 8 && k_strcmp(cb, "CHURN_OK") == 0) ? 0 : 51, 0, 0, 0, 0);
        }
        int wst = 0;
        if (sc5(__NR_wait4, cpid, (s64)&wst, 0, 0, 0) != cpid || (wst & 0xffff) != 0) return 43;
    }
    put_s("PASS_CHURN\n");
    return 0;
}

static void c_main(s64 *sp);
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n bl c_main\n");
}
__attribute__((used)) static void c_main(s64 *sp) {
    int argc = (int)sp[0];
    const char **argv = (const char **)(sp + 1);
    int rc = 99;
    if (argc >= 2 && k_strcmp(argv[1], "parity") == 0) rc = run_parity();
    else if (argc >= 2 && k_strcmp(argv[1], "churn") == 0) rc = run_churn();
    sc5(__NR_exit_group, rc, 0, 0, 0, 0);
}
"""


def _compile_guest(dst: Path) -> None:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        raise RuntimeError("clang or gcc required")
    src = dst.with_suffix(".c")
    src.write_text(GUEST_C, encoding="utf-8")
    r = subprocess.run(
        [
            cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector",
            "-fno-builtin", "-mno-outline-atomics", "-o", str(dst), str(src),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        r = subprocess.run(
            [
                cc, "-O2", "-nostdlib", "-static-pie", "-fno-stack-protector",
                "-fno-builtin", "-mno-outline-atomics", "-o", str(dst), str(src),
            ],
            capture_output=True, text=True,
        )
    if r.returncode != 0:
        raise RuntimeError(f"Failed to compile ptrace mem fastpath guest:\n{r.stderr}")
    os.chmod(dst, 0o755)


class PtraceMemFastpathTests(unittest.TestCase):
    def test_ptrace_mem_modes_auto_procmem_and_peekpoke_parity(self):
        self.assertTrue(VROOT_BIN.exists(), f"Missing built binary: {VROOT_BIN}")
        with tempfile.TemporaryDirectory(prefix="vroot_ptmem_par_") as td_raw:
            td = Path(td_raw)
            rf = td / "rf"
            (rf / "bin").mkdir(parents=True)
            (rf / "work").mkdir(parents=True)
            _compile_guest(rf / "bin" / "pt_probe")

            for mem_mode in ("auto", "procmem", "peekpoke"):
                up = td / f"up_{mem_mode}"
                meta = td / f"meta_{mem_mode}"
                work = td / f"work_{mem_mode}"
                for d in (up, meta, work):
                    d.mkdir(parents=True)
                os.chmod(meta, 0o700)
                env = os.environ.copy()
                env["VROOT_SANDBOX_BACKEND"] = "ptrace"
                env["VROOT_PT_MEM_MODE"] = mem_mode
                r = subprocess.run(
                    [
                        str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                        "--bind", f"{work}:/work", "--sandbox", str(rf),
                        "/bin/pt_probe", "parity",
                    ],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(
                    r.returncode, 0,
                    f"mode={mem_mode} failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
                )
                self.assertIn("PASS_PARITY", r.stdout)

    def test_ptrace_mem_cache_fork_churn_no_fd_leak(self):
        self.assertTrue(VROOT_BIN.exists(), f"Missing built binary: {VROOT_BIN}")
        with tempfile.TemporaryDirectory(prefix="vroot_ptmem_churn_") as td_raw:
            td = Path(td_raw)
            rf = td / "rf"
            up = td / "up"
            meta = td / "meta"
            work = td / "work"
            (rf / "bin").mkdir(parents=True)
            (rf / "work").mkdir(parents=True)
            for d in (up, meta, work):
                d.mkdir(parents=True)
            os.chmod(meta, 0o700)
            _compile_guest(rf / "bin" / "pt_probe")

            env = os.environ.copy()
            env["VROOT_SANDBOX_BACKEND"] = "ptrace"
            env["VROOT_PT_MEM_MODE"] = "procmem"

            def _cap_nofile():
                _soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                cap = min(96, hard) if hard > 0 else 96
                resource.setrlimit(resource.RLIMIT_NOFILE, (cap, hard))

            r = subprocess.run(
                [
                    str(VROOT_BIN), "--upper", str(up), "--meta-dir", str(meta),
                    "--bind", f"{work}:/work", "--sandbox", str(rf),
                    "/bin/pt_probe", "churn",
                ],
                env=env, preexec_fn=_cap_nofile,
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(
                r.returncode, 0,
                f"fork churn leaked FDs or failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
            )
            self.assertIn("PASS_CHURN", r.stdout)


if __name__ == "__main__":
    unittest.main()
