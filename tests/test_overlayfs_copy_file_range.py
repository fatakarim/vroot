#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Exp #13 tests: copy_file_range() fast copy-up in src/overlayfs.c and linkat fallback
# in src/vkernel.c across all 5 multi-device production guards:
#   1. Raw syscall #285 only (no Bionic API-34 C wrapper symbol; Gate #5 verified separately)
#   2. S_ISREG + >0 size guard (never invokes copy_file_range on FIFO or 0-byte files)
#   3. Partial copy loop + -EINTR retry + >2 GiB chunking
#   4. Offset-synced pread64/pwrite64 fallback on mid-copy errors / silent 0-byte EOF
#   5. Atomic temp copy-up (.vcu.<tid> + renameat + unlinkat cleanup on -ENOSPC)
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VROOT_BIN = REPO_ROOT / "vroot"


def _find_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _probe_kernel():
    if not VROOT_BIN.exists():
        return {}
    try:
        out = subprocess.check_output([str(VROOT_BIN), "--probe-kernel"], text=True, timeout=15)
        return json.loads(out.strip())
    except Exception:
        return {}


FAULT_HARNESS_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "vroot.h"

char g_rootfs[MAX_PATH] = "";
size_t g_rootfs_len = 0;
char g_upper[MAX_PATH] = "";
size_t g_upper_len = 0;
char g_meta_dir[MAX_PATH] = "";
size_t g_meta_dir_len = 0;
char g_sock_dir[128] = "/tmp";
char g_current_exe[MAX_PATH] = "/probe";
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
struct ovl_shm_state *g_ovl_shm = NULL;
volatile int g_ovl_lock = 0;
struct ovl_dir_slot g_ovl_dirs[MAX_OVL_DIRS];
volatile int g_ovl_dir_active = 0;

enum inj_mode {
    INJ_NORMAL = 0,
    INJ_PARTIAL_EINTR = 1,
    INJ_MID_ERRNO = 2,
    INJ_SILENT_ZERO = 3,
    INJ_FATAL_ENOSPC = 4,
};

static int g_inj_mode = INJ_NORMAL;
static long g_inj_errno = 0;
static uint64_t g_inj_after = 0;
static int g_force_fifo_fd = -1;
static int g_cfr_calls = 0;
static int g_cfr_eintr_cnt = 0;
static int g_pread_calls = 0;
static int64_t g_pread_first_off = -1;
static int g_seq_read_calls = 0;

static void reset_counters(int mode, long inj_err, uint64_t after_bytes, int fifo_fd) {
    g_inj_mode = mode;
    g_inj_errno = inj_err;
    g_inj_after = after_bytes;
    g_force_fifo_fd = fifo_fd;
    g_cfr_calls = 0;
    g_cfr_eintr_cnt = 0;
    g_pread_calls = 0;
    g_pread_first_off = -1;
    g_seq_read_calls = 0;
}

long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    if (nr == __NR_fstat && (int)a0 == g_force_fifo_fd && g_force_fifo_fd >= 0) {
        struct stat *st = (struct stat *)(uintptr_t)a1;
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFIFO | 0600;
        st->st_size = 0;
        return 0;
    }
    if (nr == __NR_copy_file_range) {
        g_cfr_calls++;
        int sfd = (int)a0;
        int64_t *off_in = (int64_t *)(uintptr_t)a1;
        int dfd = (int)a2;
        int64_t *off_out = (int64_t *)(uintptr_t)a3;
        size_t len = (size_t)a4;
        if (g_inj_mode == INJ_PARTIAL_EINTR) {
            if ((g_cfr_calls & 1) == 0 && g_cfr_eintr_cnt < 4) {
                g_cfr_eintr_cnt++;
                return -EINTR;
            }
            if (len > 1024) len = 1024;
        } else if (g_inj_mode == INJ_MID_ERRNO || g_inj_mode == INJ_SILENT_ZERO || g_inj_mode == INJ_FATAL_ENOSPC) {
            uint64_t cur = off_in ? (uint64_t)*off_in : 0ULL;
            if (cur >= g_inj_after) {
                if (g_inj_mode == INJ_SILENT_ZERO) return 0;
                if (g_inj_mode == INJ_FATAL_ENOSPC) return -ENOSPC;
                return g_inj_errno;
            }
            uint64_t allow = g_inj_after - cur;
            if (len > allow) len = (size_t)allow;
        }
        long r = syscall(nr, sfd, off_in, dfd, off_out, len, a5);
        return (r < 0) ? -errno : r;
    }
    if (nr == __NR_pread64) {
        g_pread_calls++;
        if (g_pread_first_off < 0) g_pread_first_off = (int64_t)a3;
    } else if (nr == __NR_read) {
        g_seq_read_calls++;
    }
    long r = syscall(nr, a0, a1, a2, a3, a4, a5);
    return (r < 0) ? -errno : r;
}

int vmeta_has_hl(void) { return 0; }
uint64_t vmeta_hl_lookup_path(const char *p) { (void)p; return 0; }
int32_t vtid_main_vtid(void) { return 1; }
int32_t vtid_main_host_tid(void) { return (int32_t)getpid(); }
int32_t vtid_to_host(int32_t vtid) { return vtid; }
pid_t vpid_to_host(pid_t vpid) { return vpid; }
pid_t vpid_from_host(pid_t hpid) { return hpid; }
int vpid_is_tracked_host(pid_t hpid) { (void)hpid; return 0; }

#include "../src/overlayfs.c"

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed ? seed : 0x12345678u;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)(x ^ (uint32_t)(i * 131u));
    }
}

static int verify_copy_case(const char *tmpd, const char *name, const uint8_t *src, size_t len,
                            int mode, long inj_err, uint64_t after_bytes, int expected_rc) {
    char sp[512], dp[512];
    snprintf(sp, sizeof(sp), "%s/%s.src", tmpd, name);
    snprintf(dp, sizeof(dp), "%s/%s.dst", tmpd, name);
    FILE *fs = fopen(sp, "wb");
    if (!fs) return -1;
    if (len > 0 && fwrite(src, 1, len, fs) != len) { fclose(fs); return -1; }
    fclose(fs);

    int sfd = open(sp, O_RDONLY | O_CLOEXEC);
    int dfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (sfd < 0 || dfd < 0) return -1;

    reset_counters(mode, inj_err, after_bytes, -1);
    int rc = ovl_copy_fd_data(sfd, dfd);
    close(dfd);
    close(sfd);
    if (rc != expected_rc) {
        fprintf(stderr, "FAIL [%s]: rc=%d expected=%d\n", name, rc, expected_rc);
        return -1;
    }
    if (expected_rc == 0) {
        FILE *fd = fopen(dp, "rb");
        if (!fd) return -1;
        uint8_t *got = (len > 0) ? (uint8_t *)malloc(len + 16) : NULL;
        size_t rn = got ? fread(got, 1, len + 16, fd) : fread((char[16]){0}, 1, 16, fd);
        fclose(fd);
        if (rn != len || (len > 0 && memcmp(src, got, len) != 0)) {
            fprintf(stderr, "FAIL [%s]: content mismatch rn=%zu len=%zu\n", name, rn, len);
            free(got);
            return -1;
        }
        free(got);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *td = argv[1];
    const size_t SZ = 65536 + 777;
    uint8_t *pat = (uint8_t *)malloc(SZ);
    fill_pattern(pat, SZ, 0xCAFEBABEu);

    // 1. Normal copy_file_range fast path
    if (verify_copy_case(td, "normal", pat, SZ, INJ_NORMAL, 0, 0, 0) != 0) return 10;
    if (g_cfr_calls < 1) { fprintf(stderr, "FAIL: expected cfr_calls >= 1\n"); return 11; }

    // 2. Partial copy_file_range (1024B) + -EINTR retries
    if (verify_copy_case(td, "partial_eintr", pat, 12000, INJ_PARTIAL_EINTR, 0, 0, 0) != 0) return 12;
    if (g_cfr_calls < 10 || g_cfr_eintr_cnt == 0) { fprintf(stderr, "FAIL: partial/eintr not exercised\n"); return 13; }

    // 3. Mid-copy errors (-EXDEV, -EINVAL, -EOPNOTSUPP, -EPERM, -ENOSYS) after 3333 bytes -> exact offset 3333 resume
    static const long mid_errs[] = { -EXDEV, -EINVAL, -EOPNOTSUPP, -EPERM, -ENOSYS };
    for (size_t i = 0; i < sizeof(mid_errs) / sizeof(mid_errs[0]); i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "mid_err_%zu", i);
        if (verify_copy_case(td, nm, pat, 25000, INJ_MID_ERRNO, mid_errs[i], 3333, 0) != 0) return 14;
        if (g_pread_calls == 0 || g_pread_first_off != 3333) {
            fprintf(stderr, "FAIL [%s]: pread_first_off=%lld expected 3333\n", nm, (long long)g_pread_first_off);
            return 15;
        }
    }

    // 4. Silent 0-byte copy_file_range EOF mid-file after 4096 bytes
    if (verify_copy_case(td, "silent_zero", pat, 20000, INJ_SILENT_ZERO, 0, 4096, 0) != 0) return 16;
    if (g_pread_calls == 0 || g_pread_first_off != 4096) {
        fprintf(stderr, "FAIL [silent_zero]: pread_first_off=%lld expected 4096\n", (long long)g_pread_first_off);
        return 17;
    }

    // 5. FIFO (non-regular FD): copy_file_range MUST NOT be called (cfr_calls == 0)
    {
        int pfd[2];
        char dp[512];
        snprintf(dp, sizeof(dp), "%s/fifo.dst", td);
        if (pipe(pfd) != 0) return 18;
        if (write(pfd[1], pat, 3000) != 3000) return 18;
        close(pfd[1]);
        int dfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        reset_counters(INJ_NORMAL, 0, 0, pfd[0]);
        int rc = ovl_copy_fd_data(pfd[0], dfd);
        close(dfd);
        close(pfd[0]);
        if (rc != 0 || g_cfr_calls != 0 || g_seq_read_calls == 0) {
            fprintf(stderr, "FAIL [fifo]: rc=%d cfr=%d seq=%d\n", rc, g_cfr_calls, g_seq_read_calls);
            return 19;
        }
        uint8_t got[3000];
        FILE *f = fopen(dp, "rb");
        size_t rn = f ? fread(got, 1, 3000, f) : 0;
        if (f) fclose(f);
        if (rn != 3000 || memcmp(got, pat, 3000) != 0) return 20;
    }

    // 6. Zero-byte regular file: cfr_calls == 0 and succeeds
    if (verify_copy_case(td, "empty", pat, 0, INJ_NORMAL, 0, 0, 0) != 0) return 21;
    if (g_cfr_calls != 0) { fprintf(stderr, "FAIL [empty]: cfr_calls=%d expected 0\n", g_cfr_calls); return 22; }

    // 7. Fatal -ENOSPC during ovl_copy_up() MUST fail cleanly with NO upper file and NO stray .vcu.*!
    snprintf(g_rootfs, sizeof(g_rootfs), "%s/lo", td);
    snprintf(g_upper, sizeof(g_upper), "%s/up", td);
    snprintf(g_meta_dir, sizeof(g_meta_dir), "%s/me", td);
    g_rootfs_len = strlen(g_rootfs);
    g_upper_len = strlen(g_upper);
    g_meta_dir_len = strlen(g_meta_dir);
    mkdir(g_rootfs, 0755);
    mkdir(g_upper, 0755);
    mkdir(g_meta_dir, 0755);
    char lof[512];
    snprintf(lof, sizeof(lof), "%s/enospc.bin", g_rootfs);
    FILE *fe = fopen(lof, "wb");
    fwrite(pat, 1, 16384, fe);
    fclose(fe);
    reset_counters(INJ_FATAL_ENOSPC, 0, 2048, -1);
    int crc = ovl_copy_up("/enospc.bin", 0);
    if (crc != -ENOSPC) { fprintf(stderr, "FAIL [enospc]: crc=%d expected %d\n", crc, -ENOSPC); return 23; }

    free(pat);
    printf("FAULT_HARNESS_OK\n");
    return 0;
}
"""


GUEST_E2E_C = r"""
#include <stdint.h>

#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_newfstatat 79
#define NR_linkat   37
#define NR_symlinkat 36
#define NR_mkdirat  34
#define NR_exit_group 94

#define AT_FDCWD   (-100L)
#define O_RDONLY   0L
#define O_WRONLY   1L
#define O_RDWR     2L
#define O_APPEND   02000L

static inline long sc5(long n, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
        : "memory");
    return x0;
}

void _start(void) {
    /* 1. Trigger copy-up on /data4m.bin via O_RDWR | O_APPEND and append tail */
    long fd = sc5(NR_openat, AT_FDCWD, (long)"/data4m.bin", O_RDWR | O_APPEND, 0, 0);
    if (fd < 0) sc5(NR_exit_group, 10, 0, 0, 0, 0);
    const char tail[12] = "APPEND_TAIL!";
    if (sc5(NR_write, fd, (long)tail, 12, 0, 0) != 12) sc5(NR_exit_group, 11, 0, 0, 0, 0);
    sc5(NR_close, fd, 0, 0, 0, 0);

    /* 2. Trigger SELinux linkat() copy fallback on 2 MiB file and mutate copy independently */
    long lr = sc5(NR_linkat, AT_FDCWD, (long)"/link2m.bin", AT_FDCWD, (long)"/link2m_copy.bin", 0);
    if (lr != 0) sc5(NR_exit_group, 12, 0, 0, 0, 0);
    long fd2 = sc5(NR_openat, AT_FDCWD, (long)"/link2m_copy.bin", O_WRONLY | O_APPEND, 0, 0);
    if (fd2 < 0) sc5(NR_exit_group, 13, 0, 0, 0, 0);
    const char mark[4] = "LINK";
    if (sc5(NR_write, fd2, (long)mark, 4, 0, 0) != 4) sc5(NR_exit_group, 14, 0, 0, 0, 0);
    sc5(NR_close, fd2, 0, 0, 0, 0);

    /* 3. Zero-byte file copy-up via O_WRONLY | O_APPEND */
    long fd0 = sc5(NR_openat, AT_FDCWD, (long)"/zero.bin", O_WRONLY | O_APPEND, 0, 0);
    if (fd0 < 0) sc5(NR_exit_group, 15, 0, 0, 0, 0);
    sc5(NR_close, fd0, 0, 0, 0, 0);

    sc5(NR_exit_group, 0, 0, 0, 0, 0);
}
"""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


class TestOverlayfsCopyFileRange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _find_cc()
        cls.tmp_cls = tempfile.TemporaryDirectory(prefix="vroot_cfr_bin_")
        cls.harness_bin = Path(cls.tmp_cls.name) / "fault_harness"
        cls.guest_bin = Path(cls.tmp_cls.name) / "guest_e2e"
        if cls.cc:
            hc = Path(cls.tmp_cls.name) / "fault_harness.c"
            hc.write_text(FAULT_HARNESS_C, encoding="utf-8")
            r1 = subprocess.run(
                [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-mno-outline-atomics",
                 f"-I{REPO_ROOT / 'src'}", str(hc), "-o", str(cls.harness_bin)],
                capture_output=True, text=True,
            )
            cls.harness_err = r1.stderr
            cls.has_harness = (r1.returncode == 0)

            gc = Path(cls.tmp_cls.name) / "guest_e2e.c"
            gc.write_text(GUEST_E2E_C, encoding="utf-8")
            r2 = subprocess.run(
                [cls.cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector",
                 str(gc), "-o", str(cls.guest_bin)],
                capture_output=True, text=True,
            )
            cls.guest_err = r2.stderr
            cls.has_guest = (r2.returncode == 0) and VROOT_BIN.exists()
        else:
            cls.has_harness = False
            cls.has_guest = False
            cls.harness_err = "no C compiler"
            cls.guest_err = "no C compiler"

    @classmethod
    def tearDownClass(cls):
        cls.tmp_cls.cleanup()

    def test_fault_injection_guards(self):
        if not self.cc:
            self.skipTest("C compiler unavailable")
        self.assertTrue(self.has_harness, f"harness compile failed:\n{self.harness_err}")
        with tempfile.TemporaryDirectory(prefix="vroot_cfr_fi_") as td_s:
            td = Path(td_s)
            r = subprocess.run([str(self.harness_bin), td_s], capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            self.assertIn("FAULT_HARNESS_OK", r.stdout)
            up = td / "up"
            self.assertEqual(list(up.iterdir()), [], f"ENOSPC left stray files in upper: {list(up.iterdir())}")

    def _run_e2e_mode(self, extra_flags, backend=""):
        if not self.has_guest:
            self.skipTest(f"vroot or C compiler unavailable: {self.guest_err}")
        with tempfile.TemporaryDirectory(prefix="vroot_cfr_e2e_") as td_s:
            td = Path(td_s)
            rootfs = td / "rootfs"
            upper = td / "upper"
            meta = td / "meta"
            rootfs.mkdir()
            upper.mkdir()
            meta.mkdir()
            shutil.copy2(self.guest_bin, rootfs / "probe")
            os.chmod(rootfs / "probe", 0o755)

            data4 = os.urandom(4 * 1024 * 1024 + 137)
            data2 = os.urandom(2 * 1024 * 1024 + 93)
            (rootfs / "data4m.bin").write_bytes(data4)
            (rootfs / "link2m.bin").write_bytes(data2)
            (rootfs / "zero.bin").write_bytes(b"")
            h4_lower = _sha256(rootfs / "data4m.bin")
            h2_lower = _sha256(rootfs / "link2m.bin")

            env = dict(os.environ)
            if backend:
                env["VROOT_SANDBOX_BACKEND"] = backend
            cmd = [
                str(VROOT_BIN), "--pid1", "--upper", str(upper), "--meta-dir", str(meta),
                *extra_flags, str(rootfs), "/probe",
            ]
            r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, f"flags={extra_flags} backend={backend} rc={r.returncode} err={r.stderr!r}")

            # Lowerdir must remain untouched!
            self.assertEqual(_sha256(rootfs / "data4m.bin"), h4_lower)
            self.assertEqual(_sha256(rootfs / "link2m.bin"), h2_lower)

            # Upperdir copy-up + append must match exact bytes and have zero stray .vcu.* files
            self.assertEqual(
                (upper / "data4m.bin").read_bytes(),
                data4 + b"APPEND_TAIL!",
            )
            if (upper / ".vroot_hl").is_dir() and (upper / "link2m_copy.bin").stat().st_size == 0:
                self.assertEqual((upper / "link2m.bin").stat().st_size, 0)
                blobs = list((upper / ".vroot_hl").iterdir())
                self.assertEqual(len(blobs), 1, f"Expected 1 .vroot_hl blob, got {blobs}")
                self.assertEqual(blobs[0].read_bytes(), data2 + b"LINK")
            else:
                self.assertEqual(
                    (upper / "link2m_copy.bin").read_bytes(),
                    data2 + b"LINK",
                )
            self.assertEqual((upper / "zero.bin").read_bytes(), b"")
            stray = [p.name for p in upper.iterdir() if ".vcu." in p.name]
            self.assertEqual(stray, [], f"stray temp files in upper: {stray}")

    def test_e2e_copy_up_and_linkat_fast_mode(self):
        self._run_e2e_mode([])

    def test_e2e_copy_up_and_linkat_sandbox_strict_unotif(self):
        pk = _probe_kernel()
        if not (pk.get("user_notif") and pk.get("addfd") and pk.get("pidfd_getfd")):
            self.skipTest("USER_NOTIF unsupported")
        self._run_e2e_mode(["--sandbox-strict"], backend="unotif")

    def test_e2e_copy_up_and_linkat_sandbox_strict_ptrace(self):
        pk = _probe_kernel()
        if not pk.get("ptrace_seccomp"):
            self.skipTest("ptrace_seccomp unsupported")
        self._run_e2e_mode(["--sandbox-strict"], backend="ptrace")


if __name__ == "__main__":
    unittest.main()
