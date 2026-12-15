#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for GitHub Issue #9 ([6th Run] Static & Logic Sweep):
#   - M-01 + L-02: vgpud recv_req_opt_fd() must harvest & close SCM_RIGHTS FDs on truncated
#                  headers and reject multi-FD / MSG_CTRUNC payloads with zero FD leaks.
#   - M-02: k_lock_shared() 64-bit (pid, starttime) owner token eliminates PID-reuse ABA
#           livelock, refreshes across fork(), and treats EPERM/unreadable stat as alive.
#   - L-01: g_vk_stack_arena mmap failure fails fast (_exit(125)) + trampoline.S 256 KiB doc sync.
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

M01_HARNESS_C = r"""
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define main vgpud_orig_main
#include "vgpud.c"
#undef main

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

static int send_with_fds(int sock, const void *buf, size_t len, const int *fds, int nfds) {
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    char cbuf[CMSG_SPACE(sizeof(int) * 8)];
    memset(cbuf, 0, sizeof(cbuf));
    if (nfds > 0) {
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)nfds);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * (size_t)nfds);
    }
    return sendmsg(sock, &msg, MSG_NOSIGNAL) == (ssize_t)len ? 0 : -1;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int base_fds = count_open_fds();
    if (base_fds < 0) return 1;

    // 1. M-01: 48x truncated header (1 byte < sizeof(vgpu_req)) + 1 SCM_RIGHTS FD -> EOF!
    for (int i = 0; i < 48; i++) {
        int sp[2], p[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return 2;
        if (pipe(p) != 0) return 3;
        uint8_t trunc_hdr[1] = { 0x42 };
        if (send_with_fds(sp[1], trunc_hdr, sizeof(trunc_hdr), &p[0], 1) != 0) return 4;
        close(sp[1]); // Peer disconnects immediately -> read_exact() fails!
        close(p[0]);
        close(p[1]);
        struct vgpu_req req;
        int rx_fd = -1;
        int rc = recv_req_opt_fd(sp[0], &req, &rx_fd);
        close(sp[0]);
        if (rc == 0 || rx_fd != -1) {
            fprintf(stderr, "FAIL: M-01 truncated header accepted or leaked rx_fd=%d\n", rx_fd);
            return 5;
        }
    }

    // 2. L-02: 16x multi-FD (2 FDs) and 8x MSG_CTRUNC (6 FDs > cbuf[4]) with full header -> MUST reject & close all!
    int counts[2] = { 2, 6 };
    for (int ci = 0; ci < 2; ci++) {
        int nfds = counts[ci];
        for (int it = 0; it < 8; it++) {
            int sp[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return 6;
            int fds[6], wds[6];
            for (int k = 0; k < nfds; k++) {
                int p[2];
                if (pipe(p) != 0) return 7;
                fds[k] = p[0];
                wds[k] = p[1];
            }
            struct vgpu_req out_req;
            memset(&out_req, 0, sizeof(out_req));
            out_req.magic = VGPU_MAGIC;
            if (send_with_fds(sp[1], &out_req, sizeof(out_req), fds, nfds) != 0) return 8;
            close(sp[1]);
            for (int k = 0; k < nfds; k++) { close(fds[k]); close(wds[k]); }
            struct vgpu_req req;
            int rx_fd = -1;
            int rc = recv_req_opt_fd(sp[0], &req, &rx_fd);
            close(sp[0]);
            if (rc == 0 || rx_fd != -1) {
                fprintf(stderr, "FAIL: L-02 multi-FD/MSG_CTRUNC (nfds=%d) accepted or leaked rx_fd=%d\n", nfds, rx_fd);
                return 9;
            }
        }
    }

    // 3. Valid full header + 1 SCM_RIGHTS FD still succeeds cleanly!
    {
        int sp[2], p[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 || pipe(p) != 0) return 10;
        struct vgpu_req out_req;
        memset(&out_req, 0, sizeof(out_req));
        out_req.magic = VGPU_MAGIC;
        if (send_with_fds(sp[1], &out_req, sizeof(out_req), &p[0], 1) != 0) return 11;
        close(sp[1]); close(p[0]); close(p[1]);
        struct vgpu_req req;
        int rx_fd = -1;
        int rc = recv_req_opt_fd(sp[0], &req, &rx_fd);
        close(sp[0]);
        if (rc != 0 || rx_fd < 0 || req.magic != VGPU_MAGIC) {
            fprintf(stderr, "FAIL: valid 1-FD request rejected (rc=%d rx_fd=%d)\n", rc, rx_fd);
            return 12;
        }
        close(rx_fd);
    }

    int after_fds = count_open_fds();
    if (after_fds != base_fds) {
        fprintf(stderr, "FAIL: FD leak detected (before=%d after=%d)\n", base_fds, after_fds);
        return 13;
    }
    printf("M01_L02_OK base=%d after=%d\n", base_fds, after_fds);
    return 0;
}
"""

M02_HARNESS_C = r"""
#include "vroot.h"
#include <sys/wait.h>

long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    errno = 0;
    long r = syscall(nr, a0, a1, a2, a3, a4, a5);
    return (r == -1 && errno != 0) ? -errno : r;
}

int main(void) {
    // 1. Self token encodes (getpid() << 32) | nonzero_starttime_tag
    uint64_t my_tok = k_self_shared_token();
    int me = getpid();
    if ((int)(uint32_t)(my_tok >> 32) != me || (uint32_t)(my_tok & 0xFFFFFFFFULL) == 0U) {
        fprintf(stderr, "FAIL: bad self token 0x%llx\n", (unsigned long long)my_tok);
        return 1;
    }
    // Live self token must report alive
    if (k_owner_is_dead_or_recycled(my_tok) != 0) {
        fprintf(stderr, "FAIL: live self token reported dead\n");
        return 2;
    }

    // 2. PID-reuse ABA simulation: same LIVE pid, DIFFERENT starttime tag -> MUST recover!
    uint32_t fake_tag = ((uint32_t)(my_tok & 0xFFFFFFFFULL)) ^ 0x1357U;
    if (fake_tag == 0U) fake_tag = 2U;
    uint64_t stale_recycled_tok = ((uint64_t)(uint32_t)me << 32) | (uint64_t)fake_tag;
    if (k_owner_is_dead_or_recycled(stale_recycled_tok) != 1) {
        fprintf(stderr, "FAIL: recycled PID starttime mismatch not detected\n");
        return 3;
    }
    volatile uint64_t lk = stale_recycled_tok;
    k_lock_shared(&lk);
    if (lk != my_tok) {
        fprintf(stderr, "FAIL: k_lock_shared did not recover recycled-PID lock\n");
        return 4;
    }
    k_unlock_shared(&lk);
    if (lk != 0ULL) {
        fprintf(stderr, "FAIL: k_unlock_shared did not clear lock\n");
        return 5;
    }

    // 3. PID 1 / EPERM must NEVER be misclassified as dead
    if (k_owner_is_dead_or_recycled((1ULL << 32) | 1ULL) != 0) {
        fprintf(stderr, "FAIL: PID 1 misclassified as dead\n");
        return 6;
    }

    // 4. Real fork() child: token refreshes to child's (pid, starttime); live -> alive, SIGKILL -> recovered!
    int pfd[2];
    if (pipe(pfd) != 0) return 7;
    pid_t cpid = fork();
    if (cpid < 0) return 8;
    if (cpid == 0) {
        close(pfd[0]);
        uint64_t ctok = k_self_shared_token();
        (void)write(pfd[1], &ctok, sizeof(ctok));
        close(pfd[1]);
        for (;;) pause();
    }
    close(pfd[1]);
    uint64_t ctok = 0;
    if (read(pfd[0], &ctok, sizeof(ctok)) != (ssize_t)sizeof(ctok)) {
        kill(cpid, SIGKILL);
        waitpid(cpid, NULL, 0);
        return 9;
    }
    close(pfd[0]);
    if ((int)(uint32_t)(ctok >> 32) != cpid || ctok == my_tok) {
        kill(cpid, SIGKILL);
        waitpid(cpid, NULL, 0);
        fprintf(stderr, "FAIL: child token did not refresh across fork()\n");
        return 10;
    }
    if (k_owner_is_dead_or_recycled(ctok) != 0) {
        kill(cpid, SIGKILL);
        waitpid(cpid, NULL, 0);
        fprintf(stderr, "FAIL: live child owner reported dead\n");
        return 11;
    }
    lk = ctok;
    kill(cpid, SIGKILL);
    waitpid(cpid, NULL, 0);
    if (k_owner_is_dead_or_recycled(ctok) != 1) {
        fprintf(stderr, "FAIL: SIGKILLed child owner not detected as dead\n");
        return 12;
    }
    k_lock_shared(&lk);
    if (lk != my_tok) {
        fprintf(stderr, "FAIL: k_lock_shared did not recover SIGKILLed child lock\n");
        return 13;
    }
    k_unlock_shared(&lk);
    printf("M02_OK\n");
    return 0;
}
"""


class Issue9HardeningTests(unittest.TestCase):
    def test_m01_l02_vgpud_truncated_scm_rights_no_fd_leak_and_multi_fd_rejected(self):
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("C compiler unavailable")
        td = Path(tempfile.mkdtemp(prefix="vroot-i9-m01-"))
        try:
            src = td / "m01.c"
            exe = td / "m01"
            src.write_text(M01_HARNESS_C, encoding="utf-8")
            cr = subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(src), "-ldl", "-pthread", "-o", str(exe)],
                capture_output=True, text=True,
            )
            self.assertEqual(cr.returncode, 0, f"m01 compile failed: {cr.stderr}")
            rr = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
            self.assertEqual(rr.returncode, 0, f"m01 failed rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
            self.assertIn("M01_L02_OK", rr.stdout)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_m02_shared_lock_pid_starttime_recovers_recycled_and_respects_eperm(self):
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("C compiler unavailable")
        td = Path(tempfile.mkdtemp(prefix="vroot-i9-m02-"))
        try:
            src = td / "m02.c"
            exe = td / "m02"
            src.write_text(M02_HARNESS_C, encoding="utf-8")
            cr = subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(src), "-o", str(exe)],
                capture_output=True, text=True,
            )
            self.assertEqual(cr.returncode, 0, f"m02 compile failed: {cr.stderr}")
            rr = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
            self.assertEqual(rr.returncode, 0, f"m02 failed rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
            self.assertIn("M02_OK", rr.stdout)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_l01_stack_arena_fail_fast_and_comment_clean(self):
        rw_src = (REPO_ROOT / "src" / "rewriter.c").read_text(encoding="utf-8")
        tr_src = (REPO_ROOT / "src" / "trampoline.S").read_text(encoding="utf-8")
        self.assertIn("if (m == MAP_FAILED)", rw_src)
        self.assertIn("_exit(125);", rw_src)
        self.assertNotIn("128 KB private slot", tr_src)
        self.assertIn("256 KiB private slot", tr_src)


if __name__ == "__main__":
    unittest.main()
