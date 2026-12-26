#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Regression tests for F-01..F-05 audit hardening across Fast Mode, USER_NOTIF, ptrace, and vgpud."""
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VROOT_BIN = ROOT / "vroot"

SWAPPER_C = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile int g_run = 1;
static void on_term(int sig) { (void)sig; g_run = 0; }

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    signal(SIGTERM, on_term);
    while (g_run) {
        syscall(SYS_renameat2, AT_FDCWD, argv[1], AT_FDCWD, argv[2], 2 /* RENAME_EXCHANGE */);
    }
    return 0;
}
"""

GUEST_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define __NR_fcntl      25
#define __NR_unlinkat   35
#define __NR_symlinkat  36
#define __NR_fchmod     52
#define __NR_fchmodat   53
#define __NR_openat     56
#define __NR_close      57
#define __NR_pipe2      59
#define __NR_read       63
#define __NR_write      64
#define __NR_fstat      80
#define __NR_utimensat  88
#define __NR_exit_group 94
#define __NR_socketpair 199
#define __NR_recvmsg    212
#define __NR_sendmmsg   269
#define __NR_fchmodat2  452

#define AT_FDCWD            (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_EMPTY_PATH       0x1000
#define O_RDONLY            0
#define O_RDWR              2
#define O_CREAT             0100
#define O_TRUNC             01000
#define O_CLOEXEC           02000000
#define O_PATH              010000000
#define F_GETFD             1
#define FD_CLOEXEC          1
#define AF_UNIX             1
#define SOCK_DGRAM          2
#define SOL_SOCKET          1
#define SCM_RIGHTS          1

struct k_timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct k_stat {
    u64 st_dev;
    u64 st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u64 __pad1;
    i64 st_size;
    int st_blksize;
    int __pad2;
    i64 st_blocks;
    i64 st_atime_sec;
    i64 st_atime_nsec;
    i64 st_mtime_sec;
    i64 st_mtime_nsec;
    i64 st_ctime_sec;
    i64 st_ctime_nsec;
    int __unused4[2];
};

struct k_iovec {
    void *iov_base;
    u64 iov_len;
};

struct k_msghdr {
    void *msg_name;
    u32 msg_namelen;
    u32 _pad0;
    struct k_iovec *msg_iov;
    u64 msg_iovlen;
    void *msg_control;
    u64 msg_controllen;
    int msg_flags;
    int _pad1;
};

struct k_mmsghdr {
    struct k_msghdr msg_hdr;
    u32 msg_len;
    u32 _pad;
};

struct k_cmsghdr {
    u64 cmsg_len;
    int cmsg_level;
    int cmsg_type;
};

static inline i64 sc6(u64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register u64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
        : "memory");
    return x0;
}

static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static void fmt_str(char *buf, u64 *pos, const char *s) {
    while (*s) buf[(*pos)++] = *s++;
}

static void fmt_num(char *buf, u64 *pos, i64 v) {
    char tmp[32];
    int i = 0;
    u64 uv;
    if (v < 0) {
        buf[(*pos)++] = '-';
        uv = (u64)(-v);
    } else {
        uv = (u64)v;
    }
    if (uv == 0) {
        buf[(*pos)++] = '0';
        return;
    }
    while (uv > 0) {
        tmp[i++] = (char)('0' + (uv % 10));
        uv /= 10;
    }
    while (i > 0) buf[(*pos)++] = tmp[--i];
}

static int run_f1_shared(void) {
    int ok = 0, err = 0;
    for (int i = 0; i < 3500; i++) {
        i64 r = sc6(__NR_fchmodat, AT_FDCWD, (i64)"/shared/race_target", 0644, 0, 0, 0);
        if (r == 0) ok++; else err++;
    }
    (void)sc6(__NR_unlinkat, AT_FDCWD, (i64)"/tmp/legit_link", 0, 0, 0, 0);
    (void)sc6(__NR_unlinkat, AT_FDCWD, (i64)"/tmp/legit_real", 0, 0, 0, 0);
    i64 fd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/legit_real", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (fd < 0) return 2;
    (void)sc6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (sc6(__NR_symlinkat, (i64)"/tmp/legit_real", AT_FDCWD, (i64)"/tmp/legit_link", 0, 0, 0) != 0) return 3;
    i64 sym_rc = sc6(__NR_fchmodat, AT_FDCWD, (i64)"/tmp/legit_link", 0640, 0, 0, 0);

    char out[128];
    u64 pos = 0;
    fmt_str(out, &pos, "ok="); fmt_num(out, &pos, ok);
    fmt_str(out, &pos, " err="); fmt_num(out, &pos, err);
    fmt_str(out, &pos, " sym_rc="); fmt_num(out, &pos, sym_rc);
    out[pos++] = '\n';
    (void)sc6(__NR_write, 1, (i64)out, (i64)pos, 0, 0, 0);
    return 0;
}

static int run_f2(void) {
    struct k_stat st;
    i64 fd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/f2_file", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (fd < 0) return 2;
    i64 rc_emp = sc6(__NR_fchmodat2, fd, (i64)"", 0640, AT_EMPTY_PATH, 0, 0);
    u32 m1 = 0;
    if (sc6(__NR_fstat, fd, (i64)&st, 0, 0, 0, 0) == 0) m1 = st.st_mode & 0777U;
    i64 rc_nul = sc6(__NR_fchmodat2, fd, 0, 0644, AT_EMPTY_PATH, 0, 0);
    u32 m2 = 0;
    if (sc6(__NR_fstat, fd, (i64)&st, 0, 0, 0, 0) == 0) m2 = st.st_mode & 0777U;
    i64 rc_cwd = sc6(__NR_fchmodat2, AT_FDCWD, (i64)"", 0644, AT_EMPTY_PATH, 0, 0);
    (void)sc6(__NR_close, fd, 0, 0, 0, 0, 0);

    char out[128];
    u64 pos = 0;
    fmt_str(out, &pos, "rc_emp="); fmt_num(out, &pos, rc_emp);
    fmt_str(out, &pos, " m1="); fmt_num(out, &pos, m1);
    fmt_str(out, &pos, " rc_nul="); fmt_num(out, &pos, rc_nul);
    fmt_str(out, &pos, " m2="); fmt_num(out, &pos, m2);
    fmt_str(out, &pos, " rc_cwd="); fmt_num(out, &pos, rc_cwd);
    out[pos++] = '\n';
    (void)sc6(__NR_write, 1, (i64)out, (i64)pos, 0, 0, 0);
    return 0;
}

static int run_f3(void) {
    struct k_stat st;
    struct k_timespec ts_new[2] = { { 1735689600LL, 0 }, { 1735689600LL, 0 } };
    i64 fd = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/lower_canary", O_RDONLY, 0, 0, 0);
    if (fd < 0) return 2;
    i64 r_fc = sc6(__NR_fchmod, fd, 0777, 0, 0, 0, 0);
    i64 r_ut = sc6(__NR_utimensat, fd, 0, (i64)ts_new, 0, 0, 0);
    i64 r_fc2 = sc6(__NR_fchmodat2, fd, (i64)"", 0640, AT_EMPTY_PATH, 0, 0);
    (void)sc6(__NR_close, fd, 0, 0, 0, 0, 0);

    i64 opfd = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/lower_canary", O_PATH, 0, 0, 0);
    i64 op_fc = (opfd >= 0) ? sc6(__NR_fchmod, opfd, 0700, 0, 0, 0, 0) : opfd;
    if (opfd >= 0) (void)sc6(__NR_close, opfd, 0, 0, 0, 0, 0);

    i64 ufd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/f3_unlinked", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (ufd < 0) return 3;
    (void)sc6(__NR_unlinkat, AT_FDCWD, (i64)"/tmp/f3_unlinked", 0, 0, 0, 0);
    i64 u_fc = sc6(__NR_fchmod, ufd, 0640, 0, 0, 0, 0);
    i64 u_ut = sc6(__NR_utimensat, ufd, 0, (i64)ts_new, 0, 0, 0);
    u32 u_mode = 0;
    if (sc6(__NR_fstat, ufd, (i64)&st, 0, 0, 0, 0) == 0) u_mode = st.st_mode & 0777U;
    (void)sc6(__NR_close, ufd, 0, 0, 0, 0, 0);

    char out[192];
    u64 pos = 0;
    fmt_str(out, &pos, "r_fc="); fmt_num(out, &pos, r_fc);
    fmt_str(out, &pos, " r_ut="); fmt_num(out, &pos, r_ut);
    fmt_str(out, &pos, " r_fc2="); fmt_num(out, &pos, r_fc2);
    fmt_str(out, &pos, " op_fc="); fmt_num(out, &pos, op_fc);
    fmt_str(out, &pos, " u_fc="); fmt_num(out, &pos, u_fc);
    fmt_str(out, &pos, " u_ut="); fmt_num(out, &pos, u_ut);
    fmt_str(out, &pos, " u_mode="); fmt_num(out, &pos, u_mode);
    out[pos++] = '\n';
    (void)sc6(__NR_write, 1, (i64)out, (i64)pos, 0, 0, 0);
    return 0;
}

static int run_f4(void) {
    i64 cfd = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/f4_file", O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (cfd >= 0) (void)sc6(__NR_close, cfd, 0, 0, 0, 0, 0);

    i64 fd_u  = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/f4_file", O_PATH, 0, 0, 0);
    i64 fl_u  = (fd_u >= 0) ? sc6(__NR_fcntl, fd_u, F_GETFD, 0, 0, 0, 0) : -1;
    i64 fd_uc = sc6(__NR_openat, AT_FDCWD, (i64)"/tmp/f4_file", O_PATH | O_CLOEXEC, 0, 0, 0);
    i64 fl_uc = (fd_uc >= 0) ? sc6(__NR_fcntl, fd_uc, F_GETFD, 0, 0, 0, 0) : -1;
    i64 fd_r1 = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/lower_canary", O_PATH, 0, 0, 0);
    i64 fl_r1 = (fd_r1 >= 0) ? sc6(__NR_fcntl, fd_r1, F_GETFD, 0, 0, 0, 0) : -1;
    i64 fd_r2 = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/lower_canary", O_PATH, 0, 0, 0);
    i64 fl_r2 = (fd_r2 >= 0) ? sc6(__NR_fcntl, fd_r2, F_GETFD, 0, 0, 0, 0) : -1;
    i64 fd_rc = sc6(__NR_openat, AT_FDCWD, (i64)"/etc/lower_canary", O_PATH | O_CLOEXEC, 0, 0, 0);
    i64 fl_rc = (fd_rc >= 0) ? sc6(__NR_fcntl, fd_rc, F_GETFD, 0, 0, 0, 0) : -1;

    if (fd_u >= 0) (void)sc6(__NR_close, fd_u, 0, 0, 0, 0, 0);
    if (fd_uc >= 0) (void)sc6(__NR_close, fd_uc, 0, 0, 0, 0, 0);
    if (fd_r1 >= 0) (void)sc6(__NR_close, fd_r1, 0, 0, 0, 0, 0);
    if (fd_r2 >= 0) (void)sc6(__NR_close, fd_r2, 0, 0, 0, 0, 0);
    if (fd_rc >= 0) (void)sc6(__NR_close, fd_rc, 0, 0, 0, 0, 0);

    char out[192];
    u64 pos = 0;
    fmt_str(out, &pos, "fd_u="); fmt_num(out, &pos, fd_u);
    fmt_str(out, &pos, " fl_u="); fmt_num(out, &pos, fl_u);
    fmt_str(out, &pos, " fl_uc="); fmt_num(out, &pos, fl_uc);
    fmt_str(out, &pos, " fd_r1="); fmt_num(out, &pos, fd_r1);
    fmt_str(out, &pos, " fl_r1="); fmt_num(out, &pos, fl_r1);
    fmt_str(out, &pos, " fl_r2="); fmt_num(out, &pos, fl_r2);
    fmt_str(out, &pos, " fl_rc="); fmt_num(out, &pos, fl_rc);
    out[pos++] = '\n';
    (void)sc6(__NR_write, 1, (i64)out, (i64)pos, 0, 0, 0);
    return 0;
}

static int run_f5_sendmmsg(void) {
    int sv[2], p1[2], p2[2];
    if (sc6(__NR_socketpair, AF_UNIX, SOCK_DGRAM, 0, (i64)sv, 0, 0) != 0) return 2;
    if (sc6(__NR_pipe2, (i64)p1, 0, 0, 0, 0, 0) != 0) return 3;
    if (sc6(__NR_pipe2, (i64)p2, 0, 0, 0, 0, 0) != 0) return 4;
    if (sc6(__NR_write, p1[1], (i64)"P1", 2, 0, 0, 0) != 2) return 5;
    if (sc6(__NR_write, p2[1], (i64)"P2", 2, 0, 0, 0) != 2) return 6;
    (void)sc6(__NR_close, p1[1], 0, 0, 0, 0, 0);
    (void)sc6(__NR_close, p2[1], 0, 0, 0, 0, 0);

    unsigned char cbuf1[32], cbuf2[32];
    for (int i = 0; i < 32; i++) { cbuf1[i] = 0; cbuf2[i] = 0; }
    struct k_cmsghdr *cm1 = (struct k_cmsghdr *)cbuf1;
    cm1->cmsg_len = sizeof(struct k_cmsghdr) + sizeof(int);
    cm1->cmsg_level = SOL_SOCKET;
    cm1->cmsg_type = SCM_RIGHTS;
    *(int *)(cbuf1 + sizeof(struct k_cmsghdr)) = p1[0];

    struct k_cmsghdr *cm2 = (struct k_cmsghdr *)cbuf2;
    cm2->cmsg_len = sizeof(struct k_cmsghdr) + sizeof(int);
    cm2->cmsg_level = SOL_SOCKET;
    cm2->cmsg_type = SCM_RIGHTS;
    *(int *)(cbuf2 + sizeof(struct k_cmsghdr)) = p2[0];

    char d1[2] = { 'M', '1' }, d2[2] = { 'M', '2' };
    struct k_iovec iov1 = { d1, 2 }, iov2 = { d2, 2 };
    struct k_mmsghdr vec[2];
    for (u64 i = 0; i < sizeof(vec); i++) ((unsigned char *)vec)[i] = 0;
    vec[0].msg_hdr.msg_iov = &iov1;
    vec[0].msg_hdr.msg_iovlen = 1;
    vec[0].msg_hdr.msg_control = cbuf1;
    vec[0].msg_hdr.msg_controllen = 24;
    vec[1].msg_hdr.msg_iov = &iov2;
    vec[1].msg_hdr.msg_iovlen = 1;
    vec[1].msg_hdr.msg_control = cbuf2;
    vec[1].msg_hdr.msg_controllen = 24;

    i64 sent = sc6(__NR_sendmmsg, sv[0], (i64)vec, 2, 0, 0, 0);
    (void)sc6(__NR_close, p1[0], 0, 0, 0, 0, 0);
    (void)sc6(__NR_close, p2[0], 0, 0, 0, 0, 0);
    if (sent == -38) {
        (void)sc6(__NR_close, sv[0], 0, 0, 0, 0, 0);
        (void)sc6(__NR_close, sv[1], 0, 0, 0, 0, 0);
        (void)sc6(__NR_write, 1, (i64)"SENDMMSG_ENOSYS_OK\n", 19, 0, 0, 0);
        return 0;
    }
    if (sent != 2) return 7;

    char got[2][4];
    int match = 0;
    for (int k = 0; k < 2; k++) {
        char rb[8];
        unsigned char rcb[32];
        for (int i = 0; i < 32; i++) rcb[i] = 0;
        struct k_iovec riov = { rb, sizeof(rb) };
        struct k_msghdr rmsg;
        for (u64 i = 0; i < sizeof(rmsg); i++) ((unsigned char *)&rmsg)[i] = 0;
        rmsg.msg_iov = &riov;
        rmsg.msg_iovlen = 1;
        rmsg.msg_control = rcb;
        rmsg.msg_controllen = sizeof(rcb);
        i64 rn = sc6(__NR_recvmsg, sv[1], (i64)&rmsg, 0, 0, 0, 0);
        if (rn != 2) return 8;
        struct k_cmsghdr *rcm = (struct k_cmsghdr *)rcb;
        if (rmsg.msg_controllen < sizeof(struct k_cmsghdr) + sizeof(int) ||
            rcm->cmsg_level != SOL_SOCKET || rcm->cmsg_type != SCM_RIGHTS) {
            return 9;
        }
        int rfd = *(int *)(rcb + sizeof(struct k_cmsghdr));
        i64 pn = sc6(__NR_read, rfd, (i64)got[k], 2, 0, 0, 0);
        (void)sc6(__NR_close, rfd, 0, 0, 0, 0, 0);
        if (pn == 2 && got[k][0] == 'P' && got[k][1] == (char)('1' + k)) match++;
    }
    (void)sc6(__NR_close, sv[0], 0, 0, 0, 0, 0);
    (void)sc6(__NR_close, sv[1], 0, 0, 0, 0, 0);
    if (match != 2) return 10;
    (void)sc6(__NR_write, 1, (i64)"SENDMMSG_SCM_OK\n", 16, 0, 0, 0);
    return 0;
}

void _start_c(i64 *sp) {
    i64 argc = sp[0];
    char **argv = (char **)(sp + 1);
    int rc = 1;
    if (argc >= 2 && streq(argv[1], "f1")) rc = run_f1_shared();
    else if (argc >= 2 && streq(argv[1], "f2")) rc = run_f2();
    else if (argc >= 2 && streq(argv[1], "f3")) rc = run_f3();
    else if (argc >= 2 && streq(argv[1], "f4")) rc = run_f4();
    else if (argc >= 2 && streq(argv[1], "f5")) rc = run_f5_sendmmsg();
    sc6(__NR_exit_group, rc, 0, 0, 0, 0, 0);
}

__asm__(".global _start\n_start:\n  mov x0, sp\n  bl _start_c\n");
"""


def _available_backends():
    r = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, check=True)
    kp = json.loads(r.stdout.strip())
    backends = []
    if kp.get("user_notif") and kp.get("pidfd_getfd") and kp.get("addfd"):
        backends.append("user_notif")
    if kp.get("ptrace_seccomp"):
        backends.append("ptrace")
    return backends


class V426AuditHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_v426_"))
        cls.backends = _available_backends()
        cls.cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cls.cc:
            raise unittest.SkipTest("No C compiler available")

        cls.work = cls.td / "work"
        cls.work.mkdir()
        gc = cls.work / "probe.c"
        cls.probe_bin = cls.work / "probe"
        gc.write_text(GUEST_C)
        subprocess.run(
            [cls.cc, "-O2", "-nostdlib", "-static", "-fno-stack-protector",
             "-ffreestanding", "-mno-outline-atomics", str(gc), "-o", str(cls.probe_bin)],
            check=True,
        )
        os.chmod(cls.probe_bin, 0o755)

        sc = cls.work / "swapper.c"
        cls.swapper_bin = cls.work / "swapper"
        sc.write_text(SWAPPER_C)
        subprocess.run([cls.cc, "-O2", str(sc), "-o", str(cls.swapper_bin)], check=True)

        cls.rootfs = cls.td / "rootfs"
        for d in ("etc", "tmp", "shared", "work"):
            (cls.rootfs / d).mkdir(parents=True)
        cls.lower_canary = cls.rootfs / "etc" / "lower_canary"
        cls.lower_canary.write_text("LOWER_F3_CANARY\n")
        os.chmod(cls.lower_canary, 0o644)
        os.utime(cls.lower_canary, (1577836800, 1577836800))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_probe(self, mode: str, sandbox: bool, backend: str | None = None,
                   up_dir: Path | None = None, extra_binds: list[str] | None = None):
        if up_dir is None:
            up_dir = Path(tempfile.mkdtemp(dir=self.td, prefix=f"up_{mode}_"))
        cmd = [str(VROOT_BIN)]
        if sandbox:
            cmd.append("--sandbox-strict")
        cmd.extend(["--pid1", "--upper", str(up_dir), "--bind", f"{self.work}:/work:ro"])
        for b in (extra_binds or []):
            cmd.extend(["--bind", b])
        cmd.extend([str(self.rootfs), "/work/probe", mode])
        env = dict(os.environ)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, f"[sbx={sandbox}/{backend}/{mode}] rc={r.returncode}\nSTDOUT:{r.stdout}\nSTDERR:{r.stderr}")
        return r.stdout, up_dir

    def test_01_fchmodat_shared_bind_symlink_swap_blocked_and_legit_symlink_ok(self):
        if not self.backends:
            self.skipTest("No --sandbox backend supported on this kernel")
        host_canary = self.td / "f1_host_canary"
        host_canary.write_text("HOST_SECRET\n")
        shared = self.td / "shared_bind"
        shared.mkdir(exist_ok=True)
        for be in self.backends:
            os.chmod(host_canary, 0o600)
            t_reg = shared / "race_target"
            t_alt = shared / "race_alt"
            for pth in (t_reg, t_alt):
                if os.path.lexists(pth):
                    os.unlink(pth)
            t_reg.write_text("x")
            os.chmod(t_reg, 0o600)
            os.symlink(host_canary, t_alt)

            sw = subprocess.Popen([str(self.swapper_bin), str(t_reg), str(t_alt)])
            try:
                out, up = self._run_probe("f1", sandbox=True, backend=be,
                                          extra_binds=[f"{shared}:/shared:rw"])
            finally:
                sw.terminate()
                sw.wait(timeout=5)
            kv = dict(tok.split("=", 1) for tok in out.strip().split())
            self.assertEqual(int(kv["sym_rc"]), 0, f"[{be}] legit symlink inside upper failed: {kv}")
            self.assertEqual(stat.S_IMODE(os.stat(up / "tmp" / "legit_real").st_mode), 0o640)
            self.assertEqual(
                stat.S_IMODE(os.stat(host_canary).st_mode), 0o600,
                f"[{be}] F-01 shared-bind symlink-swap TOCTOU mutated host canary! {kv}",
            )

    def test_02_fchmodat2_at_empty_path_fd_and_fdcwd_reject(self):
        modes = [(False, None, "fast")] + [(True, be, be) for be in self.backends]
        for sbx, be, lbl in modes:
            out, up = self._run_probe("f2", sandbox=sbx, backend=be)
            kv = dict(tok.split("=", 1) for tok in out.strip().split())
            self.assertEqual(int(kv["rc_emp"]), 0, f"[{lbl}] {kv}")
            self.assertEqual(int(kv["m1"]), 0o640, f"[{lbl}] {kv}")
            self.assertEqual(int(kv["rc_nul"]), 0, f"[{lbl}] {kv}")
            self.assertEqual(int(kv["m2"]), 0o644, f"[{lbl}] {kv}")
            self.assertEqual(int(kv["rc_cwd"]), -9, f"[{lbl}] AT_FDCWD empty path must return -EBADF: {kv}")
            self.assertEqual(stat.S_IMODE(os.stat(up / "tmp" / "f2_file").st_mode), 0o644)

    def test_03_fast_mode_fd_fchmod_and_utimensat_copy_up_lower_without_mutating_rootfs(self):
        os.chmod(self.lower_canary, 0o644)
        os.utime(self.lower_canary, (1577836800, 1577836800))
        out, up = self._run_probe("f3", sandbox=False)
        kv = dict(tok.split("=", 1) for tok in out.strip().split())
        self.assertEqual(int(kv["r_fc"]), 0, kv)
        self.assertEqual(int(kv["r_ut"]), 0, kv)
        self.assertEqual(int(kv["r_fc2"]), 0, kv)
        self.assertEqual(int(kv["op_fc"]), -9, f"O_PATH lower FD must fail with -EBADF: {kv}")
        self.assertEqual(int(kv["u_fc"]), 0, kv)
        self.assertEqual(int(kv["u_ut"]), 0, kv)
        self.assertEqual(int(kv["u_mode"]), 0o640, kv)

        up_copy = up / "etc" / "lower_canary"
        self.assertTrue(up_copy.exists(), "Fast Mode fchmod/utimensat(fd) did not copy-up lower file")
        st_up = os.stat(up_copy)
        self.assertEqual(stat.S_IMODE(st_up.st_mode), 0o640)
        self.assertEqual(int(st_up.st_mtime), 1735689600)

        st_lo = os.stat(self.lower_canary)
        self.assertEqual(stat.S_IMODE(st_lo.st_mode), 0o644, "Lower rootfs mode mutated!")
        self.assertEqual(int(st_lo.st_mtime), 1577836800, "Lower rootfs mtime mutated!")

    def test_04_openat_opath_preserves_non_cloexec_upper_and_ro_cache(self):
        modes = [(False, None, "fast")] + [(True, be, be) for be in self.backends]
        for sbx, be, lbl in modes:
            out, _ = self._run_probe("f4", sandbox=sbx, backend=be)
            kv = dict(tok.split("=", 1) for tok in out.strip().split())
            self.assertGreaterEqual(int(kv["fd_u"]), 3, f"[{lbl}] {kv}")
            self.assertGreaterEqual(int(kv["fd_r1"]), 3, f"[{lbl}] {kv}")
            self.assertEqual(int(kv["fl_u"]), 0, f"[{lbl}] O_PATH upper FD leaked FD_CLOEXEC: {kv}")
            self.assertEqual(int(kv["fl_uc"]), 1, f"[{lbl}] O_PATH|O_CLOEXEC missing FD_CLOEXEC: {kv}")
            self.assertEqual(int(kv["fl_r1"]), 0, f"[{lbl}] O_PATH RO 1st hit leaked FD_CLOEXEC: {kv}")
            self.assertEqual(int(kv["fl_r2"]), 0, f"[{lbl}] O_PATH RO cache hit leaked FD_CLOEXEC: {kv}")
            self.assertEqual(int(kv["fl_rc"]), 1, f"[{lbl}] O_PATH|O_CLOEXEC RO missing FD_CLOEXEC: {kv}")

    def test_05_sendmmsg_scm_rights_and_vgpud_dynamic_offset_bounds(self):
        for be in self.backends:
            out, _ = self._run_probe("f5", sandbox=True, backend=be)
            if be == "user_notif":
                self.assertIn("SENDMMSG_SCM_OK", out, f"[{be}] {out}")
            else:
                # ptrace backend intentionally falls back sendmmsg -> -ENOSYS so callers retry via sendmsg
                self.assertTrue(
                    "SENDMMSG_SCM_OK" in out or "SENDMMSG_ENOSYS_OK" in out,
                    f"[{be}] {out}",
                )

        probe_c = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define main vgpud_orig_main
#include "vgpud.c"
#undef main

static void m_GetPhysicalDeviceProperties(VkPhysicalDevice p, void *out) { (void)p; (void)out; }
static void m_GetPhysicalDeviceFeatures(VkPhysicalDevice p, void *out) { (void)p; (void)out; }
static void m_GetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice p, uint32_t *cnt, VkQueueFamilyProperties *out) {
    (void)p;
    if (!out) { *cnt = 1; return; }
    if (*cnt >= 1) {
        memset(&out[0], 0, sizeof(out[0]));
        out[0].queueFlags = VGPU_VK_QUEUE_COMPUTE_BIT;
        out[0].queueCount = 1;
        *cnt = 1;
    }
}
static VkResult m_CreateDevice(VkPhysicalDevice p, const VkDeviceCreateInfo *ci, const void *al, VkDevice *out) {
    (void)p; (void)ci; (void)al; *out = (VkDevice)(uintptr_t)0x1001; return 0;
}
static void m_DestroyDevice(VkDevice d, const void *al) { (void)d; (void)al; }
static void m_GetDeviceQueue(VkDevice d, uint32_t qf, uint32_t qi, VkQueue *out) {
    (void)d; (void)qf; (void)qi; *out = (VkQueue)(uintptr_t)0x2001;
}
static VkResult m_CreateCommandPool(VkDevice d, const VkCommandPoolCreateInfo *ci, const void *al, VkCommandPool *out) {
    (void)d; (void)ci; (void)al; *out = (VkCommandPool)(uintptr_t)0x3001; return 0;
}
static void m_DestroyCommandPool(VkDevice d, VkCommandPool cp, const void *al) { (void)d; (void)cp; (void)al; }
static VkResult m_CreateBuffer(VkDevice d, const VkBufferCreateInfo *ci, const void *al, VkBuffer *out) {
    (void)d; (void)ci; (void)al; *out = (VkBuffer)(uintptr_t)0x4001; return 0;
}
static void m_DestroyBuffer(VkDevice d, VkBuffer b, const void *al) { (void)d; (void)b; (void)al; }
static void m_GetBufferMemoryRequirements(VkDevice d, VkBuffer b, VkMemoryRequirements *mr) {
    (void)d; (void)b; mr->size = 256; mr->alignment = 16; mr->memoryTypeBits = 1;
}
static VkResult m_AllocateMemory(VkDevice d, const VkMemoryAllocateInfo *ai, const void *al, VkDeviceMemory *out) {
    (void)d; (void)ai; (void)al; *out = (VkDeviceMemory)(uintptr_t)0x5001; return 0;
}
static void m_FreeMemory(VkDevice d, VkDeviceMemory m, const void *al) { (void)d; (void)m; (void)al; }
static VkResult m_BindBufferMemory(VkDevice d, VkBuffer b, VkDeviceMemory m, VkDeviceSize o) {
    (void)d; (void)b; (void)m; (void)o; return 0;
}
static VkResult m_DeviceWaitIdle(VkDevice d) { (void)d; return 0; }
static VkResult m_QueueWaitIdle(VkQueue q) { (void)q; return 0; }
static VkResult m_CreateDescriptorSetLayout(VkDevice d, const VkDescriptorSetLayoutCreateInfo *ci, const void *al, VkDescriptorSetLayout *out) {
    (void)d; (void)ci; (void)al; *out = (VkDescriptorSetLayout)(uintptr_t)0x6001; return 0;
}
static void m_DestroyDescriptorSetLayout(VkDevice d, VkDescriptorSetLayout l, const void *al) { (void)d; (void)l; (void)al; }
static VkResult m_CreatePipelineLayout(VkDevice d, const VkPipelineLayoutCreateInfo *ci, const void *al, VkPipelineLayout *out) {
    (void)d; (void)ci; (void)al; *out = (VkPipelineLayout)(uintptr_t)0x7001; return 0;
}
static void m_DestroyPipelineLayout(VkDevice d, VkPipelineLayout l, const void *al) { (void)d; (void)l; (void)al; }
static VkResult m_CreateDescriptorPool(VkDevice d, const VkDescriptorPoolCreateInfo *ci, const void *al, VkDescriptorPool *out) {
    (void)d; (void)ci; (void)al; *out = (VkDescriptorPool)(uintptr_t)0x8001; return 0;
}
static void m_DestroyDescriptorPool(VkDevice d, VkDescriptorPool p, const void *al) { (void)d; (void)p; (void)al; }
static VkResult m_ResetDescriptorPool(VkDevice d, VkDescriptorPool p, VkFlags f) { (void)d; (void)p; (void)f; return 0; }
static VkResult m_AllocateDescriptorSets(VkDevice d, const VkDescriptorSetAllocateInfo *ai, VkDescriptorSet *out) {
    (void)d; for (uint32_t i = 0; i < ai->descriptorSetCount; i++) out[i] = (VkDescriptorSet)(uintptr_t)(0x9001 + i); return 0;
}
static VkResult m_FreeDescriptorSets(VkDevice d, VkDescriptorPool p, uint32_t c, const VkDescriptorSet *s) {
    (void)d; (void)p; (void)c; (void)s; return 0;
}
static void m_UpdateDescriptorSets(VkDevice d, uint32_t wc, const VkWriteDescriptorSet *w, uint32_t cc, const void *c) {
    (void)d; (void)wc; (void)w; (void)cc; (void)c;
}
static VkResult m_CreateFence(VkDevice d, const VkFenceCreateInfo *ci, const void *al, VkFence *out) {
    (void)d; (void)ci; (void)al; *out = (VkFence)(uintptr_t)0xA001; return 0;
}
static void m_DestroyFence(VkDevice d, VkFence f, const void *al) { (void)d; (void)f; (void)al; }
static VkResult m_ResetFences(VkDevice d, uint32_t c, const VkFence *f) { (void)d; (void)c; (void)f; return 0; }
static VkResult m_WaitForFences(VkDevice d, uint32_t c, const VkFence *f, VkBool32 all, uint64_t t) {
    (void)d; (void)c; (void)f; (void)all; (void)t; return 0;
}
static VkResult m_GetFenceStatus(VkDevice d, VkFence f) { (void)d; (void)f; return 1; }
static VkResult m_AllocateCommandBuffers(VkDevice d, const VkCommandBufferAllocateInfo *ai, VkCommandBuffer *out) {
    (void)d; (void)ai; *out = (VkCommandBuffer)(uintptr_t)0xB001; return 0;
}
static void m_FreeCommandBuffers(VkDevice d, VkCommandPool p, uint32_t c, const VkCommandBuffer *cb) {
    (void)d; (void)p; (void)c; (void)cb;
}
static VkResult m_BeginCommandBuffer(VkCommandBuffer cb, const VkCommandBufferBeginInfo *bi) {
    (void)cb; (void)bi; return 0;
}
static VkResult m_EndCommandBuffer(VkCommandBuffer cb) { (void)cb; return 0; }
static VkResult m_QueueSubmit(VkQueue q, uint32_t c, const VkSubmitInfo *si, VkFence f) {
    (void)q; (void)c; (void)si; (void)f; return 0;
}
static void m_CmdBindDescriptorSets(VkCommandBuffer cb, uint32_t bp, VkPipelineLayout pl,
                                    uint32_t fs, uint32_t sc, const VkDescriptorSet *ds,
                                    uint32_t dc, const uint32_t *doffs) {
    (void)cb; (void)bp; (void)pl; (void)fs; (void)sc; (void)ds; (void)dc; (void)doffs;
}

static void *srv_fn(void *arg) {
    int fd = *(int *)arg;
    struct vgpu_vk_hdr first;
    if (read_exact(fd, &first, sizeof(first)) == 0) vgpu_handle_vk_session(fd, &first);
    close(fd);
    return NULL;
}

static int rpc_call(int fd, uint32_t op, const void *req, uint32_t len, void *resp, size_t rcap, int32_t *st_out) {
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, op, len, 0 };
    if (send(fd, &h, sizeof(h), MSG_NOSIGNAL) != (ssize_t)sizeof(h)) return -1;
    if (len > 0 && send(fd, req, len, MSG_NOSIGNAL) != (ssize_t)len) return -1;
    struct vgpu_vk_hdr rh;
    if (recv(fd, &rh, sizeof(rh), MSG_WAITALL) != (ssize_t)sizeof(rh)) return -1;
    uint8_t sink[1024];
    if (rh.payload_len > sizeof(sink)) return -1;
    if (rh.payload_len > 0 && recv(fd, sink, rh.payload_len, MSG_WAITALL) != (ssize_t)rh.payload_len) return -1;
    if (resp && rcap > 0 && rh.payload_len > 0) {
        size_t cp = rh.payload_len < rcap ? rh.payload_len : rcap;
        memcpy(resp, sink, cp);
    }
    *st_out = rh.status;
    return 0;
}

static int submit_bind(int fd, uint64_t did, uint64_t plid, uint64_t dsid, uint32_t off0, uint32_t off2) {
    struct {
        struct vgpu_vk_queue_submit_req q;
        struct vgpu_cmd_bind_desc_sets cmd;
        uint64_t dsid;
        uint32_t doffs[2];
    } pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.q.device_id = did;
    pkt.q.queue_id = did;
    pkt.q.fence_id = 0;
    pkt.q.stream_bytes = (uint32_t)(sizeof(pkt) - sizeof(pkt.q));
    pkt.cmd.h.op = VGPU_CMD_BIND_DESC_SETS;
    pkt.cmd.h.byte_size = pkt.q.stream_bytes;
    pkt.cmd.layout_id = plid;
    pkt.cmd.bind_point = 1;
    pkt.cmd.first_set = 0;
    pkt.cmd.set_count = 1;
    pkt.cmd.dyn_offset_count = 2;
    pkt.dsid = dsid;
    pkt.doffs[0] = off0;
    pkt.doffs[1] = off2;
    int32_t st = -999;
    if (rpc_call(fd, VGPU_VK_OP_QUEUE_SUBMIT, &pkt, sizeof(pkt), NULL, 0, &st) != 0) return -999;
    return st;
}

int main(void) {
    vk.GetPhysicalDeviceProperties = m_GetPhysicalDeviceProperties;
    vk.GetPhysicalDeviceFeatures = m_GetPhysicalDeviceFeatures;
    vk.GetPhysicalDeviceQueueFamilyProperties = m_GetPhysicalDeviceQueueFamilyProperties;
    vk.CreateDevice = m_CreateDevice;
    vk.DestroyDevice = m_DestroyDevice;
    vk.GetDeviceQueue = m_GetDeviceQueue;
    vk.CreateCommandPool = m_CreateCommandPool;
    vk.DestroyCommandPool = m_DestroyCommandPool;
    vk.CreateBuffer = m_CreateBuffer;
    vk.DestroyBuffer = m_DestroyBuffer;
    vk.GetBufferMemoryRequirements = m_GetBufferMemoryRequirements;
    vk.AllocateMemory = m_AllocateMemory;
    vk.FreeMemory = m_FreeMemory;
    vk.BindBufferMemory = m_BindBufferMemory;
    vk.DeviceWaitIdle = m_DeviceWaitIdle;
    vk.QueueWaitIdle = m_QueueWaitIdle;
    vk.CreateDescriptorSetLayout = m_CreateDescriptorSetLayout;
    vk.DestroyDescriptorSetLayout = m_DestroyDescriptorSetLayout;
    vk.CreatePipelineLayout = m_CreatePipelineLayout;
    vk.DestroyPipelineLayout = m_DestroyPipelineLayout;
    vk.CreateDescriptorPool = m_CreateDescriptorPool;
    vk.DestroyDescriptorPool = m_DestroyDescriptorPool;
    vk.ResetDescriptorPool = m_ResetDescriptorPool;
    vk.AllocateDescriptorSets = m_AllocateDescriptorSets;
    vk.FreeDescriptorSets = m_FreeDescriptorSets;
    vk.UpdateDescriptorSets = m_UpdateDescriptorSets;
    vk.CreateFence = m_CreateFence;
    vk.DestroyFence = m_DestroyFence;
    vk.ResetFences = m_ResetFences;
    vk.WaitForFences = m_WaitForFences;
    vk.GetFenceStatus = m_GetFenceStatus;
    vk.AllocateCommandBuffers = m_AllocateCommandBuffers;
    vk.FreeCommandBuffers = m_FreeCommandBuffers;
    vk.BeginCommandBuffer = m_BeginCommandBuffer;
    vk.EndCommandBuffer = m_EndCommandBuffer;
    vk.QueueSubmit = m_QueueSubmit;
    vk.CmdBindDescriptorSets = m_CmdBindDescriptorSets;

    g_phys = (VkPhysicalDevice)(uintptr_t)1;
    g_max_bound_sets = 4;
    g_max_push_const_sz = 128;
    g_memprops.memoryTypeCount = 1;
    g_memprops.memoryTypes[0].propertyFlags = 0x1U; /* DEVICE_LOCAL only -> no host memfd FD */
    g_require_auth = 0;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 1;
    pthread_t th;
    if (pthread_create(&th, NULL, srv_fn, &sv[0]) != 0) return 2;

    int32_t st = -999;
    struct vgpu_vk_hello_req hr = { VGPU_VK_PROTO_VER, 0 };
    if (rpc_call(sv[1], VGPU_VK_OP_HELLO, &hr, sizeof(hr), NULL, 0, &st) != 0 || st != 0) return 3;

    struct vgpu_vk_create_dev_req dr = { 1, 0, 1, 0, 0 };
    struct vgpu_vk_create_dev_resp dresp = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DEVICE, &dr, sizeof(dr), &dresp, sizeof(dresp), &st) != 0 || st != 0) return 4;
    uint64_t did = dresp.device_id;

    struct vgpu_vk_create_buf_req br = { did, 256, 0x80, 0, 0, 0 };
    struct vgpu_vk_create_buf_resp b1 = {0}, b2 = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_BUFFER, &br, sizeof(br), &b1, sizeof(b1), &st) != 0 || st != 0) return 5;
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_BUFFER, &br, sizeof(br), &b2, sizeof(b2), &st) != 0 || st != 0) return 6;

    struct vgpu_vk_alloc_mem_req am = { did, 256, 0, 0 };
    struct vgpu_vk_alloc_mem_resp mr = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_ALLOCATE_MEMORY, &am, sizeof(am), &mr, sizeof(mr), &st) != 0 || st != 0) return 7;
    struct vgpu_vk_bind_buf_mem_req bm1 = { did, b1.buffer_id, mr.mem_id, 0 };
    struct vgpu_vk_bind_buf_mem_req bm2 = { did, b2.buffer_id, mr.mem_id, 0 };
    if (rpc_call(sv[1], VGPU_VK_OP_BIND_BUFFER_MEMORY, &bm1, sizeof(bm1), NULL, 0, &st) != 0 || st != 0) return 8;
    if (rpc_call(sv[1], VGPU_VK_OP_BIND_BUFFER_MEMORY, &bm2, sizeof(bm2), NULL, 0, &st) != 0 || st != 0) return 9;

    /* Out-of-order bindings (2 then 0): dynamic offset 0 must match binding 0, offset 1 must match binding 2. */
    struct { struct vgpu_vk_create_dsl_req q; struct vgpu_vk_dsl_binding b[2]; } dsl = {
        { did, 0, 2 }, { { 2, 9, 1, 0x20 }, { 0, 9, 1, 0x20 } }
    };
    struct vgpu_vk_id_resp dslr = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, &dsl, sizeof(dsl), &dslr, sizeof(dslr), &st) != 0 || st != 0) return 10;

    struct { struct vgpu_vk_create_pipe_layout_req q; uint64_t id; } pl = {
        { did, 0, 1, 0, 0 }, dslr.id
    };
    struct vgpu_vk_id_resp plr = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, &pl, sizeof(pl), &plr, sizeof(plr), &st) != 0 || st != 0) return 11;

    struct { struct vgpu_vk_create_desc_pool_req q; struct vgpu_vk_desc_pool_size ps; } dp = {
        { did, 0, 4, 1, 0 }, { 9, 4 }
    };
    struct vgpu_vk_id_resp dpr = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_CREATE_DESC_POOL, &dp, sizeof(dp), &dpr, sizeof(dpr), &st) != 0 || st != 0) return 12;

    struct { struct vgpu_vk_alloc_desc_sets_req q; uint64_t dsl; } ads = {
        { did, dpr.id, 1, 0 }, dslr.id
    };
    struct vgpu_vk_id_resp dsr = {0};
    if (rpc_call(sv[1], VGPU_VK_OP_ALLOC_DESC_SETS, &ads, sizeof(ads), &dsr, sizeof(dsr), &st) != 0 || st != 0) return 13;

    /* binding 0: explicit offset=0 range=64 on 256B buf; binding 2: offset=0 VK_WHOLE_SIZE */
    struct { struct vgpu_vk_update_desc_sets_req q; struct vgpu_vk_write_desc_buf w[2]; } uds = {
        { did, 2, 0 },
        {
            { dsr.id, b1.buffer_id, 0, 64, 0, 0, 9, 0 },
            { dsr.id, b2.buffer_id, 0, UINT64_MAX, 2, 0, 9, 0 },
        }
    };
    if (rpc_call(sv[1], VGPU_VK_OP_UPDATE_DESC_SETS, &uds, sizeof(uds), NULL, 0, &st) != 0 || st != 0) return 14;

    if (submit_bind(sv[1], did, plr.id, dsr.id, 64, 240) != 0) return 15;
    if (submit_bind(sv[1], did, plr.id, dsr.id, 224, 0) == 0) return 16; /* 224 + 64 > 256 */
    if (submit_bind(sv[1], did, plr.id, dsr.id, 0xFFFFFFE0U, 0) == 0) return 17; /* u32 huge offset */
    if (submit_bind(sv[1], did, plr.id, dsr.id, 0, 256) == 0) return 18; /* WHOLE_SIZE eff_off == 256 */
    if (submit_bind(sv[1], did, plr.id, dsr.id, 0, 252) != 0) return 19; /* WHOLE_SIZE eff_off == 252 < 256 */

    close(sv[1]);
    pthread_join(th, NULL);
    printf("VGPUD_DOFFS_BOUNDS_OK\n");
    return 0;
}
"""
        v_c = self.td / "vgpud_doffs_probe.c"
        v_bin = self.td / "vgpud_doffs_probe"
        v_c.write_text(probe_c)
        subprocess.check_call([
            self.cc, "-O2", "-Wall", "-Wextra", f"-I{ROOT / 'src'}",
            str(v_c), "-ldl", "-pthread", "-o", str(v_bin),
        ])
        res = subprocess.run([str(v_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("VGPUD_DOFFS_BOUNDS_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
