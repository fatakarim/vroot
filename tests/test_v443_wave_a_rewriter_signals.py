#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""v4.4.3 Wave A regression tests (VROOT-1, VROOT-2, VROOT-3, VROOT-15).

Covers:
  - VROOT-1: mremap(..., MREMAP_MAYMOVE) of rewritten ELF PROT_EXEC VMA must unpatch
             stale PC-relative `b stub_i` branches and continue executing cleanly.
  - VROOT-2: Anonymous PROT_EXEC, memfd_create, and stripped-ELF non-PF_X pages mapped
             at offset != 0 must not corrupt literal 0xD4000001 words; stripped PF_X
             pages at offset != 0 must remain executable and functional.
  - VROOT-3: Concurrent cross-thread mprotect(RX) <-> mprotect(RW) + writes on the same
             page must not clobber protection or crash.
  - VROOT-15: Non-SA_SIGINFO SA_ONSTACK and SA_SIGINFO|SA_ONSTACK handlers must NOT land
              on vroot's hidden 16 KiB boot_ss before the guest installs a real altstack,
              must honor the guest's altstack once installed, and clone(CLONE_VM) with a
              custom stack must NOT arm shared g_altstack_mem.
"""
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VROOT = REPO / "vroot"

PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;
typedef int i32;

#define AT_FDCWD         (-100)
#define O_RDONLY         0
#define PROT_NONE        0
#define PROT_READ        1
#define PROT_WRITE       2
#define PROT_EXEC        4
#define MAP_PRIVATE      2
#define MAP_ANONYMOUS    0x20
#define MREMAP_MAYMOVE   1
#define MFD_CLOEXEC      1U

#define NR_openat        56
#define NR_close         57
#define NR_write         64
#define NR_exit          93
#define NR_exit_group    94
#define NR_tgkill        131
#define NR_sigaltstack   132
#define NR_rt_sigaction  134
#define NR_getpid        172
#define NR_gettid        178
#define NR_clone         220
#define NR_mremap        216
#define NR_mmap          222
#define NR_mprotect      226
#define NR_memfd_create  279
#define NR_sched_yield   124

#define SIGUSR1          10
#define SIGUSR2          12
#define SA_ONSTACK       0x08000000UL
#define SA_SIGINFO       0x00000004UL
#define SS_DISABLE       2

#define CLONE_VM         0x00000100UL
#define CLONE_FS         0x00000200UL
#define CLONE_FILES      0x00000400UL
#define CLONE_SIGHAND    0x00000800UL
#define CLONE_THREAD     0x00010000UL

struct k_sigaction {
    void *handler;
    u64 flags;
    void *restorer;
    u64 mask;
};

struct k_stack_t {
    void *ss_sp;
    i32 ss_flags;
    i32 _pad;
    u64 ss_size;
};

static inline i64 sc6(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void fail(int code) {
    sc6(NR_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static u64 g_aux_pgsz = 4096UL;

static u64 get_page_size(void) {
    return g_aux_pgsz;
}

static int mode_vroot1(void) {
    u64 pg = get_page_size();
    u64 off_pg = 0x10000UL;
    i64 fd = sc6(NR_openat, AT_FDCWD, (i64)"/mini.so", O_RDONLY, 0, 0, 0);
    if (fd < 0) fail(10);
    // PHDR 0 (PF_R|PF_X) sits at file offset 0x10000 (64K-aligned for 4K/16K/64K kernels).
    i64 p = sc6(NR_mmap, 0, (i64)pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, (i64)off_pg);
    if (p < 0 && p > -4096) fail(11);
    u32 w_before = *(volatile u32 *)((u64)p + 4);
    i64 (*fn)(void) = (i64 (*)(void))p;
    i64 r1 = fn();
    i64 mypid = sc6(NR_getpid, 0, 0, 0, 0, 0, 0);
    if (r1 != mypid) fail(12);
    // Guard next page to force MREMAP_MAYMOVE relocation.
    i64 g = sc6(NR_mmap, p + (i64)pg, (i64)pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    (void)g;
    i64 q = sc6(NR_mremap, p, (i64)pg, (i64)(pg * 4), MREMAP_MAYMOVE, 0, 0);
    if (q < 0 && q > -4096) fail(13);
    u32 w_after = *(volatile u32 *)((u64)q + 4);
    // In rewrite mode, w_before was a `b` (0x14/0x17); after mremap it MUST be restored to svc #0 (0xD4000001).
    if (w_after != 0xD4000001U) fail(14);
    (void)w_before;
    fn = (i64 (*)(void))q;
    i64 r2 = fn();
    if (r2 != mypid) fail(15);
    sc6(NR_close, fd, 0, 0, 0, 0, 0);
    return 0;
}

static int mode_vroot2(void) {
    u64 pg = get_page_size();
    // 1. Anonymous RW -> write 0xD4000001 -> mprotect RX -> must stay 0xD4000001
    i64 a = sc6(NR_mmap, 0, (i64)pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (a < 0 && a > -4096) fail(20);
    volatile u32 *ap = (volatile u32 *)a;
    ap[0] = 0xD4000001U;
    ap[1] = 0xD65F03C0U;
    __asm__ volatile("dsb ish\n\tisb\n" ::: "memory");
    if (sc6(NR_mprotect, a, (i64)pg, PROT_READ | PROT_EXEC, 0, 0, 0) != 0) fail(21);
    if (ap[0] != 0xD4000001U) fail(22);

    // 2. memfd_create buffer containing 0xD4000001 mapped RX -> must stay 0xD4000001
    i64 mfd = sc6(NR_memfd_create, (i64)"v2m", MFD_CLOEXEC, 0, 0, 0, 0);
    if (mfd >= 0) {
        u32 words[2] = { 0xD4000001U, 0xD65F03C0U };
        if (sc6(NR_write, mfd, (i64)words, 8, 0, 0, 0) != 8) fail(23);
        i64 mp = sc6(NR_mmap, 0, (i64)pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, mfd, 0);
        if (mp < 0 && mp > -4096) fail(24);
        if (*(volatile u32 *)mp != 0xD4000001U) fail(25);
        sc6(NR_close, mfd, 0, 0, 0, 0, 0);
    }

    // 3. Stripped ELF non-PF_X data page at offset 0x20000 mapped RX -> must stay 0xD4000001
    i64 fd = sc6(NR_openat, AT_FDCWD, (i64)"/mini.so", O_RDONLY, 0, 0, 0);
    if (fd < 0) fail(26);
    i64 dp = sc6(NR_mmap, 0, (i64)pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0x20000L);
    if (dp < 0 && dp > -4096) fail(27);
    if (*(volatile u32 *)dp != 0xD4000001U) fail(28);
    // And PF_X page at offset 0x10000 must still execute cleanly.
    i64 tp = sc6(NR_mmap, 0, (i64)pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0x10000L);
    if (tp < 0 && tp > -4096) fail(29);
    i64 (*fn)(void) = (i64 (*)(void))tp;
    if (fn() != sc6(NR_getpid, 0, 0, 0, 0, 0, 0)) fail(30);
    sc6(NR_close, fd, 0, 0, 0, 0, 0);
    return 0;
}

static volatile u32 *g_v3_page = 0;
static volatile u64 g_v3_pgsz = 0;
static volatile i32 g_v3_done = 0;
static volatile i32 g_v3_turn = 0;

static void v3_worker(void) {
    // 1. Unsynchronized concurrent mprotect storm (no write): must never crash or deadlock g_rw_vma_lock.
    for (int i = 0; i < 400; i++) {
        sc6(NR_mprotect, (i64)g_v3_page, (i64)g_v3_pgsz, PROT_READ | PROT_WRITE, 0, 0, 0);
        sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    __atomic_store_n(&g_v3_turn, 1, __ATOMIC_RELEASE);
    // 2. Synchronized handoff: main flips RX (triggering rw_rewrite_mprotect_exec), then hands off;
    //    worker flips RW and writes -> must never be clobbered back to RX by stale restore_prot!
    for (int i = 0; i < 200; i++) {
        while (__atomic_load_n(&g_v3_turn, __ATOMIC_ACQUIRE) != 2) sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
        if (sc6(NR_mprotect, (i64)g_v3_page, (i64)g_v3_pgsz, PROT_READ | PROT_WRITE, 0, 0, 0) != 0) fail(47);
        g_v3_page[2] = (u32)(0xA000U + (u32)i);
        __atomic_store_n(&g_v3_turn, 3, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_v3_done, 1, __ATOMIC_RELEASE);
    sc6(NR_exit, 0, 0, 0, 0, 0, 0);
}

static int clone_thread(void (*entry)(void), u64 stack_top) {
    register i64 x8 __asm__("x8") = NR_clone;
    register i64 x0 __asm__("x0") = (i64)(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD);
    register i64 x1 __asm__("x1") = (i64)stack_top;
    register i64 x2 __asm__("x2") = 0;
    register i64 x3 __asm__("x3") = 0;
    register i64 x4 __asm__("x4") = 0;
    register void (*fn)(void) __asm__("x10") = entry;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "blr x10\n"
        "mov x8, #93\n"
        "mov x0, #0\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(fn)
        : "memory", "x30"
    );
    return (int)x0;
}

static int mode_vroot3(void) {
    u64 pg = get_page_size();
    i64 fd = sc6(NR_openat, AT_FDCWD, (i64)"/mini.so", O_RDONLY, 0, 0, 0);
    if (fd < 0) fail(40);
    i64 p = sc6(NR_mmap, 0, (i64)pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0x10000L);
    if (p < 0 && p > -4096) fail(41);
    sc6(NR_close, fd, 0, 0, 0, 0, 0);
    i64 st = sc6(NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st < 0 && st > -4096) fail(42);
    g_v3_page = (volatile u32 *)p;
    g_v3_pgsz = pg;
    g_v3_turn = 0;
    g_v3_done = 0;
    if (clone_thread(v3_worker, (u64)st + 65536UL - 16UL) < 0) fail(43);
    for (int i = 0; i < 400; i++) {
        sc6(NR_mprotect, p, (i64)pg, PROT_READ | PROT_EXEC, 0, 0, 0);
        sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    while (__atomic_load_n(&g_v3_turn, __ATOMIC_ACQUIRE) != 1) sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 200; i++) {
        sc6(NR_mprotect, p, (i64)pg, PROT_READ | PROT_EXEC, 0, 0, 0);
        __atomic_store_n(&g_v3_turn, 2, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_v3_turn, __ATOMIC_ACQUIRE) != 3) sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
        if (g_v3_page[2] != (u32)(0xA000U + (u32)i)) fail(44);
    }
    while (!__atomic_load_n(&g_v3_done, __ATOMIC_ACQUIRE)) {
        sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    if (sc6(NR_mprotect, p, (i64)pg, PROT_READ | PROT_WRITE, 0, 0, 0) != 0) fail(45);
    g_v3_page[2] = 0x12345678U;
    if (g_v3_page[2] != 0x12345678U) fail(46);
    return 0;
}

static volatile u64 g_hsp1 = 0;
static volatile u64 g_hsp2 = 0;
static volatile u64 g_tsp = 0;
static volatile i32 g_sig_done = 0;
static volatile i32 g_use_guest_as = 0;
static u8 *g_guest_as = 0;

static void handler_nosiginfo(int sig) {
    (void)sig;
    char x;
    g_hsp1 = (u64)&x;
}

static void handler_siginfo(int sig, void *si, void *uc) {
    (void)sig; (void)si; (void)uc;
    char x;
    g_hsp2 = (u64)&x;
}

static void v15_worker(void) {
    char y;
    g_tsp = (u64)&y;
    i64 pid = sc6(NR_getpid, 0, 0, 0, 0, 0, 0);
    i64 tid = sc6(NR_gettid, 0, 0, 0, 0, 0, 0);
    if (g_use_guest_as) {
        struct k_stack_t ss = { g_guest_as, 0, 0, 65536UL };
        if (sc6(NR_sigaltstack, (i64)&ss, 0, 0, 0, 0, 0) != 0) fail(55);
    }
    sc6(NR_tgkill, pid, tid, SIGUSR1, 0, 0, 0);
    sc6(NR_tgkill, pid, tid, SIGUSR2, 0, 0, 0);
    __atomic_store_n(&g_sig_done, 1, __ATOMIC_RELEASE);
    sc6(NR_exit, 0, 0, 0, 0, 0, 0);
}

static int mode_vroot15(void) {
    // Register BOTH non-SA_SIGINFO SA_ONSTACK and SA_SIGINFO|SA_ONSTACK before installing any altstack.
    struct k_sigaction sa1 = { (void *)handler_nosiginfo, SA_ONSTACK, 0, 0 };
    struct k_sigaction sa2 = { (void *)handler_siginfo, SA_SIGINFO | SA_ONSTACK, 0, 0 };
    if (sc6(NR_rt_sigaction, SIGUSR1, (i64)&sa1, 0, 8, 0, 0) != 0) fail(50);
    if (sc6(NR_rt_sigaction, SIGUSR2, (i64)&sa2, 0, 8, 0, 0) != 0) fail(51);
    i64 st = sc6(NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    i64 as = sc6(NR_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((st < 0 && st > -4096) || (as < 0 && as > -4096)) fail(52);
    g_guest_as = (u8 *)as;

    // Phase A: no guest altstack -> BOTH handlers must land on worker's own stack (NOT hidden boot_ss).
    g_use_guest_as = 0; g_sig_done = 0; g_hsp1 = 0; g_hsp2 = 0; g_tsp = 0;
    if (clone_thread(v15_worker, (u64)st + 65536UL - 16UL) < 0) fail(53);
    while (!__atomic_load_n(&g_sig_done, __ATOMIC_ACQUIRE)) sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
    if (!g_hsp1 || !g_hsp2 || !g_tsp) fail(54);
    u64 d1 = (g_hsp1 > g_tsp) ? (g_hsp1 - g_tsp) : (g_tsp - g_hsp1);
    u64 d2 = (g_hsp2 > g_tsp) ? (g_hsp2 - g_tsp) : (g_tsp - g_hsp2);
    if (d1 >= 65536UL) fail(61);
    if (d2 >= 65536UL) fail(62);

    // Phase B: guest installs explicit altstack -> BOTH handlers must land inside g_guest_as.
    g_use_guest_as = 1; g_sig_done = 0; g_hsp1 = 0; g_hsp2 = 0;
    if (clone_thread(v15_worker, (u64)st + 65536UL - 16UL) < 0) fail(63);
    while (!__atomic_load_n(&g_sig_done, __ATOMIC_ACQUIRE)) sc6(NR_sched_yield, 0, 0, 0, 0, 0, 0);
    if (g_hsp1 < (u64)as || g_hsp1 >= (u64)as + 65536UL) fail(64);
    if (g_hsp2 < (u64)as || g_hsp2 >= (u64)as + 65536UL) fail(65);
    return 0;
}

void c_start(u64 *sp) {
    i64 argc = (i64)sp[0];
    // Parse AT_PAGESZ (6) from auxv after argv[] + NULL + envp[] + NULL.
    u64 *p = sp + 1 + argc + 1;
    while (*p != 0) p++;
    p++;
    while (p[0] != 0) {
        if (p[0] == 6UL && p[1] >= 4096UL) g_aux_pgsz = p[1];
        p += 2;
    }
    if (argc < 2) fail(1);
    const char *mode = (const char *)sp[2];
    int rc = 99;
    if (streq(mode, "v1")) rc = mode_vroot1();
    else if (streq(mode, "v2")) rc = mode_vroot2();
    else if (streq(mode, "v3")) rc = mode_vroot3();
    else if (streq(mode, "v15")) rc = mode_vroot15();
    sc6(NR_exit_group, rc, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

__asm__(
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "mov x0, sp\n"
    "b c_start\n"
);
"""


def _available_backends() -> list[str]:
    out = subprocess.run([str(VROOT), "--probe-kernel"], capture_output=True, text=True, timeout=10)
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


def _build_mini_stripped_so(path: Path) -> None:
    # 64K-aligned layout so offset=0x10000 and offset=0x20000 work on 4K, 16K, and 64K kernels.
    pg = 0x10000
    buf = bytearray(pg * 3)
    # ELF64 header: e_type=ET_DYN(3), e_machine=EM_AARCH64(183), e_phoff=64, e_shoff=0 (stripped).
    struct.pack_into(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF",
        2,
        1,
        1,
        0,
        0,
        3,
        183,
        1,
        pg,
        64,
        0,
        0,
        64,
        56,
        2,
        64,
        0,
        0,
    )
    # PHDR 0: PT_LOAD PF_R|PF_X at offset 0x10000.
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, pg, pg, pg, pg, pg, pg)
    # PHDR 1: PT_LOAD PF_R|PF_W at offset 0x20000.
    struct.pack_into("<IIQQQQQQ", buf, 120, 1, 6, pg * 2, pg * 2, pg * 2, pg, pg, pg)
    # Text at 0x10000: mov x8, #172 (__NR_getpid); svc #0; ret
    struct.pack_into("<III", buf, pg, 0xD2801588, 0xD4000001, 0xD65F03C0)
    # Non-PF_X literal constant 0xD4000001 at 0x20000.
    struct.pack_into("<I", buf, pg * 2, 0xD4000001)
    path.write_bytes(buf)


class TestV443WaveARewriterSignals(unittest.TestCase):
    tmp_dir: tempfile.TemporaryDirectory[str]
    rootfs: Path
    has_cc: bool
    backends: list[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.TemporaryDirectory(prefix="v443wa_")
        td = Path(cls.tmp_dir.name)
        cls.rootfs = td / "rf"
        cls.rootfs.mkdir()
        (cls.rootfs / "tmp").mkdir()
        _build_mini_stripped_so(cls.rootfs / "mini.so")
        cls.backends = _available_backends()
        cc = shutil.which("clang") or shutil.which("gcc")
        cls.has_cc = bool(cc and VROOT.exists())
        if not cls.has_cc:
            return
        src = td / "probe.c"
        src.write_text(PROBE_C, encoding="utf-8")
        assert cc is not None
        subprocess.check_call(
            [
                cc, "-O2", "-fno-builtin", "-nostdlib", "-static", "-mno-outline-atomics",
                "-fno-stack-protector", "-Wl,-z,max-page-size=16384",
                str(src), "-o", str(cls.rootfs / "probe"),
            ],
            timeout=30,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp_dir.cleanup()

    def _run_mode(self, mode: str, flags: list[str], backend: str | None = None, use_upper: bool = False) -> None:
        if not self.has_cc:
            self.skipTest("clang/gcc or vroot binary unavailable")
        up_td: tempfile.TemporaryDirectory[str] | None = None
        cmd = [str(VROOT), *flags]
        if use_upper:
            up_td = tempfile.TemporaryDirectory(prefix="u_", dir=self.tmp_dir.name)
            cmd += ["--upper", up_td.name]
        cmd += [str(self.rootfs), "/probe", mode]
        env = os.environ.copy()
        if backend is not None:
            env["VROOT_SANDBOX_BACKEND"] = backend
        try:
            res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20)
        finally:
            if up_td is not None:
                up_td.cleanup()
        self.assertEqual(res.returncode, 0, f"mode={mode} flags={flags} bk={backend} rc={res.returncode} err={res.stderr!r}")

    def _matrix(self) -> list[tuple[str, list[str], str | None, bool]]:
        cases: list[tuple[str, list[str], str | None, bool]] = [
            ("fast", [], None, False),
            ("upper", [], None, True),
        ]
        for bk in self.backends:
            cases.append((f"sandbox_{bk}", ["--sandbox"], bk, True))
        return cases

    def test_vroot_1_mremap_patched_elf_vma_no_crash(self) -> None:
        for name, flags, bk, use_up in self._matrix():
            with self.subTest(mode=name):
                self._run_mode("v1", flags, backend=bk, use_upper=use_up)

    def test_vroot_2_no_false_positive_0xd4000001_anon_memfd_and_stripped_elf(self) -> None:
        for name, flags, bk, use_up in self._matrix():
            with self.subTest(mode=name):
                self._run_mode("v2", flags, backend=bk, use_upper=use_up)

    def test_vroot_3_concurrent_mprotect_rx_rw_no_clobber(self) -> None:
        for name, flags, bk, use_up in self._matrix():
            with self.subTest(mode=name):
                self._run_mode("v3", flags, backend=bk, use_upper=use_up)

    def test_vroot_15_sa_onstack_not_on_boot_ss_and_guest_altstack_honored(self) -> None:
        for name, flags, bk, use_up in self._matrix():
            with self.subTest(mode=name):
                self._run_mode("v15", flags, backend=bk, use_upper=use_up)


if __name__ == "__main__":
    unittest.main()
