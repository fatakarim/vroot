// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"

// --- ARM64 Dynamic Binary Syscall Rewriter (Zero-SIGSYS Virtual Kernel) ---
// Scans loaded guest ELF/shared-library executable pages for AArch64 `svc #0` (0xd4000001)
// and rewrites each site in-place to a PC-relative `b stub_i` into a near trampoline island
// (within +/-128 MB). Preserves 100% of guest registers (x0..x30, sp, NZCV, q0..q31) while
// eliminating the ~10 us kernel SECCOMP_RET_TRAP -> SIGSYS round-trip on trapped syscalls.
// SECCOMP_RET_TRAP remains armed as a 100% transparent safety net, and --sandbox's outer
// SECCOMP_RET_USER_NOTIF supervisor still inspects every real host syscall via real_svc6().

#define ARM64_INSN_SVC0       0xD4000001U
#define RW_ISLAND_SZ          65536U
#define RW_ISLAND_HDR_SZ      32U
#define RW_STUB_SZ            32U
#define RW_MAX_STUBS_PER_ISL  ((RW_ISLAND_SZ - RW_ISLAND_HDR_SZ) / RW_STUB_SZ) // 2047 stubs
#ifndef RW_MAX_ISLANDS
#define RW_MAX_ISLANDS        64
#endif
// RW_VK_STACK_SLOTS (64) and RW_VK_STACK_SZ (131072U) are defined in vroot.h.

uint8_t g_syscall_class[512];
uint8_t g_vk_stack_used[RW_VK_STACK_SLOTS];
uintptr_t g_vk_stack_arena = 0;
size_t g_vk_stack_stride = RW_VK_STACK_USABLE + 4096U;
uintptr_t g_self_lo = 0;
uintptr_t g_self_hi = 0;
volatile uint64_t g_rw_patched_sites = 0;
volatile uint64_t g_rw_fast_hits = 0;

struct rw_island {
    uintptr_t base;
    uint32_t used_stubs;
    uintptr_t min_pc;
    uintptr_t max_pc;
};

static struct rw_island g_rw_islands[RW_MAX_ISLANDS];
static int g_rw_island_count = 0;
static volatile int g_rw_lock = 0;
// Serializes guest mprotect/mremap/mmap-rewrite transitions (lock order: g_rw_vma_lock -> g_rw_lock).
static volatile int g_rw_vma_lock = 0;

static inline uint32_t arm64_encode_b(uintptr_t pc, uintptr_t target) {
    int64_t diff = (int64_t)target - (int64_t)pc;
    if ((diff & 3) != 0) return 0;
    if (diff < -(1LL << 27) || diff >= (1LL << 27)) return 0;
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03FFFFFFU);
    return 0x14000000U | imm26;
}

static inline int is_in_b_range(uintptr_t a, uintptr_t b) {
    int64_t diff = (int64_t)b - (int64_t)a;
    if (diff < 0) diff = -diff;
    return diff < (112LL * 1024 * 1024); // +/-112 MB safety margin inside +/-128 MB B range
}

static void init_self_bounds(void) {
    // Find vroot's own text/mapping bounds from /proc/self/maps once at startup (before seccomp)
    uintptr_t probe = (uintptr_t)vroot_rewriter_bridge;
    g_self_lo = k_page_down(probe);
    g_self_hi = g_self_lo + 0x100000;
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long lo = 0, hi = 0;
        if (sscanf(line, "%llx-%llx", &lo, &hi) == 2) {
            if (probe >= (uintptr_t)lo && probe < (uintptr_t)hi) {
                g_self_lo = (uintptr_t)lo;
                g_self_hi = (uintptr_t)hi;
                break;
            }
        }
    }
    fclose(fp);
}

void vroot_init_self_bounds(void) {
    init_self_bounds();
}

void vroot_rewriter_init(void) {
    k_memset(g_syscall_class, RW_CLASS_FALLBACK, sizeof(g_syscall_class));
    k_memset(g_vk_stack_used, 0, sizeof(g_vk_stack_used));
    g_rw_island_count = 0;
    g_rw_lock = 0;
    g_rw_vma_lock = 0;
    g_rw_patched_sites = 0;
    g_rw_fast_hits = 0;

    // H4.1: Always populate g_self_lo..g_self_hi even under --no-rewrite so checkpoint
    // resolve_dump_pc() never captures a thread running inside vroot's own C/asm bridge!
    init_self_bounds();

    // C-12: Reserve demand-paged 64 x (256 KiB usable + EXTRA g_page_size guard) stack pool arena!
    // Guard page is ALWAYS extra (stride = RW_VK_STACK_USABLE + g_page_size), so 4K/16K/64K kernels
    // ALL get a full 256 KiB usable stack per slot (>2.7x worst-case 94.7 KiB WCSD!).
    if (!g_vk_stack_arena) {
        size_t guard = g_page_size;
        size_t stride = (size_t)RW_VK_STACK_USABLE + guard;
        size_t arena_sz = (size_t)RW_VK_STACK_SLOTS * stride;
        uint8_t *m = mmap(NULL, arena_sz + 2 * guard, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) {
            // Issue #9 L-01: Never silently fall back to running SIGSYS on small guest stacks (e.g. Go 32 KiB gsignal).
            perror("vroot: mmap g_vk_stack_arena");
            _exit(125);
        }
        mprotect(m, guard, PROT_NONE);
        mprotect(m + guard + arena_sz, guard, PROT_NONE);
        for (size_t s = 0; s < (size_t)RW_VK_STACK_SLOTS; s++) {
            mprotect(m + guard + s * stride, guard, PROT_NONE);
        }
        g_vk_stack_stride = stride;
        g_vk_stack_arena = (uintptr_t)(m + guard);
    }

    if (g_vstate && g_vstate->no_rewrite) return;

    static const uint32_t leaf_syscalls[] = {
        __NR_getpid,
        __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
        __NR_mount, __NR_umount2,
        __NR_brk, __NR_setgroups, __NR_capset,
    };
    uint8_t leaf_cls = (g_vstate && g_vstate->trace) ? RW_CLASS_FAST : RW_CLASS_LEAF;
    for (size_t i = 0; i < sizeof(leaf_syscalls) / sizeof(leaf_syscalls[0]); i++) {
        if (leaf_syscalls[i] < 512) g_syscall_class[leaf_syscalls[i]] = leaf_cls;
    }
    if (g_vstate && g_vstate->init_pid > 0) {
        g_syscall_class[__NR_getpid] = RW_CLASS_FAST;
    }

    // Mark all 100% reentrant virtualized syscalls as RW_CLASS_FAST (Zero-SIGSYS!)
    // Deliberately keep clone, clone3, execve, execveat, rt_sigreturn, rt_sigaction,
    // rt_sigprocmask, kill/tgkill/tkill/rt_tgsigqueueinfo, getdents64, wait4, waitid,
    // shmget/shmat/shmdt/shmctl as RW_CLASS_FALLBACK (0) so they run via kernel-masked SIGSYS
    // with untouched sp/ucontext (synchronous self-signals never land on g_vk_stack_arena!).
    static const uint32_t fast_syscalls[] = {
        __NR_getppid, __NR_getpgid, __NR_setpgid, __NR_getsid,
        __NR_gettid, __NR_set_tid_address,
        __NR_sched_getaffinity, __NR_sched_setaffinity, __NR_sigaltstack,
        __NR_sched_getparam, __NR_sched_setparam,
        __NR_sched_getscheduler, __NR_sched_setscheduler,
        __NR_getpriority, __NR_setpriority,
        __NR_socketpair,
        __NR_getresuid, __NR_getresgid,
        __NR_setuid, __NR_setgid, __NR_setreuid, __NR_setregid,
        __NR_setresuid, __NR_setresgid, __NR_setfsuid, __NR_setfsgid,
        __NR_getgroups, __NR_capget,
        __NR_uname, __NR_sethostname,
        __NR_openat, __NR_openat2, __NR_faccessat, __NR_faccessat2,
        __NR_newfstatat, __NR_fstat, __NR_statx, __NR_readlinkat,
        __NR_mkdirat, __NR_unlinkat, __NR_symlinkat, __NR_linkat, __NR_mknodat,
        __NR_renameat, __NR_renameat2, __NR_fchmodat, __NR_fchmodat2, __NR_fchmod,
        __NR_fchownat, __NR_fchown,
        __NR_utimensat, __NR_truncate, __NR_statfs, __NR_fstatfs, __NR_chdir, __NR_chroot, __NR_getcwd,
        __NR_inotify_add_watch,
        __NR_setxattr, __NR_lsetxattr, __NR_fsetxattr, __NR_getxattr, __NR_lgetxattr, __NR_fgetxattr,
        __NR_listxattr, __NR_llistxattr, __NR_flistxattr, __NR_removexattr, __NR_lremovexattr, __NR_fremovexattr,
        __NR_bind, __NR_connect, __NR_getsockname, __NR_getpeername, __NR_getsockopt,
        __NR_sendto, __NR_recvfrom, __NR_sendmsg, __NR_recvmsg, __NR_sendmmsg, __NR_recvmmsg,
        __NR_prlimit64, __NR_prctl, __NR_seccomp, __NR_pidfd_open,
    };
    for (size_t i = 0; i < sizeof(fast_syscalls) / sizeof(fast_syscalls[0]); i++) {
        if (fast_syscalls[i] < 512) g_syscall_class[fast_syscalls[i]] = RW_CLASS_FAST;
    }

    g_syscall_class[__NR_close] = RW_CLASS_FAST;
    if (g_upper_len > 0) {
        g_syscall_class[__NR_lseek] = RW_CLASS_FAST;
        g_syscall_class[__NR_dup] = RW_CLASS_FAST;
        g_syscall_class[__NR_dup3] = RW_CLASS_FAST;
    }

    // Hook mmap (exec-only fast check) and route ALL mprotect/mremap calls through C so
    // g_rw_vma_lock serializes W^X transitions and mremap unpatches moved b-stub sites.
    g_syscall_class[__NR_mmap] = RW_CLASS_EXEC_HOOK;
    g_syscall_class[__NR_mprotect] = RW_CLASS_FAST;
    g_syscall_class[__NR_mremap] = RW_CLASS_FAST;
    if (g_vstate && g_vstate->anon_exec) {
        g_syscall_class[__NR_munmap] = RW_CLASS_FAST;
    }
}

#define RW_MAX_ANON_ELF_MAPS 64
#define RW_MAX_ANON_SPANS    16

struct rw_anon_span {
    uintptr_t lo;
    uintptr_t hi;
};

struct rw_anon_elf_map {
    uint8_t   in_use;
    uint8_t   saw_exec_shdr;
    uint8_t   overflow_path_valid;
    uint8_t   _pad;
    uint32_t  span_cnt;
    uintptr_t vma_lo;
    uintptr_t vma_hi;
    uint64_t  map_off;
    struct rw_anon_span spans[RW_MAX_ANON_SPANS];
    char      host_path[512];
};

static struct rw_anon_elf_map g_rw_anon_elfs[RW_MAX_ANON_ELF_MAPS];
static volatile int g_rw_anon_lock = 0;
static uint32_t g_rw_anon_next = 0;

static void rw_invalidate_anon_locked(uintptr_t lo, uintptr_t hi) {
    if (hi <= lo) return;
    for (int i = 0; i < RW_MAX_ANON_ELF_MAPS; i++) {
        struct rw_anon_elf_map *e = &g_rw_anon_elfs[i];
        if (!e->in_use) continue;
        if (hi <= e->vma_lo || lo >= e->vma_hi) continue;
        if (lo <= e->vma_lo && hi >= e->vma_hi) {
            e->in_use = 0;
            continue;
        }
        if (lo <= e->vma_lo && hi < e->vma_hi) {
            e->map_off += (uint64_t)(hi - e->vma_lo);
            e->vma_lo = hi;
        } else if (lo > e->vma_lo && hi >= e->vma_hi) {
            e->vma_hi = lo;
        } else {
            // Split/punch hole: invalidate middle entry safely
            e->in_use = 0;
            continue;
        }
        uint32_t w = 0;
        for (uint32_t s = 0; s < e->span_cnt; s++) {
            uintptr_t slo = e->spans[s].lo;
            uintptr_t shi = e->spans[s].hi;
            if (slo < e->vma_lo) slo = e->vma_lo;
            if (shi > e->vma_hi) shi = e->vma_hi;
            if (shi > slo) {
                e->spans[w].lo = slo;
                e->spans[w].hi = shi;
                w++;
            }
        }
        e->span_cnt = w;
    }
}

void __attribute__((noinline)) vroot_rw_invalidate_anon_range(uintptr_t lo, uintptr_t hi) {
    if (hi <= lo) return;
    uint64_t sm = 0;
    k_lock_shield(&g_rw_anon_lock, &sm);
    rw_invalidate_anon_locked(lo, hi);
    k_unlock_shield(&g_rw_anon_lock, sm);
}

void __attribute__((noinline)) vroot_rw_register_anon_elf(uintptr_t vma_lo, uintptr_t vma_hi, size_t map_off,
                                                          int use_vaddr, uintptr_t load_bias,
                                                          int fd, size_t file_sz) {
    if (!g_vstate || !g_vstate->anon_exec || vma_hi <= vma_lo || fd < 0) {
        return;
    }
    if (file_sz == 0) {
        struct stat st;
        if (svc2(__NR_fstat, fd, (long)&st) != 0 || st.st_size <= 0) return;
        file_sz = (size_t)st.st_size;
    }
    if (file_sz < sizeof(Elf64_Ehdr)) return;
    Elf64_Ehdr eh;
    if (svc4(__NR_pread64, fd, (long)&eh, (long)sizeof(eh), 0) != (long)sizeof(eh)) return;
    if (eh.e_ident[0] != ELFMAG0 || eh.e_ident[1] != ELFMAG1 ||
        eh.e_ident[2] != ELFMAG2 || eh.e_ident[3] != ELFMAG3 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_AARCH64 ||
        eh.e_shoff == 0 || eh.e_shnum == 0 || eh.e_shnum > 4096 ||
        eh.e_shentsize != sizeof(Elf64_Shdr)) {
        return;
    }
    uint64_t sh_bytes = (uint64_t)eh.e_shnum * sizeof(Elf64_Shdr);
    if (eh.e_shoff >= file_sz || sh_bytes > file_sz - eh.e_shoff) return;

    static struct rw_anon_elf_map tmp;
    uint64_t sm = 0;
    k_lock_shield(&g_rw_anon_lock, &sm);
    rw_invalidate_anon_locked(vma_lo, vma_hi);
    k_memset(&tmp, 0, sizeof(tmp));
    tmp.in_use = 1;
    tmp.vma_lo = vma_lo;
    tmp.vma_hi = vma_hi;
    tmp.map_off = (uint64_t)map_off;

    uint64_t win_lo = use_vaddr ? (uint64_t)vma_lo : (uint64_t)map_off;
    uint64_t win_hi = use_vaddr ? (uint64_t)vma_hi : (win_lo + (uint64_t)(vma_hi - vma_lo));
    if (win_hi > win_lo) {
        for (uint16_t base = 0; base < eh.e_shnum; base += 32) {
            Elf64_Shdr chunk[32];
            uint16_t cnt = (uint16_t)(eh.e_shnum - base);
            if (cnt > 32) cnt = 32;
            size_t bytes = (size_t)cnt * sizeof(Elf64_Shdr);
            long off = (long)(eh.e_shoff + (uint64_t)base * sizeof(Elf64_Shdr));
            if (svc4(__NR_pread64, fd, (long)chunk, (long)bytes, off) != (long)bytes) {
                tmp.saw_exec_shdr = 0;
                break;
            }
            for (uint16_t s = 0; s < cnt; s++) {
                if (!(chunk[s].sh_flags & SHF_EXECINSTR) || !(chunk[s].sh_flags & SHF_ALLOC) ||
                    chunk[s].sh_type == SHT_NOBITS || chunk[s].sh_size < 4) {
                    continue;
                }
                tmp.saw_exec_shdr = 1;
                uint64_t sec_lo = 0, sec_hi = 0;
                if (use_vaddr) {
                    if (__builtin_add_overflow((uint64_t)load_bias, chunk[s].sh_addr, &sec_lo) ||
                        __builtin_add_overflow(sec_lo, chunk[s].sh_size, &sec_hi)) {
                        continue;
                    }
                } else {
                    sec_lo = chunk[s].sh_offset;
                    if (__builtin_add_overflow(sec_lo, chunk[s].sh_size, &sec_hi)) continue;
                }
                uint64_t ov_lo = (sec_lo > win_lo) ? sec_lo : win_lo;
                uint64_t ov_hi = (sec_hi < win_hi) ? sec_hi : win_hi;
                if (ov_hi <= ov_lo || (ov_hi - ov_lo) < 4) continue;

                uintptr_t g_lo = use_vaddr ? (uintptr_t)ov_lo : (vma_lo + (uintptr_t)(ov_lo - win_lo));
                uintptr_t g_hi = use_vaddr ? (uintptr_t)ov_hi : (vma_lo + (uintptr_t)(ov_hi - win_lo));
                if (tmp.span_cnt > 0 && g_lo <= tmp.spans[tmp.span_cnt - 1].hi &&
                    g_hi >= tmp.spans[tmp.span_cnt - 1].lo) {
                    if (g_lo < tmp.spans[tmp.span_cnt - 1].lo) tmp.spans[tmp.span_cnt - 1].lo = g_lo;
                    if (g_hi > tmp.spans[tmp.span_cnt - 1].hi) tmp.spans[tmp.span_cnt - 1].hi = g_hi;
                } else if (tmp.span_cnt < RW_MAX_ANON_SPANS) {
                    tmp.spans[tmp.span_cnt].lo = g_lo;
                    tmp.spans[tmp.span_cnt].hi = g_hi;
                    tmp.span_cnt++;
                } else if (!tmp.overflow_path_valid && !use_vaddr) {
                    char fdp[64], nbuf[16];
                    k_utoa((unsigned long)(unsigned int)fd, nbuf);
                    k_strlcpy(fdp, "/proc/self/fd/", sizeof(fdp));
                    k_strlcpy(fdp + 14, nbuf, sizeof(fdp) - 14);
                    long rl = svc4(__NR_readlinkat, AT_FDCWD, (long)fdp, (long)tmp.host_path,
                                   (long)(sizeof(tmp.host_path) - 1));
                    if (rl > 0 && rl < (long)sizeof(tmp.host_path) && tmp.host_path[0] == '/') {
                        tmp.host_path[rl] = '\0';
                        tmp.overflow_path_valid = 1;
                    }
                }
            }
        }
    }
    if (tmp.saw_exec_shdr) {
        int slot = -1;
        for (int i = 0; i < RW_MAX_ANON_ELF_MAPS; i++) {
            if (!g_rw_anon_elfs[i].in_use) { slot = i; break; }
        }
        if (slot < 0) {
            slot = (int)(g_rw_anon_next++ % RW_MAX_ANON_ELF_MAPS);
        }
        k_memcpy(&g_rw_anon_elfs[slot], &tmp, sizeof(tmp));
    }
    k_unlock_shield(&g_rw_anon_lock, sm);
}

static size_t vroot_rewrite_region_prot_ex(uintptr_t start, size_t len, int restore_prot, int blocking);

void vroot_rewriter_on_guest_seccomp(void) {
    // C-13: ALWAYS install kernel SECCOMP_RET_TRAP safety net (both Fast Mode & --no-rewrite)
    // so unrewritten/elided/JIT svc #0 sites CANNOT bypass guest seccomp, without blindly
    // rewriting merged R+E .rodata pages!
    vkernel_install_vseccomp_trap();
    if (g_vstate && g_vstate->no_rewrite) {
        return;
    }
    for (int nr = 0; nr < 512; nr++) {
        if (nr == __NR_rt_sigreturn ||
            nr == __NR_execve || nr == __NR_execveat ||
            nr == __NR_rt_sigaction || nr == __NR_rt_sigprocmask ||
            nr == __NR_getdents64 || nr == __NR_shmget || nr == __NR_shmat ||
            nr == __NR_shmdt || nr == __NR_shmctl) {
            continue;
        }
        uint8_t cls = __atomic_load_n(&g_syscall_class[nr], __ATOMIC_ACQUIRE);
        if (cls == RW_CLASS_FALLBACK) {
            __atomic_store_n(&g_syscall_class[nr], RW_CLASS_SECCOMP_GATE, __ATOMIC_RELEASE);
        } else if (cls == RW_CLASS_LEAF) {
            __atomic_store_n(&g_syscall_class[nr], RW_CLASS_FAST, __ATOMIC_RELEASE);
        }
    }
    __atomic_store_n(&g_syscall_class[__NR_mmap], RW_CLASS_FAST, __ATOMIC_RELEASE);
    __atomic_store_n(&g_syscall_class[__NR_mprotect], RW_CLASS_FAST, __ATOMIC_RELEASE);
}

void vroot_rewriter_reset_lock(void) {
    g_rw_lock = 0;
    g_rw_vma_lock = 0;
}

void vroot_rewriter_reset_on_exec(void) {
    // Called inside in_process_execve_trampoline() after all sibling threads are terminated!
    for (int i = 0; i < g_rw_island_count; i++) {
        if (g_rw_islands[i].base) {
            svc2(__NR_munmap, (long)g_rw_islands[i].base, (long)RW_ISLAND_SZ);
            g_rw_islands[i].base = 0;
            g_rw_islands[i].used_stubs = 0;
            g_rw_islands[i].min_pc = 0;
            g_rw_islands[i].max_pc = 0;
        }
    }
    g_rw_island_count = 0;
    g_rw_lock = 0;
    g_rw_vma_lock = 0;
    k_memset(g_vk_stack_used, 0, sizeof(g_vk_stack_used));
    k_memset(g_rw_anon_elfs, 0, sizeof(g_rw_anon_elfs));
    g_rw_anon_lock = 0;
    g_rw_anon_next = 0;
}

int vroot_rw_island_count(void) { return __atomic_load_n(&g_rw_island_count, __ATOMIC_ACQUIRE); }
uintptr_t vroot_rw_island_base(int idx) {
    int cnt = __atomic_load_n(&g_rw_island_count, __ATOMIC_ACQUIRE);
    return (idx >= 0 && idx < cnt) ? __atomic_load_n(&g_rw_islands[idx].base, __ATOMIC_ACQUIRE) : 0;
}
uint32_t vroot_rw_island_size(void) { return RW_ISLAND_SZ; }
void vroot_rw_register_restored_island(uintptr_t base) {
    int cnt = __atomic_load_n(&g_rw_island_count, __ATOMIC_ACQUIRE);
    if (cnt < RW_MAX_ISLANDS && base) {
        g_rw_islands[cnt].used_stubs = RW_MAX_STUBS_PER_ISL;
        g_rw_islands[cnt].min_pc = 0;
        g_rw_islands[cnt].max_pc = (uintptr_t)-1;
        __atomic_store_n(&g_rw_islands[cnt].base, base, __ATOMIC_RELEASE);
        __atomic_store_n(&g_rw_island_count, cnt + 1, __ATOMIC_RELEASE);
    }
}

static int find_or_alloc_island(uintptr_t near_addr) {
    // First look for an existing island within +/-112 MB that still has free stub slots
    for (int i = 0; i < g_rw_island_count; i++) {
        if (g_rw_islands[i].base &&
            g_rw_islands[i].used_stubs < RW_MAX_STUBS_PER_ISL &&
            is_in_b_range(near_addr, g_rw_islands[i].base)) {
            return i;
        }
    }
    if (g_rw_island_count >= RW_MAX_ISLANDS) return -1;

    static const int64_t deltas[] = {
        +65536LL, -65536LL,
        +262144LL, -262144LL,
        +1048576LL, -1048576LL,
        +4194304LL, -4194304LL,
        +8388608LL, -8388608LL,
        +16777216LL, -16777216LL,
        +33554432LL, -33554432LL,
        +50331648LL, -50331648LL,
        +67108864LL, -67108864LL,
        +83886080LL, -83886080LL,
        +100663296LL, -100663296LL,
    };

    uintptr_t aligned = k_page_down(near_addr);
    uintptr_t chosen = 0;
    for (size_t k = 0; k < sizeof(deltas) / sizeof(deltas[0]); k++) {
        int64_t cand = (int64_t)aligned + deltas[k];
        if (cand < 0x10000LL) continue;
        long m = svc6(__NR_mmap, (long)cand, (long)RW_ISLAND_SZ,
                      PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m < 0 && m > -4096) continue;
        if (is_in_b_range(near_addr, (uintptr_t)m)) {
            chosen = (uintptr_t)m;
            break;
        }
        svc2(__NR_munmap, m, (long)RW_ISLAND_SZ);
    }
    if (!chosen) return -1;

    // Populate island dispatch header at offset +0x00..+0x0F
    uint32_t *hdr = (uint32_t *)chosen;
    hdr[0] = vroot_island_hdr_template[0]; // ldr x17, .+8
    hdr[1] = vroot_island_hdr_template[1]; // br  x17
    uint64_t bridge_addr = (uint64_t)(uintptr_t)vroot_rewriter_bridge;
    k_memcpy((void *)(chosen + 8), &bridge_addr, sizeof(bridge_addr));
    __builtin___clear_cache((char *)chosen, (char *)(chosen + RW_ISLAND_HDR_SZ));
    svc3(__NR_mprotect, (long)chosen, (long)RW_ISLAND_SZ, PROT_READ | PROT_EXEC);

    int idx = g_rw_island_count;
    g_rw_islands[idx].used_stubs = 0;
    g_rw_islands[idx].min_pc = (uintptr_t)-1;
    g_rw_islands[idx].max_pc = 0;
    __atomic_store_n(&g_rw_islands[idx].base, chosen, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rw_island_count, idx + 1, __ATOMIC_RELEASE);
    return idx;
}

static int overlaps_protected(uintptr_t start, uintptr_t end) {
    if (g_self_lo && start < g_self_hi && end > g_self_lo) return 1;
    if (g_pt_scratch_lo && g_pt_scratch_hi && start < g_pt_scratch_hi && end > g_pt_scratch_lo) return 1;
    int cnt = __atomic_load_n(&g_rw_island_count, __ATOMIC_ACQUIRE);
    for (int i = 0; i < cnt; i++) {
        uintptr_t ilo = __atomic_load_n(&g_rw_islands[i].base, __ATOMIC_ACQUIRE);
        if (ilo && start < ilo + RW_ISLAND_SZ && end > ilo) return 1;
    }
    return 0;
}

static size_t vroot_rewrite_region_prot_chunk(uintptr_t start, size_t len, int restore_prot, int blocking) {
    if (!g_vk_stack_arena || (g_vstate && g_vstate->no_rewrite) || len < 4) return 0;
    if (!(restore_prot & PROT_EXEC)) restore_prot |= PROT_READ | PROT_EXEC;
    int keep_writable = (restore_prot & PROT_WRITE) != 0;

    uintptr_t scan_lo = (start + 3) & ~(uintptr_t)3;
    uintptr_t scan_hi = (start + len) & ~(uintptr_t)3;
    if (scan_hi <= scan_lo) return 0;

    // Acquire signal-shielded lock before overlaps_protected() so concurrent island allocations are serialized
    uint64_t rw_sm = 0;
    if (blocking) {
        k_lock_shield(&g_rw_lock, &rw_sm);
    } else {
        if (!k_trylock_shield(&g_rw_lock, &rw_sm)) return 0;
    }

    // Never patch vroot's own text or trampoline islands!
    if (overlaps_protected(scan_lo, scan_hi)) {
        k_unlock_shield(&g_rw_lock, rw_sm);
        return 0;
    }

    size_t patched = 0;
    uintptr_t cur_page = 0;
    int cur_page_writable = 0;
    int cur_isl = -1;
    int cur_isl_writable = 0;

    for (uintptr_t pc = scan_lo; pc < scan_hi; pc += 4) {
        // Fast batch pre-scan: skip 32-byte (8-insn) blocks with zero svc #0 instructions
        while (pc + 32 <= scan_hi) {
            const uint32_t *w = (const uint32_t *)pc;
            uint32_t hit = (w[0] == ARM64_INSN_SVC0) | (w[1] == ARM64_INSN_SVC0) |
                           (w[2] == ARM64_INSN_SVC0) | (w[3] == ARM64_INSN_SVC0) |
                           (w[4] == ARM64_INSN_SVC0) | (w[5] == ARM64_INSN_SVC0) |
                           (w[6] == ARM64_INSN_SVC0) | (w[7] == ARM64_INSN_SVC0);
            if (__builtin_expect(hit, 0)) break;
            pc += 32;
        }
        if (pc >= scan_hi) break;
        uint32_t insn = *(const uint32_t *)pc;
        if (insn != ARM64_INSN_SVC0) continue;

        // Static elision: if immediately preceded by `movz x8, #imm16` (0xD2800008 mask 0xFFE0001F)
        // for a known native/fallback syscall (e.g., clone, gettid, read, write, futex, exit),
        // leave `svc #0` unpatched -> 0.00 ns overhead & 100% untouched hot-path/Go runtime.clone!
        if (pc >= scan_lo + 4) {
            uint32_t prev = *(const uint32_t *)(pc - 4);
            if ((prev & 0xFFE0001FU) == 0xD2800008U) {
                uint32_t imm_nr = (prev >> 5) & 0xFFFFU;
                if (imm_nr < 512 && __atomic_load_n(&g_syscall_class[imm_nr], __ATOMIC_ACQUIRE) == RW_CLASS_FALLBACK) {
                    continue;
                }
            }
        }

        // Need an island within +/-112 MB of pc
        if (cur_isl < 0 ||
            g_rw_islands[cur_isl].used_stubs >= RW_MAX_STUBS_PER_ISL ||
            !is_in_b_range(pc, g_rw_islands[cur_isl].base)) {
            if (cur_isl_writable && cur_isl >= 0) {
                uintptr_t ib = g_rw_islands[cur_isl].base;
                __builtin___clear_cache((char *)ib, (char *)(ib + RW_ISLAND_SZ));
                svc3(__NR_mprotect, (long)ib, (long)RW_ISLAND_SZ, PROT_READ | PROT_EXEC);
                cur_isl_writable = 0;
            }
            cur_isl = find_or_alloc_island(pc);
            if (cur_isl < 0) continue; // Gracefully leave this svc #0 to SECCOMP SIGSYS!
        }

        uintptr_t isl_base = g_rw_islands[cur_isl].base;
        uintptr_t stub = isl_base + RW_ISLAND_HDR_SZ + (uintptr_t)g_rw_islands[cur_isl].used_stubs * RW_STUB_SZ;

        uint32_t b_to_stub   = arm64_encode_b(pc, stub);
        uint32_t b_to_disp   = arm64_encode_b(stub + 8, isl_base);
        uint32_t b_ret_guest = arm64_encode_b(stub + 16, pc + 4);
        uint32_t b_fb_guest  = arm64_encode_b(stub + 28, pc + 4);
        if (!b_to_stub || !b_to_disp || !b_ret_guest || !b_fb_guest) continue;

        // Make island temporarily RWX (never removing X while live threads may run!)
        if (!cur_isl_writable) {
            if (svc3(__NR_mprotect, (long)isl_base, (long)RW_ISLAND_SZ,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
                cur_isl = -1;
                continue;
            }
            cur_isl_writable = 1;
        }

        // Write the 32-byte stub before patching guest `svc #0`
        uint32_t *st = (uint32_t *)stub;
        st[0] = vroot_stub_template[0]; // stp x16, x17, [sp, #-16]!
        st[1] = vroot_stub_template[1]; // adr x16, .+8
        st[2] = b_to_disp;              // b   island_base
        st[3] = vroot_stub_template[3]; // ldp x16, x17, [sp], #16  (stub_ret)
        st[4] = b_ret_guest;            // b   (pc + 4)
        st[5] = vroot_stub_template[5]; // ldp x16, x17, [sp], #16  (stub_fallback)
        st[6] = vroot_stub_template[6]; // svc #0
        st[7] = b_fb_guest;             // b   (pc + 4)
        __builtin___clear_cache((char *)stub, (char *)(stub + RW_STUB_SZ));

        // Switch guest page to RWX (only the specific host page containing `svc #0`!)
        uintptr_t page = k_page_down(pc);
        if (!cur_page_writable || page != cur_page) {
            if (cur_page_writable) {
                __builtin___clear_cache((char *)cur_page, (char *)(cur_page + g_page_size));
                if (!keep_writable) {
                    svc3(__NR_mprotect, (long)cur_page, (long)g_page_size, restore_prot);
                }
                cur_page_writable = 0;
            }
            if (!keep_writable) {
                if (svc3(__NR_mprotect, (long)page, (long)g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
                    continue;
                }
            }
            cur_page = page;
            cur_page_writable = 1;
        }

        // Atomically replace `svc #0` with `b stub_i`
        __atomic_store_n((uint32_t *)pc, b_to_stub, __ATOMIC_RELEASE);
        if (pc < g_rw_islands[cur_isl].min_pc) g_rw_islands[cur_isl].min_pc = pc;
        if (pc + 4 > g_rw_islands[cur_isl].max_pc) g_rw_islands[cur_isl].max_pc = pc + 4;
        g_rw_islands[cur_isl].used_stubs++;
        patched++;
    }

    if (cur_page_writable) {
        __builtin___clear_cache((char *)cur_page, (char *)(cur_page + g_page_size));
        if (!keep_writable) {
            svc3(__NR_mprotect, (long)cur_page, (long)g_page_size, restore_prot);
        }
    }
    if (cur_isl_writable && cur_isl >= 0) {
        uintptr_t ib = g_rw_islands[cur_isl].base;
        __builtin___clear_cache((char *)ib, (char *)(ib + RW_ISLAND_SZ));
        svc3(__NR_mprotect, (long)ib, (long)RW_ISLAND_SZ, PROT_READ | PROT_EXEC);
    }

    if (patched > 0) {
        __atomic_add_fetch(&g_rw_patched_sites, patched, __ATOMIC_RELAXED);
    }
    k_unlock_shield(&g_rw_lock, rw_sm);
    return patched;
}

static size_t vroot_rewrite_region_prot_ex(uintptr_t start, size_t len, int restore_prot, int blocking) {
    const size_t chunk = 64UL * 1024 * 1024;
    size_t total = 0;
    size_t off = 0;
    while (off < len) {
        size_t part = len - off;
        if (part > chunk) part = chunk;
        total += vroot_rewrite_region_prot_chunk(start + off, part, restore_prot, blocking);
        off += part;
    }
    return total;
}

size_t vroot_rewrite_region_prot(uintptr_t start, size_t len, int restore_prot) {
    return vroot_rewrite_region_prot_ex(start, len, restore_prot, 0);
}

size_t vroot_rewrite_region(uintptr_t start, size_t len) {
    return vroot_rewrite_region_prot(start, len, PROT_READ | PROT_EXEC);
}

static __attribute__((noinline)) int rw_rewrite_elf_shdr_exec(uintptr_t addr, size_t scan_len, int restore_prot,
                                                              long fd, size_t file_sz, size_t map_off,
                                                              const Elf64_Ehdr *eh) {
    if (eh->e_ident[0] != ELFMAG0 || eh->e_ident[1] != ELFMAG1 ||
        eh->e_ident[2] != ELFMAG2 || eh->e_ident[3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_AARCH64) {
        return 0;
    }
    if (eh->e_shoff == 0 || eh->e_shnum == 0 || eh->e_shnum > 4096 ||
        eh->e_shentsize != sizeof(Elf64_Shdr)) {
        return 0;
    }
    uint64_t sh_bytes = (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr);
    if (eh->e_shoff >= file_sz || sh_bytes > file_sz - eh->e_shoff) return 0;

    // Scan ONLY SHF_EXECINSTR | SHF_ALLOC sections (e.g. .init, .plt, .text, .fini).
    // Modern musl/Clang/LLD shared objects (e.g. libpython3.14.so) merge .text + .rodata + .eh_frame
    // into a single R+E PT_LOAD; rewriting .rodata corrupts frozen Python bytecode containing 0xd4000001!
    uint64_t win_lo = (uint64_t)map_off;
    uint64_t win_hi = win_lo + (uint64_t)scan_len;
    int saw_exec_shdr = 0;

    for (uint16_t base = 0; base < eh->e_shnum; base += 32) {
        Elf64_Shdr chunk[32];
        uint16_t cnt = (uint16_t)(eh->e_shnum - base);
        if (cnt > 32) cnt = 32;
        size_t bytes = (size_t)cnt * sizeof(Elf64_Shdr);
        long off = (long)(eh->e_shoff + (uint64_t)base * sizeof(Elf64_Shdr));
        long r = svc4(__NR_pread64, fd, (long)chunk, (long)bytes, off);
        if (r != (long)bytes) return 0;

        for (uint16_t s = 0; s < cnt; s++) {
            if (!(chunk[s].sh_flags & SHF_EXECINSTR) || !(chunk[s].sh_flags & SHF_ALLOC) ||
                chunk[s].sh_type == SHT_NOBITS || chunk[s].sh_size < 4) {
                continue;
            }
            saw_exec_shdr = 1;
            uint64_t sec_lo = chunk[s].sh_offset;
            uint64_t sec_hi = sec_lo + chunk[s].sh_size;
            if (sec_hi <= sec_lo) continue;
            uint64_t ov_lo = (sec_lo > win_lo) ? sec_lo : win_lo;
            uint64_t ov_hi = (sec_hi < win_hi) ? sec_hi : win_hi;
            if (ov_hi > ov_lo && (ov_hi - ov_lo) >= 4) {
                vroot_rewrite_region_prot_ex(addr + (uintptr_t)(ov_lo - win_lo),
                                             (size_t)(ov_hi - ov_lo), restore_prot, 1);
            }
        }
    }
    return saw_exec_shdr;
}

static __attribute__((noinline)) int rw_rewrite_elf_phdr_exec(uintptr_t addr, size_t scan_len, int restore_prot,
                                                              long fd, size_t file_sz, size_t map_off,
                                                              const Elf64_Ehdr *eh) {
    if (eh->e_ident[0] != ELFMAG0 || eh->e_ident[1] != ELFMAG1 ||
        eh->e_ident[2] != ELFMAG2 || eh->e_ident[3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_AARCH64) {
        return 0;
    }
    if (eh->e_phoff == 0 || eh->e_phnum == 0 || eh->e_phnum > 256 ||
        eh->e_phentsize != sizeof(Elf64_Phdr)) {
        return 0;
    }
    uint64_t ph_bytes = (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr);
    if (eh->e_phoff >= file_sz || ph_bytes > file_sz - eh->e_phoff) return 0;

    uint64_t win_lo = (uint64_t)map_off;
    uint64_t win_hi = win_lo + (uint64_t)scan_len;
    for (uint16_t base = 0; base < eh->e_phnum; base += 32) {
        Elf64_Phdr chunk[32];
        uint16_t cnt = (uint16_t)(eh->e_phnum - base);
        if (cnt > 32) cnt = 32;
        size_t bytes = (size_t)cnt * sizeof(Elf64_Phdr);
        long off = (long)(eh->e_phoff + (uint64_t)base * sizeof(Elf64_Phdr));
        long r = svc4(__NR_pread64, fd, (long)chunk, (long)bytes, off);
        if (r != (long)bytes) return 0;

        for (uint16_t i = 0; i < cnt; i++) {
            if (chunk[i].p_type != PT_LOAD || !(chunk[i].p_flags & PF_X) || chunk[i].p_filesz < 4) {
                continue;
            }
            uint64_t seg_lo = chunk[i].p_offset;
            uint64_t seg_hi = seg_lo + chunk[i].p_filesz;
            if (seg_hi <= seg_lo) continue;
            uint64_t ov_lo = (seg_lo > win_lo) ? seg_lo : win_lo;
            uint64_t ov_hi = (seg_hi < win_hi) ? seg_hi : win_hi;
            if (ov_hi > ov_lo && (ov_hi - ov_lo) >= 4) {
                vroot_rewrite_region_prot_ex(addr + (uintptr_t)(ov_lo - win_lo),
                                             (size_t)(ov_hi - ov_lo), restore_prot, 1);
            }
        }
    }
    return 1;
}

static void rewrite_mapped_exec(uintptr_t addr, size_t map_len, long prot, long flags, long fd, long offset) {
    if (!(prot & PROT_EXEC) || !(prot & PROT_READ) || map_len < 4) return;
    // Never patch MAP_SHARED mappings or anonymous/JIT pages in-place (VROOT-2: avoids
    // corrupting literal 0xD4000001 constants; unpatched svc #0 stays 100% trapped via SIGSYS).
    if ((flags & MAP_SHARED) || (flags & MAP_ANONYMOUS) || fd < 0) return;
    int restore_prot = (int)(prot & (PROT_READ | PROT_WRITE | PROT_EXEC));
    size_t scan_len = map_len;

    struct stat st;
    if (svc2(__NR_fstat, fd, (long)&st) != 0 || st.st_size <= 0) return;
    if (offset < 0 || (uint64_t)offset >= (uint64_t)st.st_size) return;
    size_t file_sz = (size_t)st.st_size;
    size_t avail = file_sz - (size_t)offset;
    if (avail < scan_len) scan_len = avail;
    if (scan_len < 4 || file_sz < sizeof(Elf64_Ehdr)) return;

    Elf64_Ehdr eh_buf;
    int have_eh = 0;
    if (offset == 0 && scan_len >= sizeof(Elf64_Ehdr)) {
        k_memcpy(&eh_buf, (const void *)addr, sizeof(eh_buf));
        have_eh = 1;
    } else {
        long rr = svc4(__NR_pread64, fd, (long)&eh_buf, sizeof(eh_buf), 0);
        if (rr == (long)sizeof(eh_buf)) have_eh = 1;
    }
    if (!have_eh) return;

    uint64_t vma_sm = 0;
    k_lock_shield(&g_rw_vma_lock, &vma_sm);
    if (!rw_rewrite_elf_shdr_exec(addr, scan_len, restore_prot,
                                  fd, file_sz, (size_t)offset, &eh_buf)) {
        (void)rw_rewrite_elf_phdr_exec(addr, scan_len, restore_prot,
                                       fd, file_sz, (size_t)offset, &eh_buf);
    }
    k_unlock_shield(&g_rw_vma_lock, vma_sm);
}

static uintptr_t rw_parse_hex(const char **pp) {
    const char *p = *pp;
    uintptr_t v = 0;
    while (*p) {
        char c = *p;
        unsigned int d;
        if (c >= '0' && c <= '9') d = (unsigned int)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned int)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned int)(c - 'A' + 10);
        else break;
        v = (v << 4) | (uintptr_t)d;
        p++;
    }
    *pp = p;
    return v;
}

static __attribute__((noinline)) int rw_rewrite_anon_elf_range(uintptr_t ov_lo, uintptr_t ov_hi, int restore_prot) {
    struct rw_anon_elf_map copy;
    int found = 0;
    uint64_t sm = 0;
    k_lock_shield(&g_rw_anon_lock, &sm);
    for (int i = 0; i < RW_MAX_ANON_ELF_MAPS; i++) {
        const struct rw_anon_elf_map *e = &g_rw_anon_elfs[i];
        if (!e->in_use) continue;
        if (ov_lo >= e->vma_lo && ov_hi <= e->vma_hi) {
            k_memcpy(&copy, e, sizeof(copy));
            found = 1;
            break;
        }
    }
    k_unlock_shield(&g_rw_anon_lock, sm);
    if (!found || !copy.saw_exec_shdr) return 0;

    if (copy.overflow_path_valid && copy.host_path[0] == '/') {
        int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)copy.host_path, O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            struct stat st;
            int handled = 0;
            if (svc2(__NR_fstat, fd, (long)&st) == 0 && st.st_size >= (off_t)sizeof(Elf64_Ehdr)) {
                size_t file_sz = (size_t)st.st_size;
                size_t map_off = (size_t)copy.map_off + (size_t)(ov_lo - copy.vma_lo);
                if (map_off < file_sz) {
                    size_t scan_len = (size_t)(ov_hi - ov_lo);
                    size_t avail = file_sz - map_off;
                    if (avail < scan_len) scan_len = avail;
                    Elf64_Ehdr eh_buf;
                    if (svc4(__NR_pread64, fd, (long)&eh_buf, sizeof(eh_buf), 0) == (long)sizeof(eh_buf)) {
                        handled = rw_rewrite_elf_shdr_exec(ov_lo, scan_len, restore_prot,
                                                           fd, file_sz, map_off, &eh_buf);
                        if (!handled) {
                            handled = rw_rewrite_elf_phdr_exec(ov_lo, scan_len, restore_prot,
                                                               fd, file_sz, map_off, &eh_buf);
                        }
                    }
                }
            }
            svc1(__NR_close, fd);
            if (handled) return 1;
        }
    }

    for (uint32_t s = 0; s < copy.span_cnt; s++) {
        uintptr_t slo = (copy.spans[s].lo > ov_lo) ? copy.spans[s].lo : ov_lo;
        uintptr_t shi = (copy.spans[s].hi < ov_hi) ? copy.spans[s].hi : ov_hi;
        if (shi > slo) {
            vroot_rewrite_region_prot_ex(slo, (size_t)(shi - slo), restore_prot, 1);
        }
    }
    return 1;
}

static __attribute__((noinline)) void rw_rewrite_mprotect_exec(uintptr_t addr, size_t len, int restore_prot) {
    uintptr_t req_lo = addr;
    uintptr_t req_hi = addr + len;
    if (req_hi <= req_lo) return;

    int mfd = (int)svc_maps_open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (mfd < 0) return;

    char rbuf[2048];
    char line[MAX_PATH + 128];
    size_t lpos = 0;
    int overflow = 0;
    int done = 0;

    while (!done) {
        long nr = svc3(__NR_read, mfd, (long)rbuf, sizeof(rbuf));
        if (nr <= 0) break;
        for (long i = 0; i < nr && !done; i++) {
            char ch = rbuf[i];
            if (ch != '\n') {
                if (!overflow) {
                    if (lpos + 1 < sizeof(line)) line[lpos++] = ch;
                    else overflow = 1;
                }
                continue;
            }
            line[lpos] = '\0';
            int was_ovf = overflow;
            lpos = 0;
            overflow = 0;

            const char *p = line;
            uintptr_t vma_lo = rw_parse_hex(&p);
            if (*p != '-') continue;
            p++;
            uintptr_t vma_hi = rw_parse_hex(&p);
            if (*p != ' ' || vma_hi <= vma_lo) continue;
            if (vma_hi <= req_lo) continue;
            if (vma_lo >= req_hi) { done = 1; break; }

            while (*p == ' ') p++;
            int is_shared = (p[0] && p[1] && p[2] && p[3] == 's');
            if (is_shared) continue;
            uintptr_t ov_lo = (req_lo > vma_lo) ? req_lo : vma_lo;
            uintptr_t ov_hi = (req_hi < vma_hi) ? req_hi : vma_hi;
            while (*p && *p != ' ') p++;
            while (*p == ' ') p++;
            uintptr_t vma_off = rw_parse_hex(&p);
            for (int f = 0; f < 2; f++) {
                while (*p == ' ') p++;
                while (*p && *p != ' ') p++;
            }
            while (*p == ' ') p++;

            int handled = 0;
            if (!was_ovf && *p == '/' && k_strncmp(p, "/memfd:", 7) != 0) {
                int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)p, O_RDONLY | O_CLOEXEC, 0);
                if (fd >= 0) {
                    struct stat st;
                    if (svc2(__NR_fstat, fd, (long)&st) == 0 && st.st_size >= (off_t)sizeof(Elf64_Ehdr)) {
                        size_t file_sz = (size_t)st.st_size;
                        size_t map_off = (size_t)vma_off + (size_t)(ov_lo - vma_lo);
                        if (map_off < file_sz) {
                            size_t scan_len = (size_t)(ov_hi - ov_lo);
                            size_t avail = file_sz - map_off;
                            if (avail < scan_len) scan_len = avail;
                            Elf64_Ehdr eh_buf;
                            if (svc4(__NR_pread64, fd, (long)&eh_buf, sizeof(eh_buf), 0) == (long)sizeof(eh_buf)) {
                                handled = rw_rewrite_elf_shdr_exec(ov_lo, scan_len, restore_prot,
                                                                   fd, file_sz, map_off, &eh_buf);
                                if (!handled) {
                                    handled = rw_rewrite_elf_phdr_exec(ov_lo, scan_len, restore_prot,
                                                                       fd, file_sz, map_off, &eh_buf);
                                }
                            }
                        }
                    }
                    svc1(__NR_close, fd);
                }
            }
            if (!handled && g_vstate && g_vstate->anon_exec) {
                (void)rw_rewrite_anon_elf_range(ov_lo, ov_hi, restore_prot);
            }
        }
    }

    svc1(__NR_close, mfd);
}

static inline uint64_t rw_decode_guest_ip(uintptr_t stub_ret);

struct rw_vma_ent {
    uintptr_t lo;
    uintptr_t hi;
    int prot;
    int _pad;
};

static __attribute__((noinline)) void rw_unpatch_range_locked(uintptr_t lo, uintptr_t hi) {
    if (lo >= hi || __atomic_load_n(&g_rw_patched_sites, __ATOMIC_ACQUIRE) == 0) return;

    uint64_t rw_sm = 0;
    k_lock_shield(&g_rw_lock, &rw_sm);

    int cnt = g_rw_island_count;
    int any_overlap = 0;
    for (int i = 0; i < cnt; i++) {
        if (g_rw_islands[i].base && g_rw_islands[i].used_stubs > 0 &&
            g_rw_islands[i].min_pc < hi && g_rw_islands[i].max_pc > lo) {
            any_overlap = 1;
            break;
        }
    }
    if (!any_overlap) {
        k_unlock_shield(&g_rw_lock, rw_sm);
        return;
    }

    struct rw_vma_ent vmas[32];
    int n_vmas = 0;
    int mfd = (int)svc_maps_open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (mfd >= 0) {
        char rbuf[2048];
        char line[256];
        size_t lpos = 0;
        int done = 0;
        while (!done && n_vmas < 32) {
            long nr = svc3(__NR_read, mfd, (long)rbuf, sizeof(rbuf));
            if (nr <= 0) break;
            for (long i = 0; i < nr && !done && n_vmas < 32; i++) {
                char ch = rbuf[i];
                if (ch != '\n') {
                    if (lpos + 1 < sizeof(line)) line[lpos++] = ch;
                    continue;
                }
                line[lpos] = '\0';
                lpos = 0;
                const char *p = line;
                uintptr_t vlo = rw_parse_hex(&p);
                if (*p != '-') continue;
                p++;
                uintptr_t vhi = rw_parse_hex(&p);
                if (*p != ' ' || vhi <= vlo) continue;
                if (vhi <= lo) continue;
                if (vlo >= hi) { done = 1; break; }
                while (*p == ' ') p++;
                if (p[0] && p[1] && p[2] && p[3] == 's') continue;
                int vp = 0;
                if (p[0] == 'r') vp |= PROT_READ;
                if (p[1] == 'w') vp |= PROT_WRITE;
                if (p[2] == 'x') vp |= PROT_EXEC;
                vmas[n_vmas].lo = vlo;
                vmas[n_vmas].hi = vhi;
                vmas[n_vmas].prot = vp;
                n_vmas++;
            }
        }
        svc1(__NR_close, mfd);
    }
    if (n_vmas == 0) {
        k_unlock_shield(&g_rw_lock, rw_sm);
        return;
    }

    uintptr_t cur_page = 0;
    int cur_orig_prot = 0;
    int cur_writable = 0;
    for (int i = 0; i < cnt; i++) {
        uintptr_t ib = g_rw_islands[i].base;
        uint32_t ust = g_rw_islands[i].used_stubs;
        if (!ib || ust == 0 || g_rw_islands[i].min_pc >= hi || g_rw_islands[i].max_pc <= lo) continue;
        for (uint32_t s = 0; s < ust; s++) {
            uintptr_t stub = ib + RW_ISLAND_HDR_SZ + (uintptr_t)s * RW_STUB_SZ;
            uint64_t ret_ip = rw_decode_guest_ip(stub + 12);
            if (ret_ip < 4) continue;
            uintptr_t pc = (uintptr_t)(ret_ip - 4);
            if (pc < lo || pc >= hi) continue;

            int vp = -1;
            for (int vi = 0; vi < n_vmas; vi++) {
                if (pc >= vmas[vi].lo && pc < vmas[vi].hi) { vp = vmas[vi].prot; break; }
            }
            if (vp < 0 || !(vp & PROT_READ)) continue;
            uint32_t expect_b = arm64_encode_b(pc, stub);
            if (!expect_b || *(const uint32_t *)pc != expect_b) continue;

            uintptr_t page = k_page_down(pc);
            if (!cur_writable || page != cur_page) {
                if (cur_writable) {
                    __builtin___clear_cache((char *)cur_page, (char *)(cur_page + g_page_size));
                    if (!(cur_orig_prot & PROT_WRITE)) {
                        svc3(__NR_mprotect, (long)cur_page, (long)g_page_size, cur_orig_prot);
                    }
                    cur_writable = 0;
                }
                if (!(vp & PROT_WRITE)) {
                    if (svc3(__NR_mprotect, (long)page, (long)g_page_size,
                             vp | PROT_READ | PROT_WRITE) != 0) {
                        continue;
                    }
                }
                cur_page = page;
                cur_orig_prot = vp;
                cur_writable = 1;
            }
            __atomic_store_n((uint32_t *)pc, ARM64_INSN_SVC0, __ATOMIC_RELEASE);
        }
    }
    if (cur_writable) {
        __builtin___clear_cache((char *)cur_page, (char *)(cur_page + g_page_size));
        if (!(cur_orig_prot & PROT_WRITE)) {
            svc3(__NR_mprotect, (long)cur_page, (long)g_page_size, cur_orig_prot);
        }
    }
    k_unlock_shield(&g_rw_lock, rw_sm);
}

long vroot_rw_handle_mprotect(long a0, long a1, long a2) {
    uint64_t vma_sm = 0;
    k_lock_shield(&g_rw_vma_lock, &vma_sm);
    long ret = svc3(__NR_mprotect, a0, a1, a2);
    if (ret == 0 && !(g_vstate && g_vstate->no_rewrite) &&
        (a2 & (PROT_READ | PROT_EXEC)) == (PROT_READ | PROT_EXEC) && a0 != 0 && a1 > 0) {
        rw_rewrite_mprotect_exec((uintptr_t)a0, (size_t)k_page_up((uintptr_t)a1),
                                 (int)(a2 & (PROT_READ | PROT_WRITE | PROT_EXEC)));
    }
    k_unlock_shield(&g_rw_vma_lock, vma_sm);
    return ret;
}

long vroot_rw_handle_mremap(long a0, long a1, long a2, long a3, long a4) {
    uint64_t vma_sm = 0;
    k_lock_shield(&g_rw_vma_lock, &vma_sm);
    if (!(g_vstate && g_vstate->no_rewrite) && a0 != 0 && a1 > 0) {
        uintptr_t old_lo = (uintptr_t)a0;
        uintptr_t old_hi = old_lo + (size_t)k_page_up((uintptr_t)a1);
        if (old_hi > old_lo) rw_unpatch_range_locked(old_lo, old_hi);
    }
    long ret = svc5(__NR_mremap, a0, a1, a2, a3, a4);
    k_unlock_shield(&g_rw_vma_lock, vma_sm);
    if (!(ret < 0 && ret > -4096) && g_vstate && g_vstate->anon_exec) {
        if (a0 != 0 && a1 > 0) {
            vroot_rw_invalidate_anon_range((uintptr_t)a0, (uintptr_t)a0 + (size_t)k_page_up((uintptr_t)a1));
        }
        if (ret != 0 && a2 > 0) {
            vroot_rw_invalidate_anon_range((uintptr_t)ret, (uintptr_t)ret + (size_t)k_page_up((uintptr_t)a2));
        }
    }
    return ret;
}

static inline int rw_needs_sandbox_sigshield(long nr, long a2) {
    switch (nr) {
    case __NR_openat:
        // Do NOT mask SIGALRM/SIGINT/SIGTERM across potentially-blocking FIFO opens
        // (plain O_RDONLY or O_WRONLY without O_CREAT/O_TRUNC/O_EXCL/O_NONBLOCK/O_DIRECTORY/O_PATH),
        // so signals cleanly interrupt blocking open(fifo) with -EINTR (while overlayfs/vmeta
        // keep their own internal lock shields and mutating opens stay shielded!).
        if (!(a2 & (O_CREAT | O_TRUNC | O_EXCL | O_NONBLOCK | O_DIRECTORY | O_PATH)) &&
            ((a2 & O_ACCMODE) != O_RDWR)) {
            return 0;
        }
        return 1;
    case __NR_unlinkat:
    case __NR_mkdirat:
    case __NR_mknodat:
    case __NR_symlinkat:
    case __NR_inotify_add_watch:
    case __NR_linkat:
    case __NR_renameat:
    case __NR_renameat2:
    case __NR_truncate:
    case __NR_fchmodat:
    case __NR_fchmodat2:
    case __NR_utimensat:
    case __NR_newfstatat:
    case __NR_statx:
    case __NR_faccessat:
    case __NR_faccessat2:
    case __NR_readlinkat:
    case __NR_statfs:
    case __NR_chdir:
        return 1;
    default:
        return 0;
    }
}

static inline uint64_t rw_decode_guest_ip(uintptr_t stub_ret) {
    if (!stub_ret) return 0;
    uintptr_t b_pc = stub_ret + 4;
    uint32_t insn = *(const uint32_t *)b_pc;
    if ((insn & 0xFC000000U) != 0x14000000U) return 0;
    int64_t imm26 = (int64_t)(insn & 0x03FFFFFFU);
    if (imm26 & (1LL << 25)) imm26 -= (1LL << 26);
    return (uint64_t)((int64_t)b_pc + (imm26 << 2));
}

long vroot_rewriter_dispatch(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                             struct rw_dispatch_ctx *ctx) {
    if (((uint64_t)nr >> 32) != 0) {
        ctx->need_fallback = 0;
        return -ENOSYS;
    }
    int *need_fallback = &ctx->need_fallback;
    // Guest-installed seccomp cBPF gate for native (otherwise untrapped) syscalls
    if (nr >= 0 && nr < 512 &&
        __atomic_load_n(&g_syscall_class[nr], __ATOMIC_ACQUIRE) == RW_CLASS_SECCOMP_GATE) {
        uint64_t gip = rw_decode_guest_ip(ctx->stub_ret);
        long sc_ret = 0;
        if (vseccomp_check((uint64_t)nr, a0, a1, a2, a3, a4, a5, gip, NULL, &sc_ret)) {
            *need_fallback = 0;
            return sc_ret;
        }
        // C-13: Now that vkernel_install_vseccomp_trap() is active, execute allowed native
        // syscalls directly via real_svc6() (except __NR_clone which needs guest stack!)
        // so we don't pay a redundant SIGSYS round-trip!
        if (nr != __NR_clone) {
            *need_fallback = 0;
            return svc6(nr, a0, a1, a2, a3, a4, a5);
        }
        *need_fallback = 1;
        return 0;
    }

    // Handle dynamic shared-library loading hooks: mmap(PROT_EXEC) & mprotect(PROT_EXEC)
    if (nr == __NR_mmap) {
        if (__builtin_expect(vseccomp_active(), 0)) {
            uint64_t gip = rw_decode_guest_ip(ctx->stub_ret);
            long sc_ret = 0;
            if (vseccomp_check((uint64_t)nr, a0, a1, a2, a3, a4, a5, gip, NULL, &sc_ret)) {
                *need_fallback = 0;
                return sc_ret;
            }
        }
        long ret = vk_handle_mmap(a0, a1, a2, a3, a4, a5);
        if (!(ret < 0 && ret > -4096) && (a2 & PROT_EXEC) && a1 > 0) {
            rewrite_mapped_exec((uintptr_t)ret, (size_t)a1, a2, a3, a4, a5);
        }
        *need_fallback = 0;
        return ret;
    }
    if (nr == __NR_mprotect) {
        if (__builtin_expect(vseccomp_active(), 0)) {
            uint64_t gip = rw_decode_guest_ip(ctx->stub_ret);
            long sc_ret = 0;
            if (vseccomp_check((uint64_t)nr, a0, a1, a2, a3, a4, a5, gip, NULL, &sc_ret)) {
                *need_fallback = 0;
                return sc_ret;
            }
        }
        *need_fallback = 0;
        return vroot_rw_handle_mprotect(a0, a1, a2);
    }

    if (__builtin_expect(vseccomp_active(), 0)) {
        uint64_t gip = rw_decode_guest_ip(ctx->stub_ret);
        long sc_ret = 0;
        if (vseccomp_check((uint64_t)nr, a0, a1, a2, a3, a4, a5, gip, NULL, &sc_ret)) {
            *need_fallback = 0;
            return sc_ret;
        }
    }

    int shielded = (g_vstate && g_vstate->sandbox && rw_needs_sandbox_sigshield(nr, a2));
    uint64_t saved_mask = shielded ? k_async_sig_shield_enter() : 0;
    long ret = vroot_dispatch_core(nr, a0, a1, a2, a3, a4, a5, 1, need_fallback, NULL);
    if (shielded) k_async_sig_shield_exit(saved_mask);
    if (!*need_fallback) {
        __atomic_add_fetch(&g_rw_fast_hits, 1, __ATOMIC_RELAXED);
    }
    return ret;
}
