// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// tests/fuzz_elf.c - Deterministic Adversarial Fuzz Harness for src/elf_loader.c!
// Fuzzes elf_validate_plan() across 30,000 targeted, random-mutated, and structured
// multi-segment ELF64 headers on 4 KiB, 16 KiB, and 64 KiB page sizes (ASan/UBSan clean).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vroot.h"

// Minimal host stubs so src/elf_loader.c compiles standalone as a fuzz target
char g_rootfs[MAX_PATH] = "/tmp";
size_t g_rootfs_len = 4;
char g_upper[MAX_PATH] = "";
size_t g_upper_len = 0;
char g_meta_dir[MAX_PATH] = "";
size_t g_meta_dir_len = 0;
char g_sock_dir[128] = "/tmp";
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
struct guest_map g_guest_maps[MAX_GUEST_MAPS];
int g_guest_map_count = 0;
char g_current_exe[MAX_PATH] = "/bin/sh";
char g_current_cmdline[4096] = "/bin/sh";
size_t g_current_cmdline_len = 8;
void vproc_record_cmdline(char *const argv[], int argc) { (void)argv; (void)argc; }
void vproc_record_exe(const char *guest_exe, const char *host_exe) { (void)guest_exe; (void)host_exe; }
void vkernel_on_exec_devfull(void) {}
void vkernel_on_exec_vopath_sym(void) {}
void vkernel_detach_shm_on_exec(void) {}
void vkernel_reset_sigactions_on_exec(void) {}
void vmeta_reset_local_lock(void) {}
void vseccomp_reset_lock(void) {}
void vtid_reset_on_fork_or_exec(void) {}
int vroot_vma_overlaps_protected(uintptr_t start, uintptr_t end) { (void)start; (void)end; return 0; }
uint8_t *g_loader_stack_mem = NULL;
uint8_t *g_altstack_mem = NULL;
uintptr_t g_pt_scratch_lo = 0;
uintptr_t g_pt_scratch_hi = 0;
char g_exec_host_path[MAX_PATH] = "";
char g_exec_guest_path[MAX_PATH] = "";
void *g_exec_stage_buf = NULL;
size_t g_exec_stage_sz = 0;
char **g_exec_argv = NULL;
char **g_exec_envp = NULL;
char **g_exec_guest_argv = NULL;
char **g_exec_guest_envp = NULL;
int g_exec_argc_cap = 0;
int g_exec_argc = 0, g_exec_envc = 0;
volatile int g_ovl_lock = 0;
volatile int g_shm_att_lock = 0;
volatile int g_ovl_dir_active = 0;
struct ovl_dir_slot g_ovl_dirs[MAX_OVL_DIRS];
uid_t g_virt_uid = 0, g_virt_euid = 0;
gid_t g_virt_gid = 0, g_virt_egid = 0;

long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_maps_start[1];
char real_svc_maps_end[1];
void jump_to_guest(uintptr_t entry, uintptr_t guest_sp) { (void)entry; (void)guest_sp; _exit(1); }
size_t vroot_rewrite_region_prot(uintptr_t start, size_t len, int prot) { (void)start; (void)len; (void)prot; return 0; }
void vroot_rewriter_reset_on_exec(void) {}
void vroot_rw_register_anon_elf(uintptr_t vma_lo, uintptr_t vma_hi, size_t map_off,
                                int use_vaddr, uintptr_t load_bias, int fd, size_t file_sz) {
    (void)vma_lo; (void)vma_hi; (void)map_off; (void)use_vaddr; (void)load_bias; (void)fd; (void)file_sz;
}
int vmeta_internal_fd(void) { return -1; }
void ovl_pcache_reset(void) {}
void vproc_dir_reset(void) {}
void vroot_ckpt_reset_on_exec(void) {}
void vseccomp_reset_sigsys_on_exec(void) {}
void vofd_on_exec(void) {}
uintptr_t vtid_boot_altstack_for_slot(int slot) { (void)slot; return 0; }
int resolve_path(int dirfd, const char *path, char *host_out, size_t hsz,
                 char *guest_out, size_t gsz, int follow_last) {
    (void)dirfd; (void)path; (void)host_out; (void)hsz; (void)guest_out; (void)gsz; (void)follow_last;
    return -ENOENT;
}
void guest_to_host(const char *guest, char *out, size_t out_sz) {
    (void)guest;
    if (out && out_sz > 0) out[0] = '\0';
}
int host_to_guest(const char *host, char *out, size_t out_sz) {
    (void)host;
    if (out && out_sz > 0) out[0] = '\0';
    return 0;
}

#include "../src/elf_loader.c"

static uint64_t g_rng = 0x454c465f46555a5aULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void init_valid_ehdr(Elf64_Ehdr *eh, uint16_t type, uint16_t phnum) {
    memset(eh, 0, sizeof(*eh));
    eh->e_ident[EI_MAG0] = ELFMAG0;
    eh->e_ident[EI_MAG1] = ELFMAG1;
    eh->e_ident[EI_MAG2] = ELFMAG2;
    eh->e_ident[EI_MAG3] = ELFMAG3;
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_machine = EM_AARCH64;
    eh->e_type = type;
    eh->e_phoff = sizeof(Elf64_Ehdr);
    eh->e_phentsize = sizeof(Elf64_Phdr);
    eh->e_phnum = phnum;
}

int main(void) {
    static const size_t page_sizes[3] = { 4096, 16384, 65536 };
    Elf64_Ehdr eh;
    Elf64_Phdr ph[256];
    uintptr_t min_v = 0, max_v = 0;
    int overlap = 0;

    // 1. Targeted malicious ELF vectors (MUST all be rejected!)
    init_valid_ehdr(&eh, ET_DYN, 1);
    eh.e_ident[EI_MAG0] = 0;
    memset(ph, 0, sizeof(ph[0]));
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: bad magic accepted\n"); return 1;
    }

    init_valid_ehdr(&eh, ET_DYN, 0);
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: phnum=0 accepted\n"); return 1;
    }

    init_valid_ehdr(&eh, ET_DYN, 300);
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: phnum>256 accepted\n"); return 1;
    }

    // p_filesz > p_memsz
    init_valid_ehdr(&eh, ET_DYN, 1);
    ph[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = 0,
                          .p_vaddr = 0x10000, .p_filesz = 0x5000, .p_memsz = 0x1000, .p_align = 4096 };
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: filesz>memsz accepted\n"); return 1;
    }

    // p_offset + p_filesz integer overflow
    ph[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R, .p_offset = 0x7fffffffULL,
                          .p_vaddr = 0x10000, .p_filesz = 0xffffffffffffffffULL, .p_memsz = 0xffffffffffffffffULL, .p_align = 4096 };
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: offset+filesz overflow accepted\n"); return 1;
    }

    // Non-power-of-2 p_align
    ph[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = 0,
                          .p_vaddr = 0x10000, .p_filesz = 0x1000, .p_memsz = 0x1000, .p_align = 3 };
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: non-pow2 p_align accepted\n"); return 1;
    }

    // ET_EXEC NULL-page map attempt
    init_valid_ehdr(&eh, ET_EXEC, 1);
    ph[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = 0,
                          .p_vaddr = 0, .p_filesz = 0x1000, .p_memsz = 0x1000, .p_align = 4096 };
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) == 0) {
        fprintf(stderr, "FAIL: ET_EXEC NULL page accepted\n"); return 1;
    }

    // 4K-aligned overlapping PT_LOAD segments MUST be detected on 16K & 64K pages, NOT on 4K!
    init_valid_ehdr(&eh, ET_DYN, 2);
    ph[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = 0,
                          .p_vaddr = 0x0, .p_filesz = 0x1000, .p_memsz = 0x1000, .p_align = 4096 };
    ph[1] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_W, .p_offset = 0x1000,
                          .p_vaddr = 0x2000, .p_filesz = 0x1000, .p_memsz = 0x1000, .p_align = 4096 };
    if (elf_validate_plan(&eh, ph, 4096, &min_v, &max_v, &overlap) != 0 || overlap != 0) {
        fprintf(stderr, "FAIL: 4K non-overlap misclassified\n"); return 1;
    }
    if (elf_validate_plan(&eh, ph, 16384, &min_v, &max_v, &overlap) != 0 || overlap != 1) {
        fprintf(stderr, "FAIL: 16K overlap missed\n"); return 1;
    }
    if (elf_validate_plan(&eh, ph, 65536, &min_v, &max_v, &overlap) != 0 || overlap != 1) {
        fprintf(stderr, "FAIL: 64K overlap missed\n"); return 1;
    }

    int accepted = 0, rejected = 0;

    // 2. 15,000 random mutated ELF64 headers + Phdr arrays across 4K/16K/64K page sizes
    for (int it = 0; it < 15000; it++) {
        uint8_t *eb = (uint8_t *)&eh;
        for (size_t i = 0; i < sizeof(eh); i++) eb[i] = (uint8_t)xrand64();
        if (xrand64() & 1) {
            uint16_t nph = (uint16_t)(1 + (xrand64() % 12));
            init_valid_ehdr(&eh, (xrand64() & 1) ? ET_DYN : ET_EXEC, nph);
            for (int k = 0; k < nph; k++) {
                uint8_t *pb = (uint8_t *)&ph[k];
                for (size_t j = 0; j < sizeof(Elf64_Phdr); j++) pb[j] = (uint8_t)xrand64();
                if (xrand64() & 1) ph[k].p_type = PT_LOAD;
            }
        }
        size_t ps = page_sizes[it % 3];
        int rc = elf_validate_plan(&eh, ph, ps, &min_v, &max_v, &overlap);
        if (rc == 0) {
            if (min_v >= max_v || (max_v - min_v) > (size_t)0x80000000UL ||
                (min_v & (ps - 1)) != 0 || (max_v & (ps - 1)) != 0) {
                fprintf(stderr, "FAIL: invariant violated at random iter %d\n", it);
                return 1;
            }
            accepted++;
        } else {
            rejected++;
        }
    }

    // 3. 15,000 structured multi-segment PT_LOAD + PT_GNU_RELRO plans across 4K/16K/64K
    for (int it = 0; it < 15000; it++) {
        uint16_t nload = (uint16_t)(1 + (xrand64() % 6));
        init_valid_ehdr(&eh, (xrand64() & 1) ? ET_DYN : ET_EXEC, (uint16_t)(nload + 1));
        uint64_t cur_v = (eh.e_type == ET_EXEC) ? 0x400000ULL : 0x0ULL;
        uint64_t cur_o = 0;
        for (int k = 0; k < nload; k++) {
            uint64_t fsz = (xrand64() % 0x20000ULL) + 0x100ULL;
            uint64_t msz = fsz + (xrand64() % 0x8000ULL);
            uint64_t al = 1ULL << (12 + (xrand64() % 5)); // 4K..64K
            ph[k] = (Elf64_Phdr){
                .p_type = PT_LOAD,
                .p_flags = (uint32_t)(PF_R | ((k == 0) ? PF_X : PF_W)),
                .p_offset = cur_o,
                .p_vaddr = cur_v,
                .p_paddr = cur_v,
                .p_filesz = fsz,
                .p_memsz = msz,
                .p_align = al,
            };
            cur_o += (fsz + 0xfffULL) & ~0xfffULL;
            cur_v += ((msz + 0xfffULL) & ~0xfffULL) + ((xrand64() & 1) ? 0x0ULL : 0x10000ULL);
        }
        ph[nload] = (Elf64_Phdr){
            .p_type = PT_GNU_RELRO, .p_flags = PF_R,
            .p_offset = ph[nload - 1].p_offset, .p_vaddr = ph[nload - 1].p_vaddr,
            .p_filesz = 0x1000, .p_memsz = 0x1000, .p_align = 1,
        };
        size_t ps = page_sizes[it % 3];
        int rc = elf_validate_plan(&eh, ph, ps, &min_v, &max_v, &overlap);
        if (rc != 0 || min_v >= max_v) {
            fprintf(stderr, "FAIL: valid structured ELF rejected at iter %d (ps=%zu)\n", it, ps);
            return 1;
        }
        accepted++;
    }

    printf("FUZZ_ELF_OK total=%d accepted=%d rejected=%d\n", accepted + rejected, accepted, rejected);
    return 0;
}
