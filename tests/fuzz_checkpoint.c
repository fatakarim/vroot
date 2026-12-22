// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// tests/fuzz_checkpoint.c - Deterministic Adversarial Fuzz Harness for src/checkpoint.c!
// Directly includes src/checkpoint.c to fuzz parse_hex_u64, parse_maps_line,
// emit_guest_vma_subtracted, is_host_or_internal_vma, and ckpt_crc32_update (20,000 iters).
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vroot.h"

// Minimal host stubs so src/checkpoint.c compiles standalone as a fuzz target
char g_rootfs[MAX_PATH] = "/var/vroot/rootfs";
size_t g_rootfs_len = 17;
char g_upper[MAX_PATH] = "/var/vroot/upper";
size_t g_upper_len = 16;
char g_meta_dir[MAX_PATH] = "/var/vroot/meta";
size_t g_meta_dir_len = 15;
char g_sock_dir[128] = "/tmp";
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
uint8_t *g_altstack_mem = NULL;
uint8_t *g_loader_stack_mem = NULL;
uintptr_t g_self_lo = 0x5500000000ULL;
uintptr_t g_self_hi = 0x5500100000ULL;
uintptr_t g_pt_scratch_lo = 0x5600000000ULL;
uintptr_t g_pt_scratch_hi = 0x5600010000ULL;
uintptr_t g_vk_stack_arena = 0;
size_t g_vk_stack_stride = RW_VK_STACK_USABLE + 4096U;
struct ovl_shm_state *g_ovl_shm = NULL;
void *g_exec_stage_buf = NULL;
size_t g_exec_stage_sz = 0;
char g_current_exe[MAX_PATH] = "/bin/sh";
uid_t g_virt_uid = 0, g_virt_euid = 0, g_virt_suid = 0;
gid_t g_virt_gid = 0, g_virt_egid = 0, g_virt_sgid = 0;

long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_maps_start[1];
char real_svc_maps_end[1];
long real_svc_ckpt6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_ckpt_start[1];
char real_svc_ckpt_end[1];
void vroot_ckpt_call_on_stack(ucontext_t *uc, uintptr_t sp_top, void (*fn)(ucontext_t *)) {
    (void)sp_top;
    fn(uc);
}
void vroot_rewriter_bridge(void) {}
int vroot_rw_island_count(void) { return 0; }
uint32_t vroot_rw_island_size(void) { return 65536; }
uintptr_t vroot_rw_island_base(int idx) { (void)idx; return 0; }
int vroot_rw_stub_guest_pc(uint64_t raw_pc, uint64_t *out_pc) { (void)raw_pc; (void)out_pc; return 0; }
void vroot_rw_register_restored_island(uintptr_t base) { (void)base; }
void vroot_rewriter_reset_on_exec(void) {}
int vmeta_is_internal_vma(uintptr_t start, uintptr_t end) { (void)start; (void)end; return 0; }
int vmeta_internal_fd(void) { return -1; }
int resolve_path(int dirfd, const char *path, char *host_out, size_t hsz,
                 char *guest_out, size_t gsz, int follow_last) {
    (void)dirfd; (void)path; (void)host_out; (void)hsz; (void)guest_out; (void)gsz; (void)follow_last;
    return -ENOENT;
}
int host_to_guest(const char *host, char *out, size_t out_sz) {
    (void)host;
    if (out && out_sz > 0) out[0] = '\0';
    return 0;
}

#include "../src/checkpoint.c"

static uint64_t g_rng = 0x434b50545f46555aULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

int main(void) {
    // Seed realistic host VMAs
    g_host_vma_count = 0;
    record_host_vma(0x7000000000ULL, 0x7000010000ULL);
    record_host_vma(0x7000020000ULL, 0x7000030000ULL);
    record_host_vma(0x7f00000000ULL, 0x7f00100000ULL);

    // 1. Targeted invariants
    {
        uint64_t lo = 0, hi = 0;
        uint32_t pr = 0;
        const char *mpath = NULL;
        int ok = parse_maps_line("7cb65fa000-7cb6ba8000 r-xp 00000000 fe:4c 12345   /lib/ld-musl.so.1", &lo, &hi, &pr, &mpath);
        if (!ok || lo != 0x7cb65fa000ULL || hi != 0x7cb6ba8000ULL || pr != (PROT_READ | PROT_EXEC) || !mpath || strcmp(mpath, "/lib/ld-musl.so.1") != 0) {
            fprintf(stderr, "FAIL: targeted parse_maps_line mismatch\n");
            return 1;
        }
        // Subtraction across overlapping host VMA must split into two clean guest slices
        struct ckpt_vma_desc vmas[16];
        uint32_t cnt = 0;
        int rc = emit_guest_vma_subtracted(0x6fffff0000ULL, 0x7000020000ULL, PROT_READ | PROT_WRITE, NULL, vmas, &cnt);
        if (rc != 0 || cnt != 2 ||
            vmas[0].start != 0x6fffff0000ULL || vmas[0].end != 0x7000000000ULL ||
            vmas[1].start != 0x7000010000ULL || vmas[1].end != 0x7000020000ULL) {
            fprintf(stderr, "FAIL: targeted emit_guest_vma_subtracted split mismatch (cnt=%u)\n", cnt);
            return 1;
        }
        // Protected ranges must always overlap
        if (!vroot_vma_overlaps_protected(0x5500001000ULL, 0x5500002000ULL) ||
            !vroot_vma_overlaps_protected(0x5600000000ULL, 0x5600001000ULL)) {
            fprintf(stderr, "FAIL: protected range check missed g_self or g_pt_scratch\n");
            return 1;
        }
    }

    // 2. 20,000 adversarial fuzz iterations
    static const char *paths[] = {
        "", "[vdso]", "[vvar]", "[stack]", "[heap]", "/system/lib64/libc.so",
        "/apex/com.android.runtime/lib64/bionic/libc.so", "/vendor/lib64/egl.so",
        "/dev/__properties__/u:object_r:default_prop:s0", "/lib/ld-musl-aarch64.so.1",
        "/usr/bin/python3", "/var/vroot/upper/.vroot_meta",
    };
    const int N = 20000;
    int parsed_ok = 0, emitted_total = 0;
    uint32_t crc_acc = 0xffffffffU;
    struct ckpt_vma_desc vmas[64];

    for (int i = 0; i < N; i++) {
        char line[320];
        if ((i & 3) == 0) {
            // Completely raw random ASCII/binary line
            size_t len = (size_t)(xrand64() % (sizeof(line) - 1));
            for (size_t k = 0; k < len; k++) {
                uint8_t b = (uint8_t)(xrand64() & 0xffU);
                line[k] = (b == 0) ? ' ' : (char)b;
            }
            line[len] = '\0';
        } else {
            uint64_t a = (xrand64() & 0x7ffffffff000ULL);
            uint64_t b = a + ((xrand64() % 32ULL) * 4096ULL);
            if ((i & 7) == 1) b = a - 4096ULL; // inverted range
            char r = (xrand64() & 1) ? 'r' : '-';
            char w = (xrand64() & 1) ? 'w' : '-';
            char x = (xrand64() & 1) ? 'x' : '-';
            const char *p = paths[xrand64() % (sizeof(paths) / sizeof(paths[0]))];
            snprintf(line, sizeof(line), "%llx-%llx %c%c%cp %08llx %02x:%02x %llu   %s",
                     (unsigned long long)a, (unsigned long long)b, r, w, x,
                     (unsigned long long)(xrand64() & 0xfffff000ULL),
                     (unsigned)(xrand64() & 0xff), (unsigned)(xrand64() & 0xff),
                     (unsigned long long)(xrand64() & 0xffffff), p);
        }

        uint64_t lo = 0, hi = 0;
        uint32_t pr = 0;
        const char *mp = NULL;
        if (parse_maps_line(line, &lo, &hi, &pr, &mp) && hi > lo) {
            parsed_ok++;
            uint32_t cnt = 0;
            (void)emit_guest_vma_subtracted(lo, hi, pr, mp, vmas, &cnt);
            if (cnt > 64) {
                fprintf(stderr, "FAIL: VMA count exceeded buffer!\n");
                return 1;
            }
            for (uint32_t j = 0; j < cnt; j++) {
                if (vmas[j].end <= vmas[j].start) {
                    fprintf(stderr, "FAIL: inverted emitted VMA!\n");
                    return 1;
                }
                if (is_host_or_internal_vma((uintptr_t)vmas[j].start, (uintptr_t)vmas[j].end, mp)) {
                    fprintf(stderr, "FAIL: host/internal VMA leaked into emitted list!\n");
                    return 1;
                }
            }
            emitted_total += (int)cnt;
        }
        crc_acc = ckpt_crc32_update(crc_acc, (const uint8_t *)line, strlen(line));
    }

    printf("FUZZ_CKPT_OK total=%d parsed=%d emitted=%d crc=%08x\n",
           N, parsed_ok, emitted_total, ~crc_acc);
    return 0;
}
