#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""v4.3.1 Batch A security regression PoCs (#1/#14/#22, #15, #2/#19/#20, #3, #4/#18, #7/#8)."""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402
from scripts import ci_fortress_gate  # noqa: E402

VROOT_BIN = REPO_ROOT / "vroot"

PROBE_C = r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;

#define __NR_linkat     37
#define __NR_unlinkat   35
#define __NR_fchmodat   53
#define __NR_openat     56
#define __NR_close      57
#define __NR_read       63
#define __NR_write      64
#define __NR_pread64    67
#define __NR_newfstatat 79
#define __NR_exit       93
#define __NR_exit_group 94
#define __NR_wait4      260
#define __NR_clone      220
#define __NR_mmap       222
#define __NR_munmap     215
#define __NR_mprotect   226
#define __NR_fchmodat2  452

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_WRONLY        1
#define O_RDWR          2
#define O_CREAT         0100
#define O_TRUNC         01000
#define O_DIRECTORY     040000
#define O_NOFOLLOW      0100000
#define O_CLOEXEC       02000000
#define PROT_READ       1
#define PROT_WRITE      2
#define PROT_EXEC       4
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20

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
    u32 __unused[2];
};

static inline long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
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
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }
static long sc3(long n, long a0, long a1, long a2) { return sc6(n, a0, a1, a2, 0, 0, 0); }
static long sc4(long n, long a0, long a1, long a2, long a3) { return sc6(n, a0, a1, a2, a3, 0, 0); }
static long sc5(long n, long a0, long a1, long a2, long a3, long a4) { return sc6(n, a0, a1, a2, a3, a4, 0); }

static int k_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}
static u64 k_slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void w_str(const char *s) { (void)sc3(__NR_write, 1, (long)s, (long)k_slen(s)); }
static void w_i64(long v) {
    char buf[32];
    int pos = 0;
    u64 uv;
    if (v < 0) { buf[pos++] = '-'; uv = (u64)(-v); } else { uv = (u64)v; }
    char rev[24];
    int r = 0;
    if (uv == 0) rev[r++] = '0';
    while (uv > 0) { rev[r++] = (char)('0' + (uv % 10)); uv /= 10; }
    while (r > 0) buf[pos++] = rev[--r];
    buf[pos] = '\0';
    w_str(buf);
}
static void w_kv(const char *k, long v) { w_str(k); w_str("="); w_i64(v); w_str("\n"); }

int probe_main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *cmd = argv[1];

    if (k_streq(cmd, "vhl_race")) {
        // #1/#14/#22: Concurrent linkat promotion + unlinkat + openat(O_CREAT) must never wipe data.
        long fd0 = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/hl_base", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd0 < 0) return 10;
        (void)sc3(__NR_write, fd0, (long)"GOLD_DATA", 9);
        (void)sc1(__NR_close, fd0);

        int wipe_err = 0;
        for (int it = 0; it < 20; it++) {
            sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/hl_p1", 0, 0);
            sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/hl_p2", 0, 0);
            long c1 = sc5(__NR_clone, 17 /* SIGCHLD */, 0, 0, 0, 0);
            if (c1 == 0) {
                (void)sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/hl_base", AT_FDCWD, (long)"/tmp/hl_p1", 0);
                (void)sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/hl_p1", 0, 0);
                (void)sc1(__NR_exit, 0);
            }
            long c2 = sc5(__NR_clone, 17 /* SIGCHLD */, 0, 0, 0, 0);
            if (c2 == 0) {
                (void)sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/hl_base", AT_FDCWD, (long)"/tmp/hl_p2", 0);
                long wfd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/hl_p2", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (wfd >= 0) {
                    (void)sc3(__NR_write, wfd, (long)"GOLD_DATA", 9);
                    (void)sc1(__NR_close, wfd);
                }
                (void)sc1(__NR_exit, 0);
            }
            int st = 0;
            if (c1 > 0) (void)sc4(__NR_wait4, c1, (long)&st, 0, 0);
            if (c2 > 0) (void)sc4(__NR_wait4, c2, (long)&st, 0, 0);

            struct k_stat st_b;
            char rb[16];
            for (int z = 0; z < 16; z++) rb[z] = 0;
            long bfd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/hl_base", O_RDONLY, 0);
            if (bfd < 0) { wipe_err++; continue; }
            long rn = sc3(__NR_read, bfd, (long)rb, 15);
            (void)sc1(__NR_close, bfd);
            if (sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/hl_base", (long)&st_b, 0) != 0 ||
                rn != 9 || !k_streq(rb, "GOLD_DATA") || st_b.st_size != 9) {
                wipe_err++;
            }
        }
        sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/hl_p1", 0, 0);
        sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/hl_p2", 0, 0);
        sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/hl_base", 0, 0);
        w_kv("wipe_err", wipe_err);
        return 0;
    }

    if (k_streq(cmd, "vmeta_recover")) {
        // #1/#22: After injecting stale dead PID lock_tok into .vroot_meta, fchmodat + linkat recover cleanly.
        (void)sc4(__NR_unlinkat, AT_FDCWD, (long)"/tmp/rec_b", 0, 0);
        long fd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/rec_a", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 11;
        (void)sc3(__NR_write, fd, (long)"REC", 3);
        (void)sc1(__NR_close, fd);
        long cm = sc4(__NR_fchmodat, AT_FDCWD, (long)"/tmp/rec_a", 0750, 0);
        long lr = sc5(__NR_linkat, AT_FDCWD, (long)"/tmp/rec_a", AT_FDCWD, (long)"/tmp/rec_b", 0);
        struct k_stat st;
        long sr = sc4(__NR_newfstatat, AT_FDCWD, (long)"/tmp/rec_b", (long)&st, 0);
        w_kv("cm", cm);
        w_kv("lr", lr);
        w_kv("sr", sr);
        w_kv("mode", (sr == 0) ? (long)(st.st_mode & 07777) : -1);
        return 0;
    }

    if (k_streq(cmd, "sbx_sidecar")) {
        // #15: Under --no-rewrite --sandbox-strict, guest svc #0 openat against .vroot_hl and
        // .vroot_meta paths hits src/sandbox.c directly and must always return -EACCES (-13).
        const char *up_hl = (argc >= 3) ? argv[2] : "";
        const char *up_meta = (argc >= 4) ? argv[3] : "";
        const char *md_meta = (argc >= 5) ? argv[4] : "";
        const char *up_blob = (argc >= 6) ? argv[5] : "";

        long r_up_hl = sc4(__NR_openat, AT_FDCWD, (long)up_hl, O_RDONLY | O_DIRECTORY, 0);
        long r_up_meta = sc4(__NR_openat, AT_FDCWD, (long)up_meta, O_RDONLY, 0);
        long r_up_grow = sc4(__NR_openat, AT_FDCWD, (long)up_meta, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0);
        long r_md_meta = sc4(__NR_openat, AT_FDCWD, (long)md_meta, O_RDONLY, 0);
        long r_md_grow = sc4(__NR_openat, AT_FDCWD, (long)md_meta, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0);
        long r_up_blob = sc4(__NR_openat, AT_FDCWD, (long)up_blob, O_RDONLY, 0);

        w_kv("r_up_hl", r_up_hl);
        w_kv("r_up_meta", r_up_meta);
        w_kv("r_up_grow", r_up_grow);
        w_kv("r_md_meta", r_md_meta);
        w_kv("r_md_grow", r_md_grow);
        w_kv("r_up_blob", r_up_blob);
        return 0;
    }

    if (k_streq(cmd, "sbx_bind_sidecar")) {
        long b_vhl = sc4(__NR_openat, AT_FDCWD, (long)"/host_vhl", O_RDONLY | O_DIRECTORY, 0);
        long b_meta = sc4(__NR_openat, AT_FDCWD, (long)"/host_meta", O_RDONLY, 0);
        w_kv("b_vhl", b_vhl);
        w_kv("b_meta", b_meta);
        return 0;
    }

    if (k_streq(cmd, "mprotect_shared")) {
        // #4: mprotect(PROT_EXEC) spanning a MAP_SHARED file adjacent to a MAP_PRIVATE region
        // must NEVER patch the MAP_SHARED file on disk!
        long sfd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/shared_ro.bin", O_RDONLY, 0);
        if (sfd < 0) return 20;
        long base = sc6(__NR_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base < 0 && base > -4096) return 21;
        long s_map = sc6(__NR_mmap, base, 4096, PROT_READ, MAP_SHARED | MAP_FIXED, sfd, 0);
        (void)sc1(__NR_close, sfd);
        if (s_map != base) return 22;
        // Write svc #0 (0xd4000001) + ret (0xd65f03c0) into the adjacent private page
        u32 *priv = (u32 *)(base + 4096);
        priv[0] = 0xd2800288U; // mov x8, #20 (ignored, return 42 instead)
        priv[0] = 0xd2800540U; // mov x0, #42
        priv[1] = 0xd65f03c0U; // ret
        long mr = sc3(__NR_mprotect, base, 8192, PROT_READ | PROT_EXEC);
        int fn_ret = -1;
        if (mr == 0) {
            int (*fn)(void) = (int (*)(void))(base + 4096);
            fn_ret = fn();
        }
        (void)sc2(__NR_munmap, base, 8192);
        w_kv("mr", mr);
        w_kv("fn_ret", fn_ret);
        return 0;
    }

    if (k_streq(cmd, "mmap_fixed_atomic")) {
        // #18: Failed vk_do_mmap(MAP_FIXED) under --anon-exec must leave target mapping intact!
        long tgt = sc6(__NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tgt < 0 && tgt > -4096) return 30;
        const char *sig = "KEEP_ALIVE";
        char *tp = (char *)tgt;
        for (int i = 0; sig[i]; i++) tp[i] = sig[i];
        tp[10] = '\0';

        long rfd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/code.bin", O_RDONLY, 0);
        long wfd = sc4(__NR_openat, AT_FDCWD, (long)"/tmp/wronly.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        long bad_prot = sc6(__NR_mmap, tgt, 4096, PROT_READ | PROT_EXEC | 0x40000000L,
                            MAP_PRIVATE | MAP_FIXED, rfd, 0);
        int alive1 = k_streq(tp, "KEEP_ALIVE");
        long bad_fd = sc6(__NR_mmap, tgt, 4096, PROT_READ | PROT_EXEC,
                          MAP_PRIVATE | MAP_FIXED, wfd, 0);
        int alive2 = k_streq(tp, "KEEP_ALIVE");
        // Positive test: valid atomic MAP_FIXED replaces content cleanly with target prot!
        long ok_fix = sc6(__NR_mmap, tgt, 4096, PROT_READ | PROT_EXEC,
                          MAP_PRIVATE | MAP_FIXED, rfd, 0);
        int ok_data = (ok_fix == tgt && k_streq(tp, "NEW_CODE"));
        (void)sc1(__NR_close, rfd);
        (void)sc1(__NR_close, wfd);
        (void)sc2(__NR_munmap, tgt, 4096);
        w_kv("bad_prot", bad_prot);
        w_kv("alive1", alive1);
        w_kv("bad_fd", bad_fd);
        w_kv("alive2", alive2);
        w_kv("ok_fix", (ok_fix == tgt) ? 1 : ok_fix);
        w_kv("ok_data", ok_data);
        return 0;
    }
    return 3;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl probe_main\n"
    "  mov x8, #93\n"
    "  svc #0\n"
);
"""

MOCK_VGPUD_REPLAY_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define main vgpud_orig_main
#include "../src/vgpud.c"
#undef main

static int g_update_calls = 0;

static VkResult m_create_dev(VkPhysicalDevice p, const VkDeviceCreateInfo *ci, const void *a, VkDevice *out) {
    (void)p; (void)ci; (void)a; *out = (VkDevice)(uintptr_t)0x1001; return 0;
}
static void m_destroy_dev(VkDevice d, const void *a) { (void)d; (void)a; }
static void m_get_q(VkDevice d, uint32_t qf, uint32_t qi, VkQueue *out) {
    (void)d; (void)qf; (void)qi; *out = (VkQueue)(uintptr_t)0x2001;
}
static VkResult m_create_cp(VkDevice d, const VkCommandPoolCreateInfo *ci, const void *a, VkCommandPool *out) {
    (void)d; (void)ci; (void)a; *out = 0x3001ULL; return 0;
}
static void m_destroy_cp(VkDevice d, VkCommandPool p, const void *a) { (void)d; (void)p; (void)a; }
static VkResult m_create_dsl(VkDevice d, const VkDescriptorSetLayoutCreateInfo *ci, const void *a, VkDescriptorSetLayout *out) {
    (void)d; (void)ci; (void)a; *out = 0x4001ULL; return 0;
}
static void m_destroy_dsl(VkDevice d, VkDescriptorSetLayout l, const void *a) { (void)d; (void)l; (void)a; }
static VkResult m_create_buf(VkDevice d, const VkBufferCreateInfo *ci, const void *a, VkBuffer *out) {
    (void)d; (void)ci; (void)a; *out = 0x5001ULL; return 0;
}
static void m_destroy_buf(VkDevice d, VkBuffer b, const void *a) { (void)d; (void)b; (void)a; }
static VkResult m_create_dp(VkDevice d, const VkDescriptorPoolCreateInfo *ci, const void *a, VkDescriptorPool *out) {
    (void)d; (void)ci; (void)a; *out = 0x6001ULL; return 0;
}
static void m_destroy_dp(VkDevice d, VkDescriptorPool p, const void *a) { (void)d; (void)p; (void)a; }
static VkResult m_alloc_ds(VkDevice d, const VkDescriptorSetAllocateInfo *ai, VkDescriptorSet *out) {
    (void)d; (void)ai; *out = 0x7001ULL; return 0;
}
static void m_update_ds(VkDevice d, uint32_t nw, const VkWriteDescriptorSet *w, uint32_t nc, const void *c) {
    (void)d; (void)w; (void)nc; (void)c; g_update_calls += (int)nw;
}
static VkResult m_wait_idle(VkDevice d) { (void)d; return 0; }
static void m_get_qfp(VkPhysicalDevice p, uint32_t *cnt, VkQueueFamilyProperties *props) {
    (void)p;
    if (!props) { *cnt = 1; return; }
    if (*cnt > 0) { props[0].queueFlags = 0x2U | 0x4U; props[0].queueCount = 1; *cnt = 1; }
}

static void m_get_feats(VkPhysicalDevice p, void *f) { (void)p; (void)f; }

static void init_mock_vk(void) {
    memset(&vk, 0, sizeof(vk));
    memset(&g_memprops, 0, sizeof(g_memprops));
    g_phys = (VkPhysicalDevice)(uintptr_t)0x1111;
    vk.GetPhysicalDeviceFeatures = m_get_feats;
    vk.GetPhysicalDeviceQueueFamilyProperties = m_get_qfp;
    vk.CreateDevice = m_create_dev;
    vk.DestroyDevice = m_destroy_dev;
    vk.GetDeviceQueue = m_get_q;
    vk.CreateCommandPool = m_create_cp;
    vk.DestroyCommandPool = m_destroy_cp;
    vk.CreateDescriptorSetLayout = m_create_dsl;
    vk.DestroyDescriptorSetLayout = m_destroy_dsl;
    vk.CreateBuffer = m_create_buf;
    vk.DestroyBuffer = m_destroy_buf;
    vk.CreateDescriptorPool = m_create_dp;
    vk.DestroyDescriptorPool = m_destroy_dp;
    vk.AllocateDescriptorSets = m_alloc_ds;
    vk.UpdateDescriptorSets = m_update_ds;
    vk.DeviceWaitIdle = m_wait_idle;
}

static int write_img(const char *path, uint32_t dsl_binding_cnt,
                     const struct vgpu_vk_dsl_binding *dsl_bds,
                     uint32_t wcnt, const struct vgpu_ckpt_desc_write_rec *wrecs) {
    struct vgpu_ckpt_sess_hdr sh;
    struct vgpu_ckpt_dev_rec dr;
    struct vgpu_ckpt_dsl_rec dsl;
    struct vgpu_ckpt_buf_rec br;
    struct vgpu_ckpt_desc_pool_rec dpr;
    struct vgpu_vk_desc_pool_size dps;
    struct vgpu_ckpt_desc_set_rec dsr;
    memset(&sh, 0, sizeof(sh));
    memset(&dr, 0, sizeof(dr));
    memset(&dsl, 0, sizeof(dsl));
    memset(&br, 0, sizeof(br));
    memset(&dpr, 0, sizeof(dpr));
    memset(&dps, 0, sizeof(dps));
    memset(&dsr, 0, sizeof(dsr));

    sh.session_id = 1; sh.next_id = 100;
    sh.dev_count = 1; sh.dsl_count = 1; sh.buf_count = 1;
    sh.desc_pool_count = 1; sh.desc_set_count = 1;

    dr.dev_id = 1; dr.queue_count = 1;
    dsl.dsl_id = 10; dsl.dev_id = 1; dsl.alive = 1; dsl.binding_count = dsl_binding_cnt;
    br.buf_id = 20; br.dev_id = 1; br.size = 4096; br.usage = 0x20U;
    dpr.pool_id = 30; dpr.dev_id = 1; dpr.max_sets = 4; dpr.pool_size_count = 1;
    dps.type = 7U; dps.descriptor_count = 32;
    dsr.set_id = 40; dsr.dev_id = 1; dsr.pool_id = 30; dsr.dsl_id = 10; dsr.write_count = wcnt;

    uint8_t buf[16384];
    size_t off = sizeof(struct vgpu_ckpt_hdr);
    memcpy(buf + off, &sh, sizeof(sh)); off += sizeof(sh);
    memcpy(buf + off, &dr, sizeof(dr)); off += sizeof(dr);
    memcpy(buf + off, &dsl, sizeof(dsl)); off += sizeof(dsl);
    memcpy(buf + off, dsl_bds, dsl_binding_cnt * sizeof(*dsl_bds));
    off += dsl_binding_cnt * sizeof(*dsl_bds);
    memcpy(buf + off, &br, sizeof(br)); off += sizeof(br);
    memcpy(buf + off, &dpr, sizeof(dpr)); off += sizeof(dpr);
    memcpy(buf + off, &dps, sizeof(dps)); off += sizeof(dps);
    memcpy(buf + off, &dsr, sizeof(dsr)); off += sizeof(dsr);
    memcpy(buf + off, wrecs, wcnt * sizeof(*wrecs));
    off += wcnt * sizeof(*wrecs);

    struct vgpu_ckpt_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, VGPU_CKPT_MAGIC_STR, 8);
    hdr.version = VGPU_CKPT_VERSION;
    hdr.session_count = 1;
    hdr.payload_bytes = (uint64_t)(off - sizeof(hdr));
    memcpy(buf, &hdr, sizeof(hdr));
    uint32_t crc = vgpu_crc32_update(0, buf, off);
    hdr.crc32 = crc;
    memcpy(buf, &hdr, sizeof(hdr));

    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(buf, 1, off, f);
    fclose(f);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    init_mock_vk();
    const char *dir = argv[1];
    char p[512];

    // Mock sess_find_buf mem_id check needs bound mem_id != 0; bind a mock mem entry via pre-setup isn't
    // needed if we pass bound_mem_id=0 and instead write raw mem? Actually sess_find_buf checks mem_id != 0!
    // So let's write a valid mem_rec with 0 non-zero pages + bound_mem_id = 15!
    // Wait: let's re-write using mem_count=1 cleanly via ckpt_write_img helper below.
    (void)dir; (void)p;
    return 0;
}
"""


MOCK_SANDBOX_POLICY_C = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "vroot.h"

char g_rootfs[MAX_PATH] = "/var/vroot/rootfs";
size_t g_rootfs_len = 17;
char g_upper[MAX_PATH] = "/var/vroot/upper";
size_t g_upper_len = 16;
char g_meta_dir[MAX_PATH] = "/var/vroot/meta";
size_t g_meta_dir_len = 15;
char g_sock_dir[128] = "/tmp";
int g_sock_dir_ephemeral = 0;
char g_ckpt_ctl_path[MAX_PATH] = "";
int g_restore_fd = -1;
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
uintptr_t g_self_lo = 0;
uintptr_t g_self_hi = 0;
long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
__asm__(
    ".bss\n"
    ".balign 16\n"
    ".global real_svc_start\nreal_svc_start:\n"
    "  .skip 256\n"
    ".global real_svc_end\nreal_svc_end:\n"
    ".text\n"
);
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

#include "../src/sandbox.c"

int main(void) {
    struct sandbox_policy pol;
    memset(&pol, 0, sizeof(pol));
    snprintf(pol.rootfs, sizeof(pol.rootfs), "%s", "/var/vroot/rootfs");
    pol.rootfs_len = strlen(pol.rootfs);
    snprintf(pol.upper, sizeof(pol.upper), "%s", "/var/vroot/upper");
    pol.upper_len = strlen(pol.upper);
    snprintf(pol.meta_dir, sizeof(pol.meta_dir), "%s", "/var/vroot/meta");
    pol.meta_dir_len = strlen(pol.meta_dir);

    g_self_lo = (uintptr_t)real_svc_start - 4096ULL;
    g_self_hi = (uintptr_t)real_svc_end + 4096ULL;
    uint64_t real_svc_ip = (uint64_t)(uintptr_t)real_svc_start + 8ULL;
    uint64_t self_lr = (uint64_t)(uintptr_t)real_svc_end + 128ULL;
    uint64_t guest_ip = 0x7000001000ULL;
    uint64_t guest_lr = 0x7000002000ULL;

    int c1 = (sup_is_upper_sidecar(&pol, "/var/vroot/upper/.vroot_meta") == 1);
    int c2 = (sup_is_vroot_hl_dir(&pol, "/var/vroot/upper/.vroot_hl") == 1);
    int c3 = (sup_is_vroot_hl_any(&pol, "/var/vroot/upper/.vroot_hl/0000800000000001") == 1);
    int c4 = (sandbox_path_allowed(&pol, 1, "/var/vroot/meta/.vroot_meta", 1) == 0);

    pol.backend = SUP_BACKEND_UNOTIF;
    int c5_un = (sup_is_vmeta_grow_open(&pol, "/var/vroot/meta/.vroot_meta", guest_ip, guest_lr,
                                         O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 0);
    int c6_un = (sup_is_vmeta_grow_open(&pol, "/var/vroot/meta/.vroot_meta", real_svc_ip, 0,
                                         O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 1);

    pol.backend = SUP_BACKEND_PTRACE;
    int c5_pt = (sup_is_vmeta_grow_open(&pol, "/var/vroot/meta/.vroot_meta", guest_ip, guest_lr,
                                         O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 0);
    int c6_pt = (sup_is_vmeta_grow_open(&pol, "/var/vroot/meta/.vroot_meta", real_svc_ip, self_lr,
                                         O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 1);
    int c7_flr = (sup_is_vmeta_grow_open(&pol, "/var/vroot/meta/.vroot_meta", real_svc_ip, guest_lr,
                                          O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 0);
    int c8_cr = (sup_is_vmeta_grow_open(&pol, "/var/vroot/meta/.vroot_meta", real_svc_ip, self_lr,
                                         O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC) == 0);

    pol.meta_dir[0] = '\0';
    pol.meta_dir_len = 0;
    int c9_g = (sup_is_vmeta_grow_open(&pol, "/var/vroot/upper/.vroot_meta", guest_ip, guest_lr,
                                        O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 0);
    int c9_r = (sup_is_vmeta_grow_open(&pol, "/var/vroot/upper/.vroot_meta", real_svc_ip, self_lr,
                                        O_RDWR | O_NOFOLLOW | O_CLOEXEC) == 1);

    printf("c1=%d c2=%d c3=%d c4=%d c5_un=%d c6_un=%d c5_pt=%d c6_pt=%d c7_flr=%d c8_cr=%d c9_g=%d c9_r=%d\n",
           c1, c2, c3, c4, c5_un, c6_un, c5_pt, c6_pt, c7_flr, c8_cr, c9_g, c9_r);
    return 0;
}
"""


def _find_cc():
    for c in ("clang", "gcc", "cc"):
        p = shutil.which(c)
        if p:
            return p
    return None


def _parse_kv(s):
    out = {}
    for tok in s.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            try:
                out[k.strip()] = int(v.strip())
            except ValueError:
                out[k.strip()] = v.strip()
    return out


class TestV431BatchASecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_bA_"))
        cls.rootfs = cls.td / "rootfs"
        for d in ("tmp", "etc", "dev", "proc"):
            (cls.rootfs / d).mkdir(parents=True, exist_ok=True)
        cls.cc = _find_cc()
        cls.probe_bin = cls.rootfs / "probe"
        if cls.cc and VROOT_BIN.exists():
            src = cls.td / "probe.c"
            src.write_text(PROBE_C)
            r = subprocess.run(
                [
                    cls.cc, "-O2", "-nostdlib", "-static",
                    "-fno-stack-protector", "-fno-builtin",
                    "-Wl,-e,_start", str(src), "-o", str(cls.probe_bin),
                ],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"probe compile failed: {r.stderr}")
            cls.probe_bin.chmod(0o755)
        else:
            cls.probe_bin = None

        cls.kp = {}
        if VROOT_BIN.exists():
            kr = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=10)
            if kr.returncode == 0:
                cls.kp = json.loads(kr.stdout.strip())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_vroot(self, upper: Path, meta: Path, extra_args, probe_args, backend=None, force_vhl=False, timeout=25):
        env = dict(os.environ)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        else:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        if force_vhl:
            env["VROOT_FORCE_VHL"] = "1"
        else:
            env.pop("VROOT_FORCE_VHL", None)
        cmd = [
            str(VROOT_BIN), "--upper", str(upper), "--meta-dir", str(meta),
        ] + list(extra_args) + [str(self.rootfs), "/probe"] + list(probe_args)
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)

    def test_1_vhl_race_and_dead_vmeta_lock_token_recovery(self):
        if not self.probe_bin or not VROOT_BIN.exists():
            self.skipTest("vroot binary or C compiler unavailable")
        modes = [("fast", [], None)]
        if self.kp.get("ptrace_seccomp"):
            modes.append(("ptrace", ["--sandbox-strict"], "ptrace"))
        if self.kp.get("user_notif"):
            modes.append(("unotif", ["--sandbox-strict"], None))

        for name, flags, be in modes:
            with self.subTest(mode=name):
                up = self.td / f"up_race_{name}"
                md = self.td / f"md_race_{name}"
                up.mkdir()
                md.mkdir()
                r = self._run_vroot(up, md, flags, ["vhl_race"], backend=be, force_vhl=True)
                self.assertEqual(r.returncode, 0, f"[{name}] {r.stderr}")
                kv = _parse_kv(r.stdout)
                self.assertEqual(kv["wipe_err"], 0, r.stdout)
                hl_dir = up / ".vroot_hl"
                if hl_dir.exists():
                    self.assertEqual(list(hl_dir.iterdir()), [], f"Leaked blobs in {hl_dir}")

        # Inject a dead PID's lock_tok at offset 48 of VRMETA3 header and verify self-recovery.
        up_rec = self.td / "up_rec"
        md_rec = self.td / "md_rec"
        up_rec.mkdir()
        md_rec.mkdir()
        r1 = self._run_vroot(up_rec, md_rec, [], ["vmeta_recover"], force_vhl=True)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        mfile = md_rec / ".vroot_meta"
        self.assertTrue(mfile.exists())
        raw = bytearray(mfile.read_bytes())
        dead_tok = (99999999 << 32) | 1
        struct.pack_into("<I", raw, 12, 99999999)
        struct.pack_into("<Q", raw, 48, dead_tok)
        mfile.write_bytes(bytes(raw))

        r2 = self._run_vroot(up_rec, md_rec, [], ["vmeta_recover"], force_vhl=True, timeout=10)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        kv2 = _parse_kv(r2.stdout)
        self.assertEqual(kv2["cm"], 0, r2.stdout)
        self.assertEqual(kv2["lr"], 0, r2.stdout)
        self.assertEqual(kv2["sr"], 0, r2.stdout)
        self.assertEqual(kv2["mode"], 0o750, r2.stdout)

    def test_2_sandbox_openat_sidecars_denied_dual_backend(self):
        if not self.probe_bin or not VROOT_BIN.exists():
            self.skipTest("vroot binary or C compiler unavailable")
        backends = []
        if self.kp.get("ptrace_seccomp"):
            backends.append(("ptrace", "ptrace"))
        if self.kp.get("user_notif"):
            backends.append(("unotif", None))
        if not backends:
            self.skipTest("No sandbox backend supported")

        for bname, be in backends:
            with self.subTest(backend=bname):
                up = self.td / f"up_sc_{bname}"
                md = self.td / f"md_sc_{bname}"
                up.mkdir()
                md.mkdir()
                # Materialize real host sidecar files so any sandbox bypass opens an FD >= 0.
                (up / ".vroot_hl").mkdir()
                blob = up / ".vroot_hl" / "0000800000000001"
                blob.write_bytes(b"SECRET")
                (up / ".vroot_meta").write_bytes(b"META")
                (md / ".vroot_meta").write_bytes(b"META")

                r = self._run_vroot(
                    up, md, ["--no-rewrite", "--sandbox-strict"],
                    ["sbx_sidecar", str(up / ".vroot_hl"), str(up / ".vroot_meta"),
                     str(md / ".vroot_meta"), str(blob)],
                    backend=be, force_vhl=True,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                kv = _parse_kv(r.stdout)
                for key in ("r_up_hl", "r_up_meta", "r_up_grow", "r_up_blob"):
                    self.assertEqual(kv[key], -13, f"[{bname}] {key}={kv[key]} expected -EACCES\n{r.stdout}")
                for key in ("r_md_meta", "r_md_grow"):
                    self.assertEqual(kv[key], -2, f"[{bname}] {key}={kv[key]} expected -ENOENT\n{r.stdout}")

                # Also test default metadata mode (without --meta-dir) so sup_is_vmeta_grow_open
                # denies guest openat(O_RDWR|O_NOFOLLOW|O_CLOEXEC) on <upper>/.vroot_meta.
                env_nomd = dict(os.environ)
                if be:
                    env_nomd["VROOT_SANDBOX_BACKEND"] = be
                else:
                    env_nomd.pop("VROOT_SANDBOX_BACKEND", None)
                r2 = subprocess.run(
                    [str(VROOT_BIN), "--upper", str(up), "--no-rewrite", "--sandbox-strict",
                     str(self.rootfs), "/probe", "sbx_sidecar",
                     str(up / ".vroot_hl"), str(up / ".vroot_meta"),
                     str(md / ".vroot_meta"), str(blob)],
                    capture_output=True, text=True, env=env_nomd, timeout=25,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                kv2 = _parse_kv(r2.stdout)
                self.assertEqual(kv2["r_up_grow"], -13, f"[{bname} no-meta-dir] {r2.stdout}")

                # Bind-mount sidecar directories directly into guest paths so vkernel.c forwards
                # host upper/.vroot_hl and upper/.vroot_meta directly into src/sandbox.c!
                rb = self._run_vroot(
                    up, md,
                    ["--no-rewrite", "--sandbox-strict",
                     "--bind", f"{up / '.vroot_hl'}:/host_vhl:rw",
                     "--bind", f"{up / '.vroot_meta'}:/host_meta:rw"],
                    ["sbx_bind_sidecar"],
                    backend=be, force_vhl=True,
                )
                self.assertEqual(rb.returncode, 0, rb.stderr)
                kvb = _parse_kv(rb.stdout)
                self.assertEqual(kvb["b_vhl"], -13, f"[{bname} bind] {rb.stdout}")
                self.assertEqual(kvb["b_meta"], -13, f"[{bname} bind] {rb.stdout}")

        # Direct C supervisor policy harness exercising src/sandbox.c helpers directly.
        if self.cc:
            psrc = self.td / "sbx_policy_test.c"
            pbin = self.td / "sbx_policy_test"
            psrc.write_text(MOCK_SANDBOX_POLICY_C)
            cp = subprocess.run(
                [self.cc, "-O2", "-I" + str(REPO_ROOT / "src"), str(psrc), "-pthread", "-o", str(pbin)],
                capture_output=True, text=True,
            )
            self.assertEqual(cp.returncode, 0, f"sandbox policy harness compile failed:\n{cp.stderr}")
            rp = subprocess.run([str(pbin)], capture_output=True, text=True, timeout=15)
            self.assertEqual(rp.returncode, 0, rp.stderr)
            pkv = _parse_kv(rp.stdout)
            for k in ("c1", "c2", "c3", "c4", "c5_un", "c6_un", "c5_pt", "c6_pt", "c7_flr", "c8_cr", "c9_g", "c9_r"):
                self.assertEqual(pkv[k], 1, f"policy assertion {k} failed:\n{rp.stdout}")

    def test_3_malformed_mtree_rejected_by_parser_and_vroot_restore(self):
        if not VROOT_BIN.exists():
            self.skipTest("vroot binary unavailable")
        # Build minimal v7 single-process header (just enough for Python parser + MTREE check)
        hdr = bytearray(vrun.CKPT_V5_HDR_SZ + vrun.CKPT_V7_EXT_SZ)
        struct.pack_into("<Q8I", hdr, 0, 0x3154504B435256, 7, 1, 0, 0, 0, 0, 0, 0)
        # Valid MTREE table header (48+16 = 64 B) with 2 entries of 32 B each
        tbl_off = 64
        s0_off = tbl_off + 2 * vrun.CKPT_MTREE_PROC_SZ
        s1_off = s0_off + len(hdr)

        def pack_mtree(entries, nested_slice=False):
            img = bytearray(s1_off + len(hdr))
            img[s0_off:s0_off + len(hdr)] = hdr
            if nested_slice:
                nested = bytearray(64)
                struct.pack_into("<Q3IQ", nested, 0, vrun.CKPT_MTREE_MAGIC, 7, 2, 3, 0)
                img[s1_off:s1_off + 64] = nested
            else:
                img[s1_off:s1_off + len(hdr)] = hdr
            struct.pack_into("<Q3IQ", img, 0, vrun.CKPT_MTREE_MAGIC, 7, len(entries), 4, 0)
            for idx, ent in enumerate(entries):
                struct.pack_into(vrun.CKPT_MTREE_PROC_FMT, img, tbl_off + idx * vrun.CKPT_MTREE_PROC_SZ, *ent)
            return bytes(img)

        bad_cases = [
            ("dup_vpid", pack_mtree([(1, 0, 1, 1, 0, 0, s0_off, len(hdr)),
                                     (1, 1, 1, 1, 0, 0, s1_off, len(hdr))])),
            ("self_parent", pack_mtree([(1, 0, 1, 1, 0, 0, s0_off, len(hdr)),
                                        (2, 2, 2, 1, 0, 0, s1_off, len(hdr))])),
            ("overlap_slice", pack_mtree([(1, 0, 1, 1, 0, 0, s0_off, len(hdr)),
                                          (2, 1, 2, 1, 0, 0, s0_off + 32, len(hdr))])),
            ("nested_mtree", pack_mtree([(1, 0, 1, 1, 0, 0, s0_off, len(hdr)),
                                         (2, 1, 2, 1, 0, 0, s1_off, len(hdr))], nested_slice=True)),
        ]
        for label, img in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    vrun.parse_ckpt_v5_layout(img)
                p = self.td / f"bad_{label}.vckpt"
                p.write_bytes(img)
                r = subprocess.run(
                    [str(VROOT_BIN), "--restore", str(p), str(self.rootfs)],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r.returncode, 125, f"[{label}] rc={r.returncode} stderr={r.stderr}")

    def test_4_vgpud_replay_dsl_schema_parity_headless(self):
        if not self.cc:
            self.skipTest("C compiler unavailable")
        harness_src = self.td / "vgpud_dsl_replay_test.c"
        # Embed replay checker directly against src/vgpud.c with mocked Vulkan function table.
        code = MOCK_VGPUD_REPLAY_C.replace(
            """int main(int argc, char **argv) {
    if (argc < 2) return 2;
    init_mock_vk();
    const char *dir = argv[1];
    char p[512];

    // Mock sess_find_buf mem_id check needs bound mem_id != 0; bind a mock mem entry via pre-setup isn't
    // needed if we pass bound_mem_id=0 and instead write raw mem? Actually sess_find_buf checks mem_id != 0!
    // So let's write a valid mem_rec with 0 non-zero pages + bound_mem_id = 15!
    // Wait: let's re-write using mem_count=1 cleanly via ckpt_write_img helper below.
    (void)dir; (void)p;
    return 0;
}""",
            r"""
static VkResult m_alloc_mem(VkDevice d, const VkMemoryAllocateInfo *ai, const void *a, VkDeviceMemory *out) {
    (void)d; (void)ai; (void)a; *out = 0x8001ULL; return 0;
}
static void m_free_mem(VkDevice d, VkDeviceMemory m, const void *a) { (void)d; (void)m; (void)a; }
static VkResult m_bind_buf(VkDevice d, VkBuffer b, VkDeviceMemory m, VkDeviceSize o) {
    (void)d; (void)b; (void)m; (void)o; return 0;
}
static VkResult m_map_mem(VkDevice d, VkDeviceMemory m, VkDeviceSize o, VkDeviceSize s, VkFlags f, void **p) {
    (void)d; (void)m; (void)o; (void)f;
    static uint8_t zbuf[4096];
    (void)s;
    *p = zbuf;
    return 0;
}
static void m_unmap_mem(VkDevice d, VkDeviceMemory m) { (void)d; (void)m; }

static int write_img_with_mem(const char *path, uint32_t sid, uint32_t dsl_binding_cnt,
                              const struct vgpu_vk_dsl_binding *dsl_bds,
                              uint32_t wcnt, const struct vgpu_ckpt_desc_write_rec *wrecs) {
    struct vgpu_ckpt_sess_hdr sh;
    struct vgpu_ckpt_dev_rec dr;
    struct vgpu_ckpt_dsl_rec dsl;
    struct vgpu_ckpt_mem_rec mr;
    uint8_t bm = 0;
    struct vgpu_ckpt_buf_rec br;
    struct vgpu_ckpt_desc_pool_rec dpr;
    struct vgpu_vk_desc_pool_size dps;
    struct vgpu_ckpt_desc_set_rec dsr;
    memset(&sh, 0, sizeof(sh)); memset(&dr, 0, sizeof(dr)); memset(&dsl, 0, sizeof(dsl));
    memset(&mr, 0, sizeof(mr)); memset(&br, 0, sizeof(br)); memset(&dpr, 0, sizeof(dpr));
    memset(&dps, 0, sizeof(dps)); memset(&dsr, 0, sizeof(dsr));

    sh.session_id = sid; sh.next_id = 100;
    sh.dev_count = 1; sh.dsl_count = 1; sh.mem_count = 1; sh.buf_count = 1;
    sh.desc_pool_count = 1; sh.desc_set_count = 1;
    dr.dev_id = 1; dr.queue_count = 1;
    dsl.dsl_id = 10; dsl.dev_id = 1; dsl.alive = 1; dsl.binding_count = dsl_binding_cnt;
    mr.mem_id = 15; mr.dev_id = 1; mr.alloc_sz = 4096; mr.orig_prop_flags = 0x2U | 0x4U;
    mr.page_count = 1; mr.bitmap_bytes = 1; mr.nonzero_pages = 0; mr.block_count = 0;
    br.buf_id = 20; br.dev_id = 1; br.size = 4096; br.bound_mem_id = 15; br.bound_mem_offset = 0; br.usage = 0x20U;
    dpr.pool_id = 30; dpr.dev_id = 1; dpr.max_sets = 4; dpr.pool_size_count = 1;
    dps.type = 7U; dps.descriptor_count = 32;
    dsr.set_id = 40; dsr.dev_id = 1; dsr.pool_id = 30; dsr.dsl_id = 10; dsr.write_count = wcnt;

    uint8_t buf[32768];
    size_t off = sizeof(struct vgpu_ckpt_hdr);
    memcpy(buf + off, &sh, sizeof(sh)); off += sizeof(sh);
    memcpy(buf + off, &dr, sizeof(dr)); off += sizeof(dr);
    memcpy(buf + off, &dsl, sizeof(dsl)); off += sizeof(dsl);
    memcpy(buf + off, dsl_bds, dsl_binding_cnt * sizeof(*dsl_bds));
    off += dsl_binding_cnt * sizeof(*dsl_bds);
    memcpy(buf + off, &mr, sizeof(mr)); off += sizeof(mr);
    memcpy(buf + off, &bm, 1); off += 1;
    memcpy(buf + off, &br, sizeof(br)); off += sizeof(br);
    memcpy(buf + off, &dpr, sizeof(dpr)); off += sizeof(dpr);
    memcpy(buf + off, &dps, sizeof(dps)); off += sizeof(dps);
    memcpy(buf + off, &dsr, sizeof(dsr)); off += sizeof(dsr);
    memcpy(buf + off, wrecs, wcnt * sizeof(*wrecs));
    off += wcnt * sizeof(*wrecs);

    struct vgpu_ckpt_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, VGPU_CKPT_MAGIC_STR, 8);
    hdr.version = VGPU_CKPT_VERSION;
    hdr.session_count = 1;
    hdr.payload_bytes = (uint64_t)(off - sizeof(hdr));
    memcpy(buf, &hdr, sizeof(hdr));
    hdr.crc32 = vgpu_crc32_update(0, buf, off);
    memcpy(buf, &hdr, sizeof(hdr));
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(buf, 1, off, f);
    fclose(f);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    (void)write_img;
    init_mock_vk();
    g_memprops.memoryTypeCount = 1;
    g_memprops.memoryTypes[0].propertyFlags = 0x2U | 0x4U;
    vk.AllocateMemory = m_alloc_mem;
    vk.FreeMemory = m_free_mem;
    vk.BindBufferMemory = m_bind_buf;
    vk.MapMemory = m_map_mem;
    vk.UnmapMemory = m_unmap_mem;

    char p[512];
    struct vgpu_vk_dsl_binding bd = { .binding = 0, .descriptor_type = 7U, .descriptor_count = 2, .stage_flags = 0x20 };

    // 1. Valid write must pass with UpdateDescriptorSets called once
    struct vgpu_ckpt_desc_write_rec w_ok = { .buf_id = 20, .offset = 0, .range = 1024, .binding = 0, .elem = 1, .descriptor_type = 7U };
    snprintf(p, sizeof(p), "%s/ok.gpu", argv[1]);
    write_img_with_mem(p, 1, 1, &bd, 1, &w_ok);
    g_update_calls = 0;
    int rc_ok = vgpu_ckpt_restore_replay(p, NULL);
    int upd_ok = g_update_calls;

    // 2. Bad binding index (5) -> -EINVAL, 0 UpdateDescriptorSets
    struct vgpu_ckpt_desc_write_rec w_bind = { .buf_id = 20, .offset = 0, .range = 1024, .binding = 5, .elem = 0, .descriptor_type = 7U };
    snprintf(p, sizeof(p), "%s/bad_bind.gpu", argv[1]);
    write_img_with_mem(p, 2, 1, &bd, 1, &w_bind);
    g_update_calls = 0;
    int rc_bind = vgpu_ckpt_restore_replay(p, NULL);
    int upd_bind = g_update_calls;

    // 3. OOB array elem (2 >= 2) -> -EINVAL, 0 UpdateDescriptorSets
    struct vgpu_ckpt_desc_write_rec w_elem = { .buf_id = 20, .offset = 0, .range = 1024, .binding = 0, .elem = 2, .descriptor_type = 7U };
    snprintf(p, sizeof(p), "%s/bad_elem.gpu", argv[1]);
    write_img_with_mem(p, 3, 1, &bd, 1, &w_elem);
    g_update_calls = 0;
    int rc_elem = vgpu_ckpt_restore_replay(p, NULL);
    int upd_elem = g_update_calls;

    // 4. Mismatched descriptor_type (6 != 7) -> -EINVAL, 0 UpdateDescriptorSets
    struct vgpu_ckpt_desc_write_rec w_type = { .buf_id = 20, .offset = 0, .range = 1024, .binding = 0, .elem = 0, .descriptor_type = 6U };
    snprintf(p, sizeof(p), "%s/bad_type.gpu", argv[1]);
    write_img_with_mem(p, 4, 1, &bd, 1, &w_type);
    g_update_calls = 0;
    int rc_type = vgpu_ckpt_restore_replay(p, NULL);
    int upd_type = g_update_calls;

    // 5. > VGPU_DS_TRACK_MAX (17 distinct bindings) -> -EINVAL, 0 UpdateDescriptorSets
    struct vgpu_vk_dsl_binding bds17[17];
    struct vgpu_ckpt_desc_write_rec w17[17];
    for (uint32_t k = 0; k < 17; k++) {
        bds17[k] = (struct vgpu_vk_dsl_binding){ .binding = k, .descriptor_type = 7U, .descriptor_count = 1, .stage_flags = 0x20 };
        w17[k] = (struct vgpu_ckpt_desc_write_rec){ .buf_id = 20, .offset = 0, .range = 64, .binding = k, .elem = 0, .descriptor_type = 7U };
    }
    snprintf(p, sizeof(p), "%s/bad_max.gpu", argv[1]);
    write_img_with_mem(p, 5, 17, bds17, 17, w17);
    g_update_calls = 0;
    int rc_max = vgpu_ckpt_restore_replay(p, NULL);
    int upd_max = g_update_calls;

    printf("rc_ok=%d upd_ok=%d\nrc_bind=%d upd_bind=%d\nrc_elem=%d upd_elem=%d\nrc_type=%d upd_type=%d\nrc_max=%d upd_max=%d\n",
           rc_ok, upd_ok, rc_bind, upd_bind, rc_elem, upd_elem, rc_type, upd_type, rc_max, upd_max);
    return 0;
}
"""
        )
        harness_src.write_text(code)
        harness_bin = self.td / "vgpud_dsl_replay_test"
        cr = subprocess.run(
            [self.cc, "-O2", "-I" + str(REPO_ROOT / "src"), str(harness_src), "-ldl", "-pthread", "-o", str(harness_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(cr.returncode, 0, f"vgpud DSL test compile failed:\n{cr.stderr}")
        gpu_dir = self.td / "gpu_imgs"
        gpu_dir.mkdir()
        rr = subprocess.run([str(harness_bin), str(gpu_dir)], capture_output=True, text=True, timeout=15)
        self.assertEqual(rr.returncode, 0, rr.stderr)
        kv = _parse_kv(rr.stdout)
        self.assertEqual(kv["rc_ok"], 0, rr.stdout)
        self.assertEqual(kv["upd_ok"], 1, rr.stdout)
        for tag in ("bind", "elem", "type", "max"):
            self.assertEqual(kv[f"rc_{tag}"], -22, f"{tag} expected -EINVAL (-22):\n{rr.stdout}")
            self.assertEqual(kv[f"upd_{tag}"], 0, f"{tag} unexpectedly called UpdateDescriptorSets:\n{rr.stdout}")

    def test_5_mprotect_shared_integrity_and_atomic_anon_exec_map_fixed(self):
        if not self.probe_bin or not VROOT_BIN.exists():
            self.skipTest("vroot binary or C compiler unavailable")
        up = self.td / "up_m5"
        md = self.td / "md_m5"
        up.mkdir()
        md.mkdir()
        shared_file = up / "tmp" / "shared_ro.bin"
        shared_file.parent.mkdir(parents=True, exist_ok=True)
        # Fill 4 KiB page with ARM64 `svc #0` (0xd4000001) instructions
        orig_shared = struct.pack("<I", 0xD4000001) * 1024
        shared_file.write_bytes(orig_shared)
        code_file = up / "tmp" / "code.bin"
        code_file.write_bytes(b"NEW_CODE\x00" + b"\x00" * 4087)

        r4 = self._run_vroot(up, md, [], ["mprotect_shared"])
        self.assertEqual(r4.returncode, 0, r4.stderr)
        kv4 = _parse_kv(r4.stdout)
        self.assertEqual(kv4["mr"], 0, r4.stdout)
        self.assertEqual(kv4["fn_ret"], 42, r4.stdout)
        self.assertEqual(shared_file.read_bytes(), orig_shared, "MAP_SHARED file was modified by rewriter!")

        r18 = self._run_vroot(up, md, ["--anon-exec"], ["mmap_fixed_atomic"])
        self.assertEqual(r18.returncode, 0, r18.stderr)
        kv18 = _parse_kv(r18.stdout)
        self.assertLess(kv18["bad_prot"], 0, r18.stdout)
        self.assertEqual(kv18["alive1"], 1, r18.stdout)
        self.assertLess(kv18["bad_fd"], 0, r18.stdout)
        self.assertEqual(kv18["alive2"], 1, r18.stdout)
        self.assertEqual(kv18["ok_fix"], 1, r18.stdout)
        self.assertEqual(kv18["ok_data"], 1, r18.stdout)

    def test_6_runtime_abi_isolation_gate6_no_x18_neon_plt(self):
        if not VROOT_BIN.exists():
            self.skipTest("vroot binary unavailable")
        ci_fortress_gate.gate_6_runtime_abi_isolation()


if __name__ == "__main__":
    unittest.main()
