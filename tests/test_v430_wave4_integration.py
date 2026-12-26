#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Wave 4 cross-feature integration tests (.vckpt v7 + Exp #2 GPU + F-05 doffs + Exp #1 vtid)."""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402

CKPT_V5_HDR_FMT = "<Q8I6I1024s1024s65s3sI"
CKPT_V5_HDR_SZ = struct.calcsize(CKPT_V5_HDR_FMT)
CKPT_V7_EXT_FMT = "<IIIIIHHII"
CKPT_V7_EXT_SZ = struct.calcsize(CKPT_V7_EXT_FMT)
CKPT_V7_HAS_GPU_TABLE = 1 << 0

GUEST_W4_C = r"""
#include <stdint.h>
#include <stddef.h>

extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);
extern int printf(const char *, ...);
extern int fprintf(void *, const char *, ...);
extern int fflush(void *);
extern void *fopen(const char *, const char *);
extern int fclose(void *);
extern int usleep(unsigned int);
extern int strcmp(const char *, const char *);
extern void *memset(void *, int, size_t);
extern void *memcpy(void *, const void *, size_t);
extern void *stderr;
extern int __libc_start_main(int (*main)(int, char **, char **), int argc, char **argv,
                             void (*init)(void), void (*fini)(void), void (*rtld_fini)(void));

typedef void *(*PFN_vkGetInstanceProcAddr)(void *, const char *);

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
static long sc0(long n) { return sc6(n, 0, 0, 0, 0, 0, 0); }
static long sc2(long n, long a0, long a1) { return sc6(n, a0, a1, 0, 0, 0, 0); }

enum {
    NR_nanosleep = 101,
    NR_gettid = 178,
    NR_clone = 220,
    NR_mmap = 222,
};

struct k_timespec { long tv_sec; long tv_nsec; };

static void raw_sleep_ms(long ms) {
    struct k_timespec ts = { ms / 1000L, (ms % 1000L) * 1000000L };
    (void)sc2(NR_nanosleep, (long)&ts, 0);
}

struct worker_state {
    volatile int32_t ready;
    volatile int32_t stop;
    volatile int32_t ctid;
    volatile int32_t ptid;
    volatile int32_t vtid_before;
    volatile int32_t vtid_after;
    volatile uint32_t hb;
};

static void worker_fn(void *arg) {
    struct worker_state *ws = (struct worker_state *)arg;
    __atomic_store_n(&ws->vtid_before, (int32_t)sc0(NR_gettid), __ATOMIC_RELEASE);
    __atomic_store_n(&ws->ready, 1, __ATOMIC_RELEASE);
    uint32_t h = 0;
    while (__atomic_load_n(&ws->stop, __ATOMIC_ACQUIRE) == 0) {
        h++;
        __atomic_store_n(&ws->hb, h, __ATOMIC_RELEASE);
        raw_sleep_ms(5);
    }
    __atomic_store_n(&ws->vtid_after, (int32_t)sc0(NR_gettid), __ATOMIC_RELEASE);
}

static long spawn_worker(void (*fn)(void *), void *arg, void *stack_top, int32_t *ptid, int32_t *ctid) {
    uintptr_t sp = ((uintptr_t)stack_top) & ~15UL;
    sp -= 16;
    *(volatile uint64_t *)(sp + 0) = (uint64_t)(uintptr_t)fn;
    *(volatile uint64_t *)(sp + 8) = (uint64_t)(uintptr_t)arg;
    *(volatile uint64_t *)(sp - 32) = 0x4d2ULL;
    unsigned long flags = 0x00000100UL | 0x00000200UL | 0x00000400UL | 0x00000800UL |
                          0x00010000UL | 0x00100000UL | 0x00200000UL | 0x01000000UL;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = (long)ptid;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)ctid;
    register long x8 __asm__("x8") = NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldur x10, [sp, #-32]\n"
        "mov  x11, #0x4d2\n"
        "cmp  x10, x11\n"
        "b.eq 2f\n"
        "mov  x0, xzr\n"
        "str  x0, [x0]\n"
        "2:\n"
        "ldr x16, [sp, #0]\n"
        "ldr x0,  [sp, #8]\n"
        "blr x16\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x10", "x11", "x16", "x30", "cc", "memory"
    );
    return x0;
}

static void join_worker(volatile int32_t *ctid) {
    for (int i = 0; i < 600; i++) {
        if (__atomic_load_n(ctid, __ATOMIC_ACQUIRE) == 0) return;
        usleep(5000);
    }
}

struct spv_buf { uint32_t w[1024]; size_t n; };
static void spv_op(struct spv_buf *b, uint16_t op, uint16_t wc) { b->w[b->n++] = ((uint32_t)wc << 16) | op; }
static void spv_u32(struct spv_buf *b, uint32_t v) { b->w[b->n++] = v; }

static void build_spv_saxpy(struct spv_buf *b) {
    b->n = 0;
    spv_u32(b, 0x07230203U); spv_u32(b, 0x00010000U); spv_u32(b, 0); spv_u32(b, 64); spv_u32(b, 0);
    spv_op(b, 17, 2); spv_u32(b, 1);
    spv_op(b, 14, 3); spv_u32(b, 0); spv_u32(b, 1);
    spv_op(b, 15, 6); spv_u32(b, 5); spv_u32(b, 4); spv_u32(b, 0x6e69616dU); spv_u32(b, 0); spv_u32(b, 14);
    spv_op(b, 16, 6); spv_u32(b, 4); spv_u32(b, 17); spv_u32(b, 64); spv_u32(b, 1); spv_u32(b, 1);
    spv_op(b, 71, 4); spv_u32(b, 14); spv_u32(b, 11); spv_u32(b, 28);
    spv_op(b, 71, 4); spv_u32(b, 15); spv_u32(b, 6); spv_u32(b, 4);
    spv_op(b, 71, 3); spv_u32(b, 16); spv_u32(b, 3);
    spv_op(b, 72, 5); spv_u32(b, 16); spv_u32(b, 0); spv_u32(b, 35); spv_u32(b, 0);
    for (uint32_t k = 0; k < 3; k++) {
        spv_op(b, 71, 4); spv_u32(b, 18 + k); spv_u32(b, 34); spv_u32(b, 0);
        spv_op(b, 71, 4); spv_u32(b, 18 + k); spv_u32(b, 33); spv_u32(b, k);
    }
    spv_op(b, 71, 3); spv_u32(b, 21); spv_u32(b, 2);
    spv_op(b, 72, 5); spv_u32(b, 21); spv_u32(b, 0); spv_u32(b, 35); spv_u32(b, 0);
    spv_op(b, 72, 5); spv_u32(b, 21); spv_u32(b, 1); spv_u32(b, 35); spv_u32(b, 4);
    spv_op(b, 19, 2); spv_u32(b, 2);
    spv_op(b, 33, 3); spv_u32(b, 3); spv_u32(b, 2);
    spv_op(b, 20, 2); spv_u32(b, 5);
    spv_op(b, 21, 4); spv_u32(b, 6); spv_u32(b, 32); spv_u32(b, 0);
    spv_op(b, 22, 3); spv_u32(b, 7); spv_u32(b, 32);
    spv_op(b, 23, 4); spv_u32(b, 8); spv_u32(b, 6); spv_u32(b, 3);
    spv_op(b, 32, 4); spv_u32(b, 9); spv_u32(b, 1); spv_u32(b, 8);
    spv_op(b, 32, 4); spv_u32(b, 10); spv_u32(b, 1); spv_u32(b, 6);
    spv_op(b, 43, 4); spv_u32(b, 6); spv_u32(b, 11); spv_u32(b, 0);
    spv_op(b, 43, 4); spv_u32(b, 6); spv_u32(b, 12); spv_u32(b, 1);
    spv_op(b, 59, 4); spv_u32(b, 9); spv_u32(b, 14); spv_u32(b, 1);
    spv_op(b, 29, 3); spv_u32(b, 15); spv_u32(b, 7);
    spv_op(b, 30, 3); spv_u32(b, 16); spv_u32(b, 15);
    spv_op(b, 32, 4); spv_u32(b, 17); spv_u32(b, 2); spv_u32(b, 16);
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 18); spv_u32(b, 2);
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 19); spv_u32(b, 2);
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 20); spv_u32(b, 2);
    spv_op(b, 30, 4); spv_u32(b, 21); spv_u32(b, 6); spv_u32(b, 7);
    spv_op(b, 32, 4); spv_u32(b, 22); spv_u32(b, 9); spv_u32(b, 21);
    spv_op(b, 59, 4); spv_u32(b, 22); spv_u32(b, 23); spv_u32(b, 9);
    spv_op(b, 32, 4); spv_u32(b, 24); spv_u32(b, 9); spv_u32(b, 6);
    spv_op(b, 32, 4); spv_u32(b, 25); spv_u32(b, 9); spv_u32(b, 7);
    spv_op(b, 32, 4); spv_u32(b, 26); spv_u32(b, 2); spv_u32(b, 7);
    spv_op(b, 54, 5); spv_u32(b, 2); spv_u32(b, 4); spv_u32(b, 0); spv_u32(b, 3);
    spv_op(b, 248, 2); spv_u32(b, 30);
    spv_op(b, 65, 5); spv_u32(b, 10); spv_u32(b, 31); spv_u32(b, 14); spv_u32(b, 11);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 32); spv_u32(b, 31);
    spv_op(b, 65, 5); spv_u32(b, 24); spv_u32(b, 33); spv_u32(b, 23); spv_u32(b, 11);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 34); spv_u32(b, 33);
    spv_op(b, 176, 5); spv_u32(b, 5); spv_u32(b, 35); spv_u32(b, 32); spv_u32(b, 34);
    spv_op(b, 247, 3); spv_u32(b, 37); spv_u32(b, 0);
    spv_op(b, 250, 4); spv_u32(b, 35); spv_u32(b, 36); spv_u32(b, 37);
    spv_op(b, 248, 2); spv_u32(b, 36);
    spv_op(b, 65, 5); spv_u32(b, 25); spv_u32(b, 38); spv_u32(b, 23); spv_u32(b, 12);
    spv_op(b, 61, 4); spv_u32(b, 7);  spv_u32(b, 39); spv_u32(b, 38);
    spv_op(b, 65, 6); spv_u32(b, 26); spv_u32(b, 40); spv_u32(b, 18); spv_u32(b, 11); spv_u32(b, 32);
    spv_op(b, 61, 4); spv_u32(b, 7);  spv_u32(b, 41); spv_u32(b, 40);
    spv_op(b, 65, 6); spv_u32(b, 26); spv_u32(b, 42); spv_u32(b, 19); spv_u32(b, 11); spv_u32(b, 32);
    spv_op(b, 61, 4); spv_u32(b, 7);  spv_u32(b, 43); spv_u32(b, 42);
    spv_op(b, 133, 5); spv_u32(b, 7); spv_u32(b, 44); spv_u32(b, 39); spv_u32(b, 41);
    spv_op(b, 129, 5); spv_u32(b, 7); spv_u32(b, 45); spv_u32(b, 44); spv_u32(b, 43);
    spv_op(b, 65, 6); spv_u32(b, 26); spv_u32(b, 46); spv_u32(b, 20); spv_u32(b, 11); spv_u32(b, 32);
    spv_op(b, 62, 3); spv_u32(b, 46); spv_u32(b, 45);
    spv_op(b, 249, 2); spv_u32(b, 37);
    spv_op(b, 248, 2); spv_u32(b, 37);
    spv_op(b, 253, 1);
    spv_op(b, 56, 1);
}

static void write_marker(const char *path, const char *txt) {
    void *f = fopen(path, "w");
    if (f) {
        fprintf(f, "%s", txt);
        fclose(f);
    }
}

static int wait_marker(const char *path, int max_ms) {
    for (int t = 0; t < max_ms; t += 15) {
        void *f = fopen(path, "r");
        if (f) { fclose(f); return 1; }
        usleep(15000);
    }
    return 0;
}

static int check_float_close(float a, float b) {
    float d = a - b;
    if (d < 0) d = -d;
    return d < 1e-3f;
}

int my_main(int argc, char **argv, char **envp) {
    (void)envp;
    int is_mt_mode = (argc > 1 && strcmp(argv[1], "mt") == 0);

    void *lib = dlopen("/run/vgpu-icd/libvulkan_vroot.so", 2 /* RTLD_NOW */);
    if (!lib) return 2;
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!gipa) return 3;

    int32_t (*pCreateInstance)(const void *, const void *, void **) = gipa(0, "vkCreateInstance");
    int32_t (*pEnumVer)(uint32_t *) = gipa(0, "vkEnumerateInstanceVersion");
    if (!pCreateInstance || !pEnumVer) return 4;
    uint32_t ver = 0;
    pEnumVer(&ver);
    struct { uint32_t sType; const void *pNext; const char *app; uint32_t av; const char *eng; uint32_t ev; uint32_t api; } app = {
        0, 0, "w4_probe", 1, "w4_probe", 1, ver
    };
    struct { uint32_t sType; const void *pNext; uint32_t flags; const void *pApp; uint32_t lc; const void *ll; uint32_t ec; const void *ee; } ici = {
        1, 0, 0, &app, 0, 0, 0, 0
    };
    void *inst = 0;
    if (pCreateInstance(&ici, 0, &inst) != 0 || !inst) return 5;

    int32_t (*pEnumPhys)(void *, uint32_t *, void **) = gipa(inst, "vkEnumeratePhysicalDevices");
    void (*pGetMemProps)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    int32_t (*pCreateDevice)(void *, const void *, const void *, void **) = gipa(inst, "vkCreateDevice");
    void (*pDestroyDevice)(void *, const void *) = gipa(inst, "vkDestroyDevice");
    void (*pDestroyInstance)(void *, const void *) = gipa(inst, "vkDestroyInstance");

    uint32_t pcnt = 1;
    void *pd = 0;
    if (pEnumPhys(inst, &pcnt, &pd) != 0 || !pd) return 6;

    uint8_t memprops[520];
    memset(memprops, 0, sizeof(memprops));
    pGetMemProps(pd, memprops);
    uint32_t mt_cnt = *(const uint32_t *)memprops;
    int hv_mt = -1;
    for (uint32_t i = 0; i < mt_cnt && i < 32U; i++) {
        uint32_t pf = *(const uint32_t *)(memprops + 4 + i * 8);
        if ((pf & 0x6U) == 0x6U) { hv_mt = (int)i; break; }
    }
    if (hv_mt < 0) return 7;

    float qprio = 1.0f;
    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qfi; uint32_t qcnt; const float *prios; } dqci = {
        2, 0, 0, 0, 1, &qprio
    };
    struct {
        uint32_t sType; const void *pNext; uint32_t flags; uint32_t qci_cnt;
        const void *pQcis; uint32_t lc; const void *ll; uint32_t ec; const void *ee; const void *pf;
    } dci = { 3, 0, 0, 1, &dqci, 0, 0, 0, 0, 0 };
    void *dev = 0;
    if (pCreateDevice(pd, &dci, 0, &dev) != 0 || !dev) return 8;

    void (*pGetQueue)(void *, uint32_t, uint32_t, void **) = gipa(inst, "vkGetDeviceQueue");
    int32_t (*pCreateBuf)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateBuffer");
    void (*pGetBufReq)(void *, uint64_t, void *) = gipa(inst, "vkGetBufferMemoryRequirements");
    int32_t (*pAllocMem)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkAllocateMemory");
    int32_t (*pBindBuf)(void *, uint64_t, uint64_t, uint64_t) = gipa(inst, "vkBindBufferMemory");
    int32_t (*pMapMem)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **) = gipa(inst, "vkMapMemory");
    int32_t (*pInvalMem)(void *, uint32_t, const void *) = gipa(inst, "vkInvalidateMappedMemoryRanges");
    int32_t (*pFlushMem)(void *, uint32_t, const void *) = gipa(inst, "vkFlushMappedMemoryRanges");
    int32_t (*pCreateShader)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateShaderModule");
    int32_t (*pCreateDSL)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateDescriptorSetLayout");
    int32_t (*pCreatePL)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreatePipelineLayout");
    int32_t (*pCreateCP)(void *, uint64_t, uint32_t, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateComputePipelines");
    int32_t (*pCreateDP)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateDescriptorPool");
    int32_t (*pAllocDS)(void *, const void *, uint64_t *) = gipa(inst, "vkAllocateDescriptorSets");
    void (*pUpdateDS)(void *, uint32_t, const void *, uint32_t, const void *) = gipa(inst, "vkUpdateDescriptorSets");
    int32_t (*pCreatePool)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateCommandPool");
    int32_t (*pAllocCB)(void *, const void *, void **) = gipa(inst, "vkAllocateCommandBuffers");
    int32_t (*pBeginCB)(void *, const void *) = gipa(inst, "vkBeginCommandBuffer");
    int32_t (*pEndCB)(void *) = gipa(inst, "vkEndCommandBuffer");
    void (*pCmdBindPipe)(void *, uint32_t, uint64_t) = gipa(inst, "vkCmdBindPipeline");
    void (*pCmdBindDS)(void *, uint32_t, uint64_t, uint32_t, uint32_t, const uint64_t *, uint32_t, const uint32_t *) = gipa(inst, "vkCmdBindDescriptorSets");
    void (*pCmdPush)(void *, uint64_t, uint32_t, uint32_t, uint32_t, const void *) = gipa(inst, "vkCmdPushConstants");
    void (*pCmdDispatch)(void *, uint32_t, uint32_t, uint32_t) = gipa(inst, "vkCmdDispatch");
    int32_t (*pCreateFence)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateFence");
    int32_t (*pWaitFences)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t) = gipa(inst, "vkWaitForFences");
    int32_t (*pQueueSubmit2)(void *, uint32_t, const void *, uint64_t) = gipa(inst, "vkQueueSubmit2");

    void *queue = 0;
    pGetQueue(dev, 0, 0, &queue);
    if (!queue) return 9;

    const uint32_t N = 256;
    const uint64_t SLICE_BYTES = N * sizeof(float);       // 1024
    const uint64_t DYN_BUF_BYTES = SLICE_BYTES * 2ULL;    // 2048
    uint64_t buf_sizes[3] = {
        is_mt_mode ? SLICE_BYTES : DYN_BUF_BYTES,
        SLICE_BYTES,
        is_mt_mode ? SLICE_BYTES : DYN_BUF_BYTES,
    };
    uint64_t bufs[3] = {0, 0, 0}, mems[3] = {0, 0, 0};
    void *ptrs[3] = {0, 0, 0};
    for (int i = 0; i < 3; i++) {
        struct { uint32_t sType; const void *pNext; uint32_t flags; uint64_t size; uint32_t usage; uint32_t sm; uint32_t qfc; const uint32_t *qfi; } bci = {
            12, 0, 0, buf_sizes[i], 0x20 /* STORAGE_BUFFER */, 0, 0, 0
        };
        if (pCreateBuf(dev, &bci, 0, &bufs[i]) != 0) return 10 + i;
        struct { uint64_t size; uint64_t align; uint32_t mtbits; uint32_t _pad; } mr;
        pGetBufReq(dev, bufs[i], &mr);
        uint32_t use_mt = (mr.mtbits & (1U << (uint32_t)hv_mt)) ? (uint32_t)hv_mt : (uint32_t)__builtin_ctz(mr.mtbits);
        struct { uint32_t sType; const void *pNext; uint64_t sz; uint32_t mt; uint32_t _pad; } mai = {
            5, 0, mr.size, use_mt, 0
        };
        if (pAllocMem(dev, &mai, 0, &mems[i]) != 0) return 20 + i;
        if (pBindBuf(dev, bufs[i], mems[i], 0) != 0) return 30 + i;
        if (pMapMem(dev, mems[i], 0, (uint64_t)-1ULL, 0, &ptrs[i]) != 0 || !ptrs[i]) return 40 + i;
    }

    const uint32_t VIEW_F_OFF = is_mt_mode ? 0U : 64U; // 256 bytes = 64 floats
    float *A = (float *)ptrs[0];
    float *B = (float *)ptrs[1];
    volatile float *C = (volatile float *)ptrs[2];
    for (uint32_t i = 0; i < (uint32_t)(buf_sizes[0] / sizeof(float)); i++) A[i] = -1.0f;
    for (uint32_t i = 0; i < (uint32_t)(buf_sizes[2] / sizeof(float)); i++) C[i] = -9.0f;
    for (uint32_t i = 0; i < N; i++) {
        A[VIEW_F_OFF + i] = (float)i * 0.25f;
        B[i] = 2.0f;
    }
    struct { uint32_t sType; const void *pNext; uint64_t mem; uint64_t off; uint64_t sz; } mrange[3];
    for (int i = 0; i < 3; i++) {
        mrange[i].sType = 6; mrange[i].pNext = 0; mrange[i].mem = mems[i]; mrange[i].off = 0; mrange[i].sz = (uint64_t)-1ULL;
    }
    (void)pFlushMem(dev, 3, mrange);

    struct spv_buf spv;
    build_spv_saxpy(&spv);
    struct { uint32_t sType; const void *pNext; uint32_t flags; size_t codeSize; const uint32_t *pCode; } smci = {
        16, 0, 0, spv.n * 4, spv.w
    };
    uint64_t sm = 0;
    if (pCreateShader(dev, &smci, 0, &sm) != 0) return 50;

    // For F-05 mode: pass out-of-order DSL bindings [2 (DYN), 0 (DYN), 1 (STORAGE)]!
    struct { uint32_t binding; uint32_t dtype; uint32_t dcnt; uint32_t stage; const void *imm; } bnds[3];
    if (is_mt_mode) {
        for (uint32_t k = 0; k < 3; k++) {
            bnds[k].binding = k; bnds[k].dtype = 7; bnds[k].dcnt = 1; bnds[k].stage = 0x20; bnds[k].imm = 0;
        }
    } else {
        bnds[0].binding = 2; bnds[0].dtype = 9; bnds[0].dcnt = 1; bnds[0].stage = 0x20; bnds[0].imm = 0;
        bnds[1].binding = 0; bnds[1].dtype = 9; bnds[1].dcnt = 1; bnds[1].stage = 0x20; bnds[1].imm = 0;
        bnds[2].binding = 1; bnds[2].dtype = 7; bnds[2].dcnt = 1; bnds[2].stage = 0x20; bnds[2].imm = 0;
    }
    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t bcnt; const void *pb; } dslci = {
        32, 0, 0, 3, bnds
    };
    uint64_t dsl = 0;
    if (pCreateDSL(dev, &dslci, 0, &dsl) != 0) return 51;

    struct { uint32_t sf; uint32_t off; uint32_t sz; } pcr = { 0x20, 0, 8 };
    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t scnt; const uint64_t *ps; uint32_t rcnt; const void *pr; } plci = {
        30, 0, 0, 1, &dsl, 1, &pcr
    };
    uint64_t pl = 0;
    if (pCreatePL(dev, &plci, 0, &pl) != 0) return 52;

    struct {
        uint32_t sType; const void *pNext; uint32_t flags;
        struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t stage; uint64_t mod; const char *name; const void *spec; } stage;
        uint64_t layout; uint64_t base; int32_t bidx; uint32_t _pad;
    } cpci = {
        28, 0, 0, { 18, 0, 0, 0x20, sm, "main", 0 }, pl, 0, -1, 0
    };
    uint64_t pipe = 0;
    if (pCreateCP(dev, 0, 1, &cpci, 0, &pipe) != 0) return 53;

    struct { uint32_t type; uint32_t cnt; } dps_arr[2] = { { 7, 3 }, { 9, 2 } };
    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t maxSets; uint32_t psc; const void *ps; } dpci = {
        33, 0, 0, 1, is_mt_mode ? 1U : 2U, dps_arr
    };
    uint64_t dp = 0;
    if (pCreateDP(dev, &dpci, 0, &dp) != 0) return 54;

    struct { uint32_t sType; const void *pNext; uint64_t dp; uint32_t cnt; const uint64_t *psl; } dsai = {
        34, 0, dp, 1, &dsl
    };
    uint64_t ds = 0;
    if (pAllocDS(dev, &dsai, &ds) != 0) return 55;

    struct { uint64_t buf; uint64_t off; uint64_t range; } dbi[3];
    struct { uint32_t sType; const void *pNext; uint64_t dstSet; uint32_t bind; uint32_t arr; uint32_t cnt; uint32_t dtype; const void *pi; const void *pb; const void *pt; } wds[3];
    memset(wds, 0, sizeof(wds));
    for (int k = 0; k < 3; k++) {
        dbi[k].buf = bufs[k];
        dbi[k].off = 0;
        dbi[k].range = (!is_mt_mode && k == 2) ? (uint64_t)-1ULL : SLICE_BYTES;
        wds[k].sType = 35; wds[k].dstSet = ds; wds[k].bind = (uint32_t)k;
        wds[k].cnt = 1;
        wds[k].dtype = (!is_mt_mode && k != 1) ? 9U : 7U;
        wds[k].pb = &dbi[k];
    }
    pUpdateDS(dev, 3, wds, 0, 0);

    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qfi; } cp_ci = { 39, 0, 0x2U, 0 };
    uint64_t cpool = 0;
    if (pCreatePool(dev, &cp_ci, 0, &cpool) != 0) return 56;
    struct { uint32_t sType; const void *pNext; uint64_t pool; uint32_t level; uint32_t cnt; } cbai = { 40, 0, cpool, 0, 6 };
    void *cbs[6] = {0, 0, 0, 0, 0, 0};
    if (pAllocCB(dev, &cbai, cbs) != 0) return 57;

    struct { uint32_t sType; const void *pNext; uint32_t flags; const void *inh; } cbbi = { 42, 0, 0x1U, 0 };
    struct { uint32_t sType; const void *pNext; uint32_t flags; } fci = { 8, 0, 0 };
    uint64_t fences[6] = {0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 6; i++) {
        if (pCreateFence(dev, &fci, 0, &fences[i]) != 0) return 60 + i;
    }

    if (is_mt_mode) {
        struct worker_state *ws = (struct worker_state *)sc6(NR_mmap, 0, 4096, 3, 0x22, -1, 0);
        void *cstk = (void *)sc6(NR_mmap, 0, 65536, 3, 0x22, -1, 0);
        if ((long)ws < 0 && (long)ws > -4096) return 66;
        if ((long)cstk < 0 && (long)cstk > -4096) return 67;
        memset(ws, 0, sizeof(*ws));

        long wt = spawn_worker(worker_fn, ws, (char *)cstk + 65536, (int32_t *)&ws->ptid, (int32_t *)&ws->ctid);
        if (wt <= 0) return 68;
        while (__atomic_load_n(&ws->ready, __ATOMIC_ACQUIRE) == 0) usleep(2000);

        struct { uint32_t n; float alpha; } pc1 = { N, 2.0f }, pc2 = { N, 3.5f };
        for (int pass = 0; pass < 2; pass++) {
            if (pBeginCB(cbs[pass], &cbbi) != 0) return 70 + pass;
            pCmdBindPipe(cbs[pass], 1, pipe);
            pCmdBindDS(cbs[pass], 1, pl, 0, 1, &ds, 0, 0);
            pCmdPush(cbs[pass], pl, 0x20, 0, sizeof(pc1), pass == 0 ? &pc1 : &pc2);
            pCmdDispatch(cbs[pass], (N + 63U) / 64U, 1, 1);
            if (pEndCB(cbs[pass]) != 0) return 72 + pass;
        }
        struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cbs1 = {
            1000314002U, 0, cbs[0], 0, 0
        };
        struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw; uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps; } sub1 = {
            1000314000U, 0, 0, 0, 0, 1, &cbs1, 0, 0
        };
        if (pQueueSubmit2(queue, 1, &sub1, fences[0]) != 0) return 74;
        if (pWaitFences(dev, 1, &fences[0], 1, 5000000000ULL) != 0) return 75;
        (void)pInvalMem(dev, 1, &mrange[2]);
        for (uint32_t i = 0; i < N; i++) {
            if (!check_float_close(C[i], 2.0f * A[i] + B[i])) return 76;
        }
        uint32_t hb_pre = __atomic_load_n(&ws->hb, __ATOMIC_ACQUIRE);
        char msg[128];
        __builtin_snprintf(msg, sizeof(msg), "MT_READY main_tid=%ld wvtid=%d hb=%u\n",
                           sc0(NR_gettid), (int)ws->vtid_before, (unsigned)hb_pre);
        write_marker("/tmp/w4_mt_ready", msg);

        if (!wait_marker("/tmp/w4_mt_go", 25000)) return 77;
        for (int w = 0; w < 200; w++) {
            if (__atomic_load_n(&ws->hb, __ATOMIC_ACQUIRE) > hb_pre + 2U) break;
            usleep(5000);
        }
        uint32_t hb_post = __atomic_load_n(&ws->hb, __ATOMIC_ACQUIRE);
        __atomic_store_n(&ws->stop, 1, __ATOMIC_RELEASE);
        join_worker(&ws->ctid);
        if (ws->vtid_after != ws->vtid_before || ws->vtid_before <= 100000 || hb_post <= hb_pre) {
            return 78;
        }

        struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cbs2 = {
            1000314002U, 0, cbs[1], 0, 0
        };
        struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw; uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps; } sub2 = {
            1000314000U, 0, 0, 0, 0, 1, &cbs2, 0, 0
        };
        if (pQueueSubmit2(queue, 1, &sub2, fences[1]) != 0) return 79;
        if (pWaitFences(dev, 1, &fences[1], 1, 5000000000ULL) != 0) return 80;
        (void)pInvalMem(dev, 1, &mrange[2]);
        for (uint32_t i = 0; i < N; i++) {
            if (!check_float_close(C[i], 3.5f * A[i] + B[i])) return 81;
        }
        write_marker("/tmp/w4_mt_done", "MT_GPU_PASS2_OK\n");
    } else {
        // F-05 doffs[] bounds mode: pre-record 6 CBs cleanly (2 OOB + 1 valid pre-ckpt; 2 OOB + 1 valid post-restore)
        uint32_t dyn_vecs[6][2] = {
            { 1280U, 0U },    // OOB pre: fixed range 1024 on binding 0 + 1280 > 2048
            { 0U, 2048U },    // OOB pre: WHOLE_SIZE on binding 2 with eff_off == 2048
            { 256U, 256U },   // VALID pre
            { 1280U, 0U },    // OOB post: fixed range 1024 on binding 0 + 1280 > 2048
            { 0U, 2048U },    // OOB post: WHOLE_SIZE on binding 2 with eff_off == 2048
            { 256U, 256U },   // VALID post
        };
        float alphas[6] = { 1.0f, 1.0f, 2.0f, 1.0f, 1.0f, 3.5f };
        for (int i = 0; i < 6; i++) {
            struct { uint32_t n; float alpha; } pc = { N, alphas[i] };
            if (pBeginCB(cbs[i], &cbbi) != 0) return 90 + i;
            pCmdBindPipe(cbs[i], 1, pipe);
            pCmdBindDS(cbs[i], 1, pl, 0, 1, &ds, 2, dyn_vecs[i]);
            pCmdPush(cbs[i], pl, 0x20, 0, sizeof(pc), &pc);
            pCmdDispatch(cbs[i], (N + 63U) / 64U, 1, 1);
            if (pEndCB(cbs[i]) != 0) return 96 + i;
        }

        // Pre-checkpoint checks: 2 OOB rejected, 1 valid succeeds
        for (int i = 0; i < 2; i++) {
            struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cs = {
                1000314002U, 0, cbs[i], 0, 0
            };
            struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw; uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps; } su = {
                1000314000U, 0, 0, 0, 0, 1, &cs, 0, 0
            };
            if (pQueueSubmit2(queue, 1, &su, fences[i]) == 0) return 102 + i;
        }
        {
            struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cs = {
                1000314002U, 0, cbs[2], 0, 0
            };
            struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw; uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps; } su = {
                1000314000U, 0, 0, 0, 0, 1, &cs, 0, 0
            };
            if (pQueueSubmit2(queue, 1, &su, fences[2]) != 0) return 104;
            if (pWaitFences(dev, 1, &fences[2], 1, 5000000000ULL) != 0) return 105;
            (void)pInvalMem(dev, 1, &mrange[2]);
            for (uint32_t i = 0; i < N; i++) {
                if (!check_float_close(C[VIEW_F_OFF + i], 2.0f * A[VIEW_F_OFF + i] + B[i])) return 106;
            }
        }
        write_marker("/tmp/w4_f05_ready", "F05_PRE_OK\n");
        if (!wait_marker("/tmp/w4_f05_go", 25000)) return 107;

        // Post-restore checks: F-05 bounds must STILL reject both OOB offsets cleanly, and accept valid dynamic compute!
        for (int i = 3; i < 5; i++) {
            struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cs = {
                1000314002U, 0, cbs[i], 0, 0
            };
            struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw; uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps; } su = {
                1000314000U, 0, 0, 0, 0, 1, &cs, 0, 0
            };
            if (pQueueSubmit2(queue, 1, &su, fences[i]) == 0) return 108 + (i - 3);
        }
        {
            struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cs = {
                1000314002U, 0, cbs[5], 0, 0
            };
            struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw; uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps; } su = {
                1000314000U, 0, 0, 0, 0, 1, &cs, 0, 0
            };
            if (pQueueSubmit2(queue, 1, &su, fences[5]) != 0) return 110;
            if (pWaitFences(dev, 1, &fences[5], 1, 5000000000ULL) != 0) return 111;
            (void)pInvalMem(dev, 1, &mrange[2]);
            for (uint32_t i = 0; i < N; i++) {
                if (!check_float_close(C[VIEW_F_OFF + i], 3.5f * A[VIEW_F_OFF + i] + B[i])) return 112;
            }
        }
        write_marker("/tmp/w4_f05_done", "F05_POST_OK\n");
    }

    pDestroyDevice(dev, 0);
    pDestroyInstance(inst, 0);
    fflush(0);
    return 0;
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov x0, %0\n"
        "ldr x1, [sp]\n"
        "add x2, sp, #8\n"
        "mov x3, #0\n"
        "mov x4, #0\n"
        "mov x5, #0\n"
        "b __libc_start_main\n"
        :: "r"(my_main));
}
"""


def _can_start_vgpud() -> bool:
    vgpud_bin = REPO_ROOT / "vgpud"
    if not vgpud_bin.exists():
        return False
    with tempfile.TemporaryDirectory(prefix="vroot_w4_probe_") as td:
        sock = Path(td) / "p.sock"
        p = subprocess.Popen(
            [str(vgpud_bin), "--socket", str(sock)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ok = False
        try:
            for _ in range(30):
                if sock.exists():
                    ok = True
                    break
                if p.poll() is not None:
                    break
                time.sleep(0.05)
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            if p.stdout:
                p.stdout.close()
            if p.stderr:
                p.stderr.close()
        return ok


class TestV430Wave4Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cls.cc:
            raise unittest.SkipTest("No C compiler available")
        if not _can_start_vgpud():
            raise unittest.SkipTest("No live Vulkan GPU on this host")
        probe = subprocess.run(
            [str(REPO_ROOT / "vroot"), "--probe-kernel"],
            capture_output=True, text=True, timeout=10,
        )
        cls.kprobe = json.loads(probe.stdout)
        cls.alpine_key = vrun.image_key("library/alpine", "latest")
        cls.real_images_dir = None
        cls.musl = None
        for cand_imgs in (REPO_ROOT / "oci-store" / "images", Path.home() / ".vrun" / "images", vrun.IMAGES_DIR):
            cand_musl = cand_imgs / cls.alpine_key / "rootfs" / "lib" / "ld-musl-aarch64.so.1"
            if cand_musl.exists():
                cls.real_images_dir = cand_imgs
                cls.musl = cand_musl
                break
        if cls.musl is None or cls.real_images_dir is None:
            raise unittest.SkipTest("library/alpine:latest not cached in oci-store")

        cls.td = Path(tempfile.mkdtemp(prefix="vroot_w4_"))
        cls.store = cls.td / "store"
        cls.store.mkdir(parents=True, exist_ok=True)
        (cls.store / "images").symlink_to(cls.real_images_dir)

        cls.probe_dir = cls.td / "work"
        cls.probe_dir.mkdir(exist_ok=True)
        cfile = cls.probe_dir / "gpu_w4_probe.c"
        cfile.write_text(GUEST_W4_C)
        cls.guest_bin = cls.probe_dir / "gpu_w4_probe"
        subprocess.check_call([
            cls.cc, "-O2", "-Wall", "-Wextra", "-nostdlib", "-ffreestanding", "-mno-outline-atomics",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            "-Wl,-z,max-page-size=16384",
            str(cfile), str(cls.musl), "-o", str(cls.guest_bin),
        ])
        os.chmod(cls.guest_bin, 0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _vrun(self, *vargs, backend=None, check=True, timeout=35):
        env = dict(os.environ)
        env["VROOT_STORE_DIR"] = str(self.store)
        if backend:
            env["VROOT_SANDBOX_BACKEND"] = backend
        else:
            env.pop("VROOT_SANDBOX_BACKEND", None)
        r = subprocess.run(
            ["python3", str(REPO_ROOT / "vrun.py"), *vargs],
            env=env, capture_output=True, text=True, timeout=timeout,
        )
        if check and r.returncode != 0:
            self.fail(f"vrun {' '.join(vargs)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
        return r

    def _wait_file(self, p: Path, timeout: float = 12.0) -> str:
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            if p.exists():
                txt = p.read_text(errors="replace")
                if "\n" in txt:
                    return txt
            time.sleep(0.02)
        self.fail(f"timed out waiting for marker {p}")

    def _assert_v7_gpu_header(self, img_path: Path, min_vtids: int = 1):
        data = img_path.read_bytes()
        hdr = struct.unpack_from(CKPT_V5_HDR_FMT, data, 0)
        magic, ver, thr_c, *_ = hdr
        self.assertEqual(magic, 0x3154504B435256)
        self.assertEqual(ver, 7)
        ext = struct.unpack_from(CKPT_V7_EXT_FMT, data, CKPT_V5_HDR_SZ)
        vtid_c, hold_c, spair_c, shma_c, ext_flags, ext_rsv = ext[3:]
        self.assertGreaterEqual(vtid_c, min_vtids)
        self.assertEqual(vtid_c, thr_c)
        self.assertNotEqual(ext_flags & CKPT_V7_HAS_GPU_TABLE, 0)
        self.assertEqual(ext_rsv, 0)
        _pfx, vmas, off = vrun.parse_ckpt_v5_layout(data)
        self.assertGreater(len(vmas), 4)
        self.assertGreater(off, CKPT_V5_HDR_SZ + CKPT_V7_EXT_SZ)
        return hdr, ext

    def _supported_backends(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        if self.kprobe.get("user_notif") and self.kprobe.get("addfd") and self.kprobe.get("pidfd_getfd"):
            out.append(("unotif", "unotif"))
        if self.kprobe.get("ptrace_seccomp"):
            out.append(("ptrace", "ptrace"))
        return out

    def test_vckpt_v7_gpu_restore_dual_backend_and_f05_doffs_bounds(self):
        backends = self._supported_backends()
        if not backends:
            self.skipTest("no sandbox backend supported on this kernel")
        for tag, backend in backends:
            c1 = f"w4-f05-{tag}-c1"
            c2 = f"w4-f05-{tag}-c2"
            ck = f"w4-f05-{tag}-ck"
            self._vrun("rm", "-f", c1, c2, check=False)
            self._vrun("checkpoints", "rm", ck, check=False)
            try:
                self._vrun(
                    "run", "-d", "--name", c1, "--sandbox-strict", "--gpu",
                    "-v", f"{self.probe_dir}:/work:ro", "library/alpine:latest",
                    "/work/gpu_w4_probe", "f05",
                    backend=backend,
                )
                c1_tmp = self.store / "containers" / c1 / "rw" / "tmp"
                ready = self._wait_file(c1_tmp / "w4_f05_ready")
                self.assertIn("F05_PRE_OK", ready)

                self._vrun("checkpoint", c1, ck, backend=backend)
                ckdir = self.store / "checkpoints" / ck
                self.assertTrue((ckdir / "ckpt_gpu.img").exists())
                self._assert_v7_gpu_header(ckdir / "ckpt.img", min_vtids=1)

                self._vrun("restore", ck, "--name", c2, "-d", backend=backend)
                c2_tmp = self.store / "containers" / c2 / "rw" / "tmp"
                (c2_tmp / "w4_f05_go").write_text("GO\n")
                done = self._wait_file(c2_tmp / "w4_f05_done")
                self.assertIn("F05_POST_OK", done)
            finally:
                self._vrun("rm", "-f", c1, c2, check=False)
                self._vrun("checkpoints", "rm", ck, check=False)

    def test_vckpt_v7_gpu_checkpoint_with_multithread_vtid(self):
        backends = self._supported_backends()
        if not backends:
            self.skipTest("no sandbox backend supported on this kernel")
        c1 = "w4-mt-c1"
        c2 = "w4-mt-c2"
        ck = "w4-mt-ck"
        self._vrun("rm", "-f", c1, c2, check=False)
        self._vrun("checkpoints", "rm", ck, check=False)
        try:
            self._vrun(
                "run", "-d", "--name", c1, "--sandbox-strict", "--gpu",
                "-v", f"{self.probe_dir}:/work:ro", "library/alpine:latest",
                "/work/gpu_w4_probe", "mt",
            )
            c1_tmp = self.store / "containers" / c1 / "rw" / "tmp"
            ready = self._wait_file(c1_tmp / "w4_mt_ready")
            self.assertIn("MT_READY main_tid=", ready)

            self._vrun("checkpoint", c1, ck)
            ckdir = self.store / "checkpoints" / ck
            self.assertTrue((ckdir / "ckpt_gpu.img").exists())
            hdr, ext = self._assert_v7_gpu_header(ckdir / "ckpt.img", min_vtids=2)
            self.assertGreaterEqual(hdr[2], 2)  # thread_count >= 2
            self.assertGreaterEqual(ext[3], 2)  # vtid_count >= 2

            self._vrun("restore", ck, "--name", c2, "-d")
            c2_tmp = self.store / "containers" / c2 / "rw" / "tmp"
            (c2_tmp / "w4_mt_go").write_text("GO\n")
            done = self._wait_file(c2_tmp / "w4_mt_done")
            self.assertIn("MT_GPU_PASS2_OK", done)
        finally:
            self._vrun("rm", "-f", c1, c2, check=False)
            self._vrun("checkpoints", "rm", ck, check=False)


if __name__ == "__main__":
    unittest.main()
