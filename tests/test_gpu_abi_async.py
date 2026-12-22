#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for vgpud + libvulkan_vroot.so GPU stack:
#   1. VkPhysicalDeviceVulkan12Features ABI indices (f[7]=shaderFloat16, f[8]=shaderInt8)
#   2. VkPhysicalDeviceVulkan11/12/13Properties trailing zero-init (no 0xCC caller garbage)
#   3. Path 3 (staged memfd) back-to-back async vkQueueSubmit, suballocated slabs,
#      reverse fence wait, and chained GPU->GPU buffer handoff
#   4. Timeline semaphore slot reuse (>256 creates/destroys) & vkQueueSubmit2 completion sync
#   5. VkDeviceMemory wrapper slab allocator (300 allocs << 300 VMAs)
#   6. Host Vulkan 1.3 dynamic instance creation check

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VGPUD_BIN = REPO_ROOT / "vgpud"
ICD_SO = REPO_ROOT / "libvulkan_vroot.so"


def _has_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _can_start_vgpud():
    if not VGPUD_BIN.exists() or not ICD_SO.exists():
        return False
    # Probe whether host has any Vulkan device (Adreno Turnip / Mali / llvmpipe)
    with tempfile.TemporaryDirectory(prefix="vroot_vgpu_probe_") as td:
        sock = Path(td) / "probe.sock"
        p = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock)],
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


GPU_TEST_C = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *(*PFN_vkGetInstanceProcAddr)(void *, const char *);

static int count_vmas(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    int lines = 0;
    char buf[512];
    while (fgets(buf, sizeof(buf), f)) lines++;
    fclose(f);
    return lines;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int force_staged = (argc >= 3 && strcmp(argv[2], "1") == 0) ? 1 : 0;
    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 3;
    }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!gipa) return 4;

    int32_t (*pCreateInstance)(const void *, const void *, void **) = gipa(NULL, "vkCreateInstance");
    uint32_t ver = 0;
    int32_t (*pEnumVer)(uint32_t *) = gipa(NULL, "vkEnumerateInstanceVersion");
    if (!pCreateInstance || !pEnumVer) return 5;
    pEnumVer(&ver);

    struct { uint32_t sType; const void *pNext; const char *app; uint32_t av; const char *eng; uint32_t ev; uint32_t api; } app = {
        0, NULL, "gpu_abi_test", 1, "gpu_abi_test", 1, ver
    };
    struct { uint32_t sType; const void *pNext; uint32_t flags; const void *pApp; uint32_t lc; const void *ll; uint32_t ec; const void *ee; } ici = {
        1, NULL, 0, &app, 0, NULL, 0, NULL
    };
    void *inst = NULL;
    if (pCreateInstance(&ici, NULL, &inst) != 0 || !inst) return 6;

    void (*pDestroyInstance)(void *, const void *) = gipa(inst, "vkDestroyInstance");
    int32_t (*pEnumPhys)(void *, uint32_t *, void **) = gipa(inst, "vkEnumeratePhysicalDevices");
    void (*pGetProps2)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceProperties2");
    void (*pGetFeats2)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceFeatures2");
    void (*pGetMemProps)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    int32_t (*pCreateDevice)(void *, const void *, const void *, void **) = gipa(inst, "vkCreateDevice");

    uint32_t pcnt = 1;
    void *pd = NULL;
    if (pEnumPhys(inst, &pcnt, &pd) != 0 || !pd) return 7;

    /* --- 1. Bug 1: VkPhysicalDeviceVulkan12Features ABI indices vs Float16Int8FeaturesKHR --- */
    struct { uint32_t sType; void *pNext; uint32_t fp16; uint32_t int8; } f16i8;
    struct { uint32_t sType; void *pNext; uint32_t f[49]; } vk12f;
    struct { uint32_t sType; void *pNext; uint8_t raw[220]; } feats2;
    memset(&f16i8, 0xCC, sizeof(f16i8));
    memset(&vk12f, 0xCC, sizeof(vk12f));
    memset(&feats2, 0, sizeof(feats2));
    f16i8.sType = 1000082000U; f16i8.pNext = &vk12f;
    vk12f.sType = 51U;         vk12f.pNext = NULL;
    feats2.sType = 1000059001U; feats2.pNext = &f16i8;
    pGetFeats2(pd, &feats2);
    /* In Khronos VkPhysicalDeviceVulkan12Features, f[] starts after sType+pNext:
       f[5]=shaderBufferInt64Atomics, f[6]=shaderSharedInt64Atomics, f[7]=shaderFloat16, f[8]=shaderInt8 */
    if (vk12f.f[6] != 0 || vk12f.f[7] != f16i8.fp16 || vk12f.f[8] != f16i8.int8) {
        fprintf(stderr, "VK12_FEATS_MISMATCH: ext=(%u,%u) vk12=(f6=%u f7=%u f8=%u)\n",
                f16i8.fp16, f16i8.int8, vk12f.f[6], vk12f.f[7], vk12f.f[8]);
        return 10;
    }

    /* --- 2. Bug 3: VkPhysicalDeviceVulkan11/12/13Properties trailing zero-init --- */
    uint8_t p11[112], p12[736], p13[216];
    memset(p11, 0xCC, sizeof(p11));
    memset(p12, 0xCC, sizeof(p12));
    memset(p13, 0xCC, sizeof(p13));
    struct { uint32_t sType; void *pNext; } *hdr11 = (void *)p11, *hdr12 = (void *)p12, *hdr13 = (void *)p13;
    hdr11->sType = 50U; hdr11->pNext = hdr12;
    hdr12->sType = 52U; hdr12->pNext = hdr13;
    hdr13->sType = 54U; hdr13->pNext = NULL;
    struct { uint32_t sType; void *pNext; uint8_t props[824]; } props2;
    memset(&props2, 0, sizeof(props2));
    props2.sType = 1000059001U; props2.pNext = hdr11;
    pGetProps2(pd, &props2);

    uint32_t host_api = *(uint32_t *)props2.props;
    for (size_t i = 536; i < 720; i++) {
        if (p12[i] != 0) { fprintf(stderr, "VK12_PROPS_GARBAGE at %zu: 0x%02x\n", i, p12[i]); return 11; }
    }
    uint64_t max_tl_diff = *(uint64_t *)(p12 + 720);
    uint32_t fb_samples = *(uint32_t *)(p12 + 728);
    if (max_tl_diff != UINT64_MAX || fb_samples == 0 || memcmp(p12 + 732, "\0\0\0\0", 4) != 0) {
        fprintf(stderr, "VK12_PROPS_TAIL_BAD tl=%llu fb=%u\n",
                (unsigned long long)max_tl_diff, fb_samples);
        return 12;
    }
    for (size_t i = 80; i < 96; i++) {
        if (p11[i] != 0) { fprintf(stderr, "VK11_PROPS_GARBAGE at %zu: 0x%02x\n", i, p11[i]); return 13; }
    }
    for (size_t i = 32; i < 208; i++) {
        if (p13[i] != 0) { fprintf(stderr, "VK13_PROPS_GARBAGE at %zu: 0x%02x\n", i, p13[i]); return 14; }
    }

    /* Find HOST_VISIBLE memory type & compute queue */
    struct {
        uint32_t mtc; struct { uint32_t f; uint32_t h; } mt[32];
        uint32_t mhc; struct { uint64_t sz; uint32_t f; uint32_t p; } mh[16];
    } memprops;
    memset(&memprops, 0, sizeof(memprops));
    pGetMemProps(pd, &memprops);
    uint32_t hv_type = UINT32_MAX;
    for (uint32_t i = 0; i < memprops.mtc; i++) {
        if ((memprops.mt[i].f & 0x6U /* HOST_VISIBLE|HOST_COHERENT */) == 0x6U) { hv_type = i; break; }
    }
    if (hv_type == UINT32_MAX) {
        for (uint32_t i = 0; i < memprops.mtc; i++) {
            if (memprops.mt[i].f & 0x2U) { hv_type = i; break; }
        }
    }
    if (hv_type == UINT32_MAX) return 15;

    float prio = 1.0f;
    struct { uint32_t sType; const void *pNext; uint32_t f; uint32_t qfi; uint32_t qc; const float *pr; } qci = {
        2, NULL, 0, 0, 1, &prio
    };
    struct { uint32_t sType; const void *pNext; uint32_t f; uint32_t qcc; const void *pqc; uint32_t lc; const void *ll; uint32_t ec; const void *ee; const void *pf; } dci = {
        3, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL
    };
    void *dev = NULL;
    if (pCreateDevice(pd, &dci, NULL, &dev) != 0 || !dev) return 16;

    void *(*pGetDevProc)(void *, const char *) = gipa(inst, "vkGetDeviceProcAddr");
    void (*pDestroyDevice)(void *, const void *) = pGetDevProc(dev, "vkDestroyDevice");
    void (*pGetQueue)(void *, uint32_t, uint32_t, void **) = pGetDevProc(dev, "vkGetDeviceQueue");
    int32_t (*pCreateBuf)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateBuffer");
    void (*pDestroyBuf)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyBuffer");
    void (*pGetBufReq)(void *, uint64_t, void *) = pGetDevProc(dev, "vkGetBufferMemoryRequirements");
    int32_t (*pAllocMem)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkAllocateMemory");
    void (*pFreeMem)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkFreeMemory");
    int32_t (*pBindBuf)(void *, uint64_t, uint64_t, uint64_t) = pGetDevProc(dev, "vkBindBufferMemory");
    int32_t (*pMapMem)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **) = pGetDevProc(dev, "vkMapMemory");
    void (*pUnmapMem)(void *, uint64_t) = pGetDevProc(dev, "vkUnmapMemory");
    int32_t (*pInvalMem)(void *, uint32_t, const void *) = pGetDevProc(dev, "vkInvalidateMappedMemoryRanges");
    int32_t (*pCreateSM)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateShaderModule");
    void (*pDestroySM)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyShaderModule");
    int32_t (*pCreateDSL)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateDescriptorSetLayout");
    void (*pDestroyDSL)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyDescriptorSetLayout");
    int32_t (*pCreatePL)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreatePipelineLayout");
    void (*pDestroyPL)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyPipelineLayout");
    int32_t (*pCreateCPipe)(void *, uint64_t, uint32_t, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateComputePipelines");
    void (*pDestroyPipe)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyPipeline");
    int32_t (*pCreateDP)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateDescriptorPool");
    void (*pDestroyDP)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyDescriptorPool");
    int32_t (*pAllocDS)(void *, const void *, uint64_t *) = pGetDevProc(dev, "vkAllocateDescriptorSets");
    void (*pUpdateDS)(void *, uint32_t, const void *, uint32_t, const void *) = pGetDevProc(dev, "vkUpdateDescriptorSets");
    void (*pCmdBindPipe)(void *, uint32_t, uint64_t) = pGetDevProc(dev, "vkCmdBindPipeline");
    void (*pCmdBindDS)(void *, uint32_t, uint64_t, uint32_t, uint32_t, const uint64_t *, uint32_t, const uint32_t *) = pGetDevProc(dev, "vkCmdBindDescriptorSets");
    void (*pCmdPush)(void *, uint64_t, uint32_t, uint32_t, uint32_t, const void *) = pGetDevProc(dev, "vkCmdPushConstants");
    void (*pCmdDispatch)(void *, uint32_t, uint32_t, uint32_t) = pGetDevProc(dev, "vkCmdDispatch");
    int32_t (*pCreateCP)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateCommandPool");
    void (*pDestroyCP)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyCommandPool");
    int32_t (*pAllocCB)(void *, const void *, void **) = pGetDevProc(dev, "vkAllocateCommandBuffers");
    void (*pFreeCB)(void *, uint64_t, uint32_t, void **) = pGetDevProc(dev, "vkFreeCommandBuffers");
    int32_t (*pBeginCB)(void *, const void *) = pGetDevProc(dev, "vkBeginCommandBuffer");
    int32_t (*pEnd)(void *) = pGetDevProc(dev, "vkEndCommandBuffer");
    void (*pCmdCopy)(void *, uint64_t, uint64_t, uint32_t, const void *) = pGetDevProc(dev, "vkCmdCopyBuffer");
    void (*pCmdFill)(void *, uint64_t, uint64_t, uint64_t, uint32_t) = pGetDevProc(dev, "vkCmdFillBuffer");
    int32_t (*pCreateFence)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateFence");
    void (*pDestroyFence)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroyFence");
    int32_t (*pResetFences)(void *, uint32_t, const uint64_t *) = pGetDevProc(dev, "vkResetFences");
    int32_t (*pWaitFences)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t) = pGetDevProc(dev, "vkWaitForFences");
    int32_t (*pSubmit)(void *, uint32_t, const void *, uint64_t) = pGetDevProc(dev, "vkQueueSubmit");
    int32_t (*pSubmit2)(void *, uint32_t, const void *, uint64_t) = pGetDevProc(dev, "vkQueueSubmit2");
    int32_t (*pCreateSem)(void *, const void *, const void *, uint64_t *) = pGetDevProc(dev, "vkCreateSemaphore");
    void (*pDestroySem)(void *, uint64_t, const void *) = pGetDevProc(dev, "vkDestroySemaphore");
    int32_t (*pGetSemVal)(void *, uint64_t, uint64_t *) = pGetDevProc(dev, "vkGetSemaphoreCounterValue");
    int32_t (*pDevWaitIdle)(void *) = pGetDevProc(dev, "vkDeviceWaitIdle");

    void *queue = NULL;
    pGetQueue(dev, 0, 0, &queue);
    uint64_t cpool = 0;
    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qfi; } cpci = { 39, NULL, 2, 0 };
    if (pCreateCP(dev, &cpci, NULL, &cpool) != 0) return 17;

    /* Helper: create bound host-visible buffer */
    uint64_t bufs[5], mems[5];
    volatile uint32_t *ptrs[5];
    for (int i = 0; i < 5; i++) {
        struct { uint32_t sType; const void *pNext; uint32_t f; uint64_t sz; uint32_t u; uint32_t sm; uint32_t qfc; const void *qf; } bci = {
            12, NULL, 0, 4096, 0x83U /* TRANSFER_SRC|TRANSFER_DST|STORAGE */, 0, 0, NULL
        };
        if (pCreateBuf(dev, &bci, NULL, &bufs[i]) != 0) return 18;
        struct { uint64_t sz; uint64_t align; uint32_t mtb; uint32_t pad; } mr;
        pGetBufReq(dev, bufs[i], &mr);
        struct { uint32_t sType; const void *pNext; uint64_t sz; uint32_t mti; uint32_t pad; } mai = {
            5, NULL, mr.sz < 4096 ? 4096 : mr.sz, hv_type, 0
        };
        if (pAllocMem(dev, &mai, NULL, &mems[i]) != 0) return 19;
        if (pBindBuf(dev, bufs[i], mems[i], 0) != 0) return 20;
        void *mp = NULL;
        if (pMapMem(dev, mems[i], 0, 4096, 0, &mp) != 0) return 21;
        ptrs[i] = (volatile uint32_t *)mp;
        memset((void *)mp, 0, 4096);
    }

    /* --- 3. Bug 2A: Back-to-back async vkQueueSubmit (s1->d1, write s2, s2->d2 without waiting f1) --- */
    /* s1=0, d1=1, s2=2, d2=3, s3_cpu=4 */
    ptrs[0][0] = 0x11111111U;
    ptrs[4][0] = 0x55555555U; /* untouched by GPU; must NEVER be overwritten on f1 wait! */
    void *cbs[2] = {NULL, NULL};
    struct { uint32_t sType; const void *pNext; uint64_t cp; uint32_t lvl; uint32_t cnt; } cbai = { 40, NULL, cpool, 0, 2 };
    if (pAllocCB(dev, &cbai, cbs) != 0) return 22;
    struct { uint32_t sType; const void *pNext; uint32_t f; const void *pi; } cbbi = { 42, NULL, 0, NULL };
    struct { uint64_t so; uint64_t dof; uint64_t sz; } reg = { 0, 0, 4096 };
    pBeginCB(cbs[0], &cbbi); pCmdCopy(cbs[0], bufs[0], bufs[1], 1, &reg); pEnd(cbs[0]);
    pBeginCB(cbs[1], &cbbi); pCmdCopy(cbs[1], bufs[2], bufs[3], 1, &reg); pEnd(cbs[1]);

    uint64_t f1 = 0, f2 = 0;
    struct { uint32_t sType; const void *pNext; uint32_t f; } fci = { 8, NULL, 0 };
    pCreateFence(dev, &fci, NULL, &f1);
    pCreateFence(dev, &fci, NULL, &f2);

    struct { uint32_t sType; const void *pNext; uint32_t wsc; const void *ws; const void *wm; uint32_t cbc; void *const *pcb; uint32_t ssc; const void *ss; } si1 = {
        4, NULL, 0, NULL, NULL, 1, &cbs[0], 0, NULL
    }, si2 = {
        4, NULL, 0, NULL, NULL, 1, &cbs[1], 0, NULL
    };
    if (pSubmit(queue, 1, &si1, f1) != 0) return 23;
    ptrs[2][0] = 0x22222222U; /* Written AFTER Submit #1 while Submit #1 is still pending! */
    if (pSubmit(queue, 1, &si2, f2) != 0) return 24;
    if (pWaitFences(dev, 1, &f1, 1, 10000000000ULL) != 0) return 25;
    if (ptrs[1][0] != 0x11111111U) { fprintf(stderr, "B2B_D1=0x%x\n", ptrs[1][0]); return 26; }
    if (ptrs[4][0] != 0x55555555U) { fprintf(stderr, "CPU_S3_CLOBBER=0x%x\n", ptrs[4][0]); return 27; }
    if (pWaitFences(dev, 1, &f2, 1, 10000000000ULL) != 0) return 28;
    if (ptrs[3][0] != 0x22222222U) { fprintf(stderr, "B2B_D2=0x%x\n", ptrs[3][0]); return 29; }

    /* --- 4. Bug 2B: Suballocated single VkDeviceMemory slab back-to-back async --- */
    uint64_t slab_mem = 0;
    struct { uint32_t sType; const void *pNext; uint64_t sz; uint32_t mti; uint32_t pad; } smai = { 5, NULL, 65536, hv_type, 0 };
    if (pAllocMem(dev, &smai, NULL, &slab_mem) != 0) return 30;
    void *smp = NULL;
    if (pMapMem(dev, slab_mem, 0, 65536, 0, &smp) != 0) return 31;
    memset(smp, 0, 65536);
    uint64_t sbufs[4];
    for (int i = 0; i < 4; i++) {
        struct { uint32_t sType; const void *pNext; uint32_t f; uint64_t sz; uint32_t u; uint32_t sm; uint32_t qfc; const void *qf; } sbci = {
            12, NULL, 0, 4096, 0x83U, 0, 0, NULL
        };
        pCreateBuf(dev, &sbci, NULL, &sbufs[i]);
        pBindBuf(dev, sbufs[i], slab_mem, (uint64_t)i * 4096ULL);
    }
    volatile uint32_t *sub0 = (volatile uint32_t *)((uint8_t *)smp + 0);
    volatile uint32_t *sub1 = (volatile uint32_t *)((uint8_t *)smp + 4096);
    volatile uint32_t *sub2 = (volatile uint32_t *)((uint8_t *)smp + 8192);
    volatile uint32_t *sub3 = (volatile uint32_t *)((uint8_t *)smp + 12288);
    *sub0 = 0xAAAAAAAAU;
    pResetFences(dev, 1, &f1); pResetFences(dev, 1, &f2);
    pBeginCB(cbs[0], &cbbi); pCmdCopy(cbs[0], sbufs[0], sbufs[1], 1, &reg); pEnd(cbs[0]);
    pBeginCB(cbs[1], &cbbi); pCmdCopy(cbs[1], sbufs[2], sbufs[3], 1, &reg); pEnd(cbs[1]);
    if (pSubmit(queue, 1, &si1, f1) != 0) return 32;
    *sub2 = 0xBBBBBBBBU;
    if (pSubmit(queue, 1, &si2, f2) != 0) return 33;
    /* Wait f2 FIRST (out-of-order wait)! */
    if (pWaitFences(dev, 1, &f2, 1, 10000000000ULL) != 0) return 34;
    if (pWaitFences(dev, 1, &f1, 1, 10000000000ULL) != 0) return 35;
    if (*sub1 != 0xAAAAAAAAU || *sub3 != 0xBBBBBBBBU) {
        fprintf(stderr, "SUBALLOC_FAIL d1=0x%x d2=0x%x\n", *sub1, *sub3);
        return 36;
    }

    /* --- 5. Bug 2C: Chained GPU->GPU dependency without fence in between --- */
    *sub0 = 0; *sub1 = 0;
    pResetFences(dev, 1, &f1);
    pBeginCB(cbs[0], &cbbi); pCmdFill(cbs[0], sbufs[0], 0, 4096, 0xCAFEBABEU); pEnd(cbs[0]);
    pBeginCB(cbs[1], &cbbi); pCmdCopy(cbs[1], sbufs[0], sbufs[1], 1, &reg); pEnd(cbs[1]);
    if (pSubmit(queue, 1, &si1, 0) != 0) return 37;     /* NULL fence #1 */
    if (pSubmit(queue, 1, &si2, f1) != 0) return 38;    /* fence #2 covers both in queue order! */
    if (pWaitFences(dev, 1, &f1, 1, 10000000000ULL) != 0) return 39;
    if (*sub1 != 0xCAFEBABEU) { fprintf(stderr, "CHAIN_FAIL sub1=0x%x\n", *sub1); return 40; }

    /* --- 6. Audit 4: Semaphore reuse (>256) + vkQueueSubmit2 sync before GetSemaphoreCounterValue --- */
    struct { uint32_t sType; const void *pNext; uint32_t t; uint64_t iv; } stci = { 1000207002U, NULL, 1 /* TIMELINE */, 0 };
    struct { uint32_t sType; const void *pNext; uint32_t flags; } sci = { 9, &stci, 0 };
    uint64_t keep_sem = 0;
    if (pCreateSem(dev, &sci, NULL, &keep_sem) != 0) return 41;
    for (int i = 0; i < 320; i++) {
        uint64_t ts = 0;
        if (pCreateSem(dev, &sci, NULL, &ts) != 0 || ts == keep_sem) {
            fprintf(stderr, "SEM_REUSE_FAIL i=%d ts=%llu keep=%llu\n", i, (unsigned long long)ts, (unsigned long long)keep_sem);
            return 42;
        }
        pDestroySem(dev, ts, NULL);
    }
    *sub0 = 0;
    pBeginCB(cbs[0], &cbbi); pCmdFill(cbs[0], sbufs[0], 0, 4096, 0x77778888U); pEnd(cbs[0]);
    struct { uint32_t sType; const void *pNext; void *cb; uint32_t dm; uint32_t pad; } cbi2 = { 1000314006U, NULL, cbs[0], 0, 0 };
    struct { uint32_t sType; const void *pNext; uint64_t sem; uint64_t val; uint64_t sm; uint32_t di; uint32_t pad; } ssi2 = { 1000314005U, NULL, keep_sem, 10ULL, 0, 0, 0 };
    struct { uint32_t sType; const void *pNext; uint32_t f; uint32_t wc; const void *ws; uint32_t cc; const void *cb; uint32_t sc; const void *ss; } sub2_info = {
        1000314004U, NULL, 0, 0, NULL, 1, &cbi2, 1, &ssi2
    };
    if (pSubmit2(queue, 1, &sub2_info, 0) != 0) return 43;
    uint64_t sval = 0;
    if (pGetSemVal(dev, keep_sem, &sval) != 0 || sval != 10ULL || *sub0 != 0x77778888U) {
        fprintf(stderr, "SUBMIT2_EARLY_SIGNAL_BUG val=%llu buf=0x%x\n", (unsigned long long)sval, *sub0);
        return 44;
    }
    pDestroySem(dev, keep_sem, NULL);

    /* --- 7. Audit 5: Slab allocator VMA count across 300 small VkDeviceMemory allocations --- */
    int vma_before = count_vmas();
    uint64_t slab_test_mems[300];
    int allocated = 0;
    struct { uint32_t sType; const void *pNext; uint64_t sz; uint32_t mti; uint32_t pad; } tiny_ai = { 5, NULL, 4096, hv_type, 0 };
    for (int i = 0; i < 300; i++) {
        if (pAllocMem(dev, &tiny_ai, NULL, &slab_test_mems[i]) != 0) break;
        allocated++;
    }
    int vma_after = count_vmas();
    for (int i = 0; i < allocated; i++) pFreeMem(dev, slab_test_mems[i], NULL);
    int vma_delta = vma_after - vma_before;
    if (allocated < 200 || vma_delta > 25) {
        fprintf(stderr, "SLAB_VMA_FAIL allocated=%d vma_delta=%d\n", allocated, vma_delta);
        return 45;
    }

    /* --- 8. Bug 2D: Back-to-back async compute CmdDispatch via DescriptorSets (ds1 & ds2) --- */
    uint32_t spv[256];
    uint32_t spvn = 0;
#define SO(o,c) spv[spvn++] = (((uint32_t)(c) << 16) | (o))
#define SU(v)   spv[spvn++] = (v)
    SU(0x07230203U); SU(0x00010000U); SU(0); SU(64); SU(0);
    SO(17,2); SU(1); SO(14,3); SU(0); SU(1);
    SO(15,6); SU(5); SU(4); SU(0x6e69616dU); SU(0); SU(14);
    SO(16,6); SU(4); SU(17); SU(64); SU(1); SU(1);
    SO(71,4); SU(14); SU(11); SU(28); SO(71,4); SU(15); SU(6); SU(4);
    SO(71,3); SU(16); SU(3); SO(72,5); SU(16); SU(0); SU(35); SU(0);
    for (uint32_t k = 0; k < 3; k++) { SO(71,4); SU(18+k); SU(34); SU(0); SO(71,4); SU(18+k); SU(33); SU(k); }
    SO(71,3); SU(21); SU(2); SO(72,5); SU(21); SU(0); SU(35); SU(0); SO(72,5); SU(21); SU(1); SU(35); SU(4);
    SO(19,2); SU(2); SO(33,3); SU(3); SU(2); SO(20,2); SU(5);
    SO(21,4); SU(6); SU(32); SU(0); SO(22,3); SU(7); SU(32); SO(23,4); SU(8); SU(6); SU(3);
    SO(32,4); SU(9); SU(1); SU(8); SO(32,4); SU(10); SU(1); SU(6);
    SO(43,4); SU(6); SU(11); SU(0); SO(43,4); SU(6); SU(12); SU(1); SO(59,4); SU(9); SU(14); SU(1);
    SO(29,3); SU(15); SU(7); SO(30,3); SU(16); SU(15); SO(32,4); SU(17); SU(2); SU(16);
    SO(59,4); SU(17); SU(18); SU(2); SO(59,4); SU(17); SU(19); SU(2); SO(59,4); SU(17); SU(20); SU(2);
    SO(30,4); SU(21); SU(6); SU(7); SO(32,4); SU(22); SU(9); SU(21); SO(59,4); SU(22); SU(23); SU(9);
    SO(32,4); SU(24); SU(9); SU(6); SO(32,4); SU(25); SU(9); SU(7); SO(32,4); SU(26); SU(2); SU(7);
    SO(54,5); SU(2); SU(4); SU(0); SU(3); SO(248,2); SU(30);
    SO(65,5); SU(10); SU(31); SU(14); SU(11); SO(61,4); SU(6); SU(32); SU(31);
    SO(65,5); SU(24); SU(33); SU(23); SU(11); SO(61,4); SU(6); SU(34); SU(33);
    SO(176,5); SU(5); SU(35); SU(32); SU(34); SO(247,3); SU(37); SU(0); SO(250,4); SU(35); SU(36); SU(37);
    SO(248,2); SU(36); SO(65,5); SU(25); SU(38); SU(23); SU(12); SO(61,4); SU(7); SU(39); SU(38);
    SO(65,6); SU(26); SU(40); SU(18); SU(11); SU(32); SO(61,4); SU(7); SU(41); SU(40);
    SO(65,6); SU(26); SU(42); SU(19); SU(11); SU(32); SO(61,4); SU(7); SU(43); SU(42);
    SO(133,5); SU(7); SU(44); SU(39); SU(41); SO(129,5); SU(7); SU(45); SU(44); SU(43);
    SO(65,6); SU(26); SU(46); SU(20); SU(11); SU(32); SO(62,3); SU(46); SU(45);
    SO(249,2); SU(37); SO(248,2); SU(37); SO(253,1); SO(56,1);
#undef SO
#undef SU
    uint64_t smod = 0, dsl = 0, play = 0, pipe = 0, dpool = 0;
    uint64_t dsets[2] = {0, 0};
    struct { uint32_t sType; const void *pNext; uint32_t f; size_t cs; const uint32_t *code; } smci = { 16, NULL, 0, spvn * 4, spv };
    if (pCreateSM(dev, &smci, NULL, &smod) != 0) return 46;
    struct { uint32_t b, t, c, sf; void *is; } bds[3] = { {0,7,1,0x20,0}, {1,7,1,0x20,0}, {2,7,1,0x20,0} };
    struct { uint32_t sType; const void *pNext; uint32_t f, bc; void *pb; } dslci = { 32, NULL, 0, 3, bds };
    if (pCreateDSL(dev, &dslci, NULL, &dsl) != 0) return 47;
    struct { uint32_t sf, off, sz; } pcr = { 0x20, 0, 8 };
    struct { uint32_t sType; const void *pNext; uint32_t f, slc; uint64_t *psl; uint32_t pcrc; void *ppcr; } plci = { 30, NULL, 0, 1, &dsl, 1, &pcr };
    if (pCreatePL(dev, &plci, NULL, &play) != 0) return 48;
    struct {
        uint32_t sType; const void *pNext; uint32_t f;
        struct { uint32_t sType; const void *pNext; uint32_t f, st; uint64_t mod; const char *nm; void *sp; } stage;
        uint64_t lay, base; int32_t bidx;
    } cpipe_ci = { 29, NULL, 0, { 18, NULL, 0, 0x20, smod, "main", NULL }, play, 0, -1 };
    if (pCreateCPipe(dev, 0, 1, &cpipe_ci, NULL, &pipe) != 0) return 49;
    struct { uint32_t t, c; } dps = { 7, 6 };
    struct { uint32_t sType; const void *pNext; uint32_t f, ms, psc; void *pps; } dpci = { 33, NULL, 0, 2, 1, &dps };
    if (pCreateDP(dev, &dpci, NULL, &dpool) != 0) return 50;
    uint64_t dsls2[2] = { dsl, dsl };
    struct { uint32_t sType; const void *pNext; uint64_t pool; uint32_t cnt; uint64_t *psl; } dsai = { 34, NULL, dpool, 2, dsls2 };
    if (pAllocDS(dev, &dsai, dsets) != 0) return 51;

    /* 6 buffers: dispatch 0 uses (0,1)->2; dispatch 1 uses (3,4)->5 (sbufs+bufs reused cleanly!) */
    /* Reuse bufs[0..4] + sbufs[0] -> ds0=(bufs[0],bufs[1],bufs[2]), ds1=(bufs[3],bufs[4],sbufs[0]) */
    uint64_t dbufs[6] = { bufs[0], bufs[1], bufs[2], bufs[3], bufs[4], sbufs[0] };
    float *dptrs[6] = { (float *)ptrs[0], (float *)ptrs[1], (float *)ptrs[2],
                        (float *)ptrs[3], (float *)ptrs[4], (float *)sub0 };
    struct { uint64_t b, o, r; } wbi[6];
    struct { uint32_t sType; const void *pNext; uint64_t ds; uint32_t b, ae, dc, dt; void *ii, *bi, *tb; } wds[6];
    for (uint32_t i = 0; i < 6; i++) {
        wbi[i].b = dbufs[i]; wbi[i].o = 0; wbi[i].r = 256;
        wds[i].sType = 35; wds[i].pNext = NULL; wds[i].ds = dsets[i / 3];
        wds[i].b = i % 3; wds[i].ae = 0; wds[i].dc = 1; wds[i].dt = 7;
        wds[i].ii = NULL; wds[i].bi = &wbi[i]; wds[i].tb = NULL;
    }
    pUpdateDS(dev, 6, wds, 0, NULL);

    struct { uint32_t n; float a; } pc = { 64, 2.0f };
    for (int i = 0; i < 64; i++) { dptrs[0][i] = 3.0f; dptrs[1][i] = 1.0f; dptrs[2][i] = 0.0f; } /* expect 2*3+1=7 */
    for (int i = 0; i < 64; i++) { dptrs[3][i] = 0.0f; dptrs[4][i] = 0.0f; dptrs[5][i] = 0.0f; }
    pResetFences(dev, 1, &f1); pResetFences(dev, 1, &f2);
    pBeginCB(cbs[0], &cbbi); pCmdBindPipe(cbs[0], 1, pipe); pCmdBindDS(cbs[0], 1, play, 0, 1, &dsets[0], 0, NULL);
    pCmdPush(cbs[0], play, 0x20, 0, 8, &pc); pCmdDispatch(cbs[0], 1, 1, 1); pEnd(cbs[0]);
    pBeginCB(cbs[1], &cbbi); pCmdBindPipe(cbs[1], 1, pipe); pCmdBindDS(cbs[1], 1, play, 0, 1, &dsets[1], 0, NULL);
    pCmdPush(cbs[1], play, 0x20, 0, 8, &pc); pCmdDispatch(cbs[1], 1, 1, 1); pEnd(cbs[1]);

    if (pSubmit(queue, 1, &si1, f1) != 0) return 52;
    /* Populate dispatch 1 inputs AFTER dispatch 0 submitted while dispatch 0 is in-flight! */
    for (int i = 0; i < 64; i++) { dptrs[3][i] = 5.0f; dptrs[4][i] = 4.0f; } /* expect 2*5+4=14 */
    if (pSubmit(queue, 1, &si2, f2) != 0) return 53;
    if (pWaitFences(dev, 1, &f1, 1, 10000000000ULL) != 0) return 54;
    if (pWaitFences(dev, 1, &f2, 1, 10000000000ULL) != 0) return 55;
    if (dptrs[2][0] != 7.0f || dptrs[5][0] != 14.0f) {
        fprintf(stderr, "DISPATCH_ASYNC_FAIL out0=%f out1=%f\n", dptrs[2][0], dptrs[5][0]);
        return 56;
    }

    pDevWaitIdle(dev);

    /* --- 9. Partial vkMapMemory/vkUnmapMemory range flush (Path 3 / Mali coherence) --- */
    uint64_t pmem = 0;
    struct { uint32_t sType; const void *pNext; uint64_t sz; uint32_t mti; uint32_t pad; } pmai = { 5, NULL, 16384, hv_type, 0 };
    if (pAllocMem(dev, &pmai, NULL, &pmem) != 0) return 57;
    void *pmp = NULL;
    if (pMapMem(dev, pmem, 0, UINT64_MAX, 0, &pmp) != 0) return 58;
    memset(pmp, 0xAA, 16384);
    pUnmapMem(dev, pmem);

    void *pmid = NULL;
    if (pMapMem(dev, pmem, 4096, 4096, 0, &pmid) != 0) return 59;
    memset(pmid, 0xBB, 4096);
    if (force_staged) {
        /* Poison local staging bytes outside [4096..8192); partial Unmap flush MUST NOT push them! */
        memset((uint8_t *)pmid - 4096, 0xCC, 4096);
        memset((uint8_t *)pmid + 4096, 0xCC, 4096);
    }
    pUnmapMem(dev, pmem);

    struct { uint32_t sType; const void *pNext; uint64_t memory; uint64_t offset; uint64_t size; } inv_rng = {
        6, NULL, pmem, 0, UINT64_MAX
    };
    if (pInvalMem && pInvalMem(dev, 1, &inv_rng) != 0) return 60;
    if (pMapMem(dev, pmem, 0, UINT64_MAX, 0, &pmp) != 0) return 61;
    const uint8_t *pb = (const uint8_t *)pmp;
    for (size_t i = 0; i < 4096; i++) {
        if (pb[i] != 0xAA) { fprintf(stderr, "PARTIAL_FLUSH_UNDERFLOW at %zu: 0x%02x\n", i, pb[i]); return 62; }
    }
    for (size_t i = 4096; i < 8192; i++) {
        if (pb[i] != 0xBB) { fprintf(stderr, "PARTIAL_FLUSH_MISS at %zu: 0x%02x\n", i, pb[i]); return 63; }
    }
    for (size_t i = 8192; i < 16384; i++) {
        if (pb[i] != 0xAA) { fprintf(stderr, "PARTIAL_FLUSH_OVERFLOW at %zu: 0x%02x\n", i, pb[i]); return 64; }
    }
    pUnmapMem(dev, pmem);

    /* Test VK_WHOLE_SIZE from non-zero offset [8192..16384) */
    if (pMapMem(dev, pmem, 8192, UINT64_MAX, 0, &pmid) != 0) return 65;
    memset(pmid, 0xDD, 8192);
    pUnmapMem(dev, pmem);
    if (pInvalMem && pInvalMem(dev, 1, &inv_rng) != 0) return 66;
    if (pMapMem(dev, pmem, 0, UINT64_MAX, 0, &pmp) != 0) return 67;
    pb = (const uint8_t *)pmp;
    if (pb[4095] != 0xAA || pb[4096] != 0xBB || pb[8192] != 0xDD || pb[16383] != 0xDD) {
        fprintf(stderr, "PARTIAL_WHOLE_SIZE_FAIL %02x %02x %02x %02x\n", pb[4095], pb[4096], pb[8192], pb[16383]);
        return 68;
    }
    pUnmapMem(dev, pmem);
    pFreeMem(dev, pmem, NULL);

    pDestroyDP(dev, dpool, NULL); pDestroyPipe(dev, pipe, NULL);
    pDestroyPL(dev, play, NULL); pDestroyDSL(dev, dsl, NULL); pDestroySM(dev, smod, NULL);
    for (int i = 0; i < 4; i++) pDestroyBuf(dev, sbufs[i], NULL);
    pUnmapMem(dev, slab_mem); pFreeMem(dev, slab_mem, NULL);
    pDestroyFence(dev, f1, NULL); pDestroyFence(dev, f2, NULL);
    pFreeCB(dev, cpool, 2, cbs);
    pDestroyCP(dev, cpool, NULL);
    for (int i = 0; i < 5; i++) { pDestroyBuf(dev, bufs[i], NULL); pUnmapMem(dev, mems[i]); pFreeMem(dev, mems[i], NULL); }
    pDestroyDevice(dev, NULL);
    pDestroyInstance(inst, NULL);
    dlclose(lib);

    printf("GPU_ABI_ASYNC_OK host_api=%u.%u.%u allocs=%d vma_delta=%d fp16=%u int8=%u\n",
           host_api >> 22, (host_api >> 12) & 0x3ffU, host_api & 0xfffU,
           allocated, vma_delta, f16i8.fp16, f16i8.int8);
    return 0;
}
"""


@unittest.skipUnless(_can_start_vgpud() and _has_cc(), "requires Vulkan device and C compiler")
class GpuAbiAsyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_gpu_abi_"))
        src = cls.td / "gpu_abi_test.c"
        src.write_text(GPU_TEST_C, encoding="utf-8")
        cls.bin = cls.td / "gpu_abi_test"
        cc = _has_cc()
        subprocess.check_call([cc, "-O2", "-Wall", "-Wextra", str(src), "-ldl", "-o", str(cls.bin)])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_mode(self, force_staged: bool):
        sock = self.td / f"vgpu_{'staged' if force_staged else 'default'}.sock"
        if sock.exists():
            sock.unlink()
        env = os.environ.copy()
        if force_staged:
            env["VGPU_FORCE_STAGED"] = "1"
        else:
            env.pop("VGPU_FORCE_STAGED", None)
        vg = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock), "--max-vram-mb", "512"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        try:
            for _ in range(40):
                if sock.exists():
                    break
                if vg.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(sock.exists(), f"vgpud failed to start: {vg.stderr.read() if vg.poll() is not None else ''}")
            cenv = env.copy()
            cenv["VROOT_VGPU_SOCK"] = str(sock)
            res = subprocess.run([str(self.bin), str(ICD_SO), "1" if force_staged else "0"], capture_output=True, text=True, timeout=30, env=cenv)
            self.assertEqual(res.returncode, 0, msg=f"force_staged={force_staged} stdout={res.stdout} stderr={res.stderr}")
            self.assertIn("GPU_ABI_ASYNC_OK", res.stdout, res.stdout)
        finally:
            vg.terminate()
            try:
                vg.wait(timeout=3)
            except subprocess.TimeoutExpired:
                vg.kill()
            if vg.stdout:
                vg.stdout.close()
            if vg.stderr:
                vg.stderr.close()

    def test_zero_copy_default_abi_and_async(self):
        self._run_mode(force_staged=False)

    def test_path3_staged_memfd_async_and_abi(self):
        self._run_mode(force_staged=True)


if __name__ == "__main__":
    unittest.main()
