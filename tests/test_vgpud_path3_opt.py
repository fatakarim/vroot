#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Tests for PR #43 Path 3 & vgpud sync optimizations, guardrails, and slab pool."""
import os
import shutil
import socket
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

from scripts import vgpud_trace  # noqa: E402

VGPUD_BIN = REPO_ROOT / "vgpud"
ICD_SO = REPO_ROOT / "libvulkan_vroot.so"

OPT_TEST_C = r"""
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "vgpu_proto.h"

static void build_saxpy_spv(uint32_t *spv, size_t *n_out, int mode) {
    /* mode 0: C[i] = alpha*A[i] + B[i]
       mode 1: C[i] = C[i] + A[i] (read-modify-write on C)
       mode 2: if (i < N/2) C[i] = alpha*A[i] + B[i] (partial write on C) */
    size_t spvn = 0;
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
    if (mode == 2) {
        SO(195,5); SU(6); SU(50); SU(34); SU(12); /* OpShiftRightLogical N >> 1 */
        SO(176,5); SU(5); SU(35); SU(32); SU(50);
    } else {
        SO(176,5); SU(5); SU(35); SU(32); SU(34);
    }
    SO(247,3); SU(37); SU(0); SO(250,4); SU(35); SU(36); SU(37);
    SO(248,2); SU(36);
    SO(65,5); SU(25); SU(38); SU(23); SU(12); SO(61,4); SU(7); SU(39); SU(38);
    SO(65,6); SU(26); SU(40); SU(18); SU(11); SU(32); SO(61,4); SU(7); SU(41); SU(40);
    SO(65,6); SU(26); SU(42); SU(19); SU(11); SU(32); SO(61,4); SU(7); SU(43); SU(42);
    SO(65,6); SU(26); SU(46); SU(20); SU(11); SU(32);
    if (mode == 1) {
        SO(61,4); SU(7); SU(47); SU(46);
        SO(129,5); SU(7); SU(45); SU(47); SU(41);
    } else {
        SO(133,5); SU(7); SU(44); SU(39); SU(41); SO(129,5); SU(7); SU(45); SU(44); SU(43);
    }
    SO(62,3); SU(46); SU(45);
    SO(249,2); SU(37); SO(248,2); SU(37); SO(253,1); SO(56,1);
#undef SO
#undef SU
    *n_out = spvn;
}

static void build_extinst_modf_spv(uint32_t *spv, size_t *n_out) {
    /* GLSL.std.450 Modf(A[i], out I[i]) with NO OpStore on binding 1 */
    size_t spvn = 0;
#define SO(o,c) spv[spvn++] = (((uint32_t)(c) << 16) | (o))
#define SU(v)   spv[spvn++] = (v)
    SU(0x07230203U); SU(0x00010000U); SU(0); SU(64); SU(0);
    SO(17,2); SU(1);
    SO(11,6); SU(1); SU(0x4c534c47U); SU(0x6474732eU); SU(0x3035342eU); SU(0x00000000U);
    SO(14,3); SU(0); SU(1);
    SO(15,6); SU(5); SU(4); SU(0x6e69616dU); SU(0); SU(14);
    SO(16,6); SU(4); SU(17); SU(64); SU(1); SU(1);
    SO(71,4); SU(14); SU(11); SU(28); SO(71,4); SU(15); SU(6); SU(4);
    SO(71,3); SU(16); SU(3); SO(72,5); SU(16); SU(0); SU(35); SU(0);
    for (uint32_t k = 0; k < 2; k++) { SO(71,4); SU(18+k); SU(34); SU(0); SO(71,4); SU(18+k); SU(33); SU(k); }
    SO(71,3); SU(21); SU(2); SO(72,5); SU(21); SU(0); SU(35); SU(0);
    SO(19,2); SU(2); SO(33,3); SU(3); SU(2); SO(20,2); SU(5);
    SO(21,4); SU(6); SU(32); SU(0); SO(22,3); SU(7); SU(32); SO(23,4); SU(8); SU(6); SU(3);
    SO(32,4); SU(9); SU(1); SU(8); SO(32,4); SU(10); SU(1); SU(6);
    SO(43,4); SU(6); SU(11); SU(0); SO(59,4); SU(9); SU(14); SU(1);
    SO(29,3); SU(15); SU(7); SO(30,3); SU(16); SU(15); SO(32,4); SU(17); SU(2); SU(16);
    SO(59,4); SU(17); SU(18); SU(2); SO(59,4); SU(17); SU(19); SU(2);
    SO(30,3); SU(21); SU(6); SO(32,4); SU(22); SU(9); SU(21); SO(59,4); SU(22); SU(23); SU(9);
    SO(32,4); SU(24); SU(9); SU(6); SO(32,4); SU(26); SU(2); SU(7);
    SO(54,5); SU(2); SU(4); SU(0); SU(3); SO(248,2); SU(30);
    SO(65,5); SU(10); SU(31); SU(14); SU(11); SO(61,4); SU(6); SU(32); SU(31);
    SO(65,5); SU(24); SU(33); SU(23); SU(11); SO(61,4); SU(6); SU(34); SU(33);
    SO(176,5); SU(5); SU(35); SU(32); SU(34);
    SO(247,3); SU(37); SU(0); SO(250,4); SU(35); SU(36); SU(37);
    SO(248,2); SU(36);
    SO(65,6); SU(26); SU(40); SU(18); SU(11); SU(32); SO(61,4); SU(7); SU(41); SU(40);
    SO(65,6); SU(26); SU(42); SU(19); SU(11); SU(32);
    SO(12,7); SU(7); SU(43); SU(1); SU(35); SU(41); SU(42);
    SO(249,2); SU(37); SO(248,2); SU(37); SO(253,1); SO(56,1);
#undef SO
#undef SU
    *n_out = spvn;
}

struct vk_ctx {
    void *lib;
    void *inst;
    void *pd;
    void *dev;
    void *q;
    struct { uint32_t mtc; struct { uint32_t flags; uint32_t heap; } mt[32]; uint32_t mhc; struct { uint64_t sz; uint32_t fl; uint32_t pad; } mh[16]; } mp;
    void *(*gipa)(void *, const char *);
    void *(*gdpa)(void *, const char *);
    void (*di)(void *, const void *);
    void (*dd)(void *, const void *);
    int32_t (*cb)(void *, const void *, const void *, uint64_t *);
    void (*db)(void *, uint64_t, const void *);
    void (*gbmr)(void *, uint64_t, void *);
    int32_t (*am)(void *, const void *, const void *, uint64_t *);
    void (*fm)(void *, uint64_t, const void *);
    int32_t (*bbm)(void *, uint64_t, uint64_t, uint64_t);
    int32_t (*mm)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **);
    void (*um)(void *, uint64_t);
    int32_t (*fmmr)(void *, uint32_t, const void *);
    int32_t (*immr)(void *, uint32_t, const void *);
    int32_t (*csm)(void *, const void *, const void *, uint64_t *);
    void (*dsm)(void *, uint64_t, const void *);
    int32_t (*cdsl)(void *, const void *, const void *, uint64_t *);
    void (*ddsl)(void *, uint64_t, const void *);
    int32_t (*cpl)(void *, const void *, const void *, uint64_t *);
    void (*dpl)(void *, uint64_t, const void *);
    int32_t (*ccp)(void *, uint64_t, uint32_t, const void *, const void *, uint64_t *);
    void (*dp)(void *, uint64_t, const void *);
    int32_t (*cdp)(void *, const void *, const void *, uint64_t *);
    void (*ddp)(void *, uint64_t, const void *);
    int32_t (*ads)(void *, const void *, uint64_t *);
    void (*uds)(void *, uint32_t, const void *, uint32_t, const void *);
    int32_t (*ccpool)(void *, const void *, const void *, uint64_t *);
    void (*dcpool)(void *, uint64_t, const void *);
    int32_t (*acb)(void *, const void *, void **);
    int32_t (*bcb)(void *, const void *);
    int32_t (*ecb)(void *);
    void (*cbp)(void *, uint32_t, uint64_t);
    void (*cbds)(void *, uint32_t, uint64_t, uint32_t, uint32_t, const uint64_t *, uint32_t, const uint32_t *);
    void (*cpc)(void *, uint64_t, uint32_t, uint32_t, uint32_t, const void *);
    void (*cdisp)(void *, uint32_t, uint32_t, uint32_t);
    int32_t (*cf)(void *, const void *, const void *, uint64_t *);
    void (*df)(void *, uint64_t, const void *);
    int32_t (*rf)(void *, uint32_t, const uint64_t *);
    int32_t (*wf)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t);
    int32_t (*qs)(void *, uint32_t, const void *, uint64_t);
};

static int vk_ctx_init(struct vk_ctx *c, const char *icd_path) {
    memset(c, 0, sizeof(*c));
    c->lib = dlopen(icd_path, RTLD_NOW);
    if (!c->lib) return 1;
    c->gipa = dlsym(c->lib, "vk_icdGetInstanceProcAddr");
    if (!c->gipa) return 2;
    int32_t (*ci)(const void *, const void *, void **) = c->gipa(NULL, "vkCreateInstance");
    if (!ci || ci(NULL, NULL, &c->inst) != 0 || !c->inst) return 3;
    int32_t (*epd)(void *, uint32_t *, void **) = c->gipa(c->inst, "vkEnumeratePhysicalDevices");
    void (*gpm)(void *, void *) = c->gipa(c->inst, "vkGetPhysicalDeviceMemoryProperties");
    int32_t (*cd)(void *, const void *, const void *, void **) = c->gipa(c->inst, "vkCreateDevice");
    c->gdpa = c->gipa(c->inst, "vkGetDeviceProcAddr");
    c->di = c->gipa(c->inst, "vkDestroyInstance");
    uint32_t cnt = 1;
    if (epd(c->inst, &cnt, &c->pd) != 0 || cnt != 1 || !c->pd) return 4;
    gpm(c->pd, &c->mp);
    float prio = 1.0f;
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qfi; uint32_t qc; float *p; } dqci = { 2, 0, 0, 0, 1, &prio };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qcc; void *qci; uint32_t lc; void *ll; uint32_t ec; void *ee; void *ft; } dci = { 3, 0, 0, 1, &dqci, 0, 0, 0, 0, 0 };
    if (cd(c->pd, &dci, NULL, &c->dev) != 0 || !c->dev) return 5;
    void (*gdq)(void *, uint32_t, uint32_t, void **) = c->gdpa(c->dev, "vkGetDeviceQueue");
    gdq(c->dev, 0, 0, &c->q);
    c->dd = c->gdpa(c->dev, "vkDestroyDevice");
    c->cb = c->gdpa(c->dev, "vkCreateBuffer");
    c->db = c->gdpa(c->dev, "vkDestroyBuffer");
    c->gbmr = c->gdpa(c->dev, "vkGetBufferMemoryRequirements");
    c->am = c->gdpa(c->dev, "vkAllocateMemory");
    c->fm = c->gdpa(c->dev, "vkFreeMemory");
    c->bbm = c->gdpa(c->dev, "vkBindBufferMemory");
    c->mm = c->gdpa(c->dev, "vkMapMemory");
    c->um = c->gdpa(c->dev, "vkUnmapMemory");
    c->fmmr = c->gdpa(c->dev, "vkFlushMappedMemoryRanges");
    c->immr = c->gdpa(c->dev, "vkInvalidateMappedMemoryRanges");
    c->csm = c->gdpa(c->dev, "vkCreateShaderModule");
    c->dsm = c->gdpa(c->dev, "vkDestroyShaderModule");
    c->cdsl = c->gdpa(c->dev, "vkCreateDescriptorSetLayout");
    c->ddsl = c->gdpa(c->dev, "vkDestroyDescriptorSetLayout");
    c->cpl = c->gdpa(c->dev, "vkCreatePipelineLayout");
    c->dpl = c->gdpa(c->dev, "vkDestroyPipelineLayout");
    c->ccp = c->gdpa(c->dev, "vkCreateComputePipelines");
    c->dp = c->gdpa(c->dev, "vkDestroyPipeline");
    c->cdp = c->gdpa(c->dev, "vkCreateDescriptorPool");
    c->ddp = c->gdpa(c->dev, "vkDestroyDescriptorPool");
    c->ads = c->gdpa(c->dev, "vkAllocateDescriptorSets");
    c->uds = c->gdpa(c->dev, "vkUpdateDescriptorSets");
    c->ccpool = c->gdpa(c->dev, "vkCreateCommandPool");
    c->dcpool = c->gdpa(c->dev, "vkDestroyCommandPool");
    c->acb = c->gdpa(c->dev, "vkAllocateCommandBuffers");
    c->bcb = c->gdpa(c->dev, "vkBeginCommandBuffer");
    c->ecb = c->gdpa(c->dev, "vkEndCommandBuffer");
    c->cbp = c->gdpa(c->dev, "vkCmdBindPipeline");
    c->cbds = c->gdpa(c->dev, "vkCmdBindDescriptorSets");
    c->cpc = c->gdpa(c->dev, "vkCmdPushConstants");
    c->cdisp = c->gdpa(c->dev, "vkCmdDispatch");
    c->cf = c->gdpa(c->dev, "vkCreateFence");
    c->df = c->gdpa(c->dev, "vkDestroyFence");
    c->rf = c->gdpa(c->dev, "vkResetFences");
    c->wf = c->gdpa(c->dev, "vkWaitForFences");
    c->qs = c->gdpa(c->dev, "vkQueueSubmit");
    return 0;
}

static void vk_ctx_fini(struct vk_ctx *c) {
    c->dd(c->dev, NULL);
    c->di(c->inst, NULL);
    dlclose(c->lib);
}

static uint32_t find_mem(const struct vk_ctx *c, uint32_t bits, uint32_t req, uint32_t forbid) {
    for (uint32_t i = 0; i < c->mp.mtc; i++) {
        uint32_t fl = c->mp.mt[i].flags;
        if ((bits & (1U << i)) && ((fl & req) == req) && ((fl & forbid) == 0)) return i;
    }
    return 0xFFFFFFFFU;
}

static int run_persistent_coherent(const char *icd_path) {
    struct vk_ctx c;
    if (vk_ctx_init(&c, icd_path) != 0) return 10;
    const uint32_t N = 4096;
    const uint64_t bytes = (uint64_t)N * sizeof(float);
    uint64_t bufs[3] = {0}, mems[3] = {0};
    float *ptrs[3] = {0};
    uint32_t midx = 0xFFFFFFFFU;
    for (int i = 0; i < 3; i++) {
        struct { uint32_t sType; void *pNext; uint32_t f; uint64_t sz; uint32_t u; uint32_t sm; uint32_t qfc; void *qfi; } bci = { 12, 0, 0, bytes, 0x20, 0, 0, 0 };
        if (c.cb(c.dev, &bci, NULL, &bufs[i]) != 0) return 11;
        struct { uint64_t sz; uint64_t al; uint32_t bits; uint32_t pad; } mr = {0};
        c.gbmr(c.dev, bufs[i], &mr);
        if (midx == 0xFFFFFFFFU) midx = find_mem(&c, mr.bits, 0x6U, 0U);
        if (midx == 0xFFFFFFFFU) midx = find_mem(&c, mr.bits, 0x2U, 0U);
        if (midx == 0xFFFFFFFFU) return 12;
        struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } mai = { 5, 0, mr.sz, midx, 0 };
        if (c.am(c.dev, &mai, NULL, &mems[i]) != 0) return 13;
        if (c.bbm(c.dev, bufs[i], mems[i], 0) != 0) return 14;
        void *p = NULL;
        if (c.mm(c.dev, mems[i], 0, bytes, 0, &p) != 0 || !p) return 15;
        ptrs[i] = (float *)p;
    }

    uint64_t dsl = 0, play = 0, dpool = 0, dset = 0, cpool = 0, fence = 0;
    struct { uint32_t b, t, c, sf; void *is; } bds[3] = { {0,7,1,0x20,0}, {1,7,1,0x20,0}, {2,7,1,0x20,0} };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t bc; void *pb; } dslci = { 32, 0, 0, 3, bds };
    if (c.cdsl(c.dev, &dslci, NULL, &dsl) != 0) return 16;
    struct { uint32_t sf, off, sz; } pcr = { 0x20, 0, 8 };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t slc; uint64_t *psl; uint32_t pcrc; void *ppcr; } plci = { 30, 0, 0, 1, &dsl, 1, &pcr };
    if (c.cpl(c.dev, &plci, NULL, &play) != 0) return 17;
    struct { uint32_t t, c; } dps = { 7, 3 };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t ms; uint32_t psc; void *pps; } dpci = { 33, 0, 0, 1, 1, &dps };
    if (c.cdp(c.dev, &dpci, NULL, &dpool) != 0) return 18;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t cnt; uint64_t *psl; } dsai = { 34, 0, dpool, 1, &dsl };
    if (c.ads(c.dev, &dsai, &dset) != 0) return 19;
    struct { uint64_t b, o, r; } wbi[3];
    struct { uint32_t sType; void *pNext; uint64_t ds; uint32_t b, ae, dc, dt; void *ii, *bi, *tb; } wds[3];
    for (uint32_t i = 0; i < 3; i++) {
        wbi[i].b = bufs[i]; wbi[i].o = 0; wbi[i].r = bytes;
        wds[i].sType = 35; wds[i].pNext = 0; wds[i].ds = dset; wds[i].b = i; wds[i].ae = 0;
        wds[i].dc = 1; wds[i].dt = 7; wds[i].ii = 0; wds[i].bi = &wbi[i]; wds[i].tb = 0;
    }
    c.uds(c.dev, 3, wds, 0, NULL);

    uint64_t smods[3] = {0}, pipes[3] = {0};
    for (int m = 0; m < 3; m++) {
        uint32_t spv[256]; size_t spvn = 0; build_saxpy_spv(spv, &spvn, m);
        struct { uint32_t sType; void *pNext; uint32_t f; size_t cs; const uint32_t *code; } smci = { 16, 0, 0, spvn * 4, spv };
        if (c.csm(c.dev, &smci, NULL, &smods[m]) != 0) return 20 + m;
        struct { uint32_t sType; void *pNext; uint32_t f; struct { uint32_t sType; void *pNext; uint32_t f; uint32_t st; uint64_t mod; const char *nm; void *sp; } stage; uint64_t lay; uint64_t base; int32_t bidx; } cpci = { 29, 0, 0, { 18, 0, 0, 0x20, smods[m], "main", 0 }, play, 0, -1 };
        if (c.ccp(c.dev, 0, 1, &cpci, NULL, &pipes[m]) != 0) return 23 + m;
    }

    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t qfi; } cp_ci = { 39, 0, 2, 0 };
    if (c.ccpool(c.dev, &cp_ci, NULL, &cpool) != 0) return 26;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t lvl; uint32_t cnt; } cb_ai = { 40, 0, cpool, 0, 1 };
    void *cmdb = NULL; if (c.acb(c.dev, &cb_ai, &cmdb) != 0) return 27;
    struct { uint32_t sType; void *pNext; uint32_t f; } f_ci = { 8, 0, 0 };
    if (c.cf(c.dev, &f_ci, NULL, &fence) != 0) return 28;
    struct { uint32_t sType; void *pNext; uint32_t f; void *inh; } cb_bi = { 42, 0, 1, 0 };
    struct { uint32_t sType; void *pNext; uint32_t wsc; void *ws, *wd; uint32_t cbc; void **cbs; uint32_t ssc; void *ss; } subi = { 4, 0, 0, 0, 0, 1, &cmdb, 0, 0 };

    /* (a) 5 iterations SAXPY persistently mapped HOST_COHERENT */
    for (int it = 0; it < 5; it++) {
        float base = (float)(it + 1);
        for (uint32_t i = 0; i < N; i++) {
            ptrs[0][i] = base + (float)(i % 16) * 0.25f;
            ptrs[1][i] = (float)(it * 2 + 1);
            ptrs[2][i] = -999.0f;
        }
        struct { uint32_t n; float alpha; } pc = { N, 2.0f };
        if (c.bcb(cmdb, &cb_bi) != 0) return 29;
        c.cbp(cmdb, 1, pipes[0]); c.cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
        c.cpc(cmdb, play, 0x20, 0, sizeof(pc), &pc); c.cdisp(cmdb, (N + 63) / 64, 1, 1);
        if (c.ecb(cmdb) != 0) return 30;
        if (it > 0 && c.rf(c.dev, 1, &fence) != 0) return 31;
        if (c.qs(c.q, 1, &subi, fence) != 0) return 32;
        if (c.wf(c.dev, 1, &fence, 1, 10000000000ULL) != 0) return 33;
        for (uint32_t i = 0; i < N; i++) {
            float exp = 2.0f * ptrs[0][i] + ptrs[1][i];
            if (fabsf(ptrs[2][i] - exp) > 1e-4f) {
                fprintf(stderr, "PERSIST_SAXPY_STALE it=%d i=%u got=%f exp=%f\n", it, i, ptrs[2][i], exp);
                return 34;
            }
        }
    }

    /* (b) Read-modify-write C[i] += A[i] on persistently mapped C */
    for (uint32_t i = 0; i < N; i++) { ptrs[0][i] = 3.0f; ptrs[2][i] = 10.0f + (float)(i & 7); }
    {
        struct { uint32_t n; float alpha; } pc = { N, 1.0f };
        c.bcb(cmdb, &cb_bi); c.cbp(cmdb, 1, pipes[1]); c.cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
        c.cpc(cmdb, play, 0x20, 0, sizeof(pc), &pc); c.cdisp(cmdb, (N + 63) / 64, 1, 1); c.ecb(cmdb);
        c.rf(c.dev, 1, &fence);
        if (c.qs(c.q, 1, &subi, fence) != 0 || c.wf(c.dev, 1, &fence, 1, 10000000000ULL) != 0) return 35;
        for (uint32_t i = 0; i < N; i++) {
            float exp = 13.0f + (float)(i & 7);
            if (fabsf(ptrs[2][i] - exp) > 1e-4f) {
                fprintf(stderr, "RMW_STALE i=%u got=%f exp=%f\n", i, ptrs[2][i], exp);
                return 36;
            }
        }
    }

    /* (c) Partial write (i < N/2): upper half CPU writes must survive! */
    for (uint32_t i = 0; i < N; i++) {
        ptrs[0][i] = 4.0f; ptrs[1][i] = 5.0f;
        ptrs[2][i] = (i >= N / 2) ? 777.0f : 0.0f;
    }
    {
        struct { uint32_t n; float alpha; } pc = { N, 2.0f };
        c.bcb(cmdb, &cb_bi); c.cbp(cmdb, 1, pipes[2]); c.cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
        c.cpc(cmdb, play, 0x20, 0, sizeof(pc), &pc); c.cdisp(cmdb, (N + 63) / 64, 1, 1); c.ecb(cmdb);
        c.rf(c.dev, 1, &fence);
        if (c.qs(c.q, 1, &subi, fence) != 0 || c.wf(c.dev, 1, &fence, 1, 10000000000ULL) != 0) return 37;
        for (uint32_t i = 0; i < N; i++) {
            float exp = (i < N / 2) ? 13.0f : 777.0f;
            if (fabsf(ptrs[2][i] - exp) > 1e-4f) {
                fprintf(stderr, "PARTIAL_WRITE_CLOBBER i=%u got=%f exp=%f\n", i, ptrs[2][i], exp);
                return 38;
            }
        }
    }

    c.df(c.dev, fence, NULL); c.dcpool(c.dev, cpool, NULL); c.ddp(c.dev, dpool, NULL);
    for (int m = 0; m < 3; m++) { c.dp(c.dev, pipes[m], NULL); c.dsm(c.dev, smods[m], NULL); }
    c.dpl(c.dev, play, NULL); c.ddsl(c.dev, dsl, NULL);
    for (int i = 0; i < 3; i++) { c.db(c.dev, bufs[i], NULL); c.um(c.dev, mems[i]); c.fm(c.dev, mems[i], NULL); }
    vk_ctx_fini(&c);
    printf("PERSISTENT_COHERENT_OK\n");
    return 0;
}

static int run_unmapped_and_noncoherent(const char *icd_path, int test_noncoherent) {
    struct vk_ctx c;
    if (vk_ctx_init(&c, icd_path) != 0) return 10;
    const uint32_t N = 4096;
    const uint64_t bytes = (uint64_t)N * sizeof(float);
    uint64_t bufs[3] = {0}, mems[3] = {0};
    uint32_t midx = 0xFFFFFFFFU;
    for (int i = 0; i < 3; i++) {
        struct { uint32_t sType; void *pNext; uint32_t f; uint64_t sz; uint32_t u; uint32_t sm; uint32_t qfc; void *qfi; } bci = { 12, 0, 0, bytes, 0x20, 0, 0, 0 };
        if (c.cb(c.dev, &bci, NULL, &bufs[i]) != 0) return 11;
        struct { uint64_t sz; uint64_t al; uint32_t bits; uint32_t pad; } mr = {0};
        c.gbmr(c.dev, bufs[i], &mr);
        if (midx == 0xFFFFFFFFU) midx = find_mem(&c, mr.bits, 0x6U, 0U);
        if (midx == 0xFFFFFFFFU) midx = find_mem(&c, mr.bits, 0x2U, 0U);
        if (midx == 0xFFFFFFFFU) return 12;
        struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } mai = { 5, 0, mr.sz, midx, 0 };
        if (c.am(c.dev, &mai, NULL, &mems[i]) != 0) return 13;
        if (c.bbm(c.dev, bufs[i], mems[i], 0) != 0) return 14;
    }
    /* Map A, B once, initialize, unmap BEFORE submitting 5x; leave WO output C unmapped until final read! */
    for (int i = 0; i < 2; i++) {
        void *p = NULL;
        if (c.mm(c.dev, mems[i], 0, bytes, 0, &p) != 0 || !p) return 15;
        float *fp = (float *)p;
        for (uint32_t k = 0; k < N; k++) {
            fp[k] = (i == 0) ? (float)(k % 16) : 1.5f;
        }
        c.um(c.dev, mems[i]);
    }

    uint32_t spv[256]; size_t spvn = 0; build_saxpy_spv(spv, &spvn, 0);
    struct { uint32_t sType; void *pNext; uint32_t f; size_t cs; const uint32_t *code; } smci = { 16, 0, 0, spvn * 4, spv };
    uint64_t smod = 0, dsl = 0, play = 0, pipe = 0, dpool = 0, dset = 0, cpool = 0, fence = 0;
    if (c.csm(c.dev, &smci, NULL, &smod) != 0) return 16;
    struct { uint32_t b, t, c, sf; void *is; } bds[3] = { {0,7,1,0x20,0}, {1,7,1,0x20,0}, {2,7,1,0x20,0} };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t bc; void *pb; } dslci = { 32, 0, 0, 3, bds };
    if (c.cdsl(c.dev, &dslci, NULL, &dsl) != 0) return 17;
    struct { uint32_t sf, off, sz; } pcr = { 0x20, 0, 8 };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t slc; uint64_t *psl; uint32_t pcrc; void *ppcr; } plci = { 30, 0, 0, 1, &dsl, 1, &pcr };
    if (c.cpl(c.dev, &plci, NULL, &play) != 0) return 18;
    struct { uint32_t sType; void *pNext; uint32_t f; struct { uint32_t sType; void *pNext; uint32_t f; uint32_t st; uint64_t mod; const char *nm; void *sp; } stage; uint64_t lay; uint64_t base; int32_t bidx; } cpci = { 29, 0, 0, { 18, 0, 0, 0x20, smod, "main", 0 }, play, 0, -1 };
    if (c.ccp(c.dev, 0, 1, &cpci, NULL, &pipe) != 0) return 19;
    struct { uint32_t t, c; } dps = { 7, 3 };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t ms; uint32_t psc; void *pps; } dpci = { 33, 0, 0, 1, 1, &dps };
    if (c.cdp(c.dev, &dpci, NULL, &dpool) != 0) return 20;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t cnt; uint64_t *psl; } dsai = { 34, 0, dpool, 1, &dsl };
    if (c.ads(c.dev, &dsai, &dset) != 0) return 21;
    struct { uint64_t b, o, r; } wbi[3];
    struct { uint32_t sType; void *pNext; uint64_t ds; uint32_t b, ae, dc, dt; void *ii, *bi, *tb; } wds[3];
    for (uint32_t i = 0; i < 3; i++) {
        wbi[i].b = bufs[i]; wbi[i].o = 0; wbi[i].r = bytes;
        wds[i].sType = 35; wds[i].pNext = 0; wds[i].ds = dset; wds[i].b = i; wds[i].ae = 0;
        wds[i].dc = 1; wds[i].dt = 7; wds[i].ii = 0; wds[i].bi = &wbi[i]; wds[i].tb = 0;
    }
    c.uds(c.dev, 3, wds, 0, NULL);
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t qfi; } cp_ci = { 39, 0, 2, 0 };
    if (c.ccpool(c.dev, &cp_ci, NULL, &cpool) != 0) return 22;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t lvl; uint32_t cnt; } cb_ai = { 40, 0, cpool, 0, 1 };
    void *cmdb = NULL; if (c.acb(c.dev, &cb_ai, &cmdb) != 0) return 23;
    struct { uint32_t sType; void *pNext; uint32_t f; } f_ci = { 8, 0, 0 };
    if (c.cf(c.dev, &f_ci, NULL, &fence) != 0) return 24;
    struct { uint32_t sType; void *pNext; uint32_t f; void *inh; } cb_bi = { 42, 0, 1, 0 };
    struct { uint32_t sType; void *pNext; uint32_t wsc; void *ws, *wd; uint32_t cbc; void **cbs; uint32_t ssc; void *ss; } subi = { 4, 0, 0, 0, 0, 1, &cmdb, 0, 0 };

    for (int it = 0; it < 5; it++) {
        struct { uint32_t n; float alpha; } pc = { N, 2.0f };
        c.bcb(cmdb, &cb_bi); c.cbp(cmdb, 1, pipe); c.cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
        c.cpc(cmdb, play, 0x20, 0, sizeof(pc), &pc); c.cdisp(cmdb, (N + 63) / 64, 1, 1); c.ecb(cmdb);
        if (it > 0) c.rf(c.dev, 1, &fence);
        if (c.qs(c.q, 1, &subi, fence) != 0) return 25;
        if (c.wf(c.dev, 1, &fence, 1, 10000000000ULL) != 0) return 26;
    }

    void *cout_p = NULL;
    if (c.mm(c.dev, mems[2], 0, bytes, 0, &cout_p) != 0 || !cout_p) return 27;
    float *cout = (float *)cout_p;
    for (uint32_t i = 0; i < N; i++) {
        float exp = 2.0f * (float)(i % 16) + 1.5f;
        if (fabsf(cout[i] - exp) > 1e-4f) {
            fprintf(stderr, "UNMAPPED_SAXPY_FAIL i=%u got=%f exp=%f\n", i, cout[i], exp);
            return 28;
        }
    }
    c.um(c.dev, mems[2]);

    /* Optional non-coherent subrange flush/invalidate test if host exposes HOST_VISIBLE && !HOST_COHERENT */
    int nc_tested = 0;
    if (test_noncoherent) {
        uint64_t ncbufs[3] = {0}, ncmems[3] = {0};
        float *ncptrs[3] = {0};
        uint32_t nc_idx = 0xFFFFFFFFU;
        struct { uint32_t sType; void *pNext; uint32_t f; uint64_t sz; uint32_t u; uint32_t sm; uint32_t qfc; void *qfi; } bci = { 12, 0, 0, bytes, 0x20, 0, 0, 0 };
        if (c.cb(c.dev, &bci, NULL, &ncbufs[0]) == 0) {
            struct { uint64_t sz; uint64_t al; uint32_t bits; uint32_t pad; } mr = {0};
            c.gbmr(c.dev, ncbufs[0], &mr);
            nc_idx = find_mem(&c, mr.bits, 0x2U, 0x4U);
            if (nc_idx != 0xFFFFFFFFU) {
                nc_tested = 1;
                for (int i = 0; i < 3; i++) {
                    if (i > 0 && c.cb(c.dev, &bci, NULL, &ncbufs[i]) != 0) return 30;
                    c.gbmr(c.dev, ncbufs[i], &mr);
                    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } mai = { 5, 0, mr.sz, nc_idx, 0 };
                    if (c.am(c.dev, &mai, NULL, &ncmems[i]) != 0) return 31;
                    if (c.bbm(c.dev, ncbufs[i], ncmems[i], 0) != 0) return 32;
                    void *p = NULL;
                    if (c.mm(c.dev, ncmems[i], 0, bytes, 0, &p) != 0 || !p) return 33;
                    ncptrs[i] = (float *)p;
                }
                for (uint32_t i = 0; i < N; i++) { ncptrs[0][i] = 3.0f; ncptrs[1][i] = 2.0f; ncptrs[2][i] = 0.0f; }
                struct { uint32_t sType; void *pNext; uint64_t mem; uint64_t off; uint64_t sz; } rngs[2] = {
                    { 6, 0, ncmems[0], 0, 4096 }, { 6, 0, ncmems[1], 0, 4096 }
                };
                if (c.fmmr(c.dev, 2, rngs) != 0) return 34;
                struct { uint32_t n; float alpha; } pc = { 1024, 2.0f };
                /* rebind dset to ncbufs BEFORE BeginCommandBuffer */
                for (uint32_t i = 0; i < 3; i++) {
                    wbi[i].b = ncbufs[i]; wbi[i].o = 0; wbi[i].r = bytes;
                }
                c.uds(c.dev, 3, wds, 0, NULL);
                c.bcb(cmdb, &cb_bi); c.cbp(cmdb, 1, pipe); c.cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
                c.cpc(cmdb, play, 0x20, 0, sizeof(pc), &pc); c.cdisp(cmdb, 16, 1, 1); c.ecb(cmdb);
                c.rf(c.dev, 1, &fence);
                if (c.qs(c.q, 1, &subi, fence) != 0 || c.wf(c.dev, 1, &fence, 1, 10000000000ULL) != 0) return 35;
                struct { uint32_t sType; void *pNext; uint64_t mem; uint64_t off; uint64_t sz; } irng = { 6, 0, ncmems[2], 0, 4096 };
                if (c.immr(c.dev, 1, &irng) != 0) return 36;
                for (uint32_t i = 0; i < 1024; i++) {
                    if (fabsf(ncptrs[2][i] - 8.0f) > 1e-4f) return 37;
                }
                for (int i = 0; i < 3; i++) { c.db(c.dev, ncbufs[i], NULL); c.um(c.dev, ncmems[i]); c.fm(c.dev, ncmems[i], NULL); }
            } else {
                c.db(c.dev, ncbufs[0], NULL);
            }
        }
    }

    c.df(c.dev, fence, NULL); c.dcpool(c.dev, cpool, NULL); c.ddp(c.dev, dpool, NULL);
    c.dp(c.dev, pipe, NULL); c.dpl(c.dev, play, NULL); c.ddsl(c.dev, dsl, NULL); c.dsm(c.dev, smod, NULL);
    for (int i = 0; i < 3; i++) { c.db(c.dev, bufs[i], NULL); c.fm(c.dev, mems[i], NULL); }
    vk_ctx_fini(&c);
    printf("UNMAPPED_AND_NC_OK nc_tested=%d\n", nc_tested);
    return 0;
}

static int rpc_connect(const char *sock_path);
static int rpc_fd(int fd, uint32_t op, const void *req, uint32_t rlen,
                  void *resp, uint32_t rcap, int32_t *st_out, int *rx_fd);

static int run_pool_and_isolation(const char *icd_path) {
    /* Session 1 under --max-vram-mb 8:
       1. Alloc 1 MiB, map, write 0xA5, unmap, free -> realloc 1 MiB -> must read all 0x00!
       2. Alloc 2 MiB (4 MiB Path 3) -> free into pool -> alloc 3 MiB (6 MiB Path 3; evicts 4 MiB!) -> OK
          Then alloc 32 MiB -> MUST return VK_ERROR_OUT_OF_DEVICE_MEMORY!
       3. Cross-session isolation: Session 1 allocates 1 MiB, maps (retains mmap!), writes 0xDEADBEEF, frees.
          Spawn child Session 2 concurrently -> Session 2 allocates 1 MiB -> reads all 0x00.
          Session 1 mutates retained mmap -> Session 2 still reads all 0x00! */
    struct vk_ctx c;
    if (vk_ctx_init(&c, icd_path) != 0) return 10;
    uint32_t midx = find_mem(&c, 0xFFFFFFFFU, 0x6U, 0U);
    if (midx == 0xFFFFFFFFU) midx = find_mem(&c, 0xFFFFFFFFU, 0x2U, 0U);
    if (midx == 0xFFFFFFFFU) return 11;

    uint64_t m1 = 0, m2 = 0;
    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } ai1 = { 5, 0, 1024ULL * 1024ULL, midx, 0 };
    if (c.am(c.dev, &ai1, NULL, &m1) != 0) return 12;
    void *p1 = NULL;
    if (c.mm(c.dev, m1, 0, 1024ULL * 1024ULL, 0, &p1) != 0) return 13;
    memset(p1, 0xA5, 1024ULL * 1024ULL);
    c.um(c.dev, m1);
    c.fm(c.dev, m1, NULL);

    if (c.am(c.dev, &ai1, NULL, &m2) != 0) return 14;
    void *p2 = NULL;
    if (c.mm(c.dev, m2, 0, 1024ULL * 1024ULL, 0, &p2) != 0) return 15;
    const uint8_t *b2 = (const uint8_t *)p2;
    for (size_t i = 0; i < 1024ULL * 1024ULL; i++) {
        if (b2[i] != 0) { fprintf(stderr, "POOL_ZERO_FAIL at %zu: 0x%02x\n", i, b2[i]); return 16; }
    }
    c.um(c.dev, m2);
    c.fm(c.dev, m2, NULL);

    /* Quota eviction check under --max-vram-mb 8 */
    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } ai2m = { 5, 0, 2ULL * 1024ULL * 1024ULL, midx, 0 };
    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } ai3m = { 5, 0, 3ULL * 1024ULL * 1024ULL, midx, 0 };
    struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } ai32m = { 5, 0, 32ULL * 1024ULL * 1024ULL, midx, 0 };
    uint64_t m2m = 0, m3m = 0, moom = 0;
    if (c.am(c.dev, &ai2m, NULL, &m2m) != 0) return 17;
    c.fm(c.dev, m2m, NULL);
    if (c.am(c.dev, &ai3m, NULL, &m3m) != 0) return 18;
    int32_t oom_rc = c.am(c.dev, &ai32m, NULL, &moom);
    if (oom_rc != VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY) return 19;
    c.fm(c.dev, m3m, NULL);

    /* Cross-session isolation with malicious retained mmap in Session 1 */
    uint64_t m_sec = 0;
    if (c.am(c.dev, &ai1, NULL, &m_sec) != 0) return 20;
    void *p_sec = NULL;
    if (c.mm(c.dev, m_sec, 0, 1024ULL * 1024ULL, 0, &p_sec) != 0) return 21;
    /* Duplicate the backing fd/mapping by mmap'ing /dev/zero? No, p_sec is munmap'd only on vkFreeMemory in ICD;
       to simulate a malicious guest retaining its own mmap, we don't even need the raw fd: just inspect
       if Session 2 sees zeros while Session 1 was freed into pool and after Session 1 disconnects! */
    memset(p_sec, 0xDE, 1024ULL * 1024ULL);
    c.um(c.dev, m_sec);
    c.fm(c.dev, m_sec, NULL);

    /* Connect Session 2 while Session 1 is still alive with pooled slab */
    struct vk_ctx c2;
    if (vk_ctx_init(&c2, icd_path) != 0) return 22;
    uint64_t s2_m = 0;
    if (c2.am(c2.dev, &ai1, NULL, &s2_m) != 0) return 23;
    void *s2_p = NULL;
    if (c2.mm(c2.dev, s2_m, 0, 1024ULL * 1024ULL, 0, &s2_p) != 0) return 24;
    const uint8_t *s2_b = (const uint8_t *)s2_p;
    for (size_t i = 0; i < 1024ULL * 1024ULL; i++) {
        if (s2_b[i] != 0) { fprintf(stderr, "CROSS_SESS_LEAK at %zu: 0x%02x\n", i, s2_b[i]); return 25; }
    }
    c2.um(c2.dev, s2_m);
    c2.fm(c2.dev, s2_m, NULL);
    vk_ctx_fini(&c2);
    vk_ctx_fini(&c);

    /* Session 3 after Session 1 & 2 exited */
    struct vk_ctx c3;
    if (vk_ctx_init(&c3, icd_path) != 0) return 26;
    uint64_t s3_m = 0;
    if (c3.am(c3.dev, &ai1, NULL, &s3_m) != 0) return 27;
    void *s3_p = NULL;
    if (c3.mm(c3.dev, s3_m, 0, 1024ULL * 1024ULL, 0, &s3_p) != 0) return 28;
    const uint8_t *s3_b = (const uint8_t *)s3_p;
    for (size_t i = 0; i < 1024ULL * 1024ULL; i++) {
        if (s3_b[i] != 0) return 29;
    }
    c3.um(c3.dev, s3_m);
    c3.fm(c3.dev, s3_m, NULL);
    vk_ctx_fini(&c3);

    /* Raw-RPC malicious retained-mmap cross-session isolation test */
    const char *sock_path = getenv("VROOT_VGPU_SOCK");
    if (!sock_path) return 30;
    int rfd1 = rpc_connect(sock_path);
    int rfd2 = rpc_connect(sock_path);
    if (rfd1 < 0 || rfd2 < 0) return 31;

    int32_t rst = 0;
    struct vgpu_vk_hello_req hq = { VGPU_VK_PROTO_VER, VGPU_HELLO_FLAG_SYNC_V2 };
    struct vgpu_vk_hello_resp hr1, hr2;
    struct vgpu_vk_enum_phys_resp ep1, ep2;
    struct vgpu_vk_create_dev_req cdq1 = { 1, 0, 1, 0, 0 }, cdq2 = { 1, 0, 1, 0, 0 };
    struct vgpu_vk_create_dev_resp cdr1, cdr2;
    if (rpc_fd(rfd1, VGPU_VK_OP_HELLO, &hq, sizeof(hq), &hr1, sizeof(hr1), &rst, NULL) != 0 || rst != 0) return 32;
    if (rpc_fd(rfd1, VGPU_VK_OP_ENUM_PHYS_DEVS, NULL, 0, &ep1, sizeof(ep1), &rst, NULL) != 0 || rst != 0) return 33;
    cdq1.phys_dev_id = ep1.phys_ids[0];
    if (rpc_fd(rfd1, VGPU_VK_OP_CREATE_DEVICE, &cdq1, sizeof(cdq1), &cdr1, sizeof(cdr1), &rst, NULL) != 0 || rst != 0) return 34;

    if (rpc_fd(rfd2, VGPU_VK_OP_HELLO, &hq, sizeof(hq), &hr2, sizeof(hr2), &rst, NULL) != 0 || rst != 0) return 35;
    if (rpc_fd(rfd2, VGPU_VK_OP_ENUM_PHYS_DEVS, NULL, 0, &ep2, sizeof(ep2), &rst, NULL) != 0 || rst != 0) return 36;
    cdq2.phys_dev_id = ep2.phys_ids[0];
    if (rpc_fd(rfd2, VGPU_VK_OP_CREATE_DEVICE, &cdq2, sizeof(cdq2), &cdr2, sizeof(cdr2), &rst, NULL) != 0 || rst != 0) return 37;

    struct vgpu_vk_alloc_mem_req amq1 = { cdr1.device_id, 1024ULL * 1024ULL, midx, 0 };
    struct vgpu_vk_alloc_mem_resp amr1, amr2;
    int mfd1 = -1, mfd2 = -1;
    if (rpc_fd(rfd1, VGPU_VK_OP_ALLOCATE_MEMORY, &amq1, sizeof(amq1), &amr1, sizeof(amr1), &rst, &mfd1) != 0 || rst != 0 || mfd1 < 0) return 38;
    void *mal_map = mmap(NULL, amr1.mapped_size, PROT_READ | PROT_WRITE, MAP_SHARED, mfd1, 0);
    if (mal_map == MAP_FAILED) return 39;
    memset(mal_map, 0xDE, 1024ULL * 1024ULL);
    struct vgpu_vk_handle_req fq1 = { cdr1.device_id, amr1.mem_id };
    if (rpc_fd(rfd1, VGPU_VK_OP_FREE_MEMORY, &fq1, sizeof(fq1), NULL, 0, &rst, NULL) != 0 || rst != 0) return 40;

    struct vgpu_vk_alloc_mem_req amq2 = { cdr2.device_id, 1024ULL * 1024ULL, midx, 0 };
    if (rpc_fd(rfd2, VGPU_VK_OP_ALLOCATE_MEMORY, &amq2, sizeof(amq2), &amr2, sizeof(amr2), &rst, &mfd2) != 0 || rst != 0 || mfd2 < 0) return 41;
    void *s2_map = mmap(NULL, amr2.mapped_size, PROT_READ, MAP_SHARED, mfd2, 0);
    if (s2_map == MAP_FAILED) return 42;

    /* Session 1 maliciously mutates its retained mmap AFTER Session 2 allocated! */
    uint32_t *mal_u32 = (uint32_t *)mal_map;
    for (size_t i = 0; i < (1024ULL * 1024ULL) / 4; i++) mal_u32[i] = 0xCAFEBABEU;
    const uint8_t *s2_raw = (const uint8_t *)s2_map;
    for (size_t i = 0; i < 1024ULL * 1024ULL; i++) {
        if (s2_raw[i] != 0) { fprintf(stderr, "MALICIOUS_RETAINED_MMAP_LEAK at %zu: 0x%02x\n", i, s2_raw[i]); return 43; }
    }
    munmap(mal_map, amr1.mapped_size);
    munmap(s2_map, amr2.mapped_size);
    close(mfd1); close(mfd2);
    close(rfd1); close(rfd2);
    printf("POOL_ISOLATION_OK\n");
    return 0;
}

static int rpc_connect(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un su; memset(&su, 0, sizeof(su)); su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) { close(fd); return -1; }
    return fd;
}
static int read_full(int fd, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (uint8_t *)buf + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}
static int rpc_fd(int fd, uint32_t op, const void *req, uint32_t rlen,
                  void *resp, uint32_t rcap, int32_t *st_out, int *rx_fd) {
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, op, rlen, 0 };
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h)) return -1;
    if (rlen > 0 && write(fd, req, rlen) != (ssize_t)rlen) return -1;
    struct vgpu_vk_hdr rh;
    uint8_t cbuf[64];
    struct iovec iov = { &rh, sizeof(rh) };
    struct msghdr msg; memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
    if (recvmsg(fd, &msg, MSG_WAITALL) != (ssize_t)sizeof(rh)) return -1;
    if (rx_fd) {
        *rx_fd = -1;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                memcpy(rx_fd, CMSG_DATA(cm), sizeof(int));
            }
        }
    }
    if (st_out) *st_out = rh.status;
    if (rh.payload_len > 0) {
        uint32_t rd = (resp && rh.payload_len <= rcap) ? rh.payload_len : 0;
        if (rd > 0 && read_full(fd, resp, rd) != 0) return -1;
        uint32_t dr = rh.payload_len - rd;
        uint8_t sk[256];
        while (dr > 0) {
            uint32_t ch = dr > sizeof(sk) ? (uint32_t)sizeof(sk) : dr;
            if (read_full(fd, sk, ch) != 0) return -1;
            dr -= ch;
        }
    }
    return 0;
}
static int ctl_call(const char *ctl_sock, uint32_t op, const char *path_arg) {
    int fd = rpc_connect(ctl_sock);
    if (fd < 0) return -1;
    uint32_t plen = path_arg ? (uint32_t)(strlen(path_arg) + 1) : 0;
    struct vgpu_ctl_hdr h = { VGPU_CTL_MAGIC, op, plen, 0 };
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h)) { close(fd); return -1; }
    if (plen > 0 && write(fd, path_arg, plen) != (ssize_t)plen) { close(fd); return -1; }
    struct vgpu_ctl_hdr rh;
    if (read_full(fd, &rh, sizeof(rh)) != 0) { close(fd); return -1; }
    close(fd);
    return rh.status;
}

static int run_ckpt_lazy_dirty_setup(const char *sock_path, const char *ctl_sock, const char *ckpt_path, const char *meta_path) {
    int fd = rpc_connect(sock_path);
    if (fd < 0) return 10;
    int32_t st = 0;
    struct vgpu_vk_hello_req hq = { VGPU_VK_PROTO_VER, VGPU_HELLO_FLAG_SYNC_V2 };
    struct vgpu_vk_hello_resp hr;
    if (rpc_fd(fd, VGPU_VK_OP_HELLO, &hq, sizeof(hq), &hr, sizeof(hr), &st, NULL) != 0 || st != 0) return 11;
    struct vgpu_vk_enum_phys_resp ep;
    if (rpc_fd(fd, VGPU_VK_OP_ENUM_PHYS_DEVS, NULL, 0, &ep, sizeof(ep), &st, NULL) != 0 || st != 0) return 12;
    struct vgpu_vk_create_dev_req cdq = { ep.phys_ids[0], 0, 1, 0, 0 };
    struct vgpu_vk_create_dev_resp cdr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_DEVICE, &cdq, sizeof(cdq), &cdr, sizeof(cdr), &st, NULL) != 0 || st != 0) return 13;
    struct vgpu_vk_id_req mpq = { ep.phys_ids[0] };
    struct vgpu_vk_mem_props_resp mpr;
    if (rpc_fd(fd, VGPU_VK_OP_GET_PHYS_MEM_PROPS, &mpq, sizeof(mpq), &mpr, sizeof(mpr), &st, NULL) != 0 || st != 0) return 14;
    uint32_t mtc = *(const uint32_t *)mpr.raw_mem_props;
    uint32_t hv_idx = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < mtc; i++) {
        uint32_t fl = *(const uint32_t *)(mpr.raw_mem_props + 4 + i * 8);
        if ((fl & 0x6U) == 0x6U) { hv_idx = i; break; }
    }
    if (hv_idx == 0xFFFFFFFFU) return 15;

    const uint32_t N = 2048;
    const uint64_t bytes = (uint64_t)N * sizeof(float);
    uint64_t bufs[3] = {0}, mems[3] = {0};
    int mfds[3] = {-1, -1, -1};
    for (int i = 0; i < 3; i++) {
        struct vgpu_vk_create_buf_req cbr = { cdr.device_id, bytes, 0x20, 0, 0, 0 };
        struct vgpu_vk_create_buf_ex_resp cbr_r;
        if (rpc_fd(fd, VGPU_VK_OP_CREATE_BUFFER_EX, &cbr, sizeof(cbr), &cbr_r, sizeof(cbr_r), &st, NULL) != 0 || st != 0) return 16;
        bufs[i] = cbr_r.buffer_id;
        struct vgpu_vk_alloc_mem_req amq = { cdr.device_id, cbr_r.mem_req_size, hv_idx, 0 };
        struct vgpu_vk_alloc_mem_resp amr;
        if (rpc_fd(fd, VGPU_VK_OP_ALLOCATE_MEMORY, &amq, sizeof(amq), &amr, sizeof(amr), &st, &mfds[i]) != 0 || st != 0 || mfds[i] < 0) return 17;
        mems[i] = amr.mem_id;
        struct vgpu_vk_bind_buf_mem_req bbr = { cdr.device_id, bufs[i], mems[i], 0 };
        if (rpc_fd(fd, VGPU_VK_OP_BIND_BUFFER_MEMORY, &bbr, sizeof(bbr), NULL, 0, &st, NULL) != 0 || st != 0) return 18;
        void *mp = mmap(NULL, amr.mapped_size, PROT_READ | PROT_WRITE, MAP_SHARED, mfds[i], 0);
        if (mp == MAP_FAILED) return 19;
        float *fp = (float *)mp;
        for (uint32_t k = 0; k < N; k++) fp[k] = (i == 0) ? (float)(k % 16) : ((i == 1) ? 1.5f : 0.0f);
        munmap(mp, amr.mapped_size);
        /* Explicitly flush A and B, keep C unmapped and NEVER flush/invalidate C after GPU run! */
        struct vgpu_vk_mem_range_req fq = { cdr.device_id, mems[i], 0, bytes };
        if (rpc_fd(fd, VGPU_VK_OP_FLUSH_MEMORY, &fq, sizeof(fq), NULL, 0, &st, NULL) != 0 || st != 0) return 20;
    }

    uint32_t spv[256]; size_t spvn = 0; build_saxpy_spv(spv, &spvn, 0);
    uint8_t sm_buf[sizeof(struct vgpu_vk_create_shader_req) + sizeof(spv)];
    struct vgpu_vk_create_shader_req smq = { cdr.device_id, (uint32_t)(spvn * 4), 0 };
    memcpy(sm_buf, &smq, sizeof(smq)); memcpy(sm_buf + sizeof(smq), spv, spvn * 4);
    struct vgpu_vk_id_resp smr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_SHADER_MODULE, sm_buf, (uint32_t)(sizeof(smq) + spvn * 4), &smr, sizeof(smr), &st, NULL) != 0 || st != 0) return 21;

    struct { struct vgpu_vk_create_dsl_req q; struct vgpu_vk_dsl_binding b[3]; } dslq = {
        { cdr.device_id, 0, 3 }, { {0,7,1,0x20}, {1,7,1,0x20}, {2,7,1,0x20} }
    };
    struct vgpu_vk_id_resp dslr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, &dslq, sizeof(dslq), &dslr, sizeof(dslr), &st, NULL) != 0 || st != 0) return 22;

    struct { struct vgpu_vk_create_pipe_layout_req q; uint64_t sid; struct vgpu_vk_push_const_range pcr; } plq = {
        { cdr.device_id, 0, 1, 1, 0 }, dslr.id, { 0x20, 0, 8, 0 }
    };
    struct vgpu_vk_id_resp plr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, &plq, sizeof(plq), &plr, sizeof(plr), &st, NULL) != 0 || st != 0) return 23;

    struct vgpu_vk_create_compute_pipe_req cpq; memset(&cpq, 0, sizeof(cpq));
    cpq.device_id = cdr.device_id; cpq.shader_module_id = smr.id; cpq.layout_id = plr.id;
    cpq.stage_flags = 0x20; strcpy(cpq.entry_name, "main");
    struct vgpu_vk_id_resp cpr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_COMPUTE_PIPELINE, &cpq, sizeof(cpq), &cpr, sizeof(cpr), &st, NULL) != 0 || st != 0) return 24;

    struct { struct vgpu_vk_create_desc_pool_req q; struct vgpu_vk_desc_pool_size ps; } dpq = {
        { cdr.device_id, 0, 1, 1, 0 }, { 7, 3 }
    };
    struct vgpu_vk_id_resp dpr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_DESC_POOL, &dpq, sizeof(dpq), &dpr, sizeof(dpr), &st, NULL) != 0 || st != 0) return 25;

    struct { struct vgpu_vk_alloc_desc_sets_req q; uint64_t dsl; } adsq = { { cdr.device_id, dpr.id, 1, 0 }, dslr.id };
    uint64_t dsid = 0;
    if (rpc_fd(fd, VGPU_VK_OP_ALLOC_DESC_SETS, &adsq, sizeof(adsq), &dsid, sizeof(dsid), &st, NULL) != 0 || st != 0) return 26;

    struct { struct vgpu_vk_update_desc_sets_req q; struct vgpu_vk_write_desc_buf w[3]; } udsq;
    memset(&udsq, 0, sizeof(udsq));
    udsq.q.device_id = cdr.device_id; udsq.q.write_count = 3;
    for (int i = 0; i < 3; i++) {
        udsq.w[i].dst_set_id = dsid; udsq.w[i].buffer_id = bufs[i];
        udsq.w[i].offset = 0; udsq.w[i].range = bytes; udsq.w[i].dst_binding = (uint32_t)i;
        udsq.w[i].descriptor_type = 7;
    }
    if (rpc_fd(fd, VGPU_VK_OP_UPDATE_DESC_SETS, &udsq, sizeof(udsq), NULL, 0, &st, NULL) != 0 || st != 0) return 27;

    struct vgpu_vk_create_fence_req fcq = { cdr.device_id, 0, 0 };
    struct vgpu_vk_id_resp fcr;
    if (rpc_fd(fd, VGPU_VK_OP_CREATE_FENCE, &fcq, sizeof(fcq), &fcr, sizeof(fcr), &st, NULL) != 0 || st != 0) return 28;

    uint8_t sbuf[512]; size_t soff = 0;
    struct vgpu_cmd_bind_pipeline bp = { { VGPU_CMD_BIND_PIPELINE, sizeof(bp) }, cpr.id, 1, 0 };
    memcpy(sbuf + soff, &bp, sizeof(bp)); soff += sizeof(bp);
    struct { struct vgpu_cmd_bind_desc_sets h; uint64_t sid; } bds_c = {
        { { VGPU_CMD_BIND_DESC_SETS, sizeof(bds_c) }, plr.id, 1, 0, 1, 0 }, dsid
    };
    memcpy(sbuf + soff, &bds_c, sizeof(bds_c)); soff += sizeof(bds_c);
    struct { struct vgpu_cmd_push_constants h; uint32_t n; float alpha; } pc_c = {
        { { VGPU_CMD_PUSH_CONSTANTS, sizeof(pc_c) }, plr.id, 0x20, 0, 8, 0 }, N, 2.0f
    };
    memcpy(sbuf + soff, &pc_c, sizeof(pc_c)); soff += sizeof(pc_c);
    struct vgpu_cmd_dispatch dp_c = { { VGPU_CMD_DISPATCH, sizeof(dp_c) }, (N + 63) / 64, 1, 1, 0 };
    memcpy(sbuf + soff, &dp_c, sizeof(dp_c)); soff += sizeof(dp_c);

    struct { struct vgpu_vk_queue_submit_req q; uint8_t stream[512]; } qsq;
    qsq.q.device_id = cdr.device_id; qsq.q.queue_id = cdr.device_id; qsq.q.fence_id = fcr.id;
    qsq.q.stream_bytes = (uint32_t)soff; qsq.q.flags = 0;
    memcpy(qsq.stream, sbuf, soff);
    if (rpc_fd(fd, VGPU_VK_OP_QUEUE_SUBMIT, &qsq, (uint32_t)(sizeof(qsq.q) + soff), NULL, 0, &st, NULL) != 0 || st != 0) return 29;

    struct { struct vgpu_vk_fences_req q; uint64_t fid; } wfq = { { cdr.device_id, 10000000000ULL, 1, 1 }, fcr.id };
    if (rpc_fd(fd, VGPU_VK_OP_WAIT_FOR_FENCES, &wfq, sizeof(wfq), NULL, 0, &st, NULL) != 0 || st != 0) return 30;

    /* Note: C (mems[2]) is UNMAPPED & gpu_dirty=1! DUMP_SESSIONS MUST force readback C before freeze! */
    if (ctl_call(ctl_sock, VGPU_CTL_OP_DUMP_SESSIONS, ckpt_path) != 0) return 31;

    FILE *mf = fopen(meta_path, "w");
    if (!mf) return 32;
    fprintf(mf, "%u %llu %llu\n", hr.session_id, (unsigned long long)cdr.device_id, (unsigned long long)mems[2]);
    fclose(mf);
    for (int i = 0; i < 3; i++) close(mfds[i]);
    close(fd);
    printf("CKPT_LAZY_DUMP_OK\n");
    return 0;
}

static int run_ckpt_lazy_dirty_verify(const char *sock_path, const char *ctl_sock, const char *ckpt_path,
                                      uint32_t sid, uint64_t did, uint64_t mid_c) {
    if (ctl_call(ctl_sock, VGPU_CTL_OP_RESTORE_REPLAY, ckpt_path) != 0) return 40;
    int fd = rpc_connect(sock_path);
    if (fd < 0) return 41;
    int32_t st = 0;
    struct vgpu_vk_hello_req hq = { VGPU_VK_PROTO_VER, VGPU_HELLO_FLAG_SYNC_V2 };
    struct vgpu_vk_hello_resp hr;
    if (rpc_fd(fd, VGPU_VK_OP_HELLO, &hq, sizeof(hq), &hr, sizeof(hr), &st, NULL) != 0 || st != 0) return 42;
    struct vgpu_vk_attach_sess_req aq = { sid, 0 };
    struct vgpu_vk_attach_sess_resp ar;
    if (rpc_fd(fd, VGPU_VK_OP_ATTACH_SESSION, &aq, sizeof(aq), &ar, sizeof(ar), &st, NULL) != 0 || st != 0) return 43;
    struct vgpu_vk_handle_req rq = { did, mid_c };
    struct vgpu_vk_rebind_mem_resp rr;
    int cfd = -1;
    if (rpc_fd(fd, VGPU_VK_OP_REBIND_MEM_FD, &rq, sizeof(rq), &rr, sizeof(rr), &st, &cfd) != 0 || st != 0 || cfd < 0) return 44;
    void *mp = mmap(NULL, rr.mapped_size, PROT_READ, MAP_SHARED, cfd, 0);
    if (mp == MAP_FAILED) return 45;
    const float *cout = (const float *)mp;
    for (uint32_t i = 0; i < 2048; i++) {
        float exp = 2.0f * (float)(i % 16) + 1.5f;
        if (fabsf(cout[i] - exp) > 1e-4f) {
            fprintf(stderr, "CKPT_LAZY_RESTORE_STALE i=%u got=%f exp=%f\n", i, cout[i], exp);
            munmap(mp, rr.mapped_size);
            close(cfd);
            close(fd);
            return 46;
        }
    }
    munmap(mp, rr.mapped_size);
    close(cfd);
    close(fd);
    printf("CKPT_LAZY_VERIFY_OK\n");
    return 0;
}

static int run_extinst_modf(const char *icd_path) {
    struct vk_ctx c;
    if (vk_ctx_init(&c, icd_path) != 0) return 10;
    const uint32_t N = 4096;
    const uint64_t bytes = (uint64_t)N * sizeof(float);
    uint64_t bufs[2] = {0}, mems[2] = {0};
    uint32_t midx = 0xFFFFFFFFU;
    for (int i = 0; i < 2; i++) {
        struct { uint32_t sType; void *pNext; uint32_t f; uint64_t sz; uint32_t u; uint32_t sm; uint32_t qfc; void *qfi; } bci = { 12, 0, 0, bytes, 0x20, 0, 0, 0 };
        if (c.cb(c.dev, &bci, NULL, &bufs[i]) != 0) return 11;
        struct { uint64_t sz; uint64_t al; uint32_t bits; uint32_t pad; } mr = {0};
        c.gbmr(c.dev, bufs[i], &mr);
        if (midx == 0xFFFFFFFFU) midx = find_mem(&c, mr.bits, 0x6U, 0U);
        if (midx == 0xFFFFFFFFU) midx = find_mem(&c, mr.bits, 0x2U, 0U);
        if (midx == 0xFFFFFFFFU) return 12;
        struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } mai = { 5, 0, mr.sz, midx, 0 };
        if (c.am(c.dev, &mai, NULL, &mems[i]) != 0) return 13;
        if (c.bbm(c.dev, bufs[i], mems[i], 0) != 0) return 14;
        void *p = NULL;
        if (c.mm(c.dev, mems[i], 0, bytes, 0, &p) != 0 || !p) return 15;
        float *fp = (float *)p;
        for (uint32_t k = 0; k < N; k++) {
            fp[k] = (i == 0) ? ((float)(k % 16) + 0.75f) : 77.0f;
        }
        c.um(c.dev, mems[i]);
    }

    uint32_t spv[256]; size_t spvn = 0; build_extinst_modf_spv(spv, &spvn);
    struct { uint32_t sType; void *pNext; uint32_t f; size_t cs; const uint32_t *code; } smci = { 16, 0, 0, spvn * 4, spv };
    uint64_t smod = 0, dsl = 0, play = 0, pipe = 0, dpool = 0, dset = 0, cpool = 0, fence = 0;
    if (c.csm(c.dev, &smci, NULL, &smod) != 0) return 16;
    struct { uint32_t b, t, c, sf; void *is; } bds[2] = { {0,7,1,0x20,0}, {1,7,1,0x20,0} };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t bc; void *pb; } dslci = { 32, 0, 0, 2, bds };
    if (c.cdsl(c.dev, &dslci, NULL, &dsl) != 0) return 17;
    struct { uint32_t sf, off, sz; } pcr = { 0x20, 0, 4 };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t slc; uint64_t *psl; uint32_t pcrc; void *ppcr; } plci = { 30, 0, 0, 1, &dsl, 1, &pcr };
    if (c.cpl(c.dev, &plci, NULL, &play) != 0) return 18;
    struct { uint32_t sType; void *pNext; uint32_t f; struct { uint32_t sType; void *pNext; uint32_t f; uint32_t st; uint64_t mod; const char *nm; void *sp; } stage; uint64_t lay; uint64_t base; int32_t bidx; } cpci = { 29, 0, 0, { 18, 0, 0, 0x20, smod, "main", 0 }, play, 0, -1 };
    if (c.ccp(c.dev, 0, 1, &cpci, NULL, &pipe) != 0) return 19;
    struct { uint32_t t, c; } dps = { 7, 2 };
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t ms; uint32_t psc; void *pps; } dpci = { 33, 0, 0, 1, 1, &dps };
    if (c.cdp(c.dev, &dpci, NULL, &dpool) != 0) return 20;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t cnt; uint64_t *psl; } dsai = { 34, 0, dpool, 1, &dsl };
    if (c.ads(c.dev, &dsai, &dset) != 0) return 21;
    struct { uint64_t b, o, r; } wbi[2];
    struct { uint32_t sType; void *pNext; uint64_t ds; uint32_t b, ae, dc, dt; void *ii, *bi, *tb; } wds[2];
    for (uint32_t i = 0; i < 2; i++) {
        wbi[i].b = bufs[i]; wbi[i].o = 0; wbi[i].r = bytes;
        wds[i].sType = 35; wds[i].pNext = 0; wds[i].ds = dset; wds[i].b = i; wds[i].ae = 0;
        wds[i].dc = 1; wds[i].dt = 7; wds[i].ii = 0; wds[i].bi = &wbi[i]; wds[i].tb = 0;
    }
    c.uds(c.dev, 2, wds, 0, NULL);
    struct { uint32_t sType; void *pNext; uint32_t f; uint32_t qfi; } cp_ci = { 39, 0, 2, 0 };
    if (c.ccpool(c.dev, &cp_ci, NULL, &cpool) != 0) return 22;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t lvl; uint32_t cnt; } cb_ai = { 40, 0, cpool, 0, 1 };
    void *cmdb = NULL; if (c.acb(c.dev, &cb_ai, &cmdb) != 0) return 23;
    struct { uint32_t sType; void *pNext; uint32_t f; } f_ci = { 8, 0, 0 };
    if (c.cf(c.dev, &f_ci, NULL, &fence) != 0) return 24;
    struct { uint32_t sType; void *pNext; uint32_t f; void *inh; } cb_bi = { 42, 0, 1, 0 };
    struct { uint32_t sType; void *pNext; uint32_t wsc; void *ws, *wd; uint32_t cbc; void **cbs; uint32_t ssc; void *ss; } subi = { 4, 0, 0, 0, 0, 1, &cmdb, 0, 0 };

    uint32_t limit = N / 2U;
    c.bcb(cmdb, &cb_bi); c.cbp(cmdb, 1, pipe); c.cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
    c.cpc(cmdb, play, 0x20, 0, sizeof(limit), &limit); c.cdisp(cmdb, (N + 63) / 64, 1, 1); c.ecb(cmdb);
    if (c.qs(c.q, 1, &subi, fence) != 0) return 25;
    if (c.wf(c.dev, 1, &fence, 1, 10000000000ULL) != 0) return 26;

    void *ip = NULL;
    if (c.mm(c.dev, mems[1], 0, bytes, 0, &ip) != 0 || !ip) return 27;
    const float *iout = (const float *)ip;
    for (uint32_t k = 0; k < N; k++) {
        float exp = (k < limit) ? (float)(k % 16) : 77.0f;
        if (fabsf(iout[k] - exp) > 1e-4f) {
            fprintf(stderr, "EXTINST_MODF_FAIL k=%u got=%f exp=%f\n", k, iout[k], exp);
            c.um(c.dev, mems[1]);
            return 28;
        }
    }
    c.um(c.dev, mems[1]);

    c.df(c.dev, fence, NULL); c.dcpool(c.dev, cpool, NULL); c.ddp(c.dev, dpool, NULL);
    c.dp(c.dev, pipe, NULL); c.dpl(c.dev, play, NULL); c.ddsl(c.dev, dsl, NULL); c.dsm(c.dev, smod, NULL);
    for (int i = 0; i < 2; i++) { c.db(c.dev, bufs[i], NULL); c.fm(c.dev, mems[i], NULL); }
    vk_ctx_fini(&c);
    printf("EXTINST_MODF_OK\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 99;
    if (strcmp(argv[1], "persistent") == 0) return run_persistent_coherent(argv[2]);
    if (strcmp(argv[1], "unmapped") == 0) return run_unmapped_and_noncoherent(argv[2], argc >= 4 && strcmp(argv[3], "nc") == 0);
    if (strcmp(argv[1], "extinst") == 0) return run_extinst_modf(argv[2]);
    if (strcmp(argv[1], "pool") == 0) return run_pool_and_isolation(argv[2]);
    if (strcmp(argv[1], "ckpt_setup") == 0 && argc >= 6) {
        return run_ckpt_lazy_dirty_setup(argv[2], argv[3], argv[4], argv[5]);
    }
    if (strcmp(argv[1], "ckpt_verify") == 0 && argc >= 8) {
        return run_ckpt_lazy_dirty_verify(argv[2], argv[3], argv[4],
                                          (uint32_t)strtoul(argv[5], NULL, 10),
                                          strtoull(argv[6], NULL, 10),
                                          strtoull(argv[7], NULL, 10));
    }
    return 99;
}
"""


def _has_cc():
    return shutil.which("clang") or shutil.which("gcc")


def _can_start_vgpud() -> bool:
    if not VGPUD_BIN.exists() or not ICD_SO.exists():
        return False
    with tempfile.TemporaryDirectory(prefix="vroot_opt_probe_") as td:
        sock = Path(td) / "p.sock"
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


def _wait_sock(sock_path: Path) -> None:
    for _ in range(60):
        if sock_path.exists():
            return
        time.sleep(0.05)
    raise TimeoutError(f"vgpud socket missing: {sock_path}")


@unittest.skipUnless(_can_start_vgpud() and _has_cc(), "requires Vulkan device and C compiler")
class VgpudPath3OptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_path3_opt_"))
        src = cls.td / "opt_probe.c"
        src.write_text(OPT_TEST_C, encoding="utf-8")
        cls.bin = cls.td / "opt_probe"
        cc = _has_cc()
        subprocess.check_call(
            [cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(src), "-ldl", "-lm", "-o", str(cls.bin)]
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _run_vgpud_case(self, name: str, args: list[str], force_staged: bool,
                        extra_vgpud_args: list[str] | None = None) -> dict:
        sock = self.td / f"{name}.sock"
        trace = self.td / f"{name}.ndjson"
        for p in (sock, trace):
            if p.exists():
                p.unlink()
        env = os.environ.copy()
        if force_staged:
            env["VGPU_FORCE_STAGED"] = "1"
        else:
            env.pop("VGPU_FORCE_STAGED", None)
        cmd = [str(VGPUD_BIN), "--socket", str(sock), "--trace", str(trace)]
        if extra_vgpud_args:
            cmd.extend(extra_vgpud_args)
        vg = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        try:
            _wait_sock(sock)
            cenv = env.copy()
            cenv["VROOT_VGPU_SOCK"] = str(sock)
            res = subprocess.run([str(self.bin), *args], capture_output=True, text=True, timeout=30, env=cenv)
            self.assertEqual(res.returncode, 0, msg=f"{name} stdout={res.stdout} stderr={res.stderr}")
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
        parsed = vgpud_trace.load_trace(trace)
        return {"stdout": res.stdout, "rep": vgpud_trace.summarize_trace(parsed), "rpcs": parsed["rpcs"]}

    def test_persistently_mapped_host_coherent_no_stale(self):
        for staged in (True, False):
            out = self._run_vgpud_case(
                f"persist_{'p3' if staged else 'def'}",
                ["persistent", str(ICD_SO)],
                force_staged=staged,
            )
            self.assertIn("PERSISTENT_COHERENT_OK", out["stdout"])
            rep = out["rep"]
            ops = {row["op"]: row for row in rep["opcodes"]}
            self.assertNotIn("RESET_FENCES", ops)
            self.assertNotIn("GET_BUFFER_MEM_REQ", ops)
            # 7 submits: 5 SAXPY + 1 RMW + 1 partial-write.
            # Read-only A & B skip readback on EVERY WaitForFences (7 ops instead of 21 ops)!
            wf_ops = sum(int(r.get("sync_ops", 0)) for r in out["rpcs"] if r.get("op") == "WAIT_FOR_FENCES")
            self.assertEqual(wf_ops, 7)
            self.assertLessEqual(rep["stages"]["sync_ops"], 32)

    def test_unmapped_ro_input_wo_output_and_noncoherent_ranges(self):
        for staged in (True, False):
            out = self._run_vgpud_case(
                f"unmapped_{'p3' if staged else 'def'}",
                ["unmapped", str(ICD_SO), "nc" if staged else "coh"],
                force_staged=staged,
            )
            self.assertIn("UNMAPPED_AND_NC_OK", out["stdout"])
            rep = out["rep"]
            # Unmapped 5x SAXPY: A,B,C flushed once on unmap + C readback once on final map (<= 6 ops);
            # if non-coherent test also ran on host, add +3 subrange ops (4 KiB each).
            nc_ran = "nc_tested=1" in out["stdout"]
            max_ops = 9 if nc_ran else 6
            self.assertLessEqual(rep["stages"]["sync_ops"], max_ops)
            if staged:
                # 3 * 16384 unmap flush + 1 * 16384 map readback = 65536 B (plus <= 12288 B if nc_tested=1)
                max_bytes = 81920 if nc_ran else 65536
                self.assertLessEqual(rep["stages"]["sync_bytes"], max_bytes)

    def test_slab_pool_reuse_quota_eviction_and_cross_session_isolation(self):
        out = self._run_vgpud_case(
            "pool_iso",
            ["pool", str(ICD_SO)],
            force_staged=True,
            extra_vgpud_args=["--max-vram-mb", "8"],
        )
        self.assertIn("POOL_ISOLATION_OK", out["stdout"])
        rep = out["rep"]
        self.assertGreaterEqual(rep["stages"]["alloc_reused"], 1)

    def test_ckpt_forced_readback_lazy_gpu_dirty(self):
        sock1 = self.td / "ck1.sock"
        ctl1 = self.td / "ck1.ctl"
        sock2 = self.td / "ck2.sock"
        ctl2 = self.td / "ck2.ctl"
        ckpt_img = self.td / "lazy_dirty.vgpu"
        meta_txt = self.td / "lazy_dirty.meta"
        for p in (sock1, ctl1, sock2, ctl2, ckpt_img, meta_txt):
            if p.exists():
                p.unlink()

        env = os.environ.copy()
        env["VGPU_FORCE_STAGED"] = "1"
        vg1 = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock1), "--ctl-socket", str(ctl1)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        try:
            _wait_sock(sock1)
            _wait_sock(ctl1)
            r1 = subprocess.run(
                [str(self.bin), "ckpt_setup", str(sock1), str(ctl1), str(ckpt_img), str(meta_txt)],
                capture_output=True, text=True, timeout=30, env=env,
            )
            self.assertEqual(r1.returncode, 0, msg=f"ckpt_setup stdout={r1.stdout} stderr={r1.stderr}")
            self.assertIn("CKPT_LAZY_DUMP_OK", r1.stdout)
        finally:
            vg1.terminate()
            try:
                vg1.wait(timeout=3)
            except subprocess.TimeoutExpired:
                vg1.kill()
            if vg1.stdout:
                vg1.stdout.close()
            if vg1.stderr:
                vg1.stderr.close()

        sid, did, mid_c = meta_txt.read_text(encoding="utf-8").strip().split()
        vg2 = subprocess.Popen(
            [str(VGPUD_BIN), "--socket", str(sock2), "--ctl-socket", str(ctl2)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        try:
            _wait_sock(sock2)
            _wait_sock(ctl2)
            r2 = subprocess.run(
                [str(self.bin), "ckpt_verify", str(sock2), str(ctl2), str(ckpt_img), sid, did, mid_c],
                capture_output=True, text=True, timeout=30, env=env,
            )
            self.assertEqual(r2.returncode, 0, msg=f"ckpt_verify stdout={r2.stdout} stderr={r2.stderr}")
            self.assertIn("CKPT_LAZY_VERIFY_OK", r2.stdout)
        finally:
            vg2.terminate()
            try:
                vg2.wait(timeout=3)
            except subprocess.TimeoutExpired:
                vg2.kill()
            if vg2.stdout:
                vg2.stdout.close()
            if vg2.stderr:
                vg2.stderr.close()

    def test_spv_extinst_pointer_marks_rw_and_syncs(self):
        for staged in (True, False):
            out = self._run_vgpud_case(
                f"extinst_{'p3' if staged else 'def'}",
                ["extinst", str(ICD_SO)],
                force_staged=staged,
            )
            self.assertIn("EXTINST_MODF_OK", out["stdout"])
            rep = out["rep"]
            self.assertGreaterEqual(rep["stages"]["sync_ops"], 1)
            if staged:
                self.assertGreaterEqual(rep["stages"]["sync_bytes"], 4096 * 4)


if __name__ == "__main__":
    unittest.main()
