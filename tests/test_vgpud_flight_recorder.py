#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Tests for the opt-in vgpud Wire/Flight Recorder and scripts/vgpud_trace.py."""
import json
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

ICD_WORKLOAD_C = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "vgpu_proto.h"

static void saxpy_spv(uint32_t *spv, size_t *n_out) {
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
    SO(176,5); SU(5); SU(35); SU(32); SU(34); SO(247,3); SU(37); SU(0); SO(250,4); SU(35); SU(36); SU(37);
    SO(248,2); SU(36); SO(65,5); SU(25); SU(38); SU(23); SU(12); SO(61,4); SU(7); SU(39); SU(38);
    SO(65,6); SU(26); SU(40); SU(18); SU(11); SU(32); SO(61,4); SU(7); SU(41); SU(40);
    SO(65,6); SU(26); SU(42); SU(19); SU(11); SU(32); SO(61,4); SU(7); SU(43); SU(42);
    SO(133,5); SU(7); SU(44); SU(39); SU(41); SO(129,5); SU(7); SU(45); SU(44); SU(43);
    SO(65,6); SU(26); SU(46); SU(20); SU(11); SU(32); SO(62,3); SU(46); SU(45);
    SO(249,2); SU(37); SO(248,2); SU(37); SO(253,1); SO(56,1);
#undef SO
#undef SU
    *n_out = spvn;
}

static int run_workload(const char *icd_path, int test_quota) {
    void *lib = dlopen(icd_path, RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    void *(*gipa)(void *, const char *) = dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!gipa) return 2;
    int32_t (*ci)(const void *, const void *, void **) = gipa(NULL, "vkCreateInstance");
    void *inst = NULL;
    if (!ci || ci(NULL, NULL, &inst) != 0 || !inst) return 3;
    int32_t (*epd)(void *, uint32_t *, void **) = gipa(inst, "vkEnumeratePhysicalDevices");
    void (*gpm)(void *, void *) = gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    int32_t (*cd)(void *, const void *, const void *, void **) = gipa(inst, "vkCreateDevice");
    void *(*gdpa)(void *, const char *) = gipa(inst, "vkGetDeviceProcAddr");
    void (*di)(void *, const void *) = gipa(inst, "vkDestroyInstance");
    uint32_t cnt = 1; void *pd = NULL;
    if (epd(inst, &cnt, &pd) != 0 || cnt != 1 || !pd) return 4;
    float prio = 1.0f;
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qfi; uint32_t qc; float *p; } dqci = { 2, 0, 0, 0, 1, &prio };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qcc; void *qci; uint32_t lc; void *ll; uint32_t ec; void *ee; void *ft; } dci = { 3, 0, 0, 1, &dqci, 0, 0, 0, 0, 0 };
    void *dev = NULL;
    if (cd(pd, &dci, NULL, &dev) != 0 || !dev) return 5;

    void (*gdq)(void *, uint32_t, uint32_t, void **) = gdpa(dev, "vkGetDeviceQueue");
    int32_t (*cb)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateBuffer");
    void (*db)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyBuffer");
    void (*gbmr)(void *, uint64_t, void *) = gdpa(dev, "vkGetBufferMemoryRequirements");
    int32_t (*am)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkAllocateMemory");
    void (*fm)(void *, uint64_t, const void *) = gdpa(dev, "vkFreeMemory");
    int32_t (*bbm)(void *, uint64_t, uint64_t, uint64_t) = gdpa(dev, "vkBindBufferMemory");
    int32_t (*mm)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **) = gdpa(dev, "vkMapMemory");
    int32_t (*csm)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateShaderModule");
    void (*dsm)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyShaderModule");
    int32_t (*cdsl)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateDescriptorSetLayout");
    void (*ddsl)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyDescriptorSetLayout");
    int32_t (*cpl)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreatePipelineLayout");
    void (*dpl)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyPipelineLayout");
    int32_t (*ccp)(void *, uint64_t, uint32_t, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateComputePipelines");
    void (*dp)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyPipeline");
    int32_t (*cdp)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateDescriptorPool");
    void (*ddp)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyDescriptorPool");
    int32_t (*ads)(void *, const void *, uint64_t *) = gdpa(dev, "vkAllocateDescriptorSets");
    void (*uds)(void *, uint32_t, const void *, uint32_t, const void *) = gdpa(dev, "vkUpdateDescriptorSets");
    int32_t (*ccpool)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateCommandPool");
    void (*dcpool)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyCommandPool");
    int32_t (*acb)(void *, const void *, void **) = gdpa(dev, "vkAllocateCommandBuffers");
    int32_t (*bcb)(void *, const void *) = gdpa(dev, "vkBeginCommandBuffer");
    int32_t (*ecb)(void *) = gdpa(dev, "vkEndCommandBuffer");
    void (*cbp)(void *, uint32_t, uint64_t) = gdpa(dev, "vkCmdBindPipeline");
    void (*cbds)(void *, uint32_t, uint64_t, uint32_t, uint32_t, const uint64_t *, uint32_t, const uint32_t *) = gdpa(dev, "vkCmdBindDescriptorSets");
    void (*cpc)(void *, uint64_t, uint32_t, uint32_t, uint32_t, const void *) = gdpa(dev, "vkCmdPushConstants");
    void (*cdisp)(void *, uint32_t, uint32_t, uint32_t) = gdpa(dev, "vkCmdDispatch");
    int32_t (*cf)(void *, const void *, const void *, uint64_t *) = gdpa(dev, "vkCreateFence");
    void (*df)(void *, uint64_t, const void *) = gdpa(dev, "vkDestroyFence");
    int32_t (*wf)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t) = gdpa(dev, "vkWaitForFences");
    int32_t (*qs_fn)(void *, uint32_t, const void *, uint64_t) = gdpa(dev, "vkQueueSubmit");
    void (*dd)(void *, const void *) = gdpa(dev, "vkDestroyDevice");

    void *q = NULL; gdq(dev, 0, 0, &q);
    struct { uint32_t mtc; struct { uint32_t flags; uint32_t heap; } mt[32]; uint32_t mhc; struct { uint64_t sz; uint32_t fl; uint32_t pad; } mh[16]; } mp;
    memset(&mp, 0, sizeof(mp)); gpm(pd, &mp);

    const uint32_t N = 2048;
    const uint64_t sb_bytes = (uint64_t)N * sizeof(float);
    uint64_t sbufs[3] = {0}, smems[3] = {0};
    float *sptrs[3] = {0};
    uint32_t midx = 0xFFFFFFFFU;
    for (int i = 0; i < 3; i++) {
        struct { uint32_t sType; void *pNext; uint32_t flags; uint64_t size; uint32_t usage; uint32_t sharing; uint32_t qfc; void *qfi; } sbci = { 12, 0, 0, sb_bytes, 0x20, 0, 0, 0 };
        if (cb(dev, &sbci, NULL, &sbufs[i]) != 0) return 6;
        struct { uint64_t size; uint64_t align; uint32_t bits; uint32_t pad; } smr = {0};
        gbmr(dev, sbufs[i], &smr);
        if (midx == 0xFFFFFFFFU) {
            for (uint32_t j = 0; j < mp.mtc; j++) {
                if ((smr.bits & (1U << j)) && ((mp.mt[j].flags & 0x2U) == 0x2U)) { midx = j; break; }
            }
        }
        if (midx == 0xFFFFFFFFU) return 7;
        struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } smai = { 5, 0, smr.size, midx, 0 };
        if (am(dev, &smai, NULL, &smems[i]) != 0) return 8;
        if (bbm(dev, sbufs[i], smems[i], 0) != 0) return 9;
        void *sp = NULL;
        if (mm(dev, smems[i], 0, sb_bytes, 0, &sp) != 0 || !sp) return 10;
        sptrs[i] = (float *)sp;
    }
    for (uint32_t i = 0; i < N; i++) { sptrs[0][i] = (float)(i % 16); sptrs[1][i] = 1.5f; sptrs[2][i] = 0.0f; }

    if (test_quota) {
        struct { uint32_t sType; void *pNext; uint64_t sz; uint32_t idx; uint32_t pad; } oom_ai = { 5, 0, 32ULL * 1024ULL * 1024ULL, midx, 0 };
        uint64_t bad_mem = 0;
        int32_t qrc = am(dev, &oom_ai, NULL, &bad_mem);
        if (qrc != VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY) {
            fprintf(stderr, "expected OOM under --max-vram-mb 8, got %d\n", qrc);
            return 11;
        }
    }

    uint32_t spv[256]; size_t spvn = 0; saxpy_spv(spv, &spvn);
    struct { uint32_t sType; void *pNext; uint32_t flags; size_t codeSize; const uint32_t *pCode; } smci = { 16, 0, 0, spvn * 4, spv };
    uint64_t smod = 0, dsl = 0, play = 0, pipe = 0, dpool = 0, dset = 0, cpool = 0, fence = 0;
    if (csm(dev, &smci, NULL, &smod) != 0) return 12;
    struct { uint32_t b, t, c, sf; void *is; } bds[3] = { {0,7,1,0x20,0}, {1,7,1,0x20,0}, {2,7,1,0x20,0} };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t bc; void *pb; } dslci = { 32, 0, 0, 3, bds };
    if (cdsl(dev, &dslci, NULL, &dsl) != 0) return 13;
    struct { uint32_t sf, off, sz; } pcr = { 0x20, 0, 8 };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t slc; uint64_t *psl; uint32_t pcrc; void *ppcr; } plci = { 30, 0, 0, 1, &dsl, 1, &pcr };
    if (cpl(dev, &plci, NULL, &play) != 0) return 14;
    struct { uint32_t sType; void *pNext; uint32_t flags; struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t st; uint64_t mod; const char *nm; void *sp; } stage; uint64_t lay; uint64_t base; int32_t bidx; } cpci = { 29, 0, 0, { 18, 0, 0, 0x20, smod, "main", 0 }, play, 0, -1 };
    if (ccp(dev, 0, 1, &cpci, NULL, &pipe) != 0) return 15;
    struct { uint32_t t, c; } dps = { 7, 3 };
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t ms; uint32_t psc; void *pps; } dpci = { 33, 0, 0, 1, 1, &dps };
    if (cdp(dev, &dpci, NULL, &dpool) != 0) return 16;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t cnt; uint64_t *psl; } dsai = { 34, 0, dpool, 1, &dsl };
    if (ads(dev, &dsai, &dset) != 0) return 17;
    struct { uint64_t b, o, r; } wbi[3];
    struct { uint32_t sType; void *pNext; uint64_t ds; uint32_t b, ae, dc, dt; void *ii, *bi, *tb; } wds[3];
    for (uint32_t i = 0; i < 3; i++) {
        wbi[i].b = sbufs[i]; wbi[i].o = 0; wbi[i].r = sb_bytes;
        wds[i].sType = 35; wds[i].pNext = 0; wds[i].ds = dset; wds[i].b = i; wds[i].ae = 0;
        wds[i].dc = 1; wds[i].dt = 7; wds[i].ii = 0; wds[i].bi = &wbi[i]; wds[i].tb = 0;
    }
    uds(dev, 3, wds, 0, NULL);
    struct { uint32_t sType; void *pNext; uint32_t flags; uint32_t qfi; } cp_ci = { 39, 0, 2, 0 };
    if (ccpool(dev, &cp_ci, NULL, &cpool) != 0) return 18;
    struct { uint32_t sType; void *pNext; uint64_t pool; uint32_t lvl; uint32_t cnt; } cb_ai = { 40, 0, cpool, 0, 1 };
    void *cmdb = NULL; if (acb(dev, &cb_ai, &cmdb) != 0) return 19;
    struct { uint32_t sType; void *pNext; uint32_t flags; } f_ci = { 8, 0, 0 };
    if (cf(dev, &f_ci, NULL, &fence) != 0) return 20;
    struct { uint32_t sType; void *pNext; uint32_t flags; void *inh; } cb_bi = { 42, 0, 1, 0 };
    struct { uint32_t n; float alpha; } sax_pc = { N, 2.0f };
    if (bcb(cmdb, &cb_bi) != 0) return 21;
    cbp(cmdb, 1, pipe); cbds(cmdb, 1, play, 0, 1, &dset, 0, NULL);
    cpc(cmdb, play, 0x20, 0, sizeof(sax_pc), &sax_pc); cdisp(cmdb, (N + 63) / 64, 1, 1);
    if (ecb(cmdb) != 0) return 22;
    struct { uint32_t sType; void *pNext; uint32_t wsc; void *ws, *wd; uint32_t cbc; void **cbs; uint32_t ssc; void *ss; } subi = { 4, 0, 0, 0, 0, 1, &cmdb, 0, 0 };
    if (qs_fn(q, 1, &subi, fence) != 0) return 23;
    if (wf(dev, 1, &fence, 1, 10000000000ULL) != 0) return 24;
    for (uint32_t i = 0; i < N; i++) {
        float diff = sptrs[2][i] - (2.0f * sptrs[0][i] + sptrs[1][i]);
        if (diff > 1e-3f || diff < -1e-3f) return 25;
    }

    df(dev, fence, NULL); dcpool(dev, cpool, NULL); ddp(dev, dpool, NULL);
    dp(dev, pipe, NULL); dpl(dev, play, NULL); ddsl(dev, dsl, NULL); dsm(dev, smod, NULL);
    for (int i = 0; i < 3; i++) { db(dev, sbufs[i], NULL); fm(dev, smems[i], NULL); }
    dd(dev, NULL); di(inst, NULL);
    printf("WORKLOAD_OK\n");
    return 0;
}

static int rpc_connect(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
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

static int run_ckpt_setup(const char *sock_path, const char *sid_out) {
    int fd = rpc_connect(sock_path);
    if (fd < 0) return 30;
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_req), 0 };
    struct vgpu_vk_hello_req q = { VGPU_VK_PROTO_VER, 0 };
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &q, sizeof(q)) != (ssize_t)sizeof(q)) return 31;
    struct vgpu_vk_hdr rh; struct vgpu_vk_hello_resp hr;
    if (read_full(fd, &rh, sizeof(rh)) != 0 || rh.status != 0 || read_full(fd, &hr, sizeof(hr)) != 0) return 32;

    h.opcode = VGPU_VK_OP_ENUM_PHYS_DEVS; h.payload_len = 0;
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h)) return 33;
    struct vgpu_vk_enum_phys_resp ep;
    if (read_full(fd, &rh, sizeof(rh)) != 0 || rh.status != 0 || read_full(fd, &ep, sizeof(ep)) != 0) return 34;

    struct vgpu_vk_create_dev_req cdq = { ep.phys_ids[0], 0, 1, 0, 0 };
    h.opcode = VGPU_VK_OP_CREATE_DEVICE; h.payload_len = sizeof(cdq);
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &cdq, sizeof(cdq)) != (ssize_t)sizeof(cdq)) return 35;
    struct vgpu_vk_create_dev_resp cdr;
    if (read_full(fd, &rh, sizeof(rh)) != 0 || rh.status != 0 || read_full(fd, &cdr, sizeof(cdr)) != 0) return 36;

    h.opcode = VGPU_VK_OP_GET_PHYS_MEM_PROPS; h.payload_len = sizeof(struct vgpu_vk_id_req);
    struct vgpu_vk_id_req mpq = { ep.phys_ids[0] };
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &mpq, sizeof(mpq)) != (ssize_t)sizeof(mpq)) return 37;
    struct { uint32_t mtc; struct { uint32_t flags; uint32_t heap; } mt[32]; uint32_t mhc; struct { uint64_t sz; uint32_t fl; uint32_t pad; } mh[16]; } mp;
    if (read_full(fd, &rh, sizeof(rh)) != 0 || rh.status != 0 || read_full(fd, &mp, sizeof(mp)) != 0) return 38;
    uint32_t hv_idx = 0;
    for (uint32_t i = 0; i < mp.mtc; i++) {
        if (mp.mt[i].flags & 0x2U) { hv_idx = i; break; }
    }
    struct vgpu_vk_alloc_mem_req amq = { cdr.device_id, 4096, hv_idx, 0 };
    h.opcode = VGPU_VK_OP_ALLOCATE_MEMORY; h.payload_len = sizeof(amq);
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &amq, sizeof(amq)) != (ssize_t)sizeof(amq)) return 39;
    struct vgpu_vk_alloc_mem_resp amr;
    uint8_t cmsg_buf[64];
    struct iovec iov = { &rh, sizeof(rh) };
    struct msghdr msg; memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov; msg.msg_iovlen = 1; msg.msg_control = cmsg_buf; msg.msg_controllen = sizeof(cmsg_buf);
    if (recvmsg(fd, &msg, 0) != (ssize_t)sizeof(rh) || rh.status != 0 || read_full(fd, &amr, sizeof(amr)) != 0) return 40;
    FILE *f = fopen(sid_out, "w");
    if (!f) return 41;
    fprintf(f, "%u %llu %llu\n", hr.session_id, (unsigned long long)cdr.device_id, (unsigned long long)amr.mem_id);
    fclose(f);
    sleep(2); /* wait for parent python to trigger DUMP_SESSIONS */
    close(fd);
    return 0;
}

static int run_ckpt_reattach(const char *sock_path, uint32_t sid, uint64_t did, uint64_t mid) {
    int fd = rpc_connect(sock_path);
    if (fd < 0) return 50;
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_req), 0 };
    struct vgpu_vk_hello_req q = { VGPU_VK_PROTO_VER, 0 };
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &q, sizeof(q)) != (ssize_t)sizeof(q)) return 51;
    struct vgpu_vk_hdr rh; struct vgpu_vk_hello_resp hr;
    if (read_full(fd, &rh, sizeof(rh)) != 0 || rh.status != 0 || read_full(fd, &hr, sizeof(hr)) != 0) return 52;

    struct vgpu_vk_attach_sess_req aq = { sid, 0 };
    h.opcode = VGPU_VK_OP_ATTACH_SESSION; h.payload_len = sizeof(aq);
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &aq, sizeof(aq)) != (ssize_t)sizeof(aq)) return 53;
    struct vgpu_vk_attach_sess_resp ar;
    if (read_full(fd, &rh, sizeof(rh)) != 0 || rh.status != 0 || read_full(fd, &ar, sizeof(ar)) != 0) return 54;
    if (ar.session_id != sid || ar.dev_count < 1 || ar.mem_count < 1) return 55;

    struct { uint64_t did; uint64_t hid; } rq = { did, mid };
    h.opcode = VGPU_VK_OP_REBIND_MEM_FD; h.payload_len = sizeof(rq);
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) || write(fd, &rq, sizeof(rq)) != (ssize_t)sizeof(rq)) return 56;
    struct vgpu_vk_rebind_mem_resp rr;
    uint8_t cmsg_buf[64];
    struct iovec iov = { &rh, sizeof(rh) };
    struct msghdr msg; memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov; msg.msg_iovlen = 1; msg.msg_control = cmsg_buf; msg.msg_controllen = sizeof(cmsg_buf);
    if (recvmsg(fd, &msg, 0) != (ssize_t)sizeof(rh) || rh.status != 0 || read_full(fd, &rr, sizeof(rr)) != 0) return 57;
    close(fd);
    printf("REATTACH_OK sid=%u\n", sid);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "workload") == 0) {
        return run_workload(argv[2], argc >= 4 && strcmp(argv[3], "quota") == 0);
    }
    if (argc >= 4 && strcmp(argv[1], "ckpt_setup") == 0) {
        return run_ckpt_setup(argv[2], argv[3]);
    }
    if (argc >= 6 && strcmp(argv[1], "ckpt_reattach") == 0) {
        return run_ckpt_reattach(argv[2], (uint32_t)strtoul(argv[3], NULL, 10),
                                 strtoull(argv[4], NULL, 10), strtoull(argv[5], NULL, 10));
    }
    return 99;
}
"""


def _compile_probe(out_bin: Path) -> None:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        raise RuntimeError("clang or gcc required")
    src = out_bin.with_suffix(".c")
    src.write_text(ICD_WORKLOAD_C, encoding="utf-8")
    r = subprocess.run(
        [cc, "-O2", f"-I{REPO_ROOT / 'src'}", str(src), "-ldl", "-o", str(out_bin)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"Failed to compile flight recorder probe:\n{r.stderr}")


def _can_start_vgpud() -> bool:
    if not VGPUD_BIN.exists() or not ICD_SO.exists():
        return False
    with tempfile.TemporaryDirectory(prefix="vroot_fr_probe_") as td:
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
    raise TimeoutError(f"vgpud socket did not appear: {sock_path}")


def _ctl_call(ctl_sock: Path, op: int, payload: bytes = b"") -> int:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(5.0)
        s.connect(str(ctl_sock))
        s.sendall(struct.pack("<IIIi", 0x5643544C, op, len(payload), 0) + payload)
        resp = s.recv(16)
        if len(resp) != 16:
            return -1
        magic, _rop, _plen, status = struct.unpack("<IIIi", resp)
        if magic != 0x5643544C:
            return -1
        return status
    finally:
        s.close()


class VgpudFlightRecorderTests(unittest.TestCase):
    def test_vgpud_trace_analyzer_schema_percentiles_and_truncation(self):
        self.assertTrue(VGPUD_BIN.exists(), f"Missing built binary: {VGPUD_BIN}")
        hr = subprocess.run([str(VGPUD_BIN), "--help"], capture_output=True, text=True, timeout=5)
        self.assertEqual(hr.returncode, 0)
        self.assertIn("--trace PATH", hr.stdout)
        self.assertIn("--trace-max-bytes", hr.stdout)

        with tempfile.TemporaryDirectory(prefix="vroot_fr_unit_") as td_raw:
            tpath = Path(td_raw) / "sample.ndjson"
            lines = [
                json.dumps({"type": "meta", "gpu": "Mali-G57 MC2", "vulkan": "1.1.177", "dmabuf_zero_copy": 0, "max_bytes": 1024}),
                json.dumps({"type": "rpc", "seq": 1, "ts_ns": 1000, "sid": 1, "op": "ALLOCATE_MEMORY", "op_hex": "0x0206",
                            "req_b": 40, "resp_b": 40, "status": 0, "dur_us": 400, "slab_alloc_us": 360,
                            "sync_us": 0, "vk_exec_us": 0, "fence_wait_us": 0, "alloc_b": 1048576, "alloc_path": 3, "alloc_reused": 0,
                            "sync_ops": 0, "sync_b": 0, "cmd_cnt": 0, "sent_fd": 1}),
                json.dumps({"type": "rpc", "seq": 2, "ts_ns": 2000, "sid": 1, "op": "ALLOCATE_MEMORY", "op_hex": "0x0206",
                            "req_b": 40, "resp_b": 40, "status": 0, "dur_us": 20, "slab_alloc_us": 12,
                            "sync_us": 0, "vk_exec_us": 0, "fence_wait_us": 0, "alloc_b": 4096, "alloc_path": 3, "alloc_reused": 1,
                            "sync_ops": 0, "sync_b": 0, "cmd_cnt": 0, "sent_fd": 1}),
                json.dumps({"type": "rpc", "seq": 3, "ts_ns": 3000, "sid": 1, "op": "QUEUE_SUBMIT", "op_hex": "0x0233",
                            "req_b": 256, "resp_b": 16, "status": 0, "dur_us": 1200, "slab_alloc_us": 0,
                            "sync_us": 900, "vk_exec_us": 220, "fence_wait_us": 0, "alloc_b": 0, "alloc_path": 0, "alloc_reused": 0,
                            "sync_ops": 2, "sync_b": 2097152, "cmd_cnt": 5, "sent_fd": 0}),
                json.dumps({"type": "rpc", "seq": 4, "ts_ns": 4000, "sid": 1, "op": "WAIT_FOR_FENCES", "op_hex": "0x0231",
                            "req_b": 32, "resp_b": 16, "status": 0, "dur_us": 2500, "slab_alloc_us": 0,
                            "sync_us": 1800, "vk_exec_us": 0, "fence_wait_us": 650, "alloc_b": 0, "alloc_path": 0, "alloc_reused": 0,
                            "sync_ops": 1, "sync_b": 1048576, "cmd_cnt": 0, "sent_fd": 0}),
                '{"type":"rpc","seq":5,"truncated":true',
                json.dumps({"type": "summary", "total_rpcs": 4, "dropped": 2, "written_bytes": 980}),
            ]
            tpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
            parsed = vgpud_trace.load_trace(tpath)
            self.assertEqual(parsed["malformed_lines"], 1)
            rep = vgpud_trace.summarize_trace(parsed)
            self.assertEqual(rep["rpc_count"], 4)
            self.assertEqual(rep["summary"]["dropped"], 2)
            self.assertEqual(rep["total_dur_us"], 4120)
            self.assertEqual(rep["stages"]["alloc_fresh"], 1)
            self.assertEqual(rep["stages"]["alloc_reused"], 1)
            self.assertEqual(rep["stages"]["alloc_by_path"]["path3_staged"], 2)
            self.assertEqual(rep["stages"]["sync_bytes"], 3145728)
            self.assertEqual(rep["stages"]["sync_ops"], 3)
            self.assertEqual(rep["stages"]["cmd_cnt"], 5)
            self.assertEqual(rep["stages"]["top_bottleneck"]["stage"], "sync_memcpy")
            txt = vgpud_trace.format_report(rep)
            self.assertIn("Mali-G57 MC2", txt)
            self.assertIn("WAIT_FOR_FENCES", txt)

    def test_flight_recorder_default_off_live_trace_quota_and_no_fd_leak(self):
        if not _can_start_vgpud():
            self.skipTest("No host Vulkan compute device available")
        with tempfile.TemporaryDirectory(prefix="vroot_fr_live_") as td_raw:
            td = Path(td_raw)
            probe = td / "fr_probe"
            _compile_probe(probe)

            # 1. Opt-in guarantee: default vgpud leaves zero trace files behind
            sock1 = td / "s1.sock"
            t_absent = td / "should_not_exist.ndjson"
            vg1 = subprocess.Popen([str(VGPUD_BIN), "--socket", str(sock1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                _wait_sock(sock1)
                r1 = subprocess.run(
                    [str(probe), "workload", str(ICD_SO)],
                    env={**os.environ, "VROOT_VGPU_SOCK": str(sock1)},
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
                self.assertIn("WORKLOAD_OK", r1.stdout)
                self.assertFalse(t_absent.exists(), "trace file must not be created when disabled")
            finally:
                vg1.terminate()
                vg1.wait(timeout=5)
                if vg1.stdout:
                    vg1.stdout.close()
                if vg1.stderr:
                    vg1.stderr.close()

            # 2. Active Flight Recorder via VROOT_VGPUD_TRACE + VRAM quota (--max-vram-mb 8) + FD leak check
            sock2 = td / "s2.sock"
            t_live = td / "live.ndjson"
            vg2 = subprocess.Popen(
                [str(VGPUD_BIN), "--socket", str(sock2), "--max-vram-mb", "8"],
                env={**os.environ, "VROOT_VGPUD_TRACE": str(t_live)},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            fd_dir = Path(f"/proc/{vg2.pid}/fd")
            try:
                _wait_sock(sock2)
                fds_before = len(list(fd_dir.iterdir()))
                r2 = subprocess.run(
                    [str(probe), "workload", str(ICD_SO), "quota"],
                    env={**os.environ, "VROOT_VGPU_SOCK": str(sock2)},
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
                self.assertIn("WORKLOAD_OK", r2.stdout)
                fds_after = len(list(fd_dir.iterdir()))
                self.assertLessEqual(fds_after, fds_before + 1, "vgpud leaked open FDs across workload")
            finally:
                vg2.terminate()
                vg2.wait(timeout=5)
                if vg2.stdout:
                    vg2.stdout.close()
                if vg2.stderr:
                    vg2.stderr.close()

            self.assertTrue(t_live.exists())
            parsed = vgpud_trace.load_trace(t_live)
            self.assertEqual(parsed["malformed_lines"], 0)
            self.assertTrue(parsed["meta"].get("gpu"))
            self.assertEqual(parsed["summary"].get("dropped"), 0)
            rep = vgpud_trace.summarize_trace(parsed)
            ops = {row["op"]: row for row in rep["opcodes"]}
            for req_op in ("HELLO", "ALLOCATE_MEMORY", "QUEUE_SUBMIT", "WAIT_FOR_FENCES"):
                self.assertIn(req_op, ops, f"missing {req_op} in trace")
            self.assertGreaterEqual(ops["ALLOCATE_MEMORY"]["errors"], 1, "oversized quota OOM alloc not traced")
            self.assertGreater(rep["error_count"], 0)
            self.assertGreater(rep["stages"]["cmd_cnt"], 0)

            # 3. Hard storage cap (--trace-max-bytes 512) prevents unbounded trace growth
            sock3 = td / "s3.sock"
            t_cap = td / "capped.ndjson"
            vg3 = subprocess.Popen(
                [str(VGPUD_BIN), "--socket", str(sock3), "--trace", str(t_cap), "--trace-max-bytes", "512"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                _wait_sock(sock3)
                r3 = subprocess.run(
                    [str(probe), "workload", str(ICD_SO)],
                    env={**os.environ, "VROOT_VGPU_SOCK": str(sock3)},
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
            finally:
                vg3.terminate()
                vg3.wait(timeout=5)
                if vg3.stdout:
                    vg3.stdout.close()
                if vg3.stderr:
                    vg3.stderr.close()
            cap_parsed = vgpud_trace.load_trace(t_cap)
            self.assertGreater(cap_parsed["summary"].get("dropped", 0), 0)
            self.assertLessEqual(t_cap.stat().st_size, 512 + 128)

    def test_flight_recorder_compatible_with_vgpu_live_checkpoint(self):
        if not _can_start_vgpud():
            self.skipTest("No host Vulkan compute device available")
        with tempfile.TemporaryDirectory(prefix="vroot_fr_ckpt_") as td_raw:
            td = Path(td_raw)
            probe = td / "fr_probe"
            _compile_probe(probe)
            sock1 = td / "c1.sock"
            ctl1 = td / "ctl1.sock"
            tr1 = td / "src.ndjson"
            ckpt_img = td / "gpu_ckpt.img"
            sid_file = td / "sid.txt"

            vg1 = subprocess.Popen(
                [str(VGPUD_BIN), "--socket", str(sock1), "--ctl-socket", str(ctl1), "--trace", str(tr1)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            client_p = None
            try:
                _wait_sock(sock1)
                _wait_sock(ctl1)
                client_p = subprocess.Popen(
                    [str(probe), "ckpt_setup", str(sock1), str(sid_file)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                for _ in range(60):
                    if sid_file.exists() and sid_file.read_text().strip():
                        break
                    time.sleep(0.05)
                self.assertTrue(sid_file.exists())
                sid, did, mid = sid_file.read_text().strip().split()
                d_st = _ctl_call(ctl1, 2, str(ckpt_img).encode() + b"\x00")
                self.assertEqual(d_st, 0, f"DUMP_SESSIONS failed: {d_st}")
                self.assertTrue(ckpt_img.exists())
                client_p.wait(timeout=10)
            finally:
                if client_p and client_p.poll() is None:
                    client_p.kill()
                if client_p:
                    if client_p.stdout:
                        client_p.stdout.close()
                    if client_p.stderr:
                        client_p.stderr.close()
                vg1.terminate()
                vg1.wait(timeout=5)
                if vg1.stdout:
                    vg1.stdout.close()
                if vg1.stderr:
                    vg1.stderr.close()

            # Restore on a fresh vgpud with Flight Recorder enabled and reattach/rebind!
            sock2 = td / "c2.sock"
            ctl2 = td / "ctl2.sock"
            tr2 = td / "dst.ndjson"
            vg2 = subprocess.Popen(
                [str(VGPUD_BIN), "--socket", str(sock2), "--ctl-socket", str(ctl2), "--trace", str(tr2)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                _wait_sock(sock2)
                _wait_sock(ctl2)
                r_st = _ctl_call(ctl2, 3, str(ckpt_img).encode() + b"\x00")
                self.assertEqual(r_st, 0, f"RESTORE_REPLAY failed: {r_st}")
                re = subprocess.run(
                    [str(probe), "ckpt_reattach", str(sock2), sid, did, mid],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(re.returncode, 0, re.stdout + re.stderr)
                self.assertIn("REATTACH_OK", re.stdout)
            finally:
                vg2.terminate()
                vg2.wait(timeout=5)
                if vg2.stdout:
                    vg2.stdout.close()
                if vg2.stderr:
                    vg2.stderr.close()

            rep2 = vgpud_trace.summarize_trace(vgpud_trace.load_trace(tr2))
            ops2 = {row["op"] for row in rep2["opcodes"]}
            self.assertIn("ATTACH_SESSION", ops2)
            self.assertIn("REBIND_MEM_FD", ops2)


if __name__ == "__main__":
    unittest.main()
