#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Phase 1 verification & regression tests for Lab Exp #2 (vgpud GPU VRAM Checkpoint):
#   1. vgpud_ckpt.h codec unit & adversarial tests (CRC-32, zero-page detector, LZ4 roundtrip,
#      zip-bomb/OOB/dist==0/truncation/trailing-garbage rejection).
#   2. Live Turnip Adreno 610 Quiesce & Replay on DMA-BUF Zero-Copy path:
#      - Sparse zero-page skipping + LZ4 compression savings on ckpt_gpu.img
#      - Ref-counted shader/DSL/pipe_layout survival across Destroy* before dump (alive==0)
#      - VkFence signaled/unsignaled state preservation
#      - ATTACH_SESSION token auth enforcement & single-attach locking (reject 2nd attach)
#      - Multi-generation checkpoint (ckpt gen-1 -> replay -> ckpt gen-2 -> replay -> compute!)
#   3. Live Staged memfd path (VGPU_FORCE_STAGED=1) + DEVICE_LOCAL staging transfer path
#      (uses DEVICE_LOCAL-only memoryType if exposed, or non-FD staged GPU copy fallback test).
#   4. Tamper rejection (1-bit flip -> CRC-32 reject, 0 leaked sessions/VRAM) &
#      atomic partial-replay rollback on --max-vram-mb quota overflow.

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VGPUD_BIN = REPO_ROOT / "vgpud"


def _has_cc():
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")


def _can_start_vgpud():
    if not VGPUD_BIN.exists():
        return False
    with tempfile.TemporaryDirectory(prefix="vroot_exp2_probe_") as td:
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


CODEC_TEST_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vgpu_proto.h"
#include "vgpud_ckpt.h"

int main(void) {
    // 1. CRC-32 sanity & sensitivity
    const char *msg = "vroot-exp2-gpu-checkpoint";
    uint32_t c1 = vgpu_crc32_update(0, msg, strlen(msg));
    uint32_t c2 = vgpu_crc32_update(0, msg, strlen(msg));
    if (c1 == 0 || c1 != c2) {
        fprintf(stderr, "FAIL: crc32 unstable\n");
        return 1;
    }
    char msg2[64];
    strcpy(msg2, msg);
    msg2[5] ^= 0x01;
    if (vgpu_crc32_update(0, msg2, strlen(msg2)) == c1) {
        fprintf(stderr, "FAIL: crc32 collision on 1-bit flip\n");
        return 2;
    }

    // 2. Zero-page detector
    uint8_t page[4096];
    memset(page, 0, sizeof(page));
    if (!vgpu_page_is_zero(page, sizeof(page))) return 3;
    page[4095] = 1;
    if (vgpu_page_is_zero(page, sizeof(page))) return 4;
    if (!vgpu_page_is_zero(page, 4095)) return 5;
    if (vgpu_page_is_zero(page + 4090, 6)) return 6;

    // 3. LZ4 roundtrips (repetitive weights, tiny buffers, incompressible random, long matches > 255)
    static uint8_t src[65536], comp[65536], dec[65536];
    for (size_t i = 0; i < sizeof(src); i++) {
        src[i] = (uint8_t)((i / 32U) ^ ((i & 3U) * 17U));
    }
    size_t clen = vgpu_lz4_compress_block(src, sizeof(src), comp, sizeof(comp));
    if (clen == 0 || clen >= sizeof(src) / 2U) {
        fprintf(stderr, "FAIL: structured LZ4 compress ineffective clen=%zu\n", clen);
        return 7;
    }
    memset(dec, 0xA5, sizeof(dec));
    if (vgpu_lz4_decompress_block(comp, clen, dec, sizeof(src)) != 0 ||
        memcmp(src, dec, sizeof(src)) != 0) {
        fprintf(stderr, "FAIL: LZ4 structured roundtrip mismatch\n");
        return 8;
    }

    // Tiny sizes 1..16
    for (size_t sz = 1; sz <= 16; sz++) {
        uint8_t tsrc[16], tcomp[64], tdec[16];
        for (size_t j = 0; j < sz; j++) tsrc[j] = (uint8_t)(0x41 + j);
        size_t tc = vgpu_lz4_compress_block(tsrc, sz, tcomp, sizeof(tcomp));
        if (tc == 0 || vgpu_lz4_decompress_block(tcomp, tc, tdec, sz) != 0 ||
            memcmp(tsrc, tdec, sz) != 0) {
            fprintf(stderr, "FAIL: LZ4 tiny sz=%zu failed\n", sz);
            return 9;
        }
    }

    // Long repeating match (> 300 identical bytes -> tests 255 extension bytes!)
    memset(src, 0x3C, 4096);
    src[0] = 0x11; src[4095] = 0x22;
    clen = vgpu_lz4_compress_block(src, 4096, comp, 4096);
    if (clen == 0 || clen > 128) {
        fprintf(stderr, "FAIL: LZ4 long RLE match clen=%zu\n", clen);
        return 10;
    }
    if (vgpu_lz4_decompress_block(comp, clen, dec, 4096) != 0 ||
        memcmp(src, dec, 4096) != 0) {
        fprintf(stderr, "FAIL: LZ4 long RLE roundtrip mismatch\n");
        return 11;
    }

    // Overlapping short-distance repeat (dist=2, mlen=500)
    for (size_t i = 0; i < 1024; i++) src[i] = (i & 1U) ? 0xAB : 0xCD;
    clen = vgpu_lz4_compress_block(src, 1024, comp, 1024);
    if (clen == 0 || vgpu_lz4_decompress_block(comp, clen, dec, 1024) != 0 ||
        memcmp(src, dec, 1024) != 0) {
        fprintf(stderr, "FAIL: LZ4 overlap dist=2 roundtrip mismatch\n");
        return 12;
    }

    // Incompressible pseudo-random stream capped to raw_len - 1 -> must cleanly return 0
    uint32_t rng = 0x12345678U;
    for (size_t i = 0; i < 4096; i++) {
        rng = rng * 1664525U + 1013904223U;
        src[i] = (uint8_t)(rng >> 24);
    }
    if (vgpu_lz4_compress_block(src, 4096, comp, 4095) != 0) {
        fprintf(stderr, "FAIL: incompressible buffer compressed below budget?\n");
        return 13;
    }

    // 4. Adversarial LZ4 rejection
    // (a) Zip-bomb: 4 literals + match with dist=1 and huge extended match length > dst_len
    uint8_t bomb[] = { 0x4F, 'A', 'A', 'A', 'A', 0x01, 0x00, 255, 255, 255, 10 };
    if (vgpu_lz4_decompress_block(bomb, sizeof(bomb), dec, 64) == 0) {
        fprintf(stderr, "FAIL: zip-bomb accepted!\n");
        return 14;
    }
    // (b) dist == 0
    uint8_t dist0[] = { 0x20, 'X', 'Y', 0x00, 0x00, 0x10, 'Z' };
    if (vgpu_lz4_decompress_block(dist0, sizeof(dist0), dec, 7) == 0) {
        fprintf(stderr, "FAIL: dist==0 accepted!\n");
        return 15;
    }
    // (c) dist > op
    uint8_t oob[] = { 0x10, 'X', 0x05, 0x00, 0x10, 'Z' };
    if (vgpu_lz4_decompress_block(oob, sizeof(oob), dec, 6) == 0) {
        fprintf(stderr, "FAIL: dist>op accepted!\n");
        return 16;
    }
    // (d) final sequence non-zero match nibble
    uint8_t bad_end[] = { 0x45, 'A', 'B', 'C', 'D' };
    if (vgpu_lz4_decompress_block(bad_end, sizeof(bad_end), dec, 4) == 0) {
        fprintf(stderr, "FAIL: final sequence with non-zero match nibble accepted!\n");
        return 17;
    }
    // (e) output shorter than expected_dst_len
    uint8_t short_ok[] = { 0x40, 'A', 'B', 'C', 'D' };
    if (vgpu_lz4_decompress_block(short_ok, sizeof(short_ok), dec, 8) == 0) {
        fprintf(stderr, "FAIL: under-filled output accepted!\n");
        return 18;
    }
    // (f) trailing garbage after final literals
    uint8_t trail[] = { 0x20, 'A', 'B', 0x00 };
    if (vgpu_lz4_decompress_block(trail, sizeof(trail), dec, 2) == 0) {
        fprintf(stderr, "FAIL: trailing garbage accepted!\n");
        return 19;
    }

    printf("CODEC_TEST_OK crc=0x%08x\n", c1);
    return 0;
}
"""


LIVE_GPU_HARNESS_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "vgpu_proto.h"

struct spv_buf { uint32_t w[1024]; size_t n; };
static void spv_op(struct spv_buf *b, uint16_t op, uint16_t wc) { b->w[b->n++] = ((uint32_t)wc << 16) | op; }
static void spv_u32(struct spv_buf *b, uint32_t v) { b->w[b->n++] = v; }

// SAXPY SPIR-V 1.0 shader: C[i] = alpha * A[i] + B[i] (local_size_x = 64)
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

static int unix_connect(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += (size_t)w; n -= (size_t)w;
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += (size_t)r; n -= (size_t)r;
    }
    return 0;
}

static int rpc_fd(int sock, uint32_t op, const void *req, uint32_t rlen,
                  void *resp, uint32_t rcap, int32_t *st_out, int *fd_out) {
    if (fd_out) *fd_out = -1;
    struct vgpu_vk_hdr h = { VGPU_VK_MAGIC, op, rlen, 0 };
    if (write_exact(sock, &h, sizeof(h)) != 0) return -1;
    if (rlen > 0 && write_exact(sock, req, rlen) != 0) return -1;

    struct vgpu_vk_hdr rh;
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = { .iov_base = &rh, .iov_len = sizeof(rh) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(sock, &msg, 0);
    if (n != (ssize_t)sizeof(rh)) return -1;
    if (fd_out) {
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                memcpy(fd_out, CMSG_DATA(cm), sizeof(int));
                break;
            }
        }
    }
    if (rh.payload_len > 0) {
        uint8_t *tmp = malloc(rh.payload_len);
        if (!tmp) return -1;
        if (read_exact(sock, tmp, rh.payload_len) != 0) { free(tmp); return -1; }
        uint32_t cp = (rh.payload_len < rcap) ? rh.payload_len : rcap;
        if (resp && cp > 0) memcpy(resp, tmp, cp);
        free(tmp);
    }
    if (st_out) *st_out = rh.status;
    return 0;
}

static int ctl_call(const char *ctl_sock, uint32_t op, const char *arg,
                    int32_t *st_out, struct vgpu_ctl_stats_resp *stats_out) {
    int fd = unix_connect(ctl_sock);
    if (fd < 0) return -1;
    uint32_t plen = arg ? (uint32_t)(strlen(arg) + 1U) : 0U;
    struct vgpu_ctl_hdr req = { VGPU_CTL_MAGIC, op, plen, 0 };
    if (write_exact(fd, &req, sizeof(req)) != 0 ||
        (plen > 0 && write_exact(fd, arg, plen) != 0)) {
        close(fd); return -1;
    }
    struct vgpu_ctl_hdr resp;
    struct vgpu_ctl_stats_resp st;
    if (read_exact(fd, &resp, sizeof(resp)) != 0 ||
        resp.magic != VGPU_CTL_MAGIC ||
        resp.payload_len != sizeof(st) ||
        read_exact(fd, &st, sizeof(st)) != 0) {
        close(fd); return -1;
    }
    close(fd);
    if (st_out) *st_out = resp.status;
    if (stats_out) *stats_out = st;
    return 0;
}

static int load_token(const char *path, uint8_t tok[VGPU_AUTH_TOKEN_LEN]) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int rc = read_exact(fd, tok, VGPU_AUTH_TOKEN_LEN);
    close(fd);
    return rc;
}

static int vk_hello(const char *sock, const uint8_t tok[VGPU_AUTH_TOKEN_LEN],
                    struct vgpu_vk_hello_resp *hresp) {
    int fd = unix_connect(sock);
    if (fd < 0) return -1;
    struct vgpu_vk_hello_auth_req req;
    memset(&req, 0, sizeof(req));
    req.proto_ver = VGPU_VK_PROTO_VER;
    req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
    memcpy(req.auth_token, tok, VGPU_AUTH_TOKEN_LEN);
    int32_t st = -1;
    if (rpc_fd(fd, VGPU_VK_OP_HELLO, &req, sizeof(req), hresp, sizeof(*hresp), &st, NULL) != 0 || st != 0) {
        close(fd); return -1;
    }
    return fd;
}

static uint64_t build_saxpy_submit_stream(uint8_t *out, uint64_t pipe_id, uint64_t lay_id,
                                          uint64_t ds_id, uint32_t N, float alpha) {
    size_t pos = 0;
    struct vgpu_cmd_bind_pipeline cbp = {
        .h = { VGPU_CMD_BIND_PIPELINE, sizeof(cbp) },
        .pipeline_id = pipe_id, .bind_point = 1, ._pad = 0,
    };
    memcpy(out + pos, &cbp, sizeof(cbp)); pos += sizeof(cbp);

    struct { struct vgpu_cmd_bind_desc_sets c; uint64_t sid; } cbd;
    memset(&cbd, 0, sizeof(cbd));
    cbd.c.h.op = VGPU_CMD_BIND_DESC_SETS;
    cbd.c.h.byte_size = (uint32_t)sizeof(cbd);
    cbd.c.layout_id = lay_id;
    cbd.c.bind_point = 1;
    cbd.c.first_set = 0;
    cbd.c.set_count = 1;
    cbd.sid = ds_id;
    memcpy(out + pos, &cbd, sizeof(cbd)); pos += sizeof(cbd);

    struct { struct vgpu_cmd_push_constants c; uint32_t N; float alpha; } cpc;
    memset(&cpc, 0, sizeof(cpc));
    cpc.c.h.op = VGPU_CMD_PUSH_CONSTANTS;
    cpc.c.h.byte_size = (uint32_t)sizeof(cpc);
    cpc.c.layout_id = lay_id;
    cpc.c.stage_flags = 0x20;
    cpc.c.offset = 0;
    cpc.c.size = 8;
    cpc.N = N;
    cpc.alpha = alpha;
    memcpy(out + pos, &cpc, sizeof(cpc)); pos += sizeof(cpc);

    struct vgpu_cmd_dispatch cdp = {
        .h = { VGPU_CMD_DISPATCH, sizeof(cdp) },
        .group_x = (N + 63U) / 64U, .group_y = 1, .group_z = 1, ._pad = 0,
    };
    memcpy(out + pos, &cdp, sizeof(cdp)); pos += sizeof(cdp);
    return pos;
}

static int run_setup_and_pass1(const char *sock, const char *tok_path, const char *ctl_sock,
                               const char *ckpt_path, uint32_t *sid_out,
                               uint64_t *dev_out, uint64_t *pipe_out, uint64_t *lay_out,
                               uint64_t *ds_out, uint64_t *mem_ids_out,
                               uint64_t *fence_sig_out, uint64_t *fence_unsig_out,
                               int try_dev_local) {
    uint8_t tok[VGPU_AUTH_TOKEN_LEN];
    if (load_token(tok_path, tok) != 0) return 10;

    struct vgpu_vk_hello_resp hresp;
    int sfd = vk_hello(sock, tok, &hresp);
    if (sfd < 0 || hresp.session_id == 0) return 11;
    *sid_out = hresp.session_id;

    int32_t st = 0;
    struct vgpu_vk_mem_props_resp mprops;
    if (rpc_fd(sfd, VGPU_VK_OP_GET_PHYS_MEM_PROPS, NULL, 0, &mprops, sizeof(mprops), &st, NULL) != 0 || st != 0)
        return 12;

    uint32_t mtc = *(const uint32_t *)mprops.raw_mem_props;
    uint32_t hv_idx = UINT32_MAX, dl_idx = UINT32_MAX;
    for (uint32_t i = 0; i < mtc && i < 32; i++) {
        uint32_t pf = *(const uint32_t *)(mprops.raw_mem_props + 4 + i * 8);
        if (hv_idx == UINT32_MAX && (pf & 0x6U) == 0x6U) hv_idx = i;
        if (dl_idx == UINT32_MAX && (pf & 0x3U) == 0x1U) dl_idx = i;
    }
    if (hv_idx == UINT32_MAX) {
        for (uint32_t i = 0; i < mtc && i < 32; i++) {
            uint32_t pf = *(const uint32_t *)(mprops.raw_mem_props + 4 + i * 8);
            if (pf & 0x2U) { hv_idx = i; break; }
        }
    }
    if (hv_idx == UINT32_MAX) return 13;

    struct vgpu_vk_create_dev_req cdreq = { .phys_dev_id = 1, .queue_family_index = 0, .queue_count = 1 };
    struct vgpu_vk_create_dev_resp cdresp = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_DEVICE, &cdreq, sizeof(cdreq), &cdresp, sizeof(cdresp), &st, NULL) != 0 || st != 0)
        return 14;
    uint64_t dev = cdresp.device_id;
    *dev_out = dev;

    // Sparse 512 KiB allocations for A, B, C (plus optional DEVICE_LOCAL D if exposed!)
    const size_t BUF_SZ = 512U * 1024U;
    uint64_t bufs[4] = {0}, mems[4] = {0};
    int mem_fds[4] = { -1, -1, -1, -1 };
    uint32_t mem_flags[4] = {0};
    int has_dl = (try_dev_local && dl_idx != UINT32_MAX);
    int n_bufs = has_dl ? 4 : 3;

    for (int i = 0; i < n_bufs; i++) {
        struct vgpu_vk_create_buf_req cbr = { .device_id = dev, .size = BUF_SZ, .usage = 0x23U };
        struct vgpu_vk_create_buf_resp cbr_r = {0};
        if (rpc_fd(sfd, VGPU_VK_OP_CREATE_BUFFER, &cbr, sizeof(cbr), &cbr_r, sizeof(cbr_r), &st, NULL) != 0 || st != 0)
            return 15;
        bufs[i] = cbr_r.buffer_id;

        struct vgpu_vk_handle_req mrrq = { .device_id = dev, .handle_id = bufs[i] };
        struct vgpu_vk_mem_req_resp mr = {0};
        if (rpc_fd(sfd, VGPU_VK_OP_GET_BUFFER_MEM_REQ, &mrrq, sizeof(mrrq), &mr, sizeof(mr), &st, NULL) != 0 || st != 0)
            return 16;

        uint32_t tidx = (i == 3 && has_dl && (mr.memory_type_bits & (1U << dl_idx))) ? dl_idx : hv_idx;
        if (i == 3 && tidx != dl_idx) has_dl = 0;
        struct vgpu_vk_alloc_mem_req amr = { .device_id = dev, .allocation_size = mr.size, .memory_type_index = tidx };
        struct vgpu_vk_alloc_mem_resp amr_r = {0};
        if (rpc_fd(sfd, VGPU_VK_OP_ALLOCATE_MEMORY, &amr, sizeof(amr), &amr_r, sizeof(amr_r), &st, &mem_fds[i]) != 0 || st != 0)
            return 17;
        mems[i] = amr_r.mem_id;
        mem_flags[i] = amr_r.mem_flags;
        mem_ids_out[i] = mems[i];

        struct vgpu_vk_bind_buf_mem_req bbr = { .device_id = dev, .buffer_id = bufs[i], .mem_id = mems[i], .memory_offset = 0 };
        if (rpc_fd(sfd, VGPU_VK_OP_BIND_BUFFER_MEMORY, &bbr, sizeof(bbr), NULL, 0, &st, NULL) != 0 || st != 0)
            return 18;
    }

    // Write initial sparse floats into A & B (only first 1024 floats non-zero; remaining ~508 KiB zeros!)
    const uint32_t N = 1024;
    for (int i = 0; i < 2; i++) {
        if (mem_fds[i] < 0) return 19;
        float *p = mmap(NULL, BUF_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, mem_fds[i], 0);
        if (p == MAP_FAILED) return 20;
        memset(p, 0, BUF_SZ);
        for (uint32_t k = 0; k < N; k++) p[k] = (i == 0) ? (float)(k + 1) : (float)(k * 0.5f);
        munmap(p, BUF_SZ);
        if (!(mem_flags[i] & VGPU_MEM_FLAG_ZERO_COPY)) {
            struct vgpu_vk_mem_range_req fr = { .device_id = dev, .mem_id = mems[i], .offset = 0, .size = UINT64_MAX };
            if (rpc_fd(sfd, VGPU_VK_OP_FLUSH_MEMORY, &fr, sizeof(fr), NULL, 0, &st, NULL) != 0 || st != 0) return 21;
        }
    }

    // Create SPIR-V shader, DSL, PipelineLayout, ComputePipeline, then IMMEDIATELY destroy Shader/DSL/PL!
    struct spv_buf spv;
    build_spv_saxpy(&spv);
    size_t sm_plen = sizeof(struct vgpu_vk_create_shader_req) + spv.n * 4U;
    uint8_t *sm_buf = malloc(sm_plen);
    struct vgpu_vk_create_shader_req smq = { .device_id = dev, .code_size = (uint32_t)(spv.n * 4U) };
    memcpy(sm_buf, &smq, sizeof(smq));
    memcpy(sm_buf + sizeof(smq), spv.w, spv.n * 4U);
    struct vgpu_vk_id_resp sm_r = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_SHADER_MODULE, sm_buf, (uint32_t)sm_plen, &sm_r, sizeof(sm_r), &st, NULL) != 0 || st != 0)
        return 22;
    free(sm_buf);

    struct {
        struct vgpu_vk_create_dsl_req q;
        struct vgpu_vk_dsl_binding b[3];
    } dslq;
    memset(&dslq, 0, sizeof(dslq));
    dslq.q.device_id = dev; dslq.q.binding_count = 3;
    for (uint32_t k = 0; k < 3; k++) {
        dslq.b[k] = (struct vgpu_vk_dsl_binding){ .binding = k, .descriptor_type = 7, .descriptor_count = 1, .stage_flags = 0x20 };
    }
    struct vgpu_vk_id_resp dsl_r = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_DESC_SET_LAYOUT, &dslq, sizeof(dslq), &dsl_r, sizeof(dsl_r), &st, NULL) != 0 || st != 0)
        return 23;

    struct {
        struct vgpu_vk_create_pipe_layout_req q;
        uint64_t set_id;
        struct vgpu_vk_push_const_range pcr;
    } plq;
    memset(&plq, 0, sizeof(plq));
    plq.q.device_id = dev; plq.q.set_layout_count = 1; plq.q.push_const_range_count = 1;
    plq.set_id = dsl_r.id;
    plq.pcr = (struct vgpu_vk_push_const_range){ .stage_flags = 0x20, .offset = 0, .size = 8 };
    struct vgpu_vk_id_resp pl_r = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_PIPELINE_LAYOUT, &plq, sizeof(plq), &pl_r, sizeof(pl_r), &st, NULL) != 0 || st != 0)
        return 24;
    *lay_out = pl_r.id;

    struct vgpu_vk_create_compute_pipe_req cpq;
    memset(&cpq, 0, sizeof(cpq));
    cpq.device_id = dev; cpq.shader_module_id = sm_r.id; cpq.layout_id = pl_r.id;
    strcpy(cpq.entry_name, "main");
    struct vgpu_vk_id_resp cp_r = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_COMPUTE_PIPELINE, &cpq, sizeof(cpq), &cp_r, sizeof(cp_r), &st, NULL) != 0 || st != 0)
        return 25;
    *pipe_out = cp_r.id;

    struct { struct vgpu_vk_create_desc_pool_req q; struct vgpu_vk_desc_pool_size ps; } dpq;
    memset(&dpq, 0, sizeof(dpq));
    dpq.q.device_id = dev; dpq.q.max_sets = 1; dpq.q.pool_size_count = 1;
    dpq.ps = (struct vgpu_vk_desc_pool_size){ .type = 7, .descriptor_count = 3 };
    struct vgpu_vk_id_resp dp_r = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_DESC_POOL, &dpq, sizeof(dpq), &dp_r, sizeof(dp_r), &st, NULL) != 0 || st != 0)
        return 26;

    struct { struct vgpu_vk_alloc_desc_sets_req q; uint64_t lid; } adsq;
    memset(&adsq, 0, sizeof(adsq));
    adsq.q.device_id = dev; adsq.q.pool_id = dp_r.id; adsq.q.set_count = 1; adsq.lid = dsl_r.id;
    uint64_t ds_id = 0;
    if (rpc_fd(sfd, VGPU_VK_OP_ALLOC_DESC_SETS, &adsq, sizeof(adsq), &ds_id, sizeof(ds_id), &st, NULL) != 0 || st != 0)
        return 27;
    *ds_out = ds_id;

    // Destroy Shader, DSL, and PipelineLayout RIGHT AWAY to test alive==0 refcount preservation!
    struct vgpu_vk_handle_req dhr = { .device_id = dev, .handle_id = sm_r.id };
    rpc_fd(sfd, VGPU_VK_OP_DESTROY_SHADER_MODULE, &dhr, sizeof(dhr), NULL, 0, &st, NULL);
    dhr.handle_id = dsl_r.id;
    rpc_fd(sfd, VGPU_VK_OP_DESTROY_DESC_SET_LAYOUT, &dhr, sizeof(dhr), NULL, 0, &st, NULL);
    dhr.handle_id = pl_r.id;
    rpc_fd(sfd, VGPU_VK_OP_DESTROY_PIPELINE_LAYOUT, &dhr, sizeof(dhr), NULL, 0, &st, NULL);

    struct { struct vgpu_vk_update_desc_sets_req q; struct vgpu_vk_write_desc_buf w[3]; } udsq;
    memset(&udsq, 0, sizeof(udsq));
    udsq.q.device_id = dev; udsq.q.write_count = 3;
    for (uint32_t k = 0; k < 3; k++) {
        udsq.w[k] = (struct vgpu_vk_write_desc_buf){
            .dst_set_id = ds_id, .buffer_id = bufs[k], .offset = 0, .range = N * sizeof(float),
            .dst_binding = k, .descriptor_type = 7,
        };
    }
    if (rpc_fd(sfd, VGPU_VK_OP_UPDATE_DESC_SETS, &udsq, sizeof(udsq), NULL, 0, &st, NULL) != 0 || st != 0)
        return 28;

    // Create fence1 (will be SIGNALED after pass 1) and fence2 (stays UNSIGNALED)
    struct vgpu_vk_create_fence_req fcr = { .device_id = dev, .flags = 0 };
    struct vgpu_vk_id_resp f1r = {0}, f2r = {0};
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_FENCE, &fcr, sizeof(fcr), &f1r, sizeof(f1r), &st, NULL) != 0 || st != 0) return 29;
    if (rpc_fd(sfd, VGPU_VK_OP_CREATE_FENCE, &fcr, sizeof(fcr), &f2r, sizeof(f2r), &st, NULL) != 0 || st != 0) return 30;
    *fence_sig_out = f1r.id;
    *fence_unsig_out = f2r.id;

    // Pass 1: C = 2.0 * A + B (plus optional CopyBuffer -> DEVICE_LOCAL D!)
    uint8_t sbuf[512];
    uint64_t slen = build_saxpy_submit_stream(sbuf, cp_r.id, pl_r.id, ds_id, N, 2.0f);
    if (has_dl) {
        struct { struct vgpu_cmd_buf_barrier b; } pb;
        (void)pb;
        struct vgpu_cmd_copy_buffer cb;
        struct vgpu_cmd_copy_region cr = { .src_offset = 0, .dst_offset = 0, .size = N * sizeof(float) };
        struct vgpu_cmd_pipeline_barrier bar;
        memset(&bar, 0, sizeof(bar));
        bar.h.op = VGPU_CMD_PIPELINE_BARRIER; bar.h.byte_size = sizeof(bar);
        bar.src_stage_mask = 0x800U; bar.dst_stage_mask = 0x1000U;
        memcpy(sbuf + slen, &bar, sizeof(bar)); slen += sizeof(bar);
        memset(&cb, 0, sizeof(cb));
        cb.h.op = VGPU_CMD_COPY_BUFFER; cb.h.byte_size = (uint32_t)(sizeof(cb) + sizeof(cr));
        cb.src_buffer_id = bufs[2]; cb.dst_buffer_id = bufs[3]; cb.region_count = 1;
        memcpy(sbuf + slen, &cb, sizeof(cb)); slen += sizeof(cb);
        memcpy(sbuf + slen, &cr, sizeof(cr)); slen += sizeof(cr);
    }

    struct { struct vgpu_vk_queue_submit_req q; uint8_t stream[512]; } qsq;
    memset(&qsq, 0, sizeof(qsq));
    qsq.q.device_id = dev; qsq.q.queue_id = dev; qsq.q.fence_id = f1r.id; qsq.q.stream_bytes = (uint32_t)slen;
    memcpy(qsq.stream, sbuf, slen);
    if (rpc_fd(sfd, VGPU_VK_OP_QUEUE_SUBMIT, &qsq, (uint32_t)(sizeof(qsq.q) + slen), NULL, 0, &st, NULL) != 0 || st != 0)
        return 31;

    struct { struct vgpu_vk_fences_req q; uint64_t fid; } wfq = {
        { .device_id = dev, .timeout_ns = 5000000000ULL, .wait_all = 1, .fence_count = 1 }, f1r.id
    };
    if (rpc_fd(sfd, VGPU_VK_OP_WAIT_FOR_FENCES, &wfq, sizeof(wfq), NULL, 0, &st, NULL) != 0 || st != 0)
        return 32;

    // Trigger quiesce + dump via host-only ctl.sock WHILE client holds active GPU session!
    struct vgpu_ctl_stats_resp dstats;
    if (ctl_call(ctl_sock, VGPU_CTL_OP_DUMP_SESSIONS, ckpt_path, &st, &dstats) != 0 || st != 0) {
        fprintf(stderr, "FAIL: VGPU_CTL_OP_DUMP_SESSIONS st=%d\n", st);
        return 33;
    }
    printf("DUMP_STATS has_dl=%d active=%u mems=%u vram_orig=%llu img_bytes=%llu\n",
           has_dl, dstats.active_sessions, dstats.mem_count,
           (unsigned long long)dstats.total_vram_orig, (unsigned long long)dstats.img_bytes);
    if (dstats.img_bytes >= dstats.total_vram_orig) {
        fprintf(stderr, "FAIL: sparse ckpt_gpu.img did not shrink (%llu >= %llu)\n",
                (unsigned long long)dstats.img_bytes, (unsigned long long)dstats.total_vram_orig);
        return 34;
    }

    for (int i = 0; i < n_bufs; i++) if (mem_fds[i] >= 0) close(mem_fds[i]);
    close(sfd);
    return 0;
}

static int verify_and_run_post_restore(const char *sock, const char *tok_path, const char *ctl_sock,
                                       uint32_t sid, uint64_t dev, uint64_t pipe_id, uint64_t lay_id,
                                       uint64_t ds_id, const uint64_t *mem_ids,
                                       uint64_t fence_sig, uint64_t fence_unsig,
                                       float alpha_next, const char *gen2_ckpt_path) {
    uint8_t tok[VGPU_AUTH_TOKEN_LEN];
    if (load_token(tok_path, tok) != 0) return 40;

    // Security check 1: bad token must fail HELLO before ATTACH_SESSION
    {
        int badfd = unix_connect(sock);
        if (badfd < 0) return 41;
        struct vgpu_vk_hello_auth_req breq;
        memset(&breq, 0, sizeof(breq));
        breq.proto_ver = VGPU_VK_PROTO_VER;
        breq.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
        memset(breq.auth_token, 0x11, sizeof(breq.auth_token));
        int32_t bst = 0;
        rpc_fd(badfd, VGPU_VK_OP_HELLO, &breq, sizeof(breq), NULL, 0, &bst, NULL);
        close(badfd);
        if (bst == 0) return 42;
    }

    // Security check 2: ATTACH_SESSION requires valid auth & succeeds ONCE for STAGED_REPLAY
    struct vgpu_vk_hello_resp hresp;
    int sfd = vk_hello(sock, tok, &hresp);
    if (sfd < 0) return 43;

    struct vgpu_vk_attach_sess_req arq = { .session_id = sid, .flags = 0 };
    struct vgpu_vk_attach_sess_resp arsp = {0};
    int32_t st = 0;
    if (rpc_fd(sfd, VGPU_VK_OP_ATTACH_SESSION, &arq, sizeof(arq), &arsp, sizeof(arsp), &st, NULL) != 0 || st != 0) {
        fprintf(stderr, "FAIL: ATTACH_SESSION sid=%u failed st=%d\n", sid, st);
        return 44;
    }

    // Security check 3: 2nd client attempting to hijack the now-ACTIVE session MUST be rejected!
    {
        struct vgpu_vk_hello_resp h2;
        int sfd2 = vk_hello(sock, tok, &h2);
        if (sfd2 < 0) return 45;
        int32_t st2 = 0;
        if (rpc_fd(sfd2, VGPU_VK_OP_ATTACH_SESSION, &arq, sizeof(arq), NULL, 0, &st2, NULL) != 0 || st2 == 0) {
            fprintf(stderr, "FAIL: 2nd ATTACH_SESSION hijack succeeded!\n");
            close(sfd2);
            return 46;
        }
        close(sfd2);
    }

    // Verify fence states survived replay accurately
    struct vgpu_vk_handle_req fq1 = { .device_id = dev, .handle_id = fence_sig };
    struct vgpu_vk_handle_req fq2 = { .device_id = dev, .handle_id = fence_unsig };
    int32_t fs1 = -99, fs2 = -99;
    rpc_fd(sfd, VGPU_VK_OP_GET_FENCE_STATUS, &fq1, sizeof(fq1), NULL, 0, &fs1, NULL);
    rpc_fd(sfd, VGPU_VK_OP_GET_FENCE_STATUS, &fq2, sizeof(fq2), NULL, 0, &fs2, NULL);
    if (fs1 != VGPU_VK_SUCCESS || fs2 != VGPU_VK_NOT_READY) {
        fprintf(stderr, "FAIL: fence status mismatch post-restore sig=%d unsig=%d\n", fs1, fs2);
        return 47;
    }

    // Rebind mem FDs A, B, C and check pass-1 GPU results survived!
    const size_t BUF_SZ = 512U * 1024U;
    const uint32_t N = 1024;
    int mfds[3] = { -1, -1, -1 };
    uint32_t mflags[3] = {0};
    for (int i = 0; i < 3; i++) {
        struct vgpu_vk_handle_req rq = { .device_id = dev, .handle_id = mem_ids[i] };
        struct vgpu_vk_rebind_mem_resp rr = {0};
        if (rpc_fd(sfd, VGPU_VK_OP_REBIND_MEM_FD, &rq, sizeof(rq), &rr, sizeof(rr), &st, &mfds[i]) != 0 ||
            st != 0 || mfds[i] < 0) {
            fprintf(stderr, "FAIL: REBIND_MEM_FD i=%d st=%d fd=%d\n", i, st, mfds[i]);
            return 48;
        }
        mflags[i] = rr.mem_flags;
    }

    // Verify C[i] from pass 1 (2.0 * A[i] + B[i]) AND check trailing zero padding survived cleanly
    float *c_map = mmap(NULL, BUF_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, mfds[2], 0);
    if (c_map == MAP_FAILED) return 49;
    for (uint32_t k = 0; k < N; k++) {
        float exp = 2.0f * (float)(k + 1) + (float)(k * 0.5f);
        if (c_map[k] - exp > 1e-3f || exp - c_map[k] > 1e-3f) {
            fprintf(stderr, "FAIL: post-restore pass1 C[%u]=%.3f != %.3f\n", k, c_map[k], exp);
            munmap(c_map, BUF_SZ);
            return 50;
        }
    }
    for (uint32_t k = N; k < 2048; k++) {
        if (c_map[k] != 0.0f) {
            fprintf(stderr, "FAIL: sparse zero tail corrupted at %u: %f\n", k, c_map[k]);
            munmap(c_map, BUF_SZ);
            return 51;
        }
    }

    // Submit a NEW compute pass on restored pipeline + descriptor set using fence_unsig!
    uint8_t sbuf[256];
    uint64_t slen = build_saxpy_submit_stream(sbuf, pipe_id, lay_id, ds_id, N, alpha_next);
    struct { struct vgpu_vk_queue_submit_req q; uint8_t stream[256]; } qsq;
    memset(&qsq, 0, sizeof(qsq));
    qsq.q.device_id = dev; qsq.q.queue_id = dev; qsq.q.fence_id = fence_unsig; qsq.q.stream_bytes = (uint32_t)slen;
    memcpy(qsq.stream, sbuf, slen);
    if (rpc_fd(sfd, VGPU_VK_OP_QUEUE_SUBMIT, &qsq, (uint32_t)(sizeof(qsq.q) + slen), NULL, 0, &st, NULL) != 0 || st != 0)
        return 52;

    struct { struct vgpu_vk_fences_req q; uint64_t fid; } wfq = {
        { .device_id = dev, .timeout_ns = 5000000000ULL, .wait_all = 1, .fence_count = 1 }, fence_unsig
    };
    if (rpc_fd(sfd, VGPU_VK_OP_WAIT_FOR_FENCES, &wfq, sizeof(wfq), NULL, 0, &st, NULL) != 0 || st != 0)
        return 53;

    if (!(mflags[2] & VGPU_MEM_FLAG_ZERO_COPY)) {
        struct vgpu_vk_mem_range_req ir = { .device_id = dev, .mem_id = mem_ids[2], .offset = 0, .size = UINT64_MAX };
        rpc_fd(sfd, VGPU_VK_OP_INVALIDATE_MEMORY, &ir, sizeof(ir), NULL, 0, &st, NULL);
    }

    for (uint32_t k = 0; k < N; k++) {
        float exp = alpha_next * (float)(k + 1) + (float)(k * 0.5f);
        if (c_map[k] - exp > 1e-3f || exp - c_map[k] > 1e-3f) {
            fprintf(stderr, "FAIL: post-restore pass2 C[%u]=%.3f != %.3f\n", k, c_map[k], exp);
            munmap(c_map, BUF_SZ);
            return 54;
        }
    }
    munmap(c_map, BUF_SZ);

    // Optional multi-generation dump while alive==0 recipes MUST still be intact!
    if (gen2_ckpt_path && gen2_ckpt_path[0]) {
        // Restore C to pass-1 baseline before dumping gen2? Keep pass-2 values and reset fence1 unsig? No, reset fence2?
        // Actually leave fence1=SIGNALED, fence2=UNSIGNALED via ResetFences so gen3 can submit pass 3 onto fence2!
        struct { struct vgpu_vk_fences_req q; uint64_t fid; } rfq = {
            { .device_id = dev, .timeout_ns = 0, .wait_all = 0, .fence_count = 1 }, fence_unsig
        };
        if (rpc_fd(sfd, VGPU_VK_OP_RESET_FENCES, &rfq, sizeof(rfq), NULL, 0, &st, NULL) != 0 || st != 0)
            return 55;
        // Write pass-1 C expectation back? Wait — we already verified pass2! On gen3 we'll just verify alpha_next=5.0f!
        // Reset pass-1 check won't run if gen2 keeps pass-2 C — instead, re-run alpha=2.0 on pass-1 OR pass expected alpha.
        // Wait: re-running alpha=2.0f right before gen2 dump keeps C[k] == 2*A+B for gen3 verify!
        uint64_t rslen = build_saxpy_submit_stream(sbuf, pipe_id, lay_id, ds_id, N, 2.0f);
        qsq.q.fence_id = 0; qsq.q.stream_bytes = (uint32_t)rslen;
        memcpy(qsq.stream, sbuf, rslen);
        if (rpc_fd(sfd, VGPU_VK_OP_QUEUE_SUBMIT, &qsq, (uint32_t)(sizeof(qsq.q) + rslen), NULL, 0, &st, NULL) != 0 || st != 0)
            return 56;
        struct vgpu_ctl_stats_resp st2;
        if (ctl_call(ctl_sock, VGPU_CTL_OP_DUMP_SESSIONS, gen2_ckpt_path, &st, &st2) != 0 || st != 0) {
            fprintf(stderr, "FAIL: gen2 DUMP_SESSIONS st=%d\n", st);
            return 57;
        }
    }

    for (int i = 0; i < 3; i++) close(mfds[i]);
    close(sfd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    if (strcmp(mode, "phase_dump") == 0 && argc >= 8) {
        // phase_dump <sock> <tok> <ctl_sock> <ckpt_out> <meta_out> <try_dl>
        uint32_t sid = 0;
        uint64_t dev = 0, pipe_id = 0, lay_id = 0, ds_id = 0, mems[4] = {0}, fsig = 0, funsig = 0;
        int rc = run_setup_and_pass1(argv[2], argv[3], argv[4], argv[5],
                                     &sid, &dev, &pipe_id, &lay_id, &ds_id, mems, &fsig, &funsig, atoi(argv[7]));
        if (rc != 0) return rc;
        FILE *f = fopen(argv[6], "w");
        if (!f) return 35;
        fprintf(f, "%u %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu\n",
                sid, (unsigned long long)dev, (unsigned long long)pipe_id, (unsigned long long)lay_id,
                (unsigned long long)ds_id, (unsigned long long)mems[0], (unsigned long long)mems[1],
                (unsigned long long)mems[2], (unsigned long long)mems[3],
                (unsigned long long)fsig, (unsigned long long)funsig);
        fclose(f);
        return 0;
    } else if (strcmp(mode, "phase_restore") == 0 && argc >= 7) {
        // phase_restore <sock> <tok> <ctl_sock> <meta_in> <alpha> [gen2_ckpt_out]
        FILE *f = fopen(argv[5], "r");
        if (!f) return 39;
        uint32_t sid = 0;
        unsigned long long dev = 0, pipe_id = 0, lay_id = 0, ds_id = 0, m0 = 0, m1 = 0, m2 = 0, m3 = 0, fsig = 0, funsig = 0;
        if (fscanf(f, "%u %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &sid, &dev, &pipe_id, &lay_id, &ds_id, &m0, &m1, &m2, &m3, &fsig, &funsig) != 11) {
            fclose(f);
            return 39;
        }
        fclose(f);
        uint64_t mems[4] = { m0, m1, m2, m3 };
        float alpha = strtof(argv[6], NULL);
        const char *gen2 = (argc >= 8) ? argv[7] : NULL;
        return verify_and_run_post_restore(argv[2], argv[3], argv[4], sid, dev, pipe_id, lay_id, ds_id,
                                           mems, fsig, funsig, alpha, gen2);
    } else if (strcmp(mode, "ctl") == 0 && argc >= 4) {
        // ctl <ctl_sock> <op_name> [arg]
        uint32_t op = VGPU_CTL_OP_STATUS;
        if (strcmp(argv[3], "restore") == 0) op = VGPU_CTL_OP_RESTORE_REPLAY;
        else if (strcmp(argv[3], "dump") == 0) op = VGPU_CTL_OP_DUMP_SESSIONS;
        else if (strcmp(argv[3], "drop") == 0) op = VGPU_CTL_OP_DROP_STAGED;
        int32_t st = -1;
        struct vgpu_ctl_stats_resp stats;
        if (ctl_call(argv[2], op, (argc >= 5) ? argv[4] : NULL, &st, &stats) != 0) return 60;
        printf("CTL op=%u status=%d active=%u staged=%u mems=%u vram_orig=%llu img_bytes=%llu\n",
               op, st, stats.active_sessions, stats.staged_sessions, stats.mem_count,
               (unsigned long long)stats.total_vram_orig, (unsigned long long)stats.img_bytes);
        return (st == 0) ? 0 : 70;
    } else if (strcmp(mode, "alloc_big") == 0 && argc >= 5) {
        // alloc_big <sock> <tok> <ctl_sock> <ckpt_out> (2 x 1.5 MiB buffers for quota rollback test!)
        uint8_t tok[VGPU_AUTH_TOKEN_LEN];
        if (load_token(argv[3], tok) != 0) return 80;
        struct vgpu_vk_hello_resp hresp;
        int sfd = vk_hello(argv[2], tok, &hresp);
        if (sfd < 0) return 81;
        int32_t st = 0;
        struct vgpu_vk_create_dev_req cdreq = { .phys_dev_id = 1, .queue_family_index = 0, .queue_count = 1 };
        struct vgpu_vk_create_dev_resp cdresp = {0};
        if (rpc_fd(sfd, VGPU_VK_OP_CREATE_DEVICE, &cdreq, sizeof(cdreq), &cdresp, sizeof(cdresp), &st, NULL) != 0 || st != 0)
            return 82;
        for (int i = 0; i < 2; i++) {
            struct vgpu_vk_alloc_mem_req amr = { .device_id = cdresp.device_id, .allocation_size = 1536U * 1024U, .memory_type_index = 0 };
            struct vgpu_vk_alloc_mem_resp amr_r = {0};
            int mfd = -1;
            if (rpc_fd(sfd, VGPU_VK_OP_ALLOCATE_MEMORY, &amr, sizeof(amr), &amr_r, sizeof(amr_r), &st, &mfd) != 0 || st != 0)
                return 83;
            if (mfd >= 0) close(mfd);
        }
        struct vgpu_ctl_stats_resp dstats;
        if (ctl_call(argv[4], VGPU_CTL_OP_DUMP_SESSIONS, argv[5], &st, &dstats) != 0 || st != 0) return 84;
        close(sfd);
        return 0;
    }
    return 2;
}
"""


INPROC_DEVLOCAL_TEST_C = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define main vgpud_orig_main
#include "vgpud.c"
#undef main

// Direct in-process host verification of DEVICE_LOCAL VkDeviceMemory staging dump & replay
// (guarantees coverage even on UMA SoCs where Turnip marks all heaps HOST_VISIBLE!).
int main(int argc, char **argv) {
    const char *out_path = (argc >= 2) ? argv[1] : NULL;
    if (!out_path) return 99;
    signal(SIGPIPE, SIG_IGN);
    if (init_vulkan_adreno() != 0) {
        printf("SKIP_NO_VULKAN\n");
        return 0;
    }
    g_max_vram_bytes = 256ULL * 1024ULL * 1024ULL;

    struct vgpu_vk_session *sess = calloc(1, sizeof(*sess));
    if (!sess) return 1;
    pthread_mutex_init(&sess->mu, NULL);
    sess->session_id = vgpu_alloc_session_id();
    sess->state = VGPU_SESS_STATE_ACTIVE;
    sess->next_id = 1;
    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) sess->mems[i].shm_fd = -1;
    pthread_mutex_lock(&g_sessions_mu);
    vgpu_reg_session_locked(sess);
    pthread_mutex_unlock(&g_sessions_mu);

    // Create a Vulkan device + buffer + memory via internal Vulkan pointers, leaving shm_fd=-1, host_shm_ptr=NULL
    // so ckpt_dump_one_mem & ckpt_restore_one_mem execute the pure DEVICE_LOCAL vkCmdCopyBuffer staging engine!
    float prio = 1.0f;
    VkDeviceQueueCreateInfo dqci = { .sType = 2, .queueFamilyIndex = g_qfam, .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = { .sType = 3, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dqci };
    VkDevice hdev = NULL;
    if (vk.CreateDevice(g_phys, &dci, NULL, &hdev) != 0 || !hdev) return 2;
    VkQueue hq = NULL;
    vk.GetDeviceQueue(hdev, g_qfam, 0, &hq);
    VkCommandPool rpool = 0;
    VkCommandPoolCreateInfo cpci = { .sType = 39, .flags = 2, .queueFamilyIndex = g_qfam };
    if (vk.CreateCommandPool(hdev, &cpci, NULL, &rpool) != 0 || !rpool) return 3;

    struct vgpu_sess_dev *d = &sess->devs[0];
    d->in_use = 1; d->id = sess->next_id++; d->dev = hdev; d->queue = hq;
    d->replay_pool = rpool; d->host_qfam = g_qfam; d->guest_qfam = 0; d->queue_count = 1;

    const size_t SZ = 256U * 1024U; // 256 KiB (first 4096 floats pattern, rest zero!)
    VkBufferCreateInfo bci = { .sType = 12, .size = SZ, .usage = 0x23U, .sharingMode = 0 };
    VkBuffer hbuf = 0;
    if (vk.CreateBuffer(hdev, &bci, NULL, &hbuf) != 0) return 4;
    VkMemoryRequirements mr; memset(&mr, 0, sizeof(mr));
    vk.GetBufferMemoryRequirements(hdev, hbuf, &mr);
    uint32_t hv = find_mem_type(mr.memoryTypeBits, 0x6U);
    uint32_t dl = UINT32_MAX;
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        if ((mr.memoryTypeBits & (1U << i)) && (g_memprops.memoryTypes[i].propertyFlags & 0x3U) == 0x1U) {
            dl = i; break;
        }
    }
    uint32_t use_mt = (dl != UINT32_MAX) ? dl : hv;
    VkMemoryAllocateInfo ai = { .sType = 5, .allocationSize = mr.size, .memoryTypeIndex = use_mt };
    VkDeviceMemory hmem = 0;
    if (vk.AllocateMemory(hdev, &ai, NULL, &hmem) != 0) return 5;
    if (vk.BindBufferMemory(hdev, hbuf, hmem, 0) != 0) return 6;

    // Register as DEVICE_LOCAL slot (shm_fd = -1, host_shm_ptr = NULL)
    struct vgpu_sess_mem *ms = &sess->mems[0];
    ms->in_use = 1; ms->id = sess->next_id++; ms->dev_id = d->id; ms->mem = hmem;
    ms->alloc_sz = mr.size; ms->charged_bytes = mr.size; ms->shm_fd = -1;
    ms->mem_type_idx = use_mt;
    vram_try_reserve(mr.size);
    sess->allocated_bytes = mr.size;

    struct vgpu_sess_buf *bs = &sess->bufs[0];
    bs->in_use = 1; bs->id = sess->next_id++; bs->dev_id = d->id; bs->buf = hbuf;
    bs->size = SZ; bs->usage = 0x20U; bs->mem_id = ms->id;

    // Upload deterministic pattern into DEVICE_LOCAL memory via barriered staging copy!
    struct ckpt_devlocal_stage st;
    if (ckpt_stage_init(&st, d, SZ) != 0) return 7;
    memset(st.stage_ptr, 0, SZ);
    float *fp = (float *)st.stage_ptr;
    for (uint32_t i = 0; i < 4096; i++) fp[i] = (float)(i * 3 + 7) * 0.125f;
    if (ckpt_stage_copy_chunk(&st, hbuf, 0, SZ, 1) != 0) return 8;
    ckpt_stage_destroy(&st);

    struct vgpu_ctl_stats_resp ds;
    if (vgpu_ckpt_dump_all_sessions(out_path, &ds) != 0) return 9;

    // Tear down original session and replay from out_path (simulating clean vgpud!)
    pthread_mutex_lock(&g_sessions_mu);
    vgpu_unreg_session_locked(sess);
    pthread_mutex_unlock(&g_sessions_mu);
    pthread_mutex_destroy(&sess->mu);
    sess_cleanup(sess);

    struct vgpu_ctl_stats_resp rs;
    int rrc = vgpu_ckpt_restore_replay(out_path, &rs);
    unlink(out_path);
    if (rrc != 0 || rs.staged_sessions != 1) {
        fprintf(stderr, "FAIL: DEVICE_LOCAL restore_replay rc=%d\n", rrc);
        return 10;
    }

    // Read restored buffer back via DEVICE_LOCAL staging copy and verify bit-exact!
    struct vgpu_vk_session *rest = g_sessions[0];
    if (!rest || !rest->devs[0].in_use || !rest->bufs[0].in_use) return 11;
    struct ckpt_devlocal_stage st2;
    if (ckpt_stage_init(&st2, &rest->devs[0], SZ) != 0) return 12;
    if (ckpt_stage_copy_chunk(&st2, rest->bufs[0].buf, 0, SZ, 0) != 0) return 13;
    const float *got = (const float *)st2.stage_ptr;
    for (uint32_t i = 0; i < 4096; i++) {
        float exp = (float)(i * 3 + 7) * 0.125f;
        if (got[i] != exp) {
            fprintf(stderr, "FAIL: DEVICE_LOCAL data mismatch at %u: got=%.4f exp=%.4f\n", i, got[i], exp);
            return 14;
        }
    }
    for (uint32_t i = 4096; i < SZ / sizeof(float); i++) {
        if (got[i] != 0.0f) {
            fprintf(stderr, "FAIL: DEVICE_LOCAL trailing zero mismatch at %u\n", i);
            return 15;
        }
    }
    ckpt_stage_destroy(&st2);
    (void)vgpu_ckpt_drop_staged_sessions();
    printf("DEVLOCAL_TEST_OK mem_type=%u props=0x%x img_bytes=%llu vram_orig=%llu\n",
           use_mt, g_memprops.memoryTypes[use_mt].propertyFlags,
           (unsigned long long)ds.img_bytes, (unsigned long long)ds.total_vram_orig);
    return 0;
}
"""


class TestLabExp2VgpuCkptPhase1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _has_cc()
        if not cls.cc:
            raise unittest.SkipTest("No C compiler available")
        cls.td = Path(tempfile.mkdtemp(prefix="vroot_exp2_p1_"))
        cls.codec_bin = cls.td / "test_codec"
        cfile = cls.td / "test_codec.c"
        cfile.write_text(CODEC_TEST_C)
        r = subprocess.run(
            [cls.cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(cfile), "-o", str(cls.codec_bin)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"Failed to compile codec test:\n{r.stderr}")

        cls.gpu_available = _can_start_vgpud()
        if cls.gpu_available:
            cls.harness_bin = cls.td / "gpu_harness"
            hfile = cls.td / "gpu_harness.c"
            hfile.write_text(LIVE_GPU_HARNESS_C)
            r = subprocess.run(
                [cls.cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}", str(hfile), "-o", str(cls.harness_bin)],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"Failed to compile live GPU harness:\n{r.stderr}")

            cls.dl_bin = cls.td / "dl_test"
            dfile = cls.td / "dl_test.c"
            dfile.write_text(INPROC_DEVLOCAL_TEST_C)
            r = subprocess.run(
                [cls.cc, "-O2", "-Wall", "-Wextra", f"-I{REPO_ROOT / 'src'}",
                 str(dfile), "-Wl,-z,max-page-size=16384", "-ldl", "-pthread", "-o", str(cls.dl_bin)],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"Failed to compile DEVICE_LOCAL test:\n{r.stderr}")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _start_vgpud(self, workdir: Path, force_staged: bool = False, max_vram_mb: int | None = None):
        sock = workdir / "g.sock"
        ctl = workdir / "ctl.sock"
        tok = workdir / "tok"
        if not tok.exists():
            tok.write_bytes(os.urandom(32))
            os.chmod(tok, 0o600)
        env = dict(os.environ)
        if force_staged:
            env["VGPU_FORCE_STAGED"] = "1"
        else:
            env.pop("VGPU_FORCE_STAGED", None)
        cmd = [
            str(VGPUD_BIN),
            "--socket", str(sock),
            "--ctl-socket", str(ctl),
            "--token-file", str(tok),
        ]
        if max_vram_mb is not None:
            cmd.extend(["--max-vram-mb", str(max_vram_mb)])
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(40):
            if sock.exists() and ctl.exists():
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        if not (sock.exists() and ctl.exists()):
            proc.kill()
            _, err = proc.communicate(timeout=3)
            raise RuntimeError(f"vgpud failed to start:\n{err}")
        return proc, sock, ctl, tok

    def _stop_vgpud(self, proc):
        proc.terminate()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate(timeout=3)
        return err

    def test_1_codec_crc32_lz4_and_adversarial(self):
        r = subprocess.run([str(self.codec_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0, msg=f"codec stdout={r.stdout}\nstderr={r.stderr}")
        self.assertIn("CODEC_TEST_OK", r.stdout)

    def test_2_live_adreno_dmabuf_and_multigen_checkpoint(self):
        if not self.gpu_available:
            self.skipTest("No live Vulkan GPU on this host")
        wdir = self.td / "live_dmabuf"
        wdir.mkdir(exist_ok=True)
        ckpt1 = wdir / "ckpt1.img"
        ckpt2 = wdir / "ckpt2.img"
        meta = wdir / "meta.txt"

        # Gen 0 -> Pass 1 compute + DestroyShader/DSL/PL + Dump ckpt1
        p1, sock1, ctl1, tok = self._start_vgpud(wdir, force_staged=False)
        try:
            r1 = subprocess.run(
                [str(self.harness_bin), "phase_dump", str(sock1), str(tok), str(ctl1), str(ckpt1), str(meta), "1"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r1.returncode, 0, msg=f"phase_dump rc={r1.returncode}\n{r1.stdout}\n{r1.stderr}")
            self.assertIn("DUMP_STATS", r1.stdout)
        finally:
            self._stop_vgpud(p1)

        # Gen 1 -> Fresh vgpud #2, Replay ckpt1, verify auth & single-attach, verify pass1, run pass2, dump ckpt2
        p2, sock2, ctl2, _ = self._start_vgpud(wdir, force_staged=False)
        try:
            rr = subprocess.run(
                [str(self.harness_bin), "ctl", str(ctl2), "restore", str(ckpt1)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(rr.returncode, 0, msg=f"restore gen1 failed:\n{rr.stdout}\n{rr.stderr}")
            r2 = subprocess.run(
                [str(self.harness_bin), "phase_restore", str(sock2), str(tok), str(ctl2), str(meta), "3.5", str(ckpt2)],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r2.returncode, 0, msg=f"phase_restore gen1 rc={r2.returncode}\n{r2.stdout}\n{r2.stderr}")
            self.assertTrue(ckpt2.exists() and ckpt2.stat().st_size > 64)
        finally:
            self._stop_vgpud(p2)

        # Gen 2 -> Fresh vgpud #3, Replay ckpt2 (multi-generation survival of alive==0 recipes!)
        p3, sock3, ctl3, _ = self._start_vgpud(wdir, force_staged=False)
        try:
            rr3 = subprocess.run(
                [str(self.harness_bin), "ctl", str(ctl3), "restore", str(ckpt2)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(rr3.returncode, 0, msg=f"restore gen2 failed:\n{rr3.stdout}\n{rr3.stderr}")
            r3 = subprocess.run(
                [str(self.harness_bin), "phase_restore", str(sock3), str(tok), str(ctl3), str(meta), "5.0"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r3.returncode, 0, msg=f"phase_restore gen2 rc={r3.returncode}\n{r3.stdout}\n{r3.stderr}")
        finally:
            self._stop_vgpud(p3)

    def test_3_live_adreno_staged_memfd_and_device_local(self):
        if not self.gpu_available:
            self.skipTest("No live Vulkan GPU on this host")
        wdir = self.td / "live_staged"
        wdir.mkdir(exist_ok=True)
        ckpt = wdir / "ckpt_staged.img"
        meta = wdir / "meta_staged.txt"

        p1, sock1, ctl1, tok = self._start_vgpud(wdir, force_staged=True)
        try:
            r1 = subprocess.run(
                [str(self.harness_bin), "phase_dump", str(sock1), str(tok), str(ctl1), str(ckpt), str(meta), "0"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r1.returncode, 0, msg=f"staged phase_dump rc={r1.returncode}\n{r1.stdout}\n{r1.stderr}")
        finally:
            self._stop_vgpud(p1)

        p2, sock2, ctl2, _ = self._start_vgpud(wdir, force_staged=True)
        try:
            rr = subprocess.run(
                [str(self.harness_bin), "ctl", str(ctl2), "restore", str(ckpt)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(rr.returncode, 0, msg=f"staged restore failed:\n{rr.stdout}\n{rr.stderr}")
            r2 = subprocess.run(
                [str(self.harness_bin), "phase_restore", str(sock2), str(tok), str(ctl2), str(meta), "4.25"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r2.returncode, 0, msg=f"staged phase_restore rc={r2.returncode}\n{r2.stdout}\n{r2.stderr}")
        finally:
            self._stop_vgpud(p2)

        # Verify pure DEVICE_LOCAL barriered vkCmdCopyBuffer dump + replay engine directly
        dl_img = wdir / "dl.img"
        rdl = subprocess.run([str(self.dl_bin), str(dl_img)], capture_output=True, text=True, timeout=20)
        self.assertEqual(rdl.returncode, 0, msg=f"DEVICE_LOCAL test rc={rdl.returncode}\n{rdl.stdout}\n{rdl.stderr}")
        self.assertIn("DEVLOCAL_TEST_OK", rdl.stdout)

    def test_4_tamper_crc_and_quota_rollback(self):
        if not self.gpu_available:
            self.skipTest("No live Vulkan GPU on this host")
        wdir = self.td / "rollback"
        wdir.mkdir(exist_ok=True)
        big_ckpt = wdir / "big3m.img"
        bad_ckpt = wdir / "bad.img"

        # Produce valid 2 x 1.5 MiB checkpoint under higher cap
        p1, sock1, ctl1, tok = self._start_vgpud(wdir, force_staged=False, max_vram_mb=16)
        try:
            r1 = subprocess.run(
                [str(self.harness_bin), "alloc_big", str(sock1), str(tok), str(ctl1), str(big_ckpt)],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r1.returncode, 0, msg=f"alloc_big rc={r1.returncode}\n{r1.stdout}\n{r1.stderr}")
        finally:
            self._stop_vgpud(p1)

        # Create corrupted copy (flip byte inside payload)
        raw = bytearray(big_ckpt.read_bytes())
        self.assertGreater(len(raw), 100)
        raw[72] ^= 0x01
        bad_ckpt.write_bytes(bytes(raw))

        # Start tight-quota vgpud (--max-vram-mb 2)
        p2, sock2, ctl2, _ = self._start_vgpud(wdir, force_staged=False, max_vram_mb=2)
        try:
            # 1) Corrupted CRC-32 must be rejected cleanly
            rb = subprocess.run(
                [str(self.harness_bin), "ctl", str(ctl2), "restore", str(bad_ckpt)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(rb.returncode, 0, msg="Tampered ckpt_gpu.img was NOT rejected!")

            # 2) Valid 3 MiB checkpoint exceeds 2 MiB quota on 2nd alloc -> MUST rollback 1st 1.5 MiB alloc!
            rq = subprocess.run(
                [str(self.harness_bin), "ctl", str(ctl2), "restore", str(big_ckpt)],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(rq.returncode, 0, msg="Over-quota ckpt_gpu.img should have failed!")

            # 3) Status must report staged=0 and vram_orig=0 (zero leaked sessions or VRAM quota!)
            rs = subprocess.run(
                [str(self.harness_bin), "ctl", str(ctl2), "status"],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(rs.returncode, 0)
            self.assertIn("staged=0", rs.stdout, msg=rs.stdout)
            self.assertIn("vram_orig=0", rs.stdout, msg=rs.stdout)
        finally:
            self._stop_vgpud(p2)


GUEST_E2E_C = r"""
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

struct spv_buf { uint32_t w[1024]; size_t n; };
static void spv_op(struct spv_buf *b, uint16_t op, uint16_t wc) { b->w[b->n++] = ((uint32_t)wc << 16) | op; }
static void spv_u32(struct spv_buf *b, uint32_t v) { b->w[b->n++] = v; }

// SAXPY SPIR-V 1.0 shader: C[i] = alpha * A[i] + B[i] (local_size_x = 64)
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
    int do_gen2 = (argc > 1 && strcmp(argv[1], "gen2") == 0);

    void *lib = dlopen("/run/vgpu-icd/libvulkan_vroot.so", 2 /* RTLD_NOW */);
    if (!lib) { fprintf(stderr, "dlopen failed\n"); return 2; }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!gipa) { fprintf(stderr, "no gipa\n"); return 3; }

    int32_t (*pCreateInstance)(const void *, const void *, void **) = gipa(0, "vkCreateInstance");
    int32_t (*pEnumVer)(uint32_t *) = gipa(0, "vkEnumerateInstanceVersion");
    if (!pCreateInstance || !pEnumVer) return 4;
    uint32_t ver = 0;
    pEnumVer(&ver);
    struct { uint32_t sType; const void *pNext; const char *app; uint32_t av; const char *eng; uint32_t ev; uint32_t api; } app = {
        0, 0, "exp2_e2e", 1, "exp2_e2e", 1, ver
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
    void (*pDestroyShader)(void *, uint64_t, const void *) = gipa(inst, "vkDestroyShaderModule");
    int32_t (*pCreateDSL)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateDescriptorSetLayout");
    void (*pDestroyDSL)(void *, uint64_t, const void *) = gipa(inst, "vkDestroyDescriptorSetLayout");
    int32_t (*pCreatePL)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreatePipelineLayout");
    void (*pDestroyPL)(void *, uint64_t, const void *) = gipa(inst, "vkDestroyPipelineLayout");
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
    int32_t (*pGetFenceStatus)(void *, uint64_t) = gipa(inst, "vkGetFenceStatus");
    int32_t (*pCreateSem)(void *, const void *, const void *, uint64_t *) = gipa(inst, "vkCreateSemaphore");
    int32_t (*pGetSemVal)(void *, uint64_t, uint64_t *) = gipa(inst, "vkGetSemaphoreCounterValue");
    int32_t (*pQueueSubmit2)(void *, uint32_t, const void *, uint64_t) = gipa(inst, "vkQueueSubmit2");

    void *queue = 0;
    pGetQueue(dev, 0, 0, &queue);
    if (!queue) return 9;

    const uint32_t N = 256;
    const uint64_t BYTES = N * sizeof(float);
    uint64_t bufs[3] = {0, 0, 0}, mems[3] = {0, 0, 0};
    void *ptrs[3] = {0, 0, 0};
    for (int i = 0; i < 3; i++) {
        struct { uint32_t sType; const void *pNext; uint32_t flags; uint64_t size; uint32_t usage; uint32_t sm; uint32_t qfc; const uint32_t *qfi; } bci = {
            12, 0, 0, BYTES, 0x20 /* STORAGE_BUFFER */, 0, 0, 0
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

    float *A = (float *)ptrs[0];
    float *B = (float *)ptrs[1];
    volatile float *C = (volatile float *)ptrs[2];
    for (uint32_t i = 0; i < N; i++) {
        A[i] = (float)i * 0.25f;
        B[i] = 2.0f;
        C[i] = -9.0f;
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

    struct { uint32_t binding; uint32_t dtype; uint32_t dcnt; uint32_t stage; const void *imm; } bnds[3];
    for (uint32_t k = 0; k < 3; k++) { bnds[k].binding = k; bnds[k].dtype = 7; bnds[k].dcnt = 1; bnds[k].stage = 0x20; bnds[k].imm = 0; }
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

    struct { uint32_t type; uint32_t cnt; } dps = { 7, 3 };
    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t maxSets; uint32_t psc; const void *ps; } dpci = {
        33, 0, 0, 1, 1, &dps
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
        dbi[k].buf = bufs[k]; dbi[k].off = 0; dbi[k].range = BYTES;
        wds[k].sType = 35; wds[k].dstSet = ds; wds[k].bind = (uint32_t)k;
        wds[k].cnt = 1; wds[k].dtype = 7; wds[k].pb = &dbi[k];
    }
    pUpdateDS(dev, 3, wds, 0, 0);

    // Explicitly destroy Shader/DSL/PipelineLayout BEFORE checkpoint to test alive==0 recipe survival!
    pDestroyShader(dev, sm, 0);
    pDestroyDSL(dev, dsl, 0);

    struct { uint32_t sType; const void *pNext; uint32_t flags; uint32_t qfi; } cp_ci = { 39, 0, 0x2U, 0 };
    uint64_t cpool = 0;
    if (pCreatePool(dev, &cp_ci, 0, &cpool) != 0) return 56;
    struct { uint32_t sType; const void *pNext; uint64_t pool; uint32_t level; uint32_t cnt; } cbai = { 40, 0, cpool, 0, 3 };
    void *cbs[3] = {0, 0, 0};
    if (pAllocCB(dev, &cbai, cbs) != 0 || !cbs[0] || !cbs[1] || !cbs[2]) return 57;

    struct { uint32_t sType; const void *pNext; uint32_t flags; const void *inh; } cbbi = { 42, 0, 0x1U, 0 };
    struct { uint32_t n; float alpha; } pc1 = { N, 2.0f }, pc2 = { N, 3.5f }, pc3 = { N, 5.0f };
    if (pBeginCB(cbs[0], &cbbi) != 0) return 58;
    pCmdBindPipe(cbs[0], 1, pipe);
    pCmdBindDS(cbs[0], 1, pl, 0, 1, &ds, 0, 0);
    pCmdPush(cbs[0], pl, 0x20, 0, sizeof(pc1), &pc1);
    pCmdDispatch(cbs[0], (N + 63U) / 64U, 1, 1);
    if (pEndCB(cbs[0]) != 0) return 59;

    // Pre-record cbs[1] BEFORE checkpoint #1!
    if (pBeginCB(cbs[1], &cbbi) != 0) return 60;
    pCmdBindPipe(cbs[1], 1, pipe);
    pCmdBindDS(cbs[1], 1, pl, 0, 1, &ds, 0, 0);
    pCmdPush(cbs[1], pl, 0x20, 0, sizeof(pc2), &pc2);
    pCmdDispatch(cbs[1], (N + 63U) / 64U, 1, 1);
    if (pEndCB(cbs[1]) != 0) return 61;

    // Pre-record cbs[2] BEFORE checkpoint #1 (or submit after Gen-2)!
    if (pBeginCB(cbs[2], &cbbi) != 0) return 62;
    pCmdBindPipe(cbs[2], 1, pipe);
    pCmdBindDS(cbs[2], 1, pl, 0, 1, &ds, 0, 0);
    pCmdPush(cbs[2], pl, 0x20, 0, sizeof(pc3), &pc3);
    pCmdDispatch(cbs[2], (N + 63U) / 64U, 1, 1);
    if (pEndCB(cbs[2]) != 0) return 63;

    pDestroyPL(dev, pl, 0);

    // Create Timeline Semaphore + Fences
    struct { uint32_t sType; const void *pNext; uint32_t semType; uint32_t _pad; uint64_t initVal; } tl_ci = {
        1000207002U, 0, 1U /* TIMELINE */, 0, 0ULL
    };
    struct { uint32_t sType; const void *pNext; uint32_t flags; } sci = { 9, &tl_ci, 0 };
    uint64_t tl_sem = 0;
    if (pCreateSem(dev, &sci, 0, &tl_sem) != 0 || !tl_sem) return 64;

    struct { uint32_t sType; const void *pNext; uint32_t flags; } fci = { 8, 0, 0 };
    uint64_t fence1 = 0, fence2 = 0, fence3 = 0;
    if (pCreateFence(dev, &fci, 0, &fence1) != 0) return 65;
    if (pCreateFence(dev, &fci, 0, &fence2) != 0) return 66;
    if (pCreateFence(dev, &fci, 0, &fence3) != 0) return 67;

    // Submit Pass 1 (alpha = 2.0) + signal tl_sem=10 + fence1 BEFORE checkpoint!
    struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cb_sub = {
        1000314002U, 0, cbs[0], 0, 0
    };
    struct { uint32_t sType; const void *pNext; uint64_t sem; uint64_t val; uint64_t st; uint32_t didx; uint32_t _pad; } sem_sig1 = {
        1000314001U, 0, tl_sem, 10ULL, 0ULL, 0, 0
    };
    struct {
        uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw;
        uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps;
    } sub1 = { 1000314000U, 0, 0, 0, 0, 1, &cb_sub, 1, &sem_sig1 };
    if (pQueueSubmit2(queue, 1, &sub1, fence1) != 0) return 68;
    if (pWaitFences(dev, 1, &fence1, 1, 5000000000ULL) != 0) return 69;
    (void)pInvalMem(dev, 1, &mrange[2]);
    for (uint32_t i = 0; i < N; i++) {
        if (!check_float_close(C[i], 2.0f * A[i] + B[i])) return 70;
    }
    uint64_t tl_v1 = 0;
    if (pGetSemVal(dev, tl_sem, &tl_v1) != 0 || tl_v1 != 10ULL) return 71;

    uintptr_t saved_va = (uintptr_t)C;
    char rbuf[128];
    __builtin_snprintf(rbuf, sizeof(rbuf), "READY ptr_c=0x%lx tl=%llu f1=%d\n",
                       (unsigned long)saved_va, (unsigned long long)tl_v1, pGetFenceStatus(dev, fence1));
    write_marker("/tmp/gpu_stage1_ready", rbuf);

    if (!wait_marker("/tmp/gpu_go_pass2", 25000)) return 72;

    // --- RESTORED CONTAINER GEN-1 ---
    if ((uintptr_t)C != saved_va) return 73;
    if (pGetFenceStatus(dev, fence1) != 0 /* VK_SUCCESS */) return 74;
    uint64_t tl_after1 = 0;
    if (pGetSemVal(dev, tl_sem, &tl_after1) != 0 || tl_after1 != 10ULL) return 75;
    (void)pInvalMem(dev, 1, &mrange[2]);
    if (!check_float_close(C[0], 2.0f) || !check_float_close(C[N - 1], 2.0f * A[N - 1] + B[N - 1])) return 76;

    // Submit pre-recorded cbs[1] (alpha = 3.5) waiting tl_sem=10 and signaling tl_sem=20!
    struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cb_sub2 = {
        1000314002U, 0, cbs[1], 0, 0
    };
    struct { uint32_t sType; const void *pNext; uint64_t sem; uint64_t val; uint64_t st; uint32_t didx; uint32_t _pad; } sem_w2 = {
        1000314001U, 0, tl_sem, 10ULL, 0ULL, 0, 0
    };
    struct { uint32_t sType; const void *pNext; uint64_t sem; uint64_t val; uint64_t st; uint32_t didx; uint32_t _pad; } sem_s2 = {
        1000314001U, 0, tl_sem, 20ULL, 0ULL, 0, 0
    };
    struct {
        uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw;
        uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps;
    } sub2 = { 1000314000U, 0, 0, 1, &sem_w2, 1, &cb_sub2, 1, &sem_s2 };
    if (pQueueSubmit2(queue, 1, &sub2, fence2) != 0) return 77;
    if (pWaitFences(dev, 1, &fence2, 1, 5000000000ULL) != 0) return 78;
    uint64_t tl_v2 = 0;
    if (pGetSemVal(dev, tl_sem, &tl_v2) != 0 || tl_v2 != 20ULL) return 79;
    (void)pInvalMem(dev, 1, &mrange[2]);
    for (uint32_t i = 0; i < N; i++) {
        if (!check_float_close(C[i], 3.5f * A[i] + B[i])) return 80;
    }
    write_marker("/tmp/gpu_stage2_done", "PASS2_OK\n");

    if (do_gen2) {
        if (!wait_marker("/tmp/gpu_go_pass3", 25000)) return 81;
        // --- RESTORED CONTAINER GEN-2 (after 2nd checkpoint!) ---
        if (pGetFenceStatus(dev, fence2) != 0) return 82;
        uint64_t tl_after2 = 0;
        if (pGetSemVal(dev, tl_sem, &tl_after2) != 0 || tl_after2 != 20ULL) return 83;
        struct { uint32_t sType; const void *pNext; void *cb; uint32_t dmask; uint32_t _pad; } cb_sub3 = {
            1000314002U, 0, cbs[2], 0, 0
        };
        struct { uint32_t sType; const void *pNext; uint64_t sem; uint64_t val; uint64_t st; uint32_t didx; uint32_t _pad; } sem_s3 = {
            1000314001U, 0, tl_sem, 30ULL, 0ULL, 0, 0
        };
        struct {
            uint32_t sType; const void *pNext; uint32_t flags; uint32_t wcnt; const void *pw;
            uint32_t cbcnt; const void *pcb; uint32_t scnt; const void *ps;
        } sub3 = { 1000314000U, 0, 0, 0, 0, 1, &cb_sub3, 1, &sem_s3 };
        if (pQueueSubmit2(queue, 1, &sub3, fence3) != 0) return 84;
        if (pWaitFences(dev, 1, &fence3, 1, 5000000000ULL) != 0) return 85;
        uint64_t tl_v3 = 0;
        if (pGetSemVal(dev, tl_sem, &tl_v3) != 0 || tl_v3 != 30ULL) return 86;
        (void)pInvalMem(dev, 1, &mrange[2]);
        for (uint32_t i = 0; i < N; i++) {
            if (!check_float_close(C[i], 5.0f * A[i] + B[i])) return 87;
        }
        write_marker("/tmp/gpu_stage3_done", "PASS3_OK\n");
    }

    pDestroyDevice(dev, 0);
    pDestroyInstance(inst, 0);
    printf("E2E_GPU_OK ptr_c=0x%lx\n", (unsigned long)(uintptr_t)C);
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


class TestLabExp2VgpuCkptPhase2E2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = _has_cc()
        if not cls.cc:
            raise unittest.SkipTest("No C compiler available")
        cls.gpu_available = _can_start_vgpud()
        if not cls.gpu_available:
            raise unittest.SkipTest("No live Vulkan GPU on this host")
        import sys
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        import vrun  # noqa: E402
        cls.vrun = vrun
        cls.alpine_key = vrun.image_key("library/alpine", "latest")
        cls.real_images_dir = None
        cls.musl = None
        for cand_imgs in (REPO_ROOT / "oci-store" / "images", Path.home() / ".vrun" / "images", vrun.IMAGES_DIR):
            cand_musl = cand_imgs / cls.alpine_key / "rootfs" / "lib" / "ld-musl-aarch64.so.1"
            if cand_musl.exists():
                cls.real_images_dir = cand_imgs
                cls.alpine_dir = cand_imgs / cls.alpine_key
                cls.musl = cand_musl
                break
        if cls.musl is None or cls.real_images_dir is None:
            raise unittest.SkipTest("library/alpine:latest not cached in oci-store")

        probe = subprocess.run(
            [str(REPO_ROOT / "vroot"), "--probe-kernel"],
            capture_output=True, text=True, timeout=10,
        )
        import json
        cls.kprobe = json.loads(probe.stdout)

        cls.td = Path(tempfile.mkdtemp(prefix="vroot_exp2_p2_"))
        cls.store = cls.td / "store"
        cls.store.mkdir(parents=True, exist_ok=True)
        (cls.store / "images").symlink_to(cls.real_images_dir)

        cls.probe_dir = cls.td / "probe_bin"
        cls.probe_dir.mkdir(exist_ok=True)
        cls.guest_bin = cls.probe_dir / "gpu_e2e"
        cfile = cls.probe_dir / "gpu_e2e.c"
        cfile.write_text(GUEST_E2E_C)
        r = subprocess.run(
            [
                cls.cc, "-O2", "-Wall", "-Wextra", "-nostdlib", "-ffreestanding",
                "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
                "-Wl,-z,max-page-size=16384",
                str(cfile), str(cls.musl), "-o", str(cls.guest_bin),
            ],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"Failed to compile guest E2E binary:\n{r.stderr}")
        os.chmod(cls.guest_bin, 0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.td, ignore_errors=True)

    def _vrun(self, *vargs, backend: str | None = None, check: bool = True, timeout: int = 35):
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

    def _wait_file(self, p: Path, timeout: float = 12.0):
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            if p.exists():
                txt = p.read_text(errors="replace")
                if "\n" in txt:
                    return txt
            time.sleep(0.02)
        return None

    def _cleanup_containers(self, *names: str):
        for n in names:
            self._vrun("rm", "-f", n, check=False, timeout=15)

    def _run_e2e_cycle(self, tag: str, extra_run_flags: list[str], backend: str | None, do_gen2: bool = False):
        c1 = f"e2e-{tag}-c1"
        c2 = f"e2e-{tag}-c2"
        c3 = f"e2e-{tag}-c3"
        ck1 = f"ck-{tag}-1"
        ck2 = f"ck-{tag}-2"
        self._cleanup_containers(c1, c2, c3)
        try:
            cmd = ["run", "-d", "--name", c1, "--gpu", *extra_run_flags,
                   "-v", f"{self.probe_dir}:/work:ro", "library/alpine:latest",
                   "/work/gpu_e2e"]
            if do_gen2:
                cmd.append("gen2")
            self._vrun(*cmd, backend=backend)

            c1_tmp = self.store / "containers" / c1 / "rw" / "tmp"
            ready_txt = self._wait_file(c1_tmp / "gpu_stage1_ready")
            if ready_txt is None:
                clog = (self.store / "containers" / c1 / "container.log")
                self.fail(f"[{tag}] guest never wrote gpu_stage1_ready. log:\n"
                          f"{clog.read_text(errors='replace') if clog.exists() else ''}")
            self.assertIn("READY ptr_c=0x", ready_txt, ready_txt)
            self.assertIn("tl=10 f1=0", ready_txt, ready_txt)

            # Live checkpoint c1 -> ck1 (stops c1 after dump)
            self._vrun("checkpoint", c1, ck1, backend=backend)
            ckpt_dir = self.store / "checkpoints" / ck1
            self.assertTrue((ckpt_dir / "ckpt.img").exists())
            self.assertTrue((ckpt_dir / "ckpt_gpu.img").exists(), "ckpt_gpu.img missing!")

            # Also verify parse_ckpt_v5_layout works on ckpt.img with CKPT_V7_HAS_GPU_TABLE!
            pfx, vmas, off = self.vrun.parse_ckpt_v5_layout((ckpt_dir / "ckpt.img").read_bytes())
            self.assertEqual(len(pfx), off)
            self.assertGreater(len(vmas), 5)

            # Restore ck1 -> c2 (preserves sandbox strictness & wires restored vgpud!)
            self._vrun("restore", ck1, "--name", c2, "-d", backend=backend)
            c2_tmp = self.store / "containers" / c2 / "rw" / "tmp"
            (c2_tmp / "gpu_go_pass2").write_text("GO\n")
            s2_txt = self._wait_file(c2_tmp / "gpu_stage2_done")
            if s2_txt is None:
                clog2 = (self.store / "containers" / c2 / "container.log")
                self.fail(f"[{tag}] restored guest never completed pass2. log:\n"
                          f"{clog2.read_text(errors='replace') if clog2.exists() else ''}")
            self.assertIn("PASS2_OK", s2_txt)

            if do_gen2:
                # Multi-generation checkpoint on restored container c2 -> ck2 -> c3!
                self._vrun("checkpoint", c2, ck2, backend=backend)
                self.assertTrue((self.store / "checkpoints" / ck2 / "ckpt_gpu.img").exists())
                self._vrun("restore", ck2, "--name", c3, "-d", backend=backend)
                c3_tmp = self.store / "containers" / c3 / "rw" / "tmp"
                (c3_tmp / "gpu_go_pass3").write_text("GO3\n")
                s3_txt = self._wait_file(c3_tmp / "gpu_stage3_done")
                if s3_txt is None:
                    clog3 = (self.store / "containers" / c3 / "container.log")
                    self.fail(f"[{tag}] gen2 restored guest never completed pass3. log:\n"
                              f"{clog3.read_text(errors='replace') if clog3.exists() else ''}")
                self.assertIn("PASS3_OK", s3_txt)
        finally:
            self._cleanup_containers(c1, c2, c3)
            self._vrun("checkpoints", "rm", ck1, ck2, check=False)

    def test_5a_e2e_vrun_fast_mode_multigen(self):
        self._run_e2e_cycle("fast", [], backend=None, do_gen2=True)

    def test_5b_e2e_vrun_sandbox_strict_unotif(self):
        if not (self.kprobe.get("user_notif") and self.kprobe.get("addfd")):
            self.skipTest("SECCOMP_RET_USER_NOTIF+addfd not supported on this kernel")
        self._run_e2e_cycle("unotif", ["--sandbox-strict"], backend="unotif", do_gen2=False)

    def test_5c_e2e_vrun_sandbox_strict_ptrace(self):
        if not self.kprobe.get("ptrace_seccomp"):
            self.skipTest("PTRACE_O_TRACESECCOMP not supported on this kernel")
        self._run_e2e_cycle("ptrace", ["--sandbox-strict"], backend="ptrace", do_gen2=False)

    def test_6_drop_staged_and_vgpu_cleanup_on_restore_failure(self):
        c1 = "e2e-drop-c1"
        c2 = "e2e-drop-c2"
        ck = "ck-drop"
        self._cleanup_containers(c1, c2)
        try:
            self._vrun("run", "-d", "--name", c1, "--gpu",
                       "-v", f"{self.probe_dir}:/work:ro",
                       "library/alpine:latest", "/work/gpu_e2e")
            c1_tmp = self.store / "containers" / c1 / "rw" / "tmp"
            self.assertIsNotNone(self._wait_file(c1_tmp / "gpu_stage1_ready"))
            self._vrun("checkpoint", c1, ck)

            ckdir = self.store / "checkpoints" / ck
            # Corrupt ckpt.img (ONLY CPU/RAM image) while keeping ckpt_gpu.img valid:
            # vrun restore will RESTORE_REPLAY ckpt_gpu.img into staged vgpud, then vroot restore
            # fails CRC-32 and exits non-zero -> vrun MUST DROP_STAGED, kill vgpud, and remove vgpu_dir!
            raw = bytearray((ckdir / "ckpt.img").read_bytes())
            raw[-17] ^= 0x55
            (ckdir / "ckpt.img").write_bytes(bytes(raw))

            before_dirs = {p.name for p in Path(os.environ.get("TMPDIR", "/data/data/com.termux/files/usr/tmp")).glob("vg-*")}
            rf = self._vrun("restore", ck, "--name", c2, "-d", check=False)
            self.assertNotEqual(rf.returncode, 0, "Expected restore failure on corrupted ckpt.img")
            time.sleep(0.15)
            after_dirs = {p.name for p in Path(os.environ.get("TMPDIR", "/data/data/com.termux/files/usr/tmp")).glob("vg-*")}
            leaked = after_dirs - before_dirs
            self.assertEqual(leaked, set(), f"Leaked vgpud runtime dir(s) after restore failure: {leaked}")
        finally:
            self._cleanup_containers(c1, c2)
            self._vrun("checkpoints", "rm", ck, check=False)


if __name__ == "__main__":
    unittest.main()
