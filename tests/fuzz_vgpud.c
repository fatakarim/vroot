// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// tests/fuzz_vgpud.c - Deterministic Adversarial Fuzz Harness for src/vgpud.c RPC session parser!
// Directly includes src/vgpud.c (renaming main) and hammers vgpu_handle_vk_session() over
// AF_UNIX socketpairs with malformed headers, bad tokens, oversized payloads, invalid opcodes,
// truncated frames, and invalid Vulkan descriptor/dispatch parameters (ASan/UBSan clean).
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define main vgpud_orig_main
#include "../src/vgpud.c"
#undef main

static uint64_t g_rng = 0x56475055445f465aULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

struct fuzz_srv_arg {
    int sfd;
    struct vgpu_vk_hdr first;
};

static void *srv_thread(void *arg) {
    struct fuzz_srv_arg *a = (struct fuzz_srv_arg *)arg;
    vgpu_handle_vk_session(a->sfd, &a->first);
    close(a->sfd);
    return NULL;
}

static int run_session(const uint8_t *wire, size_t len, uint32_t *status_out) {
    if (len < sizeof(struct vgpu_vk_hdr)) return -1;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    struct fuzz_srv_arg arg;
    arg.sfd = sv[0];
    memcpy(&arg.first, wire, sizeof(arg.first));

    pthread_t th;
    if (pthread_create(&th, NULL, srv_thread, &arg) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (len > sizeof(struct vgpu_vk_hdr)) {
        size_t rem = len - sizeof(struct vgpu_vk_hdr);
        const uint8_t *p = wire + sizeof(struct vgpu_vk_hdr);
        while (rem > 0) {
            ssize_t w = send(sv[1], p, rem, MSG_NOSIGNAL);
            if (w <= 0) break;
            p += w;
            rem -= (size_t)w;
        }
    }
    shutdown(sv[1], SHUT_WR);
    struct vgpu_vk_hdr resp;
    memset(&resp, 0, sizeof(resp));
    ssize_t r = recv(sv[1], &resp, sizeof(resp), MSG_WAITALL);
    close(sv[1]);
    pthread_join(th, NULL);
    if (r == (ssize_t)sizeof(resp) && status_out) {
        *status_out = (uint32_t)resp.status;
        return 0;
    }
    return -1;
}

static int run_session_2frame(const uint8_t *wire, size_t len, uint32_t *st1_out, uint32_t *st2_out) {
    if (len < sizeof(struct vgpu_vk_hdr)) return -1;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    struct fuzz_srv_arg arg;
    arg.sfd = sv[0];
    memcpy(&arg.first, wire, sizeof(arg.first));

    pthread_t th;
    if (pthread_create(&th, NULL, srv_thread, &arg) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (len > sizeof(struct vgpu_vk_hdr)) {
        size_t rem = len - sizeof(struct vgpu_vk_hdr);
        const uint8_t *p = wire + sizeof(struct vgpu_vk_hdr);
        while (rem > 0) {
            ssize_t w = send(sv[1], p, rem, MSG_NOSIGNAL);
            if (w <= 0) break;
            p += w;
            rem -= (size_t)w;
        }
    }
    shutdown(sv[1], SHUT_WR);
    uint8_t sink[512];
    struct vgpu_vk_hdr r1, r2;
    memset(&r1, 0, sizeof(r1));
    memset(&r2, 0, sizeof(r2));
    int rc = -1;
    if (recv(sv[1], &r1, sizeof(r1), MSG_WAITALL) == (ssize_t)sizeof(r1)) {
        uint32_t rem1 = r1.payload_len;
        while (rem1 > 0) {
            uint32_t ch = rem1 > sizeof(sink) ? (uint32_t)sizeof(sink) : rem1;
            ssize_t rr = recv(sv[1], sink, ch, MSG_WAITALL);
            if (rr <= 0) break;
            rem1 -= (uint32_t)rr;
        }
        if (rem1 == 0 && recv(sv[1], &r2, sizeof(r2), MSG_WAITALL) == (ssize_t)sizeof(r2)) {
            if (st1_out) *st1_out = (uint32_t)r1.status;
            if (st2_out) *st2_out = (uint32_t)r2.status;
            rc = 0;
        }
    }
    close(sv[1]);
    pthread_join(th, NULL);
    return rc;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    // Enable strict pre-auth token enforcement (matching production vrun --gpu)
    g_require_auth = 1;
    memset(g_auth_token, 0x5A, sizeof(g_auth_token));

    // 1. Targeted security invariants:
    //    (a) Wrong token HELLO must be rejected with non-zero status
    {
        uint8_t pkt[sizeof(struct vgpu_vk_hdr) + sizeof(struct vgpu_vk_hello_auth_req)];
        struct vgpu_vk_hdr hdr = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
        struct vgpu_vk_hello_auth_req req;
        memset(&req, 0, sizeof(req));
        req.proto_ver = VGPU_VK_PROTO_VER;
        req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
        memset(req.auth_token, 0xAA, sizeof(req.auth_token));
        memcpy(pkt, &hdr, sizeof(hdr));
        memcpy(pkt + sizeof(hdr), &req, sizeof(req));
        uint32_t st = 0;
        if (run_session(pkt, sizeof(pkt), &st) != 0 || st == 0) {
            fprintf(stderr, "FAIL: bad-token HELLO was not rejected!\n");
            return 1;
        }
    }
    //    (b) Non-HELLO opcode before auth must be rejected immediately
    {
        struct vgpu_vk_hdr hdr = { VGPU_VK_MAGIC, VGPU_VK_OP_ALLOCATE_MEMORY, 16, 0 };
        uint8_t pkt[sizeof(hdr) + 16];
        memcpy(pkt, &hdr, sizeof(hdr));
        memset(pkt + sizeof(hdr), 0, 16);
        uint32_t st = 0;
        if (run_session(pkt, sizeof(pkt), &st) != 0 || st == 0) {
            fprintf(stderr, "FAIL: pre-auth non-HELLO opcode was not rejected!\n");
            return 1;
        }
    }
    //    (c) Valid HELLO followed by non-buffer UPDATE_DESC_SETS must not crash (rejected cleanly)
    {
        uint8_t pkt[512];
        size_t off = 0;
        struct vgpu_vk_hdr h1 = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
        struct vgpu_vk_hello_auth_req req;
        memset(&req, 0, sizeof(req));
        req.proto_ver = VGPU_VK_PROTO_VER;
        req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
        memcpy(req.auth_token, g_auth_token, sizeof(req.auth_token));
        memcpy(pkt + off, &h1, sizeof(h1)); off += sizeof(h1);
        memcpy(pkt + off, &req, sizeof(req)); off += sizeof(req);

        struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_UPDATE_DESC_SETS, 64, 0 };
        memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
        memset(pkt + off, 0xFF, 64); off += 64;

        uint32_t st = 0;
        if (run_session(pkt, off, &st) != 0 || st != 0) {
            fprintf(stderr, "FAIL: valid HELLO session failed unexpectedly (st=%u)!\n", st);
            return 1;
        }
    }
    //    (d) Pre-auth VGPU_VK_OP_ATTACH_SESSION must be rejected immediately
    {
        struct vgpu_vk_hdr hdr = { VGPU_VK_MAGIC, VGPU_VK_OP_ATTACH_SESSION, sizeof(struct vgpu_vk_attach_sess_req), 0 };
        uint8_t pkt[sizeof(hdr) + sizeof(struct vgpu_vk_attach_sess_req)];
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, &hdr, sizeof(hdr));
        uint32_t st = 0;
        if (run_session(pkt, sizeof(pkt), &st) != 0 || st == 0) {
            fprintf(stderr, "FAIL: pre-auth VGPU_VK_OP_ATTACH_SESSION was not rejected!\n");
            return 1;
        }
    }
    //    (e) Post-auth VGPU_VK_OP_ATTACH_SESSION (zero/missing session ID & truncated) must be rejected cleanly
    for (int t = 0; t < 3; t++) {
        uint8_t pkt[512];
        size_t off = 0;
        struct vgpu_vk_hdr h1 = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
        struct vgpu_vk_hello_auth_req req;
        memset(&req, 0, sizeof(req));
        req.proto_ver = VGPU_VK_PROTO_VER;
        req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
        memcpy(req.auth_token, g_auth_token, sizeof(req.auth_token));
        memcpy(pkt + off, &h1, sizeof(h1)); off += sizeof(h1);
        memcpy(pkt + off, &req, sizeof(req)); off += sizeof(req);

        struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_ATTACH_SESSION, sizeof(struct vgpu_vk_attach_sess_req), 0 };
        if (t == 2) h2.payload_len = 2U; // truncated attach payload
        memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
        if (t == 2) {
            memset(pkt + off, 0x01, 2); off += 2;
        } else {
            struct vgpu_vk_attach_sess_req areq;
            areq.session_id = (t == 0) ? 0U : 0xDEAD1234U;
            areq.flags = 0;
            memcpy(pkt + off, &areq, sizeof(areq)); off += sizeof(areq);
        }
        uint32_t st1 = 0, st2 = 0;
        if (run_session_2frame(pkt, off, &st1, &st2) != 0 || st1 != 0 || st2 == 0) {
            fprintf(stderr, "FAIL: bad post-auth ATTACH_SESSION (case %d) unexpected (st1=%u st2=%u)\n", t, st1, st2);
            return 1;
        }
    }
    //    (f) Post-auth VGPU_VK_OP_REBIND_MEM_FD (unknown handle & truncated) must be rejected cleanly
    for (int t = 0; t < 2; t++) {
        uint8_t pkt[512];
        size_t off = 0;
        struct vgpu_vk_hdr h1 = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
        struct vgpu_vk_hello_auth_req req;
        memset(&req, 0, sizeof(req));
        req.proto_ver = VGPU_VK_PROTO_VER;
        req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
        memcpy(req.auth_token, g_auth_token, sizeof(req.auth_token));
        memcpy(pkt + off, &h1, sizeof(h1)); off += sizeof(h1);
        memcpy(pkt + off, &req, sizeof(req)); off += sizeof(req);

        struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_REBIND_MEM_FD, sizeof(struct vgpu_vk_handle_req), 0 };
        if (t == 1) h2.payload_len = 4U; // truncated handle_req
        memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
        if (t == 1) {
            memset(pkt + off, 0x01, 4); off += 4;
        } else {
            struct vgpu_vk_handle_req rreq = { 9999ULL, 8888ULL };
            memcpy(pkt + off, &rreq, sizeof(rreq)); off += sizeof(rreq);
        }
        uint32_t st1 = 0, st2 = 0;
        if (run_session_2frame(pkt, off, &st1, &st2) != 0 || st1 != 0 || st2 == 0) {
            fprintf(stderr, "FAIL: bad post-auth REBIND_MEM_FD (case %d) unexpected (st1=%u st2=%u)\n", t, st1, st2);
            return 1;
        }
    }
    //    (g) Pre-auth & post-auth MEM_SYNC_CTRL / CREATE_BUFFER_EX bounds checks
    {
        struct vgpu_vk_hdr hdr = { VGPU_VK_MAGIC, VGPU_VK_OP_MEM_SYNC_CTRL, sizeof(struct vgpu_vk_mem_sync_ctrl_req), 0 };
        uint8_t pkt[sizeof(hdr) + sizeof(struct vgpu_vk_mem_sync_ctrl_req)];
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, &hdr, sizeof(hdr));
        uint32_t st = 0;
        if (run_session(pkt, sizeof(pkt), &st) != 0 || st == 0) {
            fprintf(stderr, "FAIL: pre-auth MEM_SYNC_CTRL was not rejected!\n");
            return 1;
        }
    }
    for (int t = 0; t < 3; t++) {
        uint8_t pkt[512];
        size_t off = 0;
        struct vgpu_vk_hdr h1 = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
        struct vgpu_vk_hello_auth_req req;
        memset(&req, 0, sizeof(req));
        req.proto_ver = VGPU_VK_PROTO_VER;
        req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN | VGPU_HELLO_FLAG_SYNC_V2;
        memcpy(req.auth_token, g_auth_token, sizeof(req.auth_token));
        memcpy(pkt + off, &h1, sizeof(h1)); off += sizeof(h1);
        memcpy(pkt + off, &req, sizeof(req)); off += sizeof(req);
        if (t == 0) {
            struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_MEM_SYNC_CTRL, 8U, 0 };
            memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
            memset(pkt + off, 0, 8U); off += 8U;
        } else if (t == 1) {
            struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_MEM_SYNC_CTRL, sizeof(struct vgpu_vk_mem_sync_ctrl_req), 0 };
            struct vgpu_vk_mem_sync_ctrl_req sq = { 99ULL, 88ULL, 0ULL, 4096ULL, VGPU_MEM_SYNC_FLAG_MAP_READBACK, 1U };
            memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
            memcpy(pkt + off, &sq, sizeof(sq)); off += sizeof(sq);
        } else {
            struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_CREATE_BUFFER_EX, 8U, 0 };
            memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
            memset(pkt + off, 0, 8U); off += 8U;
        }
        uint32_t st1 = 0, st2 = 0;
        if (run_session_2frame(pkt, off, &st1, &st2) != 0 || st1 != 0 || st2 == 0) {
            fprintf(stderr, "FAIL: bad MEM_SYNC_CTRL/CREATE_BUFFER_EX (case %d) unexpected (st1=%u st2=%u)\n", t, st1, st2);
            return 1;
        }
    }
    //    (h) Post-auth QUEUE_SUBMIT with HAS_MAP_UPDATES (oversized count/truncated) & RESET_FENCE bogus ID
    for (int t = 0; t < 3; t++) {
        uint8_t pkt[512];
        size_t off = 0;
        struct vgpu_vk_hdr h1 = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
        struct vgpu_vk_hello_auth_req req;
        memset(&req, 0, sizeof(req));
        req.proto_ver = VGPU_VK_PROTO_VER;
        req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN | VGPU_HELLO_FLAG_SYNC_V2;
        memcpy(req.auth_token, g_auth_token, sizeof(req.auth_token));
        memcpy(pkt + off, &h1, sizeof(h1)); off += sizeof(h1);
        memcpy(pkt + off, &req, sizeof(req)); off += sizeof(req);

        struct vgpu_vk_queue_submit_req q = { 99ULL, 99ULL, 0ULL, 0U, VGPU_SUBMIT_FLAG_HAS_MAP_UPDATES };
        struct vgpu_vk_submit_map_hdr mh = { 0xFFFFFFFFU, 0U };
        if (t == 1) mh.count = 65U;
        if (t == 2) { q.flags = VGPU_SUBMIT_FLAG_RESET_FENCE; q.fence_id = 7777ULL; }
        uint32_t plen = (t == 2) ? (uint32_t)sizeof(q) : (uint32_t)(sizeof(q) + sizeof(mh));
        struct vgpu_vk_hdr h2 = { VGPU_VK_MAGIC, VGPU_VK_OP_QUEUE_SUBMIT, plen, 0 };
        memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
        memcpy(pkt + off, &q, sizeof(q)); off += sizeof(q);
        if (t != 2) { memcpy(pkt + off, &mh, sizeof(mh)); off += sizeof(mh); }
        uint32_t st1 = 0, st2 = 0;
        if (run_session_2frame(pkt, off, &st1, &st2) != 0 || st1 != 0 || st2 == 0) {
            fprintf(stderr, "FAIL: bad QUEUE_SUBMIT tail/reset (case %d) unexpected (st1=%u st2=%u)\n", t, st1, st2);
            return 1;
        }
    }
    //    (i) Malformed SPIR-V directly exercised through vgpu_spv_analyze_access()
    {
        uint32_t bad_spv1[8] = { 0x07230203U, 0x00010000U, 0U, 64U, 0U, 0x00000011U, 0x0002003BU, 1U };
        uint32_t bad_spv2[6] = { 0x07230203U, 0x00010000U, 0U, 0x7FFFFFFFU, 0U, 0x00040047U };
        struct vgpu_pipe_access_map am;
        vgpu_spv_analyze_access(bad_spv1, 8, &am);
        if (!am.conservative) { fprintf(stderr, "FAIL: zero-wc SPIR-V not marked conservative!\n"); return 1; }
        vgpu_spv_analyze_access(bad_spv2, 6, &am);
        if (!am.conservative) { fprintf(stderr, "FAIL: huge-bound SPIR-V not marked conservative!\n"); return 1; }
    }

    // 2. 2,000 live socketpair adversarial session fuzz iterations (fast + ASan/UBSan clean)
    //    covering pre-auth rejects, post-auth malformed opcodes, huge payload_len, truncated frames!
    const int N = 2000;
    int rejected = 0, authed = 0;
    uint32_t opcodes[] = {
        VGPU_VK_OP_HELLO, VGPU_VK_OP_CREATE_BUFFER, VGPU_VK_OP_CREATE_BUFFER_EX, VGPU_VK_OP_DESTROY_BUFFER,
        VGPU_VK_OP_ALLOCATE_MEMORY, VGPU_VK_OP_FREE_MEMORY, VGPU_VK_OP_BIND_BUFFER_MEMORY,
        VGPU_VK_OP_MEM_SYNC_CTRL,
        VGPU_VK_OP_CREATE_SHADER_MODULE, VGPU_VK_OP_CREATE_DESC_SET_LAYOUT,
        VGPU_VK_OP_CREATE_DESC_POOL, VGPU_VK_OP_ALLOC_DESC_SETS,
        VGPU_VK_OP_UPDATE_DESC_SETS, VGPU_VK_OP_CREATE_PIPELINE_LAYOUT,
        VGPU_VK_OP_CREATE_COMPUTE_PIPELINE, VGPU_VK_OP_QUEUE_SUBMIT,
        VGPU_VK_OP_ATTACH_SESSION, VGPU_VK_OP_REBIND_MEM_FD,
        0x0000U, 0xFFFFU, 0x12345678U,
    };

    for (int i = 0; i < N; i++) {
        uint8_t pkt[512];
        size_t off = 0;
        if ((i & 1) == 0) {
            // Unauthenticated random / malformed first packet
            struct vgpu_vk_hdr h;
            h.magic = ((i & 7) == 0) ? (uint32_t)xrand64() : VGPU_VK_MAGIC;
            h.opcode = opcodes[xrand64() % (sizeof(opcodes) / sizeof(opcodes[0]))];
            h.payload_len = (uint32_t)(xrand64() % 256U);
            if ((i % 13) == 0) h.payload_len = 0x7FFFFFFFU; // huge length attack
            h.status = 0;
            memcpy(pkt, &h, sizeof(h));
            off = sizeof(h);
            size_t body = (size_t)(xrand64() % 96U);
            for (size_t k = 0; k < body; k++) pkt[off++] = (uint8_t)(xrand64() & 0xffU);
            uint32_t st = 0;
            if (run_session(pkt, off, &st) == 0 && st != 0) rejected++;
        } else {
            // Valid HELLO + 1-2 adversarial post-auth frames
            struct vgpu_vk_hdr h1 = { VGPU_VK_MAGIC, VGPU_VK_OP_HELLO, sizeof(struct vgpu_vk_hello_auth_req), 0 };
            struct vgpu_vk_hello_auth_req req;
            memset(&req, 0, sizeof(req));
            req.proto_ver = VGPU_VK_PROTO_VER;
            req.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
            memcpy(req.auth_token, g_auth_token, sizeof(req.auth_token));
            memcpy(pkt + off, &h1, sizeof(h1)); off += sizeof(h1);
            memcpy(pkt + off, &req, sizeof(req)); off += sizeof(req);

            struct vgpu_vk_hdr h2;
            h2.magic = ((i % 11) == 0) ? 0xDEADBEEFU : VGPU_VK_MAGIC;
            h2.opcode = opcodes[xrand64() % (sizeof(opcodes) / sizeof(opcodes[0]))];
            size_t real_body = (size_t)(xrand64() % 160U);
            h2.payload_len = ((i % 9) == 0) ? (uint32_t)(real_body + 4096U) : (uint32_t)real_body;
            if ((i % 17) == 0) h2.payload_len = 0x80000000U;
            h2.status = 0;
            memcpy(pkt + off, &h2, sizeof(h2)); off += sizeof(h2);
            for (size_t k = 0; k < real_body; k++) pkt[off++] = (uint8_t)(xrand64() & 0xffU);
            uint32_t st = 0;
            if (run_session(pkt, off, &st) == 0 && st == 0) authed++;
        }
    }

    printf("FUZZ_VGPUD_OK total=%d rejected_preauth=%d authed_fuzzed=%d\n", N, rejected, authed);
    return 0;
}
