// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// tests/fuzz_vroot.c - Fast Deterministic Adversarial Fuzz Harness for vseccomp cBPF VM!
// Links directly against src/vseccomp.c (with minimal host stubs) and hammers 50,000
// randomized/mutated cBPF programs (OOB jumps, backward/wrap jumps, div-by-zero, unaligned
// BPF_ABS loads, illegal opcodes, valid random ALU/JMP graphs) to guarantee zero crashes/hangs.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vroot.h"

// Minimal stubs so src/vseccomp.c compiles standalone as a fuzz target
uid_t g_virt_euid = 0;
void vroot_rewriter_on_guest_seccomp(void) {}
long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}

static uint64_t g_rng = 0x56524f4f5446555aULL;
static uint32_t xrand32(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return (uint32_t)(x >> 16);
}

// Re-export internal validator & VM indirectly by including vseccomp.c with static visibility
// Wait: we include src/vseccomp.c directly so we can fuzz validate_cbpf() + run_cbpf()
// across 50,000 programs WITHOUT hitting the 16-filter chain cap!
#include "../src/vseccomp.c"

int main(void) {
    struct sock_filter insns[520];
    int accepted = 0, rejected = 0;

    // 1. Targeted malicious cBPF vectors (MUST all be rejected by validate_cbpf!)
    {
        struct sock_filter bad_empty[1] = { {0, 0, 0, 0} };
        if (validate_cbpf(bad_empty, 0) == 0) { fprintf(stderr, "FAIL: empty accepted\n"); return 1; }

        struct sock_filter bad_no_ret[1] = { BPF_STMT(BPF_LD | BPF_IMM, 1) };
        if (validate_cbpf(bad_no_ret, 1) == 0) { fprintf(stderr, "FAIL: no-ret accepted\n"); return 1; }

        struct sock_filter bad_div0[2] = {
            BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (validate_cbpf(bad_div0, 2) == 0) { fprintf(stderr, "FAIL: div0 accepted\n"); return 1; }

        struct sock_filter bad_oob_abs[2] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 64), // past sizeof(seccomp_data)
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (validate_cbpf(bad_oob_abs, 2) == 0) { fprintf(stderr, "FAIL: oob_abs accepted\n"); return 1; }

        struct sock_filter bad_unaligned[2] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 2),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (validate_cbpf(bad_unaligned, 2) == 0) { fprintf(stderr, "FAIL: unaligned accepted\n"); return 1; }

        struct sock_filter bad_jmp_oob[2] = {
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 5, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (validate_cbpf(bad_jmp_oob, 2) == 0) { fprintf(stderr, "FAIL: jmp_oob accepted\n"); return 1; }

        struct sock_filter bad_ja_wrap[2] = {
            BPF_STMT(BPF_JMP | BPF_JA, 0xFFFFFFFFU),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (validate_cbpf(bad_ja_wrap, 2) == 0) { fprintf(stderr, "FAIL: ja_wrap accepted\n"); return 1; }

        struct sock_filter bad_mem_oob[2] = {
            BPF_STMT(BPF_ST, 16),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        if (validate_cbpf(bad_mem_oob, 2) == 0) { fprintf(stderr, "FAIL: mem_oob accepted\n"); return 1; }

        long high_ret = 0;
        if (vseccomp_check((1ULL << 32) | __NR_openat, 0, 0, 0, 0, 0, 0, 0, NULL, &high_ret) != 1 ||
            high_ret != -ENOSYS) {
            fprintf(stderr, "FAIL: high-bit openat not rejected with -ENOSYS\n");
            return 1;
        }
        high_ret = 0;
        if (vseccomp_check((1ULL << 32) | __NR_rt_sigaction, 0, 0, 0, 0, 0, 0, 0, NULL, &high_ret) != 1 ||
            high_ret != -ENOSYS) {
            fprintf(stderr, "FAIL: high-bit rt_sigaction not rejected with -ENOSYS\n");
            return 1;
        }
    }

    // 2. 30,000 completely random mutated programs
    for (int it = 0; it < 30000; it++) {
        uint16_t len = (uint16_t)(xrand32() % 64);
        for (uint16_t i = 0; i < len; i++) {
            insns[i].code = (uint16_t)(xrand32() & 0xFFFFU);
            insns[i].jt   = (uint8_t)(xrand32() & 0xFFU);
            insns[i].jf   = (uint8_t)(xrand32() & 0xFFU);
            insns[i].k    = xrand32();
        }
        if (len > 0 && (xrand32() & 1)) {
            insns[len - 1] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        }
        if (validate_cbpf(insns, len) == 0) {
            struct guest_bpf_prog p;
            p.len = len;
            memcpy(p.insns, insns, len * sizeof(struct sock_filter));
            struct seccomp_data sd;
            memset(&sd, 0, sizeof(sd));
            sd.nr = (int)(xrand32() % 500);
            sd.arch = AUDIT_ARCH_AARCH64;
            sd.args[0] = xrand32();
            (void)run_cbpf(&p, (const uint8_t *)&sd);
            accepted++;
        } else {
            rejected++;
        }
    }

    // 3. 20,000 structured valid-ish ALU/JMP/MEM/DIV-by-X=0 programs exercising every VM opcode
    static const uint16_t ops[] = {
        BPF_LD | BPF_W | BPF_ABS, BPF_LD | BPF_IMM, BPF_LD | BPF_MEM, BPF_LD | BPF_W | BPF_LEN,
        BPF_LDX | BPF_IMM, BPF_LDX | BPF_MEM, BPF_LDX | BPF_W | BPF_LEN,
        BPF_ST, BPF_STX,
        BPF_ALU | BPF_ADD | BPF_K, BPF_ALU | BPF_SUB | BPF_K, BPF_ALU | BPF_MUL | BPF_K,
        BPF_ALU | BPF_DIV | BPF_K, BPF_ALU | BPF_MOD | BPF_K, BPF_ALU | BPF_AND | BPF_K,
        BPF_ALU | BPF_OR  | BPF_K, BPF_ALU | BPF_XOR | BPF_K, BPF_ALU | BPF_LSH | BPF_K,
        BPF_ALU | BPF_RSH | BPF_K, BPF_ALU | BPF_NEG,
        BPF_ALU | BPF_ADD | BPF_X, BPF_ALU | BPF_SUB | BPF_X, BPF_ALU | BPF_MUL | BPF_X,
        BPF_ALU | BPF_DIV | BPF_X, BPF_ALU | BPF_MOD | BPF_X, BPF_ALU | BPF_AND | BPF_X,
        BPF_ALU | BPF_OR  | BPF_X, BPF_ALU | BPF_XOR | BPF_X, BPF_ALU | BPF_LSH | BPF_X,
        BPF_ALU | BPF_RSH | BPF_X,
        BPF_JMP | BPF_JA, BPF_JMP | BPF_JEQ | BPF_K, BPF_JMP | BPF_JGT | BPF_K,
        BPF_JMP | BPF_JGE | BPF_K, BPF_JMP | BPF_JSET | BPF_K,
        BPF_JMP | BPF_JEQ | BPF_X, BPF_JMP | BPF_JGT | BPF_X,
        BPF_JMP | BPF_JGE | BPF_X, BPF_JMP | BPF_JSET | BPF_X,
        BPF_MISC | BPF_TAX, BPF_MISC | BPF_TXA,
    };
    const size_t nops = sizeof(ops) / sizeof(ops[0]);
    for (int it = 0; it < 20000; it++) {
        uint16_t len = (uint16_t)(2 + (xrand32() % 48));
        for (uint16_t i = 0; i < len - 1; i++) {
            uint16_t c = ops[xrand32() % nops];
            uint32_t rem = (uint32_t)(len - 1 - i);
            insns[i].code = c;
            insns[i].jt   = (uint8_t)(xrand32() % rem);
            insns[i].jf   = (uint8_t)(xrand32() % rem);
            if (c == (BPF_LD | BPF_W | BPF_ABS)) {
                insns[i].k = (xrand32() % 16) * 4U;
            } else if (c == (BPF_LD | BPF_MEM) || c == (BPF_LDX | BPF_MEM) || c == BPF_ST || c == BPF_STX) {
                insns[i].k = xrand32() % 16U;
            } else if (c == (BPF_JMP | BPF_JA)) {
                insns[i].k = xrand32() % rem;
            } else if (c == (BPF_ALU | BPF_DIV | BPF_K) || c == (BPF_ALU | BPF_MOD | BPF_K)) {
                insns[i].k = 1U + (xrand32() % 100U);
            } else {
                insns[i].k = xrand32();
            }
        }
        insns[len - 1] = (struct sock_filter)BPF_STMT(BPF_RET | ((xrand32() & 1) ? BPF_A : BPF_K), SECCOMP_RET_ALLOW);
        if (validate_cbpf(insns, len) != 0) {
            fprintf(stderr, "FAIL: valid structured program rejected at iter %d\n", it);
            return 1;
        }
        struct guest_bpf_prog p;
        p.len = len;
        memcpy(p.insns, insns, len * sizeof(struct sock_filter));
        struct seccomp_data sd;
        memset(&sd, 0, sizeof(sd));
        sd.nr = (int)(xrand32() % 512);
        sd.arch = AUDIT_ARCH_AARCH64;
        for (int a = 0; a < 6; a++) sd.args[a] = ((uint64_t)xrand32() << 32) | xrand32();
        (void)run_cbpf(&p, (const uint8_t *)&sd);
        accepted++;
    }

    printf("FUZZ_CBPF_OK total=50000 accepted=%d rejected=%d\n", accepted, rejected);
    return 0;
}
