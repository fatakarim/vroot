// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// src/vgpud_ckpt.h - Binary Format, CRC-32, Zero-Page Bitmap & Self-Contained LZ4 Block Codec
// for Lab Exp #2 (`vgpud` Quiesce-and-Replay GPU VRAM Checkpoint: ckpt_gpu.img).

#ifndef VGPUD_CKPT_H
#define VGPUD_CKPT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define VGPU_CKPT_MAGIC_STR          "VGCKPT01"
#define VGPU_CKPT_VERSION            1U
#define VGPU_CKPT_FLAG_LZ4           (1U << 0)
#define VGPU_CKPT_FLAG_ZERO_BITMAP   (1U << 1)

#define VGPU_CKPT_PAGE_SIZE          4096U
#define VGPU_CKPT_BLOCK_SIZE         65536U /* 16 non-zero pages per block */

#define VGPU_CKPT_CODEC_RAW          0U
#define VGPU_CKPT_CODEC_LZ4          1U

// Hard parsing caps (defense against corrupt/untrusted ckpt_gpu.img & zip-bombs)
#define VGPU_CKPT_MAX_SESSIONS       64U
#define VGPU_CKPT_MAX_EXTS_BYTES     4096U
#define VGPU_CKPT_MAX_SPV_BYTES      (16U * 1024U * 1024U)
#define VGPU_CKPT_MAX_DSL_BINDINGS   128U
#define VGPU_CKPT_MAX_PL_SETS        32U
#define VGPU_CKPT_MAX_PL_PCR         32U
#define VGPU_CKPT_MAX_SPEC_ENTRIES   64U
#define VGPU_CKPT_MAX_SPEC_DATA      65536U
#define VGPU_CKPT_MAX_POOL_SIZES     32U
#define VGPU_CKPT_MAX_DS_WRITES      256U
#define VGPU_CKPT_MAX_IMG_BYTES      (1024ULL * 1024ULL * 1024ULL)

// Top-level 64-byte header (CRC-32 covers header with crc32=0 followed by payload_bytes)
struct vgpu_ckpt_hdr {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t flags;
    uint32_t session_count;
    uint32_t crc32;
    uint64_t total_vram_orig;
    uint64_t total_vram_stored;
    uint64_t payload_bytes;
    uint64_t reserved[2];
};
_Static_assert(sizeof(struct vgpu_ckpt_hdr) == 64, "vgpu_ckpt_hdr must be 64 bytes");

struct vgpu_ckpt_sess_hdr {
    uint32_t session_id;
    uint32_t _pad0;
    uint64_t next_id;
    uint32_t dev_count;
    uint32_t shader_count;
    uint32_t dsl_count;
    uint32_t pipe_layout_count;
    uint32_t pipeline_count;
    uint32_t mem_count;
    uint32_t buf_count;
    uint32_t desc_pool_count;
    uint32_t desc_set_count;
    uint32_t fence_count;
};

struct vgpu_ckpt_dev_rec {
    uint64_t dev_id;
    uint32_t guest_qfam;
    uint32_t queue_count;
    uint32_t flags;
    uint32_t ext_count;
    uint32_t ext_bytes; /* followed by ext_bytes (NUL-separated extension names) */
    uint32_t _pad;
};

struct vgpu_ckpt_shader_rec {
    uint64_t shader_id;
    uint64_t dev_id;
    uint32_t alive;     /* 1 = still alive in guest, 0 = destroyed but ref'd by live pipeline */
    uint32_t flags;
    uint32_t code_size; /* bytes (multiple of 4), followed by SPIR-V bytes */
    uint32_t _pad;
};

struct vgpu_ckpt_dsl_rec {
    uint64_t dsl_id;
    uint64_t dev_id;
    uint32_t alive;
    uint32_t flags;
    uint32_t binding_count; /* followed by binding_count * vgpu_vk_dsl_binding */
    uint32_t _pad;
};

struct vgpu_ckpt_pipe_layout_rec {
    uint64_t layout_id;
    uint64_t dev_id;
    uint32_t alive;
    uint32_t flags;
    uint32_t set_layout_count;       /* followed by set_layout_count * uint64_t */
    uint32_t push_const_range_count; /* followed by push_const_range_count * vgpu_vk_push_const_range */
};

struct vgpu_ckpt_pipeline_rec {
    uint64_t pipeline_id;
    uint64_t dev_id;
    uint64_t shader_id;
    uint64_t layout_id;
    uint32_t flags;
    uint32_t stage_flags;
    uint32_t spec_map_count; /* followed by spec_map_count * vgpu_vk_spec_map_entry */
    uint32_t spec_data_size; /* followed by spec_data_size bytes */
    char     entry_name[64];
};

struct vgpu_ckpt_mem_rec {
    uint64_t mem_id;
    uint64_t dev_id;
    uint64_t alloc_sz;
    uint64_t mapped_sz;
    uint32_t mem_type_idx;
    uint32_t orig_prop_flags; /* VkMemoryPropertyFlags at dump time */
    uint32_t page_count;      /* ceil(alloc_sz / 4096) */
    uint32_t bitmap_bytes;    /* ceil(page_count / 8), followed by bitmap */
    uint32_t nonzero_pages;   /* popcount(bitmap) */
    uint32_t block_count;     /* followed by block_count * (vgpu_ckpt_blk_hdr + stored_len) */
};

struct vgpu_ckpt_blk_hdr {
    uint32_t raw_len;    /* uncompressed bytes (1..VGPU_CKPT_BLOCK_SIZE) */
    uint32_t stored_len; /* bytes following this header */
    uint32_t codec;      /* VGPU_CKPT_CODEC_RAW or VGPU_CKPT_CODEC_LZ4 */
    uint32_t _pad;
};

struct vgpu_ckpt_buf_rec {
    uint64_t buf_id;
    uint64_t dev_id;
    uint64_t size;
    uint64_t bound_mem_id;    /* 0 if unbound */
    uint64_t bound_mem_offset;
    uint32_t usage;
    uint32_t sharing_mode;
    uint32_t flags;
    uint32_t _pad;
};

struct vgpu_ckpt_desc_pool_rec {
    uint64_t pool_id;
    uint64_t dev_id;
    uint32_t flags;
    uint32_t max_sets;
    uint32_t pool_size_count; /* followed by pool_size_count * vgpu_vk_desc_pool_size */
    uint32_t _pad;
};

struct vgpu_ckpt_desc_write_rec {
    uint64_t buf_id;
    uint64_t offset;
    uint64_t range;
    uint32_t binding;
    uint32_t elem;
    uint32_t descriptor_type;
    uint32_t _pad;
};

struct vgpu_ckpt_desc_set_rec {
    uint64_t set_id;
    uint64_t dev_id;
    uint64_t pool_id;
    uint64_t dsl_id;
    uint32_t write_count; /* followed by write_count * vgpu_ckpt_desc_write_rec */
    uint32_t _pad;
};

struct vgpu_ckpt_fence_rec {
    uint64_t fence_id;
    uint64_t dev_id;
    uint32_t signaled; /* 1 = signaled at quiesce, 0 = unsignaled */
    uint32_t _pad;
};

// --- IEEE 802.3 CRC-32 (zero external deps, streaming-capable) ---
static inline uint32_t vgpu_crc32_update(uint32_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    crc = ~crc;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

// --- Fast Zero-Page Detector (8-byte word scan) ---
static inline int vgpu_page_is_zero(const uint8_t *p, size_t len) {
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w;
        memcpy(&w, p + i, sizeof(w));
        if (w != 0) return 0;
    }
    for (; i < len; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

// --- Self-Contained Hardened LZ4 Block Codec (Zero external deps) ---
// Standard LZ4 block format:
//   sequence := token(1B) [ext_lit_len] literals [offset_u16_le [ext_match_len]]
//   Last sequence omits offset & match_len (literals only).
//
// Returns compressed byte length (1..dst_cap), or 0 if incompressible / does not fit in dst_cap.
static inline size_t vgpu_lz4_compress_block(const uint8_t *src, size_t src_len,
                                             uint8_t *dst, size_t dst_cap) {
    if (!src || !dst || src_len == 0 || dst_cap == 0) return 0;
    if (src_len > 65536U) return 0; // Block codec bounded to 64 KiB (16-bit htab positions!)

    uint16_t htab[4096];
    memset(htab, 0xFF, sizeof(htab)); // 0xFFFF = empty

    size_t ip = 0;
    size_t anchor = 0;
    size_t op = 0;
    // Leave last 5 bytes as literals per LZ4 block spec
    const size_t mf_limit = (src_len > 12U) ? (src_len - 12U) : 0;
    const size_t match_limit = (src_len > 5U) ? (src_len - 5U) : 0;

    while (ip < mf_limit) {
        uint32_t v;
        memcpy(&v, src + ip, 4);
        uint32_t h = (v * 2654435761U) >> 20; // 12-bit hash (0..4095)
        uint16_t ref = htab[h];
        htab[h] = (uint16_t)ip;

        if (ref == 0xFFFFU || (size_t)ref >= ip) {
            ip++;
            continue;
        }
        size_t dist = ip - (size_t)ref;
        if (dist == 0 || dist > 65535U) {
            ip++;
            continue;
        }
        uint32_t rv;
        memcpy(&rv, src + ref, 4);
        if (rv != v) {
            ip++;
            continue;
        }

        // Extend match forward (up to match_limit)
        size_t mlen = 4;
        while (ip + mlen < match_limit && src[ref + mlen] == src[ip + mlen]) {
            mlen++;
        }

        // Emit literals [anchor..ip) + match (dist, mlen)
        size_t lit_len = ip - anchor;
        size_t match_code = mlen - 4;
        size_t lit_extra = (lit_len >= 15U) ? ((lit_len - 15U) / 255U + 1U) : 0U;
        size_t mat_extra = (match_code >= 15U) ? ((match_code - 15U) / 255U + 1U) : 0U;
        size_t need = 1U + lit_extra + lit_len + 2U + mat_extra;
        if (op + need > dst_cap) return 0; // Incompressible within budget

        uint8_t tok = (uint8_t)(((lit_len >= 15U ? 15U : lit_len) << 4) |
                                (match_code >= 15U ? 15U : match_code));
        dst[op++] = tok;
        if (lit_len >= 15U) {
            size_t rem = lit_len - 15U;
            while (rem >= 255U) { dst[op++] = 255U; rem -= 255U; }
            dst[op++] = (uint8_t)rem;
        }
        if (lit_len > 0) {
            memcpy(dst + op, src + anchor, lit_len);
            op += lit_len;
        }
        dst[op++] = (uint8_t)(dist & 0xFFU);
        dst[op++] = (uint8_t)((dist >> 8) & 0xFFU);
        if (match_code >= 15U) {
            size_t rem = match_code - 15U;
            while (rem >= 255U) { dst[op++] = 255U; rem -= 255U; }
            dst[op++] = (uint8_t)rem;
        }

        ip += mlen;
        anchor = ip;
        // Refresh hash table for last 2 positions before anchor for better ratios
        if (ip >= 2 && ip < mf_limit) {
            uint32_t v2;
            memcpy(&v2, src + ip - 2, 4);
            htab[(v2 * 2654435761U) >> 20] = (uint16_t)(ip - 2);
        }
    }

    // Emit final literals [anchor..src_len)
    size_t last_lit = src_len - anchor;
    size_t last_extra = (last_lit >= 15U) ? ((last_lit - 15U) / 255U + 1U) : 0U;
    size_t need = 1U + last_extra + last_lit;
    if (op + need > dst_cap) return 0;

    dst[op++] = (uint8_t)((last_lit >= 15U ? 15U : last_lit) << 4);
    if (last_lit >= 15U) {
        size_t rem = last_lit - 15U;
        while (rem >= 255U) { dst[op++] = 255U; rem -= 255U; }
        dst[op++] = (uint8_t)rem;
    }
    if (last_lit > 0) {
        memcpy(dst + op, src + anchor, last_lit);
        op += last_lit;
    }
    return op;
}

// Hardened LZ4 block decompressor:
// Strictly verifies every input/output bound, rejects offset==0, OOB back-refs,
// truncated streams, trailing garbage, and zip-bomb expansion > expected_dst_len.
// Returns 0 on exact match (all src_len consumed AND exact expected_dst_len written), -1 on error.
static inline int vgpu_lz4_decompress_block(const uint8_t *src, size_t src_len,
                                            uint8_t *dst, size_t expected_dst_len) {
    if (!src || !dst || src_len == 0 || expected_dst_len == 0) return -1;
    size_t ip = 0;
    size_t op = 0;

    while (ip < src_len) {
        uint8_t tok = src[ip++];
        size_t lit_len = (size_t)(tok >> 4);
        if (lit_len == 15U) {
            for (;;) {
                if (ip >= src_len) return -1;
                uint8_t b = src[ip++];
                if (lit_len > expected_dst_len - op) return -1;
                lit_len += (size_t)b;
                if (lit_len > expected_dst_len - op) return -1;
                if (b != 255U) break;
            }
        }
        if (lit_len > src_len - ip || lit_len > expected_dst_len - op) return -1;
        if (lit_len > 0) {
            memcpy(dst + op, src + ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }
        if (ip == src_len) {
            // Final sequence: low nibble of token MUST be 0 (no match follows)
            if ((tok & 0x0FU) != 0) return -1;
            break;
        }
        if (src_len - ip < 2U) return -1;
        size_t dist = (size_t)src[ip] | ((size_t)src[ip + 1] << 8);
        ip += 2U;
        if (dist == 0 || dist > op) return -1;

        size_t mlen = (size_t)(tok & 0x0FU) + 4U;
        if ((tok & 0x0FU) == 15U) {
            for (;;) {
                if (ip >= src_len) return -1;
                uint8_t b = src[ip++];
                if (mlen > expected_dst_len - op) return -1;
                mlen += (size_t)b;
                if (mlen > expected_dst_len - op) return -1;
                if (b != 255U) break;
            }
        }
        if (mlen > expected_dst_len - op) return -1;

        // Byte-by-byte copy handles overlapping RLE matches (dist < mlen) safely with zero UB!
        size_t ref = op - dist;
        for (size_t k = 0; k < mlen; k++) {
            dst[op + k] = dst[ref + k];
        }
        op += mlen;
    }

    return (ip == src_len && op == expected_dst_len) ? 0 : -1;
}

#endif // VGPUD_CKPT_H
