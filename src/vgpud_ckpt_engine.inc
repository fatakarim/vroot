// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// src/vgpud_ckpt_engine.inc - Lab Exp #2 Host Quiesce-and-Replay Engine for `vgpud`
// Included directly into src/vgpud.c (shares static Vulkan pointers, session structs, and VRAM quota).

static int ckpt_write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int ckpt_pwrite_all(int fd, const void *buf, size_t n, off_t off) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = pwrite(fd, p, n, off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += (size_t)w;
        off += (off_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int ckpt_read_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

// Compute compatible host memoryTypeIndex for a saved (mem_type_idx, orig_prop_flags).
static uint32_t ckpt_remap_mem_type(uint32_t orig_idx, uint32_t orig_props) {
    uint32_t want = orig_props & 0x3U; // DEVICE_LOCAL (0x1) | HOST_VISIBLE (0x2)
    if (orig_idx < g_memprops.memoryTypeCount) {
        if ((g_memprops.memoryTypes[orig_idx].propertyFlags & want) == want) {
            return orig_idx;
        }
    }
    // Prefer exact property match first
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        if ((g_memprops.memoryTypes[i].propertyFlags & orig_props) == orig_props) {
            return i;
        }
    }
    // Fallback to matching HOST_VISIBLE / DEVICE_LOCAL bits
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        if ((g_memprops.memoryTypes[i].propertyFlags & want) == want) {
            return i;
        }
    }
    return 0;
}

// Find a HOST_VISIBLE (preferably HOST_COHERENT) memory type for transient DEVICE_LOCAL staging.
static int ckpt_find_staging_mem_type(uint32_t type_bits, uint32_t *idx_out, uint32_t *props_out) {
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        uint32_t pf = g_memprops.memoryTypes[i].propertyFlags;
        if ((type_bits & (1U << i)) && (pf & 0x6U) == 0x6U) {
            *idx_out = i;
            *props_out = pf;
            return 0;
        }
    }
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        uint32_t pf = g_memprops.memoryTypes[i].propertyFlags;
        if ((type_bits & (1U << i)) && (pf & 0x2U) == 0x2U) {
            *idx_out = i;
            *props_out = pf;
            return 0;
        }
    }
    return -1;
}

#define VGPU_CKPT_STAGE_CHUNK (4U * 1024U * 1024U)

struct ckpt_devlocal_stage {
    VkDevice dev;
    VkQueue queue;
    VkCommandPool pool;
    VkBuffer stage_buf;
    VkDeviceMemory stage_mem;
    void *stage_ptr;
    size_t cap;
    uint32_t stage_props;
};

static int ckpt_stage_init(struct ckpt_devlocal_stage *st, struct vgpu_sess_dev *d, size_t max_bytes) {
    memset(st, 0, sizeof(*st));
    if (!d || !d->dev || !d->queue || !d->replay_pool) return -1;
    size_t cap = (max_bytes < VGPU_CKPT_STAGE_CHUNK) ? max_bytes : VGPU_CKPT_STAGE_CHUNK;
    if (cap < 4096U) cap = 4096U;
    cap = (cap + 4095U) & ~(size_t)4095U;

    VkBufferCreateInfo bci = {
        .sType = 12, .pNext = NULL, .flags = 0,
        .size = cap,
        .usage = 0x3U /* TRANSFER_SRC | TRANSFER_DST */,
        .sharingMode = 0,
    };
    if (vk.CreateBuffer(d->dev, &bci, NULL, &st->stage_buf) != 0 || !st->stage_buf) return -1;
    VkMemoryRequirements mr;
    memset(&mr, 0, sizeof(mr));
    vk.GetBufferMemoryRequirements(d->dev, st->stage_buf, &mr);
    uint32_t midx = 0, mprops = 0;
    if (ckpt_find_staging_mem_type(mr.memoryTypeBits, &midx, &mprops) != 0) {
        vk.DestroyBuffer(d->dev, st->stage_buf, NULL);
        memset(st, 0, sizeof(*st));
        return -1;
    }
    VkMemoryAllocateInfo ai = {
        .sType = 5, .pNext = NULL,
        .allocationSize = (mr.size > cap) ? mr.size : cap,
        .memoryTypeIndex = midx,
    };
    if (vk.AllocateMemory(d->dev, &ai, NULL, &st->stage_mem) != 0 || !st->stage_mem) {
        vk.DestroyBuffer(d->dev, st->stage_buf, NULL);
        memset(st, 0, sizeof(*st));
        return -1;
    }
    if (vk.BindBufferMemory(d->dev, st->stage_buf, st->stage_mem, 0) != 0 ||
        vk.MapMemory(d->dev, st->stage_mem, 0, cap, 0, &st->stage_ptr) != 0 ||
        !st->stage_ptr) {
        vk.FreeMemory(d->dev, st->stage_mem, NULL);
        vk.DestroyBuffer(d->dev, st->stage_buf, NULL);
        memset(st, 0, sizeof(*st));
        return -1;
    }
    st->dev = d->dev;
    st->queue = d->queue;
    st->pool = d->replay_pool;
    st->cap = cap;
    st->stage_props = mprops;
    return 0;
}

static void ckpt_stage_destroy(struct ckpt_devlocal_stage *st) {
    if (!st || !st->dev) return;
    if (st->stage_ptr && st->stage_mem) vk.UnmapMemory(st->dev, st->stage_mem);
    if (st->stage_buf) vk.DestroyBuffer(st->dev, st->stage_buf, NULL);
    if (st->stage_mem) vk.FreeMemory(st->dev, st->stage_mem, NULL);
    memset(st, 0, sizeof(*st));
}

// Execute a single barriered vkCmdCopyBuffer transfer between a GPU buffer and staging memory.
// to_gpu == 0: gpu_buf[gpu_off..+len) -> staging_ptr[0..+len)
// to_gpu == 1: staging_ptr[0..+len)   -> gpu_buf[gpu_off..+len)
static int ckpt_stage_copy_chunk(struct ckpt_devlocal_stage *st, VkBuffer gpu_buf,
                                 uint64_t gpu_off, size_t len, int to_gpu) {
    if (!st || !st->dev || !gpu_buf || len == 0 || len > st->cap) return -1;
    struct { uint32_t sType; const void *pNext; VkDeviceMemory mem; VkDeviceSize off; VkDeviceSize sz; } mr = {
        6 /* VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE */, NULL, st->stage_mem, 0, UINT64_MAX
    };
    if (to_gpu && !(st->stage_props & 0x4U /* HOST_COHERENT */) && vk.FlushMappedMemoryRanges) {
        (void)vk.FlushMappedMemoryRanges(st->dev, 1, &mr);
    }

    VkCommandBuffer cb = NULL;
    VkCommandBufferAllocateInfo cbai = {
        .sType = 40, .pNext = NULL, .commandPool = st->pool, .level = 0, .commandBufferCount = 1,
    };
    if (vk.AllocateCommandBuffers(st->dev, &cbai, &cb) != 0 || !cb) return -1;

    VkCommandBufferBeginInfo cbbi = { .sType = 42, .pNext = NULL, .flags = 1 /* ONE_TIME_SUBMIT */ };
    if (vk.BeginCommandBuffer(cb, &cbbi) != 0) {
        vk.FreeCommandBuffers(st->dev, st->pool, 1, &cb);
        return -1;
    }

    if (!to_gpu) {
        // Pre-copy barrier: COMPUTE_SHADER|TRANSFER writes -> TRANSFER read
        VkMemoryBarrier mb_pre = {
            .sType = 46, .pNext = NULL,
            .srcAccessMask = 0x00001040U /* SHADER_WRITE | TRANSFER_WRITE */,
            .dstAccessMask = 0x00000800U /* TRANSFER_READ */,
        };
        vk.CmdPipelineBarrier(cb, 0x00001800U /* COMPUTE|TRANSFER */, 0x00001000U /* TRANSFER */,
                              0, 1, &mb_pre, 0, NULL, 0, NULL);
        VkBufferCopy reg = { .srcOffset = gpu_off, .dstOffset = 0, .size = len };
        vk.CmdCopyBuffer(cb, gpu_buf, st->stage_buf, 1, &reg);
        // Post-copy barrier: TRANSFER write -> HOST read
        VkMemoryBarrier mb_post = {
            .sType = 46, .pNext = NULL,
            .srcAccessMask = 0x00001000U /* TRANSFER_WRITE */,
            .dstAccessMask = 0x00002000U /* HOST_READ */,
        };
        vk.CmdPipelineBarrier(cb, 0x00001000U /* TRANSFER */, 0x00004000U /* HOST */,
                              0, 1, &mb_post, 0, NULL, 0, NULL);
    } else {
        // Pre-copy barrier: HOST write -> TRANSFER read
        VkMemoryBarrier mb_pre = {
            .sType = 46, .pNext = NULL,
            .srcAccessMask = 0x00004000U /* HOST_WRITE */,
            .dstAccessMask = 0x00000800U /* TRANSFER_READ */,
        };
        vk.CmdPipelineBarrier(cb, 0x00004000U /* HOST */, 0x00001000U /* TRANSFER */,
                              0, 1, &mb_pre, 0, NULL, 0, NULL);
        VkBufferCopy reg = { .srcOffset = 0, .dstOffset = gpu_off, .size = len };
        vk.CmdCopyBuffer(cb, st->stage_buf, gpu_buf, 1, &reg);
        // Post-copy barrier: TRANSFER write -> COMPUTE_SHADER|TRANSFER read/write
        VkMemoryBarrier mb_post = {
            .sType = 46, .pNext = NULL,
            .srcAccessMask = 0x00001000U /* TRANSFER_WRITE */,
            .dstAccessMask = 0x00000860U /* SHADER_READ | SHADER_WRITE | TRANSFER_READ */,
        };
        vk.CmdPipelineBarrier(cb, 0x00001000U /* TRANSFER */, 0x00001800U /* COMPUTE|TRANSFER */,
                              0, 1, &mb_post, 0, NULL, 0, NULL);
    }

    if (vk.EndCommandBuffer(cb) != 0) {
        vk.FreeCommandBuffers(st->dev, st->pool, 1, &cb);
        return -1;
    }

    VkSubmitInfo si = { .sType = 4, .pNext = NULL, .commandBufferCount = 1, .pCommandBuffers = &cb };
    VkResult vr = vk.QueueSubmit(st->queue, 1, &si, 0);
    if (vr == 0) vr = vk.DeviceWaitIdle(st->dev);
    vk.FreeCommandBuffers(st->dev, st->pool, 1, &cb);
    if (vr != 0) return -1;

    if (!to_gpu && !(st->stage_props & 0x4U /* HOST_COHERENT */) && vk.InvalidateMappedMemoryRanges) {
        (void)vk.InvalidateMappedMemoryRanges(st->dev, 1, &mr);
    }
    return 0;
}

// Create a whole-memory alias VkBuffer bound at offset 0 for DEVICE_LOCAL streaming transfer.
// Returns 0 on success with *out_buf != 0, or -1 if driver refuses whole-memory aliasing.
static int ckpt_create_alias_buf(struct vgpu_sess_dev *d, struct vgpu_sess_mem *m,
                                 uint32_t usage, VkBuffer *out_buf) {
    *out_buf = 0;
    VkBufferCreateInfo bci = {
        .sType = 12, .pNext = NULL, .flags = 0,
        .size = m->alloc_sz, .usage = usage, .sharingMode = 0,
    };
    VkBuffer ab = 0;
    if (vk.CreateBuffer(d->dev, &bci, NULL, &ab) != 0 || !ab) return -1;
    VkMemoryRequirements mr;
    memset(&mr, 0, sizeof(mr));
    vk.GetBufferMemoryRequirements(d->dev, ab, &mr);
    if (mr.size > m->alloc_sz || !(mr.memoryTypeBits & (1U << m->mem_type_idx))) {
        vk.DestroyBuffer(d->dev, ab, NULL);
        return -1;
    }
    if (vk.BindBufferMemory(d->dev, ab, m->mem, 0) != 0) {
        vk.DestroyBuffer(d->dev, ab, NULL);
        return -1;
    }
    *out_buf = ab;
    return 0;
}

// Flush accumulated non-zero page buffer as one RAW or LZ4 block into fd.
static int ckpt_flush_vram_block(int fd, const uint8_t *raw_buf, uint32_t raw_len,
                                 uint8_t *comp_buf, uint32_t *block_cnt, uint64_t *stored_acc) {
    if (raw_len == 0) return 0;
    size_t clen = 0;
    if (raw_len > 16U) {
        clen = vgpu_lz4_compress_block(raw_buf, raw_len, comp_buf, raw_len - 1U);
    }
    struct vgpu_ckpt_blk_hdr bh;
    memset(&bh, 0, sizeof(bh));
    bh.raw_len = raw_len;
    if (clen > 0 && clen < raw_len) {
        bh.stored_len = (uint32_t)clen;
        bh.codec = VGPU_CKPT_CODEC_LZ4;
        if (ckpt_write_all(fd, &bh, sizeof(bh)) != 0 ||
            ckpt_write_all(fd, comp_buf, clen) != 0) return -1;
        *stored_acc += sizeof(bh) + clen;
    } else {
        bh.stored_len = raw_len;
        bh.codec = VGPU_CKPT_CODEC_RAW;
        if (ckpt_write_all(fd, &bh, sizeof(bh)) != 0 ||
            ckpt_write_all(fd, raw_buf, raw_len) != 0) return -1;
        *stored_acc += sizeof(bh) + raw_len;
    }
    (*block_cnt)++;
    return 0;
}

// Stream-dump a single VkDeviceMemory (zero-page bitmap + 64 KiB LZ4/RAW blocks).
static int ckpt_dump_one_mem(int fd, struct vgpu_vk_session *s, struct vgpu_sess_dev *d,
                             struct vgpu_sess_mem *m, uint64_t *orig_acc, uint64_t *stored_acc) {
    uint64_t alloc_sz = m->alloc_sz;
    if (alloc_sz == 0 || alloc_sz > VGPU_CKPT_MAX_IMG_BYTES) return -1;
    uint32_t page_cnt = (uint32_t)((alloc_sz + VGPU_CKPT_PAGE_SIZE - 1ULL) / VGPU_CKPT_PAGE_SIZE);
    uint32_t bmp_bytes = (page_cnt + 7U) / 8U;

    uint8_t *bitmap = calloc(1, bmp_bytes ? bmp_bytes : 1U);
    uint8_t *blk_raw = malloc(VGPU_CKPT_BLOCK_SIZE);
    uint8_t *blk_comp = malloc(VGPU_CKPT_BLOCK_SIZE);
    if (!bitmap || !blk_raw || !blk_comp) {
        free(bitmap); free(blk_raw); free(blk_comp);
        return -1;
    }

    off_t rec_off = lseek(fd, 0, SEEK_CUR);
    if (rec_off < 0) {
        free(bitmap); free(blk_raw); free(blk_comp);
        return -1;
    }

    struct vgpu_ckpt_mem_rec rec;
    memset(&rec, 0, sizeof(rec));
    rec.mem_id = m->id;
    rec.dev_id = m->dev_id;
    rec.alloc_sz = alloc_sz;
    rec.mapped_sz = m->mapped_sz;
    rec.mem_type_idx = m->mem_type_idx;
    rec.orig_prop_flags = (m->mem_type_idx < g_memprops.memoryTypeCount)
                              ? g_memprops.memoryTypes[m->mem_type_idx].propertyFlags : 0U;
    rec.page_count = page_cnt;
    rec.bitmap_bytes = bmp_bytes;

    // Write placeholder header + bitmap (patched via pwrite after streaming blocks)
    if (ckpt_write_all(fd, &rec, sizeof(rec)) != 0 ||
        (bmp_bytes > 0 && ckpt_write_all(fd, bitmap, bmp_bytes) != 0)) {
        free(bitmap); free(blk_raw); free(blk_comp);
        return -1;
    }

    int rc = 0;
    uint32_t blk_used = 0;
    uint32_t nz_pages = 0;
    uint32_t blk_cnt = 0;
    uint64_t mem_stored = bmp_bytes;

    if (m->is_dmabuf && m->shm_fd >= 0) {
        if (m->mapped_sz < alloc_sz) {
            rc = -1;
        } else {
            // Path 1: HOST_VISIBLE DMA-BUF (explicit ARM64 cache invalidate via DMA_BUF_IOCTL_SYNC)
            struct dma_buf_sync_data sd_start = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ };
            (void)ioctl(m->shm_fd, DMA_BUF_IOCTL_SYNC, &sd_start);
            void *mp = mmap(NULL, m->mapped_sz, PROT_READ, MAP_SHARED, m->shm_fd, 0);
            if (mp == MAP_FAILED) {
                rc = -1;
            } else {
                const uint8_t *base = (const uint8_t *)mp;
                for (uint32_t p = 0; p < page_cnt && rc == 0; p++) {
                    uint64_t poff = (uint64_t)p * VGPU_CKPT_PAGE_SIZE;
                    uint32_t plen = (uint32_t)((alloc_sz - poff < VGPU_CKPT_PAGE_SIZE)
                                                   ? (alloc_sz - poff) : VGPU_CKPT_PAGE_SIZE);
                    if (!vgpu_page_is_zero(base + poff, plen)) {
                        bitmap[p >> 3] |= (uint8_t)(1U << (p & 7U));
                        nz_pages++;
                        if (blk_used + plen > VGPU_CKPT_BLOCK_SIZE) {
                            rc = ckpt_flush_vram_block(fd, blk_raw, blk_used, blk_comp, &blk_cnt, &mem_stored);
                            blk_used = 0;
                        }
                        if (rc == 0) {
                            memcpy(blk_raw + blk_used, base + poff, plen);
                            blk_used += plen;
                        }
                    }
                }
                munmap(mp, m->mapped_sz);
            }
            struct dma_buf_sync_data sd_end = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ };
            (void)ioctl(m->shm_fd, DMA_BUF_IOCTL_SYNC, &sd_end);
        }
    } else if (m->host_shm_ptr != NULL) {
        // Path 2 (VK_EXT_external_memory_host) or Path 3 (staged memfd — already synced on quiesce)
        const uint8_t *base = (const uint8_t *)m->host_shm_ptr;
        for (uint32_t p = 0; p < page_cnt && rc == 0; p++) {
            uint64_t poff = (uint64_t)p * VGPU_CKPT_PAGE_SIZE;
            uint32_t plen = (uint32_t)((alloc_sz - poff < VGPU_CKPT_PAGE_SIZE)
                                           ? (alloc_sz - poff) : VGPU_CKPT_PAGE_SIZE);
            if (!vgpu_page_is_zero(base + poff, plen)) {
                bitmap[p >> 3] |= (uint8_t)(1U << (p & 7U));
                nz_pages++;
                if (blk_used + plen > VGPU_CKPT_BLOCK_SIZE) {
                    rc = ckpt_flush_vram_block(fd, blk_raw, blk_used, blk_comp, &blk_cnt, &mem_stored);
                    blk_used = 0;
                }
                if (rc == 0) {
                    memcpy(blk_raw + blk_used, base + poff, plen);
                    blk_used += plen;
                }
            }
        }
    } else {
        // Pure DEVICE_LOCAL: stream via barriered 4 MiB staging buffer
        struct ckpt_devlocal_stage st;
        if (ckpt_stage_init(&st, d, (size_t)alloc_sz) != 0) {
            rc = -1;
        } else {
            VkBuffer alias_buf = 0;
            if (ckpt_create_alias_buf(d, m, 0x1U /* TRANSFER_SRC */, &alias_buf) == 0) {
                uint64_t off = 0;
                while (off < alloc_sz && rc == 0) {
                    size_t chunk = (alloc_sz - off > st.cap) ? st.cap : (size_t)(alloc_sz - off);
                    if (ckpt_stage_copy_chunk(&st, alias_buf, off, chunk, 0) != 0) {
                        rc = -1;
                        break;
                    }
                    const uint8_t *cb = (const uint8_t *)st.stage_ptr;
                    for (size_t lo = 0; lo < chunk && rc == 0; lo += VGPU_CKPT_PAGE_SIZE) {
                        uint32_t p = (uint32_t)((off + lo) / VGPU_CKPT_PAGE_SIZE);
                        uint32_t plen = (uint32_t)((chunk - lo < VGPU_CKPT_PAGE_SIZE)
                                                       ? (chunk - lo) : VGPU_CKPT_PAGE_SIZE);
                        if (!vgpu_page_is_zero(cb + lo, plen)) {
                            bitmap[p >> 3] |= (uint8_t)(1U << (p & 7U));
                            nz_pages++;
                            if (blk_used + plen > VGPU_CKPT_BLOCK_SIZE) {
                                rc = ckpt_flush_vram_block(fd, blk_raw, blk_used, blk_comp, &blk_cnt, &mem_stored);
                                blk_used = 0;
                            }
                            if (rc == 0) {
                                memcpy(blk_raw + blk_used, cb + lo, plen);
                                blk_used += plen;
                            }
                        }
                    }
                    off += chunk;
                }
                vk.DestroyBuffer(d->dev, alias_buf, NULL);
            } else {
                // Fallback when driver refuses whole-memory alias: read each bound buffer into temp image
                uint8_t *full = calloc(1, (size_t)alloc_sz);
                if (!full) {
                    rc = -1;
                } else {
                    for (int bi = 0; bi < VGPU_SESS_MAX_BUFS && rc == 0; bi++) {
                        struct vgpu_sess_buf *b = &s->bufs[bi];
                        if (!b->in_use || b->dev_id != d->id || b->mem_id != m->id || !b->buf) continue;
                        uint64_t boff = 0;
                        while (boff < b->size && rc == 0) {
                            size_t chunk = (b->size - boff > st.cap) ? st.cap : (size_t)(b->size - boff);
                            if (ckpt_stage_copy_chunk(&st, b->buf, boff, chunk, 0) != 0) {
                                rc = -1;
                                break;
                            }
                            if (b->mem_offset <= alloc_sz && boff <= alloc_sz - b->mem_offset &&
                                chunk <= alloc_sz - b->mem_offset - boff) {
                                memcpy(full + b->mem_offset + boff, st.stage_ptr, chunk);
                            }
                            boff += chunk;
                        }
                    }
                    for (uint32_t p = 0; p < page_cnt && rc == 0; p++) {
                        uint64_t poff = (uint64_t)p * VGPU_CKPT_PAGE_SIZE;
                        uint32_t plen = (uint32_t)((alloc_sz - poff < VGPU_CKPT_PAGE_SIZE)
                                                       ? (alloc_sz - poff) : VGPU_CKPT_PAGE_SIZE);
                        if (!vgpu_page_is_zero(full + poff, plen)) {
                            bitmap[p >> 3] |= (uint8_t)(1U << (p & 7U));
                            nz_pages++;
                            if (blk_used + plen > VGPU_CKPT_BLOCK_SIZE) {
                                rc = ckpt_flush_vram_block(fd, blk_raw, blk_used, blk_comp, &blk_cnt, &mem_stored);
                                blk_used = 0;
                            }
                            if (rc == 0) {
                                memcpy(blk_raw + blk_used, full + poff, plen);
                                blk_used += plen;
                            }
                        }
                    }
                    free(full);
                }
            }
            ckpt_stage_destroy(&st);
        }
    }

    if (rc == 0 && blk_used > 0) {
        rc = ckpt_flush_vram_block(fd, blk_raw, blk_used, blk_comp, &blk_cnt, &mem_stored);
    }

    if (rc == 0) {
        rec.nonzero_pages = nz_pages;
        rec.block_count = blk_cnt;
        if (ckpt_pwrite_all(fd, &rec, sizeof(rec), rec_off) != 0 ||
            (bmp_bytes > 0 && ckpt_pwrite_all(fd, bitmap, bmp_bytes, rec_off + (off_t)sizeof(rec)) != 0)) {
            rc = -1;
        }
    }

    if (rc == 0) {
        *orig_acc += alloc_sz;
        *stored_acc += mem_stored;
    }

    free(bitmap);
    free(blk_raw);
    free(blk_comp);
    return rc;
}

// Compute IEEE CRC-32 over an entire seekable checkpoint file (treating hdr.crc32 as 0).
static int ckpt_file_crc32(int fd, uint64_t total_size, uint32_t *crc_out) {
    if (total_size < sizeof(struct vgpu_ckpt_hdr)) return -1;
    if (lseek(fd, 0, SEEK_SET) != 0) return -1;
    struct vgpu_ckpt_hdr hdr;
    if (ckpt_read_all(fd, &hdr, sizeof(hdr)) != 0) return -1;
    hdr.crc32 = 0;
    uint32_t crc = vgpu_crc32_update(0, &hdr, sizeof(hdr));
    uint8_t *buf = malloc(65536U);
    if (!buf) return -1;
    uint64_t rem = total_size - sizeof(hdr);
    while (rem > 0) {
        size_t chunk = (rem > 65536U) ? 65536U : (size_t)rem;
        if (ckpt_read_all(fd, buf, chunk) != 0) {
            free(buf);
            return -1;
        }
        crc = vgpu_crc32_update(crc, buf, chunk);
        rem -= chunk;
    }
    free(buf);
    *crc_out = crc;
    return 0;
}

static unsigned long g_ckpt_tmp_seq = 0;

// Quiesce all active sessions and atomically write ckpt_gpu.img to out_path.
static int vgpu_ckpt_dump_all_sessions(const char *out_path, struct vgpu_ctl_stats_resp *stats_out) {
    if (!out_path || out_path[0] != '/') return -EINVAL;
    unsigned long seq = __atomic_add_fetch(&g_ckpt_tmp_seq, 1UL, __ATOMIC_RELAXED);
    char tmp_path[4096];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%lu", out_path, (long)getpid(), seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -ENAMETOOLONG;

    (void)unlink(tmp_path);
    int fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;

    // Collect active sessions snapshot under g_sessions_mu and lock each session's mu
    pthread_mutex_lock(&g_sessions_mu);
    struct vgpu_vk_session *snap[VGPU_CKPT_MAX_SESSIONS];
    uint32_t n_snap = 0;
    for (uint32_t i = 0; i < VGPU_CKPT_MAX_SESSIONS; i++) {
        struct vgpu_vk_session *s = g_sessions[i];
        if (!s || s->state != VGPU_SESS_STATE_ACTIVE) continue;
        // Skip sessions that have not created any Vulkan devices yet
        int has_dev = 0;
        for (int di = 0; di < VGPU_SESS_MAX_DEVS; di++) {
            if (s->devs[di].in_use) { has_dev = 1; break; }
        }
        if (!has_dev) continue;
        pthread_mutex_lock(&s->mu);
        snap[n_snap++] = s;
    }

    struct vgpu_ckpt_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, VGPU_CKPT_MAGIC_STR, 8);
    hdr.version = VGPU_CKPT_VERSION;
    hdr.flags = VGPU_CKPT_FLAG_LZ4 | VGPU_CKPT_FLAG_ZERO_BITMAP;
    hdr.session_count = n_snap;

    int rc = 0;
    uint64_t total_orig = 0, total_stored = 0;
    uint32_t total_mems = 0;

    if (ckpt_write_all(fd, &hdr, sizeof(hdr)) != 0) rc = -EIO;

    for (uint32_t si = 0; si < n_snap && rc == 0; si++) {
        struct vgpu_vk_session *s = snap[si];
        // Quiesce every device in this session & sync GPU -> host memfd/DMA-BUF
        for (int di = 0; di < VGPU_SESS_MAX_DEVS; di++) {
            struct vgpu_sess_dev *d = &s->devs[di];
            if (!d->in_use || !d->dev) continue;
            VkResult vr = vk.DeviceWaitIdle(d->dev);
            if (vr != VGPU_VK_SUCCESS) { rc = (vr < 0) ? vr : -EIO; break; }
            sess_reclaim_pending_cbs(s, d, 0, 1);
            // Pagar #2: Forced readback of all deferred gpu_dirty Path 3 buffers before freeze,
            // plus explicit cache invalidate for DMA-BUF / non-coherent staged GPU mappings!
            for (int mi = 0; mi < VGPU_SESS_MAX_MEMS; mi++) {
                struct vgpu_sess_mem *m = &s->mems[mi];
                if (!m->in_use || m->dev_id != d->id) continue;
                if (m->is_dmabuf && m->shm_fd >= 0) {
                    struct dma_buf_sync_data sd = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };
                    (void)ioctl(m->shm_fd, DMA_BUF_IOCTL_SYNC, &sd);
                    m->dmabuf_cpu_synced = 1;
                    m->gpu_dirty = 0;
                    m->gpu_dirty_off = 0;
                    m->gpu_dirty_end = 0;
                } else if (!(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && m->host_shm_ptr && m->gpu_mapped_ptr) {
                    if (m->gpu_dirty) {
                        uint64_t r_off = (m->gpu_dirty_off < m->alloc_sz) ? m->gpu_dirty_off : 0;
                        uint64_t r_end = (m->gpu_dirty_end > r_off && m->gpu_dirty_end <= m->alloc_sz)
                                             ? m->gpu_dirty_end : m->alloc_sz;
                        if (r_end > r_off) {
                            sess_sync_mem_slice(d, m, r_off, r_end - r_off, 0);
                        }
                        m->gpu_dirty = 0;
                        m->gpu_dirty_off = 0;
                        m->gpu_dirty_end = 0;
                    } else if (m->mem_type_idx < g_memprops.memoryTypeCount &&
                               !(g_memprops.memoryTypes[m->mem_type_idx].propertyFlags & 0x4U) &&
                               vk.InvalidateMappedMemoryRanges) {
                        struct { uint32_t sType; const void *pNext; VkDeviceMemory mem; VkDeviceSize off; VkDeviceSize sz; } mr = {
                            6, NULL, m->mem, 0, UINT64_MAX
                        };
                        (void)vk.InvalidateMappedMemoryRanges(d->dev, 1, &mr);
                    }
                }
            }
        }
        if (rc != 0) break;

        struct vgpu_ckpt_sess_hdr sh;
        memset(&sh, 0, sizeof(sh));
        sh.session_id = s->session_id;
        sh.next_id = s->next_id;
        for (int i = 0; i < VGPU_SESS_MAX_DEVS; i++) if (s->devs[i].in_use) sh.dev_count++;
        for (int i = 0; i < VGPU_SESS_MAX_SHADERS; i++) if (s->shaders[i].in_use && s->shaders[i].meta) sh.shader_count++;
        for (int i = 0; i < VGPU_SESS_MAX_DSLS; i++) if (s->dsls[i].in_use && s->dsls[i].meta) sh.dsl_count++;
        for (int i = 0; i < VGPU_SESS_MAX_PIPE_LAY; i++) if (s->pipe_layouts[i].in_use && s->pipe_layouts[i].meta) sh.pipe_layout_count++;
        for (int i = 0; i < VGPU_SESS_MAX_PIPES; i++) if (s->pipelines[i].in_use && s->pipelines[i].alive && s->pipelines[i].meta) sh.pipeline_count++;
        for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) if (s->mems[i].in_use) sh.mem_count++;
        for (int i = 0; i < VGPU_SESS_MAX_BUFS; i++) if (s->bufs[i].in_use) sh.buf_count++;
        for (int i = 0; i < VGPU_SESS_MAX_DESC_POOLS; i++) if (s->desc_pools[i].in_use && s->desc_pools[i].alive && s->desc_pools[i].meta) sh.desc_pool_count++;
        for (int i = 0; i < VGPU_SESS_MAX_DESC_SETS; i++) if (s->desc_sets[i].in_use && s->desc_sets[i].alive && s->desc_sets[i].meta) sh.desc_set_count++;
        for (int i = 0; i < VGPU_SESS_MAX_FENCES; i++) if (s->fences[i].in_use && s->fences[i].alive) sh.fence_count++;

        if (ckpt_write_all(fd, &sh, sizeof(sh)) != 0) { rc = -EIO; break; }

        // 1. Devices
        for (int i = 0; i < VGPU_SESS_MAX_DEVS && rc == 0; i++) {
            struct vgpu_sess_dev *d = &s->devs[i];
            if (!d->in_use) continue;
            struct vgpu_ckpt_dev_rec dr;
            memset(&dr, 0, sizeof(dr));
            dr.dev_id = d->id;
            dr.guest_qfam = d->guest_qfam;
            dr.queue_count = d->queue_count;
            dr.flags = d->dev_flags;
            dr.ext_count = d->ext_count;
            dr.ext_bytes = d->ext_bytes;
            if (ckpt_write_all(fd, &dr, sizeof(dr)) != 0 ||
                (dr.ext_bytes > 0 && ckpt_write_all(fd, d->ext_blob, dr.ext_bytes) != 0)) {
                rc = -EIO;
            }
        }
        // 2. Shaders (including alive==0 still ref'd by live pipelines!)
        for (int i = 0; i < VGPU_SESS_MAX_SHADERS && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->shaders[i];
            if (!o->in_use || !o->meta) continue;
            struct vgpu_shader_meta *sm = (struct vgpu_shader_meta *)o->meta;
            struct vgpu_ckpt_shader_rec sr;
            memset(&sr, 0, sizeof(sr));
            sr.shader_id = o->id;
            sr.dev_id = o->dev_id;
            sr.alive = (uint32_t)o->alive;
            sr.flags = sm->flags;
            sr.code_size = sm->code_size;
            if (ckpt_write_all(fd, &sr, sizeof(sr)) != 0 ||
                (sr.code_size > 0 && ckpt_write_all(fd, sm->code, sr.code_size) != 0)) {
                rc = -EIO;
            }
        }
        // 3. Descriptor Set Layouts (including alive==0 ref'd by layouts/desc sets!)
        for (int i = 0; i < VGPU_SESS_MAX_DSLS && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->dsls[i];
            if (!o->in_use || !o->meta) continue;
            struct vgpu_dsl_meta *dm = (struct vgpu_dsl_meta *)o->meta;
            struct vgpu_ckpt_dsl_rec dlr;
            memset(&dlr, 0, sizeof(dlr));
            dlr.dsl_id = o->id;
            dlr.dev_id = o->dev_id;
            dlr.alive = (uint32_t)o->alive;
            dlr.flags = dm->flags;
            dlr.binding_count = dm->binding_count;
            if (ckpt_write_all(fd, &dlr, sizeof(dlr)) != 0 ||
                (dlr.binding_count > 0 &&
                 ckpt_write_all(fd, dm->bindings, (size_t)dlr.binding_count * sizeof(struct vgpu_vk_dsl_binding)) != 0)) {
                rc = -EIO;
            }
        }
        // 4. Pipeline Layouts (including alive==0 ref'd by live pipelines!)
        for (int i = 0; i < VGPU_SESS_MAX_PIPE_LAY && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->pipe_layouts[i];
            if (!o->in_use || !o->meta) continue;
            struct vgpu_pipe_layout_meta *plm = (struct vgpu_pipe_layout_meta *)o->meta;
            struct vgpu_ckpt_pipe_layout_rec plr;
            memset(&plr, 0, sizeof(plr));
            plr.layout_id = o->id;
            plr.dev_id = o->dev_id;
            plr.alive = (uint32_t)o->alive;
            plr.flags = plm->flags;
            plr.set_layout_count = plm->set_layout_count;
            plr.push_const_range_count = plm->push_const_range_count;
            if (ckpt_write_all(fd, &plr, sizeof(plr)) != 0 ||
                (plr.set_layout_count > 0 &&
                 ckpt_write_all(fd, plm->set_layout_ids, (size_t)plr.set_layout_count * sizeof(uint64_t)) != 0) ||
                (plr.push_const_range_count > 0 &&
                 ckpt_write_all(fd, plm->push_ranges, (size_t)plr.push_const_range_count * sizeof(struct vgpu_vk_push_const_range)) != 0)) {
                rc = -EIO;
            }
        }
        // 5. Compute Pipelines
        for (int i = 0; i < VGPU_SESS_MAX_PIPES && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->pipelines[i];
            if (!o->in_use || !o->alive || !o->meta) continue;
            struct vgpu_pipeline_meta *pm = (struct vgpu_pipeline_meta *)o->meta;
            struct vgpu_ckpt_pipeline_rec pr;
            memset(&pr, 0, sizeof(pr));
            pr.pipeline_id = o->id;
            pr.dev_id = o->dev_id;
            pr.shader_id = pm->shader_id;
            pr.layout_id = pm->layout_id;
            pr.flags = pm->flags;
            pr.stage_flags = pm->stage_flags;
            pr.spec_map_count = pm->spec_map_count;
            pr.spec_data_size = pm->spec_data_size;
            memcpy(pr.entry_name, pm->entry_name, sizeof(pr.entry_name));
            if (ckpt_write_all(fd, &pr, sizeof(pr)) != 0 ||
                (pr.spec_map_count > 0 &&
                 ckpt_write_all(fd, pm->spec_map, (size_t)pr.spec_map_count * sizeof(struct vgpu_vk_spec_map_entry)) != 0) ||
                (pr.spec_data_size > 0 &&
                 ckpt_write_all(fd, pm->spec_data, pr.spec_data_size) != 0)) {
                rc = -EIO;
            }
        }
        // 6. Device Memories (zero-page bitmap + 64 KiB LZ4/RAW blocks)
        for (int i = 0; i < VGPU_SESS_MAX_MEMS && rc == 0; i++) {
            struct vgpu_sess_mem *m = &s->mems[i];
            if (!m->in_use) continue;
            struct vgpu_sess_dev *d = sess_find_dev(s, m->dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (ckpt_dump_one_mem(fd, s, d, m, &total_orig, &total_stored) != 0) {
                rc = -EIO;
                break;
            }
            total_mems++;
        }
        // 7. Buffers & Bindings
        for (int i = 0; i < VGPU_SESS_MAX_BUFS && rc == 0; i++) {
            struct vgpu_sess_buf *b = &s->bufs[i];
            if (!b->in_use) continue;
            struct vgpu_ckpt_buf_rec br;
            memset(&br, 0, sizeof(br));
            br.buf_id = b->id;
            br.dev_id = b->dev_id;
            br.size = b->size;
            br.bound_mem_id = b->mem_id;
            br.bound_mem_offset = b->mem_offset;
            br.usage = b->usage;
            br.sharing_mode = b->sharing_mode;
            br.flags = b->flags;
            if (ckpt_write_all(fd, &br, sizeof(br)) != 0) rc = -EIO;
        }
        // 8. Descriptor Pools
        for (int i = 0; i < VGPU_SESS_MAX_DESC_POOLS && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->desc_pools[i];
            if (!o->in_use || !o->alive || !o->meta) continue;
            struct vgpu_desc_pool_meta *dpm = (struct vgpu_desc_pool_meta *)o->meta;
            struct vgpu_ckpt_desc_pool_rec dpr;
            memset(&dpr, 0, sizeof(dpr));
            dpr.pool_id = o->id;
            dpr.dev_id = o->dev_id;
            dpr.flags = dpm->flags;
            dpr.max_sets = dpm->max_sets;
            dpr.pool_size_count = dpm->pool_size_count;
            if (ckpt_write_all(fd, &dpr, sizeof(dpr)) != 0 ||
                (dpr.pool_size_count > 0 &&
                 ckpt_write_all(fd, dpm->pool_sizes, (size_t)dpr.pool_size_count * sizeof(struct vgpu_vk_desc_pool_size)) != 0)) {
                rc = -EIO;
            }
        }
        // 9. Descriptor Sets & Writes
        for (int i = 0; i < VGPU_SESS_MAX_DESC_SETS && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->desc_sets[i];
            if (!o->in_use || !o->alive || !o->meta) continue;
            struct vgpu_desc_set_meta *dsm = (struct vgpu_desc_set_meta *)o->meta;
            struct vgpu_ckpt_desc_set_rec dsr;
            memset(&dsr, 0, sizeof(dsr));
            dsr.set_id = o->id;
            dsr.dev_id = o->dev_id;
            dsr.pool_id = o->parent_id;
            dsr.dsl_id = dsm->dsl_id;
            dsr.write_count = dsm->write_count;
            if (ckpt_write_all(fd, &dsr, sizeof(dsr)) != 0 ||
                (dsr.write_count > 0 &&
                 ckpt_write_all(fd, dsm->writes, (size_t)dsr.write_count * sizeof(struct vgpu_ckpt_desc_write_rec)) != 0)) {
                rc = -EIO;
            }
        }
        // 10. Fences (capture live signaled/unsignaled state after DeviceWaitIdle!)
        for (int i = 0; i < VGPU_SESS_MAX_FENCES && rc == 0; i++) {
            struct vgpu_sess_obj *o = &s->fences[i];
            if (!o->in_use || !o->alive) continue;
            struct vgpu_sess_dev *d = sess_find_dev(s, o->dev_id);
            uint32_t sig = 0;
            if (d && d->dev && o->handle) {
                VkResult fvr = vk.GetFenceStatus(d->dev, o->handle);
                if (fvr == VGPU_VK_SUCCESS) sig = 1U;
            }
            struct vgpu_ckpt_fence_rec fr;
            memset(&fr, 0, sizeof(fr));
            fr.fence_id = o->id;
            fr.dev_id = o->dev_id;
            fr.signaled = sig;
            if (ckpt_write_all(fd, &fr, sizeof(fr)) != 0) rc = -EIO;
        }
    }

    for (uint32_t si = 0; si < n_snap; si++) {
        pthread_mutex_unlock(&snap[si]->mu);
    }
    pthread_mutex_unlock(&g_sessions_mu);

    uint64_t final_size = 0;
    if (rc == 0) {
        off_t end_off = lseek(fd, 0, SEEK_CUR);
        if (end_off < (off_t)sizeof(hdr)) {
            rc = -EIO;
        } else {
            final_size = (uint64_t)end_off;
            hdr.total_vram_orig = total_orig;
            hdr.total_vram_stored = total_stored;
            hdr.payload_bytes = final_size - sizeof(hdr);
            hdr.crc32 = 0;
            if (ckpt_pwrite_all(fd, &hdr, sizeof(hdr), 0) != 0) {
                rc = -EIO;
            } else {
                uint32_t crc = 0;
                if (ckpt_file_crc32(fd, final_size, &crc) != 0) {
                    rc = -EIO;
                } else {
                    hdr.crc32 = crc;
                    if (ckpt_pwrite_all(fd, &hdr, sizeof(hdr), 0) != 0) rc = -EIO;
                }
            }
        }
    }

    close(fd);
    if (rc != 0) {
        unlink(tmp_path);
        return rc;
    }
    if (rename(tmp_path, out_path) != 0) {
        int e = -errno;
        unlink(tmp_path);
        return e;
    }
    if (stats_out) {
        memset(stats_out, 0, sizeof(*stats_out));
        stats_out->active_sessions = n_snap;
        stats_out->mem_count = total_mems;
        stats_out->total_vram_orig = total_orig;
        stats_out->img_bytes = final_size;
    }
    return 0;
}

// Allocate and populate a restored VkDeviceMemory (with zero-page scatter, LZ4 decode, and cache sync).
static int ckpt_restore_one_mem(int fd, struct vgpu_vk_session *sess, size_t host_ps,
                                uint64_t *orig_acc) {
    struct vgpu_ckpt_mem_rec rec;
    if (ckpt_read_all(fd, &rec, sizeof(rec)) != 0) return -EIO;
    if (rec.mem_id == 0 || rec.alloc_sz == 0 || rec.alloc_sz > VGPU_CKPT_MAX_IMG_BYTES) return -EINVAL;
    uint64_t exp_pages = (rec.alloc_sz + VGPU_CKPT_PAGE_SIZE - 1ULL) / VGPU_CKPT_PAGE_SIZE;
    if (exp_pages > 0x7FFFFFFFULL || rec.page_count != (uint32_t)exp_pages) return -EINVAL;
    uint32_t exp_bmp = (rec.page_count + 7U) / 8U;
    if (rec.bitmap_bytes != exp_bmp || rec.nonzero_pages > rec.page_count) return -EINVAL;
    if (rec.block_count > rec.nonzero_pages + 1U) return -EINVAL;

    struct vgpu_sess_dev *d = sess_find_dev(sess, rec.dev_id);
    if (!d || !d->dev) return -EINVAL;
    if (sess_find_mem(sess, rec.dev_id, rec.mem_id)) return -EEXIST;

    struct vgpu_sess_mem *ms = NULL;
    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) {
        if (!sess->mems[i].in_use) { ms = &sess->mems[i]; break; }
    }
    if (!ms) return -ENOMEM;

    uint8_t *bitmap = calloc(1, exp_bmp ? exp_bmp : 1U);
    if (!bitmap) return -ENOMEM;
    if (exp_bmp > 0 && ckpt_read_all(fd, bitmap, exp_bmp) != 0) {
        free(bitmap);
        return -EIO;
    }

    // Verify bitmap popcount matches rec.nonzero_pages and calculate exact expected non-zero bytes
    uint32_t pop = 0;
    uint64_t exp_nz_bytes = 0;
    for (uint32_t p = 0; p < rec.page_count; p++) {
        if (bitmap[p >> 3] & (1U << (p & 7U))) {
            pop++;
            uint64_t poff = (uint64_t)p * VGPU_CKPT_PAGE_SIZE;
            uint64_t plen = (rec.alloc_sz - poff < VGPU_CKPT_PAGE_SIZE)
                                ? (rec.alloc_sz - poff) : VGPU_CKPT_PAGE_SIZE;
            exp_nz_bytes += plen;
        }
    }
    if (pop != rec.nonzero_pages) {
        free(bitmap);
        return -EINVAL;
    }

    // Allocate host Vulkan VkDeviceMemory + backing DMA-BUF/memfd (enforcing global VRAM quota!)
    if (g_memprops.memoryTypeCount == 0) { free(bitmap); return -EINVAL; }
    uint32_t mtype = ckpt_remap_mem_type(rec.mem_type_idx, rec.orig_prop_flags);
    if (mtype >= g_memprops.memoryTypeCount) { free(bitmap); return -EINVAL; }
    uint32_t prop_flags = g_memprops.memoryTypes[mtype].propertyFlags;
    uint64_t charge = rec.alloc_sz;
    size_t mapped_sz = 0;
    if (prop_flags & 0x2U /* HOST_VISIBLE */) {
        if (rec.alloc_sz > (uint64_t)SIZE_MAX - host_ps) { free(bitmap); return -ENOMEM; }
        mapped_sz = ((size_t)rec.alloc_sz + host_ps - 1) & ~(host_ps - 1);
        charge = (uint64_t)mapped_sz;
    }
    if (!vram_try_reserve(charge)) {
        free(bitmap);
        return VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
    }
    uint64_t reserved_bytes = charge;

    uint32_t mflags = 0;
    int shm_fd = -1;
    void *host_shm_ptr = NULL;
    void *gpu_mapped_ptr = NULL;
    VkDeviceMemory hmem = 0;
    int is_dmabuf = 0;
    VkResult vr = VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;

    if (prop_flags & 0x2U) {
        const char *force_staged_env = getenv("VGPU_FORCE_STAGED");
        int force_staged = (force_staged_env && force_staged_env[0] == '1');
        // Path 1: DMA-BUF zero-copy
        if (!force_staged && g_has_dmabuf_ext && g_has_dma_heap && vk.GetMemoryFdPropertiesKHR) {
            int dfd = alloc_dma_buf(mapped_sz);
            if (dfd >= 0) {
                VkMemoryFdPropertiesKHR fdp = { .sType = VK_STYPE_MEMORY_FD_PROPS_KHR, .pNext = NULL, .memoryTypeBits = 0 };
                int imp_ok = 0;
                if (vk.GetMemoryFdPropertiesKHR(d->dev, VK_EXT_MEM_HANDLE_DMABUF_BIT, dfd, &fdp) == 0 &&
                    (fdp.memoryTypeBits & (1U << mtype))) {
                    int dup_fd = dup(dfd);
                    if (dup_fd >= 0) {
                        VkImportMemoryFdInfoKHR imp = {
                            .sType = VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR, .pNext = NULL,
                            .handleType = VK_EXT_MEM_HANDLE_DMABUF_BIT, .fd = dup_fd,
                        };
                        VkMemoryAllocateInfo ai = {
                            .sType = 5, .pNext = &imp,
                            .allocationSize = mapped_sz, .memoryTypeIndex = mtype,
                        };
                        vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
                        if (vr == 0 && hmem) {
                            shm_fd = dfd;
                            is_dmabuf = 1;
                            mflags = VGPU_MEM_FLAG_HAS_FD | VGPU_MEM_FLAG_ZERO_COPY;
                            imp_ok = 1;
                        } else {
                            close(dup_fd);
                        }
                    }
                }
                if (!imp_ok) close(dfd);
            }
        }
        // Path 2: VK_EXT_external_memory_host
        if (!force_staged && !hmem && g_has_ext_mem_host) {
            int mfd = vgpu_create_shm_fd(mapped_sz);
            void *mptr = (mfd >= 0) ? mmap(NULL, mapped_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0) : MAP_FAILED;
            if (mfd >= 0 && mptr != MAP_FAILED) {
                VkImportMemoryHostPointerInfoEXT ihp = {
                    .sType = VK_STYPE_IMPORT_MEMORY_HOST_PTR_EXT, .pNext = NULL,
                    .handleType = VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT, .pHostPointer = mptr,
                };
                VkMemoryAllocateInfo ai = {
                    .sType = 5, .pNext = &ihp,
                    .allocationSize = mapped_sz, .memoryTypeIndex = mtype,
                };
                vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
                if (vr == 0 && hmem) {
                    shm_fd = mfd;
                    host_shm_ptr = mptr;
                    mflags = VGPU_MEM_FLAG_HAS_FD | VGPU_MEM_FLAG_ZERO_COPY;
                } else {
                    munmap(mptr, mapped_sz);
                    close(mfd);
                }
            } else {
                if (mptr != MAP_FAILED) munmap(mptr, mapped_sz);
                if (mfd >= 0) close(mfd);
            }
        }
        // Path 3: Universal staged memfd fallback
        if (!hmem) {
            if (!vram_try_reserve(rec.alloc_sz)) {
                vram_release(reserved_bytes);
                free(bitmap);
                return VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
            }
            reserved_bytes += rec.alloc_sz;
            VkMemoryAllocateInfo ai = {
                .sType = 5, .pNext = NULL,
                .allocationSize = rec.alloc_sz, .memoryTypeIndex = mtype,
            };
            vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
            if (vr != 0 || !hmem) {
                vram_release(reserved_bytes);
                free(bitmap);
                return (vr != 0) ? vr : VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
            }
            shm_fd = vgpu_create_shm_fd(mapped_sz);
            if (shm_fd >= 0) {
                host_shm_ptr = mmap(NULL, mapped_sz, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
                if (host_shm_ptr == MAP_FAILED) host_shm_ptr = NULL;
            }
            if (shm_fd < 0 || !host_shm_ptr ||
                vk.MapMemory(d->dev, hmem, 0, rec.alloc_sz, 0, &gpu_mapped_ptr) != 0 ||
                !gpu_mapped_ptr) {
                if (gpu_mapped_ptr) vk.UnmapMemory(d->dev, hmem);
                if (host_shm_ptr) munmap(host_shm_ptr, mapped_sz);
                if (shm_fd >= 0) close(shm_fd);
                vk.FreeMemory(d->dev, hmem, NULL);
                vram_release(reserved_bytes);
                free(bitmap);
                return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            mflags |= VGPU_MEM_FLAG_HAS_FD;
        }
    } else {
        VkMemoryAllocateInfo ai = {
            .sType = 5, .pNext = NULL,
            .allocationSize = rec.alloc_sz, .memoryTypeIndex = mtype,
        };
        vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
        if (vr != 0 || !hmem) {
            vram_release(reserved_bytes);
            free(bitmap);
            return (vr != 0) ? vr : VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    }

    // Install into session immediately so any rollback via sess_cleanup frees everything cleanly!
    ms->in_use = 1;
    ms->id = rec.mem_id;
    ms->dev_id = d->id;
    ms->mem = hmem;
    ms->alloc_sz = rec.alloc_sz;
    ms->vk_alloc_sz = rec.alloc_sz;
    ms->charged_bytes = reserved_bytes;
    ms->mapped_sz = mapped_sz;
    ms->shm_fd = shm_fd;
    ms->host_shm_ptr = host_shm_ptr;
    ms->gpu_mapped_ptr = gpu_mapped_ptr;
    ms->mem_flags = mflags;
    ms->mem_type_idx = mtype;
    ms->is_dmabuf = is_dmabuf;
    ms->is_coherent = (prop_flags & 0x4U) ? 1U : 0U;
    ms->guest_mapped = (prop_flags & 0x2U) ? 1U : 0U;
    ms->host_dirty = 0U;
    ms->gpu_dirty = 0U;
    ms->dmabuf_cpu_synced = is_dmabuf ? 1U : 0U;
    ms->pool_fd_held = 0U;
    sess->allocated_bytes += reserved_bytes;

    // Decode zero-page bitmap + LZ4/RAW blocks directly into target VRAM
    uint8_t *blk_in = malloc(VGPU_CKPT_BLOCK_SIZE);
    uint8_t *blk_raw = malloc(VGPU_CKPT_BLOCK_SIZE);
    if (!blk_in || !blk_raw) {
        free(bitmap); free(blk_in); free(blk_raw);
        return -ENOMEM;
    }

    int rc = 0;
    uint8_t *dst_base = NULL;
    void *dmabuf_map = NULL;
    struct ckpt_devlocal_stage dl_st;
    int dl_active = 0;
    VkBuffer dl_alias = 0;

    if (ms->is_dmabuf && ms->shm_fd >= 0) {
        if (ms->mapped_sz < rec.alloc_sz) {
            rc = -EINVAL;
        } else {
            struct dma_buf_sync_data sd_start = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE };
            (void)ioctl(ms->shm_fd, DMA_BUF_IOCTL_SYNC, &sd_start);
            dmabuf_map = mmap(NULL, ms->mapped_sz, PROT_READ | PROT_WRITE, MAP_SHARED, ms->shm_fd, 0);
            if (dmabuf_map == MAP_FAILED) {
                dmabuf_map = NULL;
                rc = -EIO;
            } else {
                memset(dmabuf_map, 0, (size_t)rec.alloc_sz);
                dst_base = (uint8_t *)dmabuf_map;
            }
        }
    } else if (ms->host_shm_ptr != NULL) {
        if (ms->mapped_sz < rec.alloc_sz) {
            rc = -EINVAL;
        } else {
            memset(ms->host_shm_ptr, 0, (size_t)rec.alloc_sz);
            dst_base = (uint8_t *)ms->host_shm_ptr;
        }
    } else {
        if (ckpt_stage_init(&dl_st, d, (size_t)rec.alloc_sz) != 0) {
            rc = -ENOMEM;
        } else {
            dl_active = 1;
            if (ckpt_create_alias_buf(d, ms, 0x2U /* TRANSFER_DST */, &dl_alias) != 0) {
                rc = -EIO;
            }
        }
    }

    // Stream blocks and scatter non-zero pages (for DEVICE_LOCAL, upload per 4 MiB window!)
    if (rc == 0 && dst_base != NULL) {
        uint32_t cur_page = 0;
        uint64_t decoded_total = 0;
        for (uint32_t bi = 0; bi < rec.block_count && rc == 0; bi++) {
            struct vgpu_ckpt_blk_hdr bh;
            if (ckpt_read_all(fd, &bh, sizeof(bh)) != 0) { rc = -EIO; break; }
            if (bh.raw_len == 0 || bh.raw_len > VGPU_CKPT_BLOCK_SIZE ||
                bh.stored_len == 0 || bh.stored_len > VGPU_CKPT_BLOCK_SIZE) {
                rc = -EINVAL;
                break;
            }
            if (decoded_total + bh.raw_len > exp_nz_bytes) { rc = -EINVAL; break; }
            if (bh.codec == VGPU_CKPT_CODEC_RAW) {
                if (bh.stored_len != bh.raw_len || ckpt_read_all(fd, blk_raw, bh.raw_len) != 0) {
                    rc = -EINVAL;
                    break;
                }
            } else if (bh.codec == VGPU_CKPT_CODEC_LZ4) {
                if (ckpt_read_all(fd, blk_in, bh.stored_len) != 0 ||
                    vgpu_lz4_decompress_block(blk_in, bh.stored_len, blk_raw, bh.raw_len) != 0) {
                    rc = -EINVAL;
                    break;
                }
            } else {
                rc = -EINVAL;
                break;
            }
            uint32_t off_in_blk = 0;
            while (off_in_blk < bh.raw_len) {
                while (cur_page < rec.page_count && !(bitmap[cur_page >> 3] & (1U << (cur_page & 7U)))) {
                    cur_page++;
                }
                if (cur_page >= rec.page_count) { rc = -EINVAL; break; }
                uint64_t poff = (uint64_t)cur_page * VGPU_CKPT_PAGE_SIZE;
                uint32_t plen = (uint32_t)((rec.alloc_sz - poff < VGPU_CKPT_PAGE_SIZE)
                                               ? (rec.alloc_sz - poff) : VGPU_CKPT_PAGE_SIZE);
                if (off_in_blk + plen > bh.raw_len) { rc = -EINVAL; break; }
                memcpy(dst_base + poff, blk_raw + off_in_blk, plen);
                off_in_blk += plen;
                cur_page++;
            }
            decoded_total += bh.raw_len;
        }
        if (rc == 0 && decoded_total != exp_nz_bytes) rc = -EINVAL;
    } else if (rc == 0 && dl_active && dl_alias) {
        // DEVICE_LOCAL streaming upload: zero-initialize staging window, scatter pages belonging to window, copy!
        uint64_t win_off = 0;
        size_t win_len = (rec.alloc_sz > dl_st.cap) ? dl_st.cap : (size_t)rec.alloc_sz;
        memset(dl_st.stage_ptr, 0, win_len);

        uint32_t cur_page = 0;
        uint64_t decoded_total = 0;
        for (uint32_t bi = 0; bi < rec.block_count && rc == 0; bi++) {
            struct vgpu_ckpt_blk_hdr bh;
            if (ckpt_read_all(fd, &bh, sizeof(bh)) != 0) { rc = -EIO; break; }
            if (bh.raw_len == 0 || bh.raw_len > VGPU_CKPT_BLOCK_SIZE ||
                bh.stored_len == 0 || bh.stored_len > VGPU_CKPT_BLOCK_SIZE ||
                decoded_total + bh.raw_len > exp_nz_bytes) {
                rc = -EINVAL;
                break;
            }
            if (bh.codec == VGPU_CKPT_CODEC_RAW) {
                if (bh.stored_len != bh.raw_len || ckpt_read_all(fd, blk_raw, bh.raw_len) != 0) {
                    rc = -EINVAL;
                    break;
                }
            } else if (bh.codec == VGPU_CKPT_CODEC_LZ4) {
                if (ckpt_read_all(fd, blk_in, bh.stored_len) != 0 ||
                    vgpu_lz4_decompress_block(blk_in, bh.stored_len, blk_raw, bh.raw_len) != 0) {
                    rc = -EINVAL;
                    break;
                }
            } else {
                rc = -EINVAL;
                break;
            }
            uint32_t off_in_blk = 0;
            while (off_in_blk < bh.raw_len && rc == 0) {
                while (cur_page < rec.page_count && !(bitmap[cur_page >> 3] & (1U << (cur_page & 7U)))) {
                    cur_page++;
                }
                if (cur_page >= rec.page_count) { rc = -EINVAL; break; }
                uint64_t poff = (uint64_t)cur_page * VGPU_CKPT_PAGE_SIZE;
                uint32_t plen = (uint32_t)((rec.alloc_sz - poff < VGPU_CKPT_PAGE_SIZE)
                                               ? (rec.alloc_sz - poff) : VGPU_CKPT_PAGE_SIZE);
                if (off_in_blk + plen > bh.raw_len) { rc = -EINVAL; break; }
                // Advance staging windows up to poff (uploading completed zero/mixed windows!)
                while (poff >= win_off + win_len) {
                    if (ckpt_stage_copy_chunk(&dl_st, dl_alias, win_off, win_len, 1) != 0) {
                        rc = -EIO;
                        break;
                    }
                    win_off += win_len;
                    win_len = (rec.alloc_sz - win_off > dl_st.cap) ? dl_st.cap : (size_t)(rec.alloc_sz - win_off);
                    memset(dl_st.stage_ptr, 0, win_len);
                }
                if (rc != 0) break;
                memcpy((uint8_t *)dl_st.stage_ptr + (poff - win_off), blk_raw + off_in_blk, plen);
                off_in_blk += plen;
                cur_page++;
            }
            decoded_total += bh.raw_len;
        }
        if (rc == 0 && decoded_total != exp_nz_bytes) rc = -EINVAL;
        // Flush current and any remaining all-zero trailing windows to DEVICE_LOCAL!
        while (rc == 0 && win_off < rec.alloc_sz) {
            if (ckpt_stage_copy_chunk(&dl_st, dl_alias, win_off, win_len, 1) != 0) {
                rc = -EIO;
                break;
            }
            win_off += win_len;
            if (win_off < rec.alloc_sz) {
                win_len = (rec.alloc_sz - win_off > dl_st.cap) ? dl_st.cap : (size_t)(rec.alloc_sz - win_off);
                memset(dl_st.stage_ptr, 0, win_len);
            }
        }
    }

    // Explicit ARM64 / DMA-BUF / non-coherent Vulkan cache flush after writing restored bytes!
    if (dmabuf_map) {
        munmap(dmabuf_map, ms->mapped_sz);
        struct dma_buf_sync_data sd_end = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE };
        (void)ioctl(ms->shm_fd, DMA_BUF_IOCTL_SYNC, &sd_end);
        struct dma_buf_sync_data sd_cpu = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };
        (void)ioctl(ms->shm_fd, DMA_BUF_IOCTL_SYNC, &sd_cpu);
    } else if (rc == 0 && ms->host_shm_ptr && ms->gpu_mapped_ptr && !(ms->mem_flags & VGPU_MEM_FLAG_ZERO_COPY)) {
        memcpy(ms->gpu_mapped_ptr, ms->host_shm_ptr, (size_t)rec.alloc_sz);
        if (!(prop_flags & 0x4U /* HOST_COHERENT */) && vk.FlushMappedMemoryRanges) {
            struct { uint32_t sType; const void *pNext; VkDeviceMemory mem; VkDeviceSize off; VkDeviceSize sz; } mr = {
                6, NULL, ms->mem, 0, UINT64_MAX
            };
            (void)vk.FlushMappedMemoryRanges(d->dev, 1, &mr);
        }
    }
    if (dl_alias) vk.DestroyBuffer(d->dev, dl_alias, NULL);
    if (dl_active) ckpt_stage_destroy(&dl_st);

    free(bitmap);
    free(blk_in);
    free(blk_raw);
    if (rc == 0 && orig_acc) *orig_acc += rec.alloc_sz;
    return rc;
}

// Replay an entire ckpt_gpu.img into detached STAGED_REPLAY sessions.
// Strictly verifies full CRC-32 before allocating ANY Vulkan object, and atomically rolls back
// ALL created sessions (including g_total_vram_bytes quota) on any partial failure!
static int vgpu_ckpt_restore_replay(const char *in_path, struct vgpu_ctl_stats_resp *stats_out) {
    if (!in_path || in_path[0] != '/') return -EINVAL;
    int fd = open(in_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_size < (off_t)sizeof(struct vgpu_ckpt_hdr) ||
        (uint64_t)fst.st_size > VGPU_CKPT_MAX_IMG_BYTES) {
        close(fd);
        return -EINVAL;
    }
    uint64_t file_sz = (uint64_t)fst.st_size;

    struct vgpu_ckpt_hdr hdr;
    if (ckpt_read_all(fd, &hdr, sizeof(hdr)) != 0) {
        close(fd);
        return -EIO;
    }
    if (memcmp(hdr.magic, VGPU_CKPT_MAGIC_STR, 8) != 0 ||
        hdr.version != VGPU_CKPT_VERSION ||
        hdr.session_count > VGPU_CKPT_MAX_SESSIONS ||
        hdr.payload_bytes != file_sz - sizeof(hdr)) {
        close(fd);
        return -EINVAL;
    }
    // Verify full-file CRC-32 BEFORE creating a single Vulkan object!
    uint32_t calc_crc = 0;
    if (ckpt_file_crc32(fd, file_sz, &calc_crc) != 0 || calc_crc != hdr.crc32) {
        close(fd);
        return -EBADMSG;
    }
    if (lseek(fd, (off_t)sizeof(hdr), SEEK_SET) != (off_t)sizeof(hdr)) {
        close(fd);
        return -EIO;
    }

    size_t host_ps = (size_t)sysconf(_SC_PAGESIZE);
    if (host_ps < 4096U) host_ps = 4096U;

    struct vgpu_vk_session *created[VGPU_CKPT_MAX_SESSIONS];
    uint32_t created_cnt = 0;
    uint32_t total_mems = 0;
    uint64_t total_orig = 0;
    int rc = 0;

    for (uint32_t si = 0; si < hdr.session_count && rc == 0; si++) {
        struct vgpu_ckpt_sess_hdr sh;
        if (ckpt_read_all(fd, &sh, sizeof(sh)) != 0) { rc = -EIO; break; }
        if (sh.session_id == 0 ||
            sh.dev_count > VGPU_SESS_MAX_DEVS ||
            sh.shader_count > VGPU_SESS_MAX_SHADERS ||
            sh.dsl_count > VGPU_SESS_MAX_DSLS ||
            sh.pipe_layout_count > VGPU_SESS_MAX_PIPE_LAY ||
            sh.pipeline_count > VGPU_SESS_MAX_PIPES ||
            sh.mem_count > VGPU_SESS_MAX_MEMS ||
            sh.buf_count > VGPU_SESS_MAX_BUFS ||
            sh.desc_pool_count > VGPU_SESS_MAX_DESC_POOLS ||
            sh.desc_set_count > VGPU_SESS_MAX_DESC_SETS ||
            sh.fence_count > VGPU_SESS_MAX_FENCES) {
            rc = -EINVAL;
            break;
        }

        struct vgpu_vk_session *sess = calloc(1, sizeof(*sess));
        if (!sess) { rc = -ENOMEM; break; }
        pthread_mutex_init(&sess->mu, NULL);
        sess->session_id = sh.session_id;
        sess->state = VGPU_SESS_STATE_STAGED_REPLAY;
        sess->next_id = sh.next_id ? sh.next_id : 1ULL;
        for (int mi = 0; mi < VGPU_SESS_MAX_MEMS; mi++) sess->mems[mi].shm_fd = -1;
        created[created_cnt++] = sess;

        // 1. Replay Devices
        for (uint32_t i = 0; i < sh.dev_count && rc == 0; i++) {
            struct vgpu_ckpt_dev_rec dr;
            if (ckpt_read_all(fd, &dr, sizeof(dr)) != 0) { rc = -EIO; break; }
            if (dr.dev_id == 0 || dr.ext_bytes > VGPU_CKPT_MAX_EXTS_BYTES || dr.ext_count > 58U) {
                rc = -EINVAL; break;
            }
            if (sess_find_dev(sess, dr.dev_id)) { rc = -EEXIST; break; }
            char *eb = NULL;
            if (dr.ext_bytes > 0) {
                eb = malloc(dr.ext_bytes);
                if (!eb || ckpt_read_all(fd, eb, dr.ext_bytes) != 0) {
                    free(eb); rc = -EIO; break;
                }
            }
            const char *exts[64];
            uint32_t ext_cnt = 0;
            size_t off = 0;
            for (uint32_t e = 0; e < dr.ext_count && ext_cnt < 58 && off < dr.ext_bytes; e++) {
                const char *nm = eb + off;
                size_t rem = dr.ext_bytes - off;
                size_t nl = strnlen(nm, rem);
                if (nl >= rem) break;
                if (nl > 0 && vgpu_vk_ext_allowed(nm)) exts[ext_cnt++] = nm;
                off += nl + 1;
            }
            const char *zc_exts[4];
            uint32_t zc_cnt = 0;
            if (g_has_dmabuf_ext && g_has_dma_heap) {
                zc_exts[zc_cnt++] = "VK_KHR_external_memory";
                zc_exts[zc_cnt++] = "VK_KHR_external_memory_fd";
                zc_exts[zc_cnt++] = "VK_EXT_external_memory_dma_buf";
            } else if (g_has_ext_mem_host) {
                zc_exts[zc_cnt++] = "VK_KHR_external_memory";
                zc_exts[zc_cnt++] = "VK_EXT_external_memory_host";
            }
            for (uint32_t z = 0; z < zc_cnt && ext_cnt < 64; z++) {
                int dup_e = 0;
                for (uint32_t k = 0; k < ext_cnt; k++) {
                    if (strcmp(exts[k], zc_exts[z]) == 0) { dup_e = 1; break; }
                }
                if (!dup_e) exts[ext_cnt++] = zc_exts[z];
            }
            uint32_t hqfam = vgpu_vk_map_guest_qfam(dr.guest_qfam);
            float prio = 1.0f;
            VkDeviceQueueCreateInfo dqci = { .sType = 2, .queueFamilyIndex = hqfam, .queueCount = 1, .pQueuePriorities = &prio };
            struct vgpu_vk_phys_feats_resp hf;
            vgpu_vk_fill_phys_feats(&hf);
            struct { uint32_t sType; void *pNext; uint32_t sb16, u16, pc16, io16; } df16 = {
                VGPU_STYPE_PHYS_DEV_16BIT_STORAGE_FEATURES, NULL,
                hf.storage_buf_16bit, hf.uniform_storage_16bit, hf.push_const_16bit, hf.io_16bit
            };
            struct { uint32_t sType; void *pNext; uint32_t sb8, u8, pc8; } df8 = {
                VGPU_STYPE_PHYS_DEV_8BIT_STORAGE_FEATURES, NULL,
                hf.storage_buf_8bit, hf.uniform_storage_8bit, hf.push_const_8bit
            };
            struct { uint32_t sType; void *pNext; uint32_t fp16, i8; } dffi = {
                VGPU_STYPE_PHYS_DEV_FLOAT16_INT8_FEATURES, NULL,
                hf.shader_float16, hf.shader_int8
            };
            struct { uint32_t sType; void *pNext; uint32_t ctrl, full; } dfsg = {
                VGPU_STYPE_PHYS_DEV_SUBGROUP_SIZE_CTRL_FEAT, NULL,
                hf.subgroup_size_control, hf.compute_full_subgroups
            };
            void *dchain = NULL;
            if (hf.has_16bit_storage && (hf.storage_buf_16bit || hf.uniform_storage_16bit || hf.push_const_16bit)) {
                df16.pNext = dchain; dchain = &df16;
            }
            if (hf.has_8bit_storage && (hf.storage_buf_8bit || hf.uniform_storage_8bit || hf.push_const_8bit)) {
                df8.pNext = dchain; dchain = &df8;
            }
            if (hf.has_fp16_int8 && (hf.shader_float16 || hf.shader_int8)) {
                dffi.pNext = dchain; dchain = &dffi;
            }
            if (hf.has_subgroup_size_ctrl && (hf.subgroup_size_control || hf.compute_full_subgroups)) {
                dfsg.pNext = dchain; dchain = &dfsg;
            }
            VkDeviceCreateInfo dci = {
                .sType = 3, .pNext = dchain, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dqci,
                .enabledExtensionCount = ext_cnt, .ppEnabledExtensionNames = ext_cnt ? exts : NULL,
                .pEnabledFeatures = hf.raw_features,
            };
            VkDevice hdev = NULL;
            VkResult vr = vk.CreateDevice(g_phys, &dci, NULL, &hdev);
            if (vr != 0 || !hdev) {
                dci.pNext = NULL; dci.pEnabledFeatures = NULL;
                vr = vk.CreateDevice(g_phys, &dci, NULL, &hdev);
            }
            if (vr != 0 || !hdev) { free(eb); rc = (vr < 0) ? vr : -EIO; break; }
            VkQueue hq = NULL;
            vk.GetDeviceQueue(hdev, hqfam, 0, &hq);
            VkCommandPool rpool = 0;
            VkCommandPoolCreateInfo cpci = { .sType = 39, .pNext = NULL, .flags = 2, .queueFamilyIndex = hqfam };
            if (vk.CreateCommandPool(hdev, &cpci, NULL, &rpool) != 0 || !rpool) {
                vk.DestroyDevice(hdev, NULL);
                free(eb);
                rc = -ENOMEM;
                break;
            }
            struct vgpu_sess_dev *slot = &sess->devs[i];
            slot->in_use = 1;
            slot->id = dr.dev_id;
            slot->dev = hdev;
            slot->queue = hq;
            slot->replay_pool = rpool;
            slot->host_qfam = hqfam;
            slot->guest_qfam = dr.guest_qfam;
            slot->queue_count = dr.queue_count ? dr.queue_count : 1U;
            slot->dev_flags = dr.flags;
            slot->ext_count = dr.ext_count;
            slot->ext_bytes = dr.ext_bytes;
            slot->ext_blob = eb;
        }

        // 2. Replay Shaders (temporarily instantiate even alive==0 so dependent pipelines can compile!)
        for (uint32_t i = 0; i < sh.shader_count && rc == 0; i++) {
            struct vgpu_ckpt_shader_rec sr;
            if (ckpt_read_all(fd, &sr, sizeof(sr)) != 0) { rc = -EIO; break; }
            if (sr.shader_id == 0 || sr.code_size == 0 || (sr.code_size & 3U) != 0 ||
                sr.code_size > VGPU_CKPT_MAX_SPV_BYTES) {
                rc = -EINVAL; break;
            }
            struct vgpu_sess_dev *d = sess_find_dev(sess, sr.dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->shaders, VGPU_SESS_MAX_SHADERS, d->id, sr.shader_id)) {
                rc = -EEXIST; break;
            }
            if (!vram_try_reserve(sr.code_size)) {
                rc = VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY; break;
            }
            uint32_t *code = malloc(sr.code_size);
            if (!code || ckpt_read_all(fd, code, sr.code_size) != 0) {
                free(code); vram_release(sr.code_size); rc = -EIO; break;
            }
            VkShaderModuleCreateInfo ci = { .sType = 16, .pNext = NULL, .flags = sr.flags, .codeSize = sr.code_size, .pCode = code };
            VkShaderModule sm = 0;
            VkResult vr = vk.CreateShaderModule(d->dev, &ci, NULL, &sm);
            if (vr != 0 || !sm) { free(code); vram_release(sr.code_size); rc = (vr < 0) ? vr : -EINVAL; break; }
            struct vgpu_shader_meta *smeta = calloc(1, sizeof(*smeta));
            if (!smeta) { vk.DestroyShaderModule(d->dev, sm, NULL); free(code); vram_release(sr.code_size); rc = -ENOMEM; break; }
            smeta->flags = sr.flags;
            smeta->code_size = sr.code_size;
            smeta->code = code;
            vgpu_spv_analyze_access(code, (size_t)sr.code_size / 4U, &smeta->access_map);
            struct vgpu_sess_obj *slot = &sess->shaders[i];
            slot->in_use = 1;
            slot->alive = sr.alive ? 1 : 0;
            slot->refcnt = sr.alive ? 1U : 0U;
            slot->id = sr.shader_id;
            slot->dev_id = d->id;
            slot->parent_id = sr.code_size;
            slot->handle = sm;
            slot->meta = smeta;
        }

        // 3. Replay Descriptor Set Layouts (temporarily instantiate even alive==0)
        for (uint32_t i = 0; i < sh.dsl_count && rc == 0; i++) {
            struct vgpu_ckpt_dsl_rec dlr;
            if (ckpt_read_all(fd, &dlr, sizeof(dlr)) != 0) { rc = -EIO; break; }
            if (dlr.dsl_id == 0 || dlr.binding_count > VGPU_DSL_MAX_BINDINGS) { rc = -EINVAL; break; }
            struct vgpu_sess_dev *d = sess_find_dev(sess, dlr.dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->dsls, VGPU_SESS_MAX_DSLS, d->id, dlr.dsl_id)) {
                rc = -EEXIST; break;
            }
            struct vgpu_vk_dsl_binding *gb = NULL;
            VkDescriptorSetLayoutBinding bds[VGPU_DSL_MAX_BINDINGS];
            struct vgpu_sess_dsl_meta dmeta_s;
            memset(&dmeta_s, 0, sizeof(dmeta_s));
            if (dlr.binding_count > 0) {
                gb = malloc((size_t)dlr.binding_count * sizeof(*gb));
                if (!gb || ckpt_read_all(fd, gb, (size_t)dlr.binding_count * sizeof(*gb)) != 0) {
                    free(gb); rc = -EIO; break;
                }
                uint64_t seen_bindings = 0;
                for (uint32_t b = 0; b < dlr.binding_count; b++) {
                    if (gb[b].binding >= VGPU_DSL_MAX_BINDINGS ||
                        (seen_bindings & (1ULL << gb[b].binding)) != 0 ||
                        gb[b].descriptor_count == 0 || gb[b].descriptor_count > 64U ||
                        (gb[b].descriptor_type != 6U && gb[b].descriptor_type != 7U &&
                         gb[b].descriptor_type != 8U && gb[b].descriptor_type != 9U)) {
                        rc = -EINVAL;
                        break;
                    }
                    seen_bindings |= (1ULL << gb[b].binding);
                    bds[b] = (VkDescriptorSetLayoutBinding){
                        .binding = gb[b].binding, .descriptorType = gb[b].descriptor_type,
                        .descriptorCount = gb[b].descriptor_count, .stageFlags = gb[b].stage_flags,
                        .pImmutableSamplers = NULL,
                    };
                    dmeta_s.ents[b].binding = gb[b].binding;
                    dmeta_s.ents[b].descriptor_type = gb[b].descriptor_type;
                    dmeta_s.ents[b].descriptor_count = gb[b].descriptor_count;
                }
                if (rc != 0) { free(gb); break; }
            }
            dmeta_s.count = dlr.binding_count;
            for (uint32_t b = 1; b < dmeta_s.count; b++) {
                struct vgpu_dsl_schema_ent key = dmeta_s.ents[b];
                uint32_t j = b;
                while (j > 0 && dmeta_s.ents[j - 1].binding > key.binding) {
                    dmeta_s.ents[j] = dmeta_s.ents[j - 1];
                    j--;
                }
                dmeta_s.ents[j] = key;
            }
            VkDescriptorSetLayoutCreateInfo ci = {
                .sType = 32, .pNext = NULL, .flags = dlr.flags,
                .bindingCount = dlr.binding_count, .pBindings = dlr.binding_count ? bds : NULL,
            };
            VkDescriptorSetLayout dsl = 0;
            VkResult vr = vk.CreateDescriptorSetLayout(d->dev, &ci, NULL, &dsl);
            if (vr != 0 || !dsl) { free(gb); rc = (vr < 0) ? vr : -EINVAL; break; }
            struct vgpu_dsl_meta *dmeta = calloc(1, sizeof(*dmeta));
            if (!dmeta) { vk.DestroyDescriptorSetLayout(d->dev, dsl, NULL); free(gb); rc = -ENOMEM; break; }
            dmeta->flags = dlr.flags;
            dmeta->binding_count = dlr.binding_count;
            dmeta->bindings = gb;
            struct vgpu_sess_obj *slot = &sess->dsls[i];
            slot->in_use = 1;
            slot->alive = dlr.alive ? 1 : 0;
            slot->refcnt = dlr.alive ? 1U : 0U;
            slot->id = dlr.dsl_id;
            slot->dev_id = d->id;
            slot->handle = dsl;
            slot->meta = dmeta;
            sess->dsl_meta[i] = dmeta_s;
        }

        // 4. Replay Pipeline Layouts (referencing dsls via sess_find_obj_any + bumping refcnt!)
        for (uint32_t i = 0; i < sh.pipe_layout_count && rc == 0; i++) {
            struct vgpu_ckpt_pipe_layout_rec plr;
            if (ckpt_read_all(fd, &plr, sizeof(plr)) != 0) { rc = -EIO; break; }
            if (plr.layout_id == 0 ||
                plr.set_layout_count > g_max_bound_sets ||
                plr.set_layout_count > VGPU_PL_MAX_SETS ||
                plr.push_const_range_count > VGPU_PL_MAX_PCRS) {
                rc = -EINVAL; break;
            }
            struct vgpu_sess_dev *d = sess_find_dev(sess, plr.dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, d->id, plr.layout_id)) {
                rc = -EEXIST; break;
            }
            uint64_t gdsl_ids[VGPU_PL_MAX_SETS];
            struct vgpu_vk_push_const_range gpcrs[VGPU_PL_MAX_PCRS];
            if (plr.set_layout_count > 0 &&
                ckpt_read_all(fd, gdsl_ids, (size_t)plr.set_layout_count * sizeof(uint64_t)) != 0) {
                rc = -EIO; break;
            }
            if (plr.push_const_range_count > 0 &&
                ckpt_read_all(fd, gpcrs, (size_t)plr.push_const_range_count * sizeof(*gpcrs)) != 0) {
                rc = -EIO; break;
            }
            VkDescriptorSetLayout hdsls[VGPU_PL_MAX_SETS];
            struct vgpu_sess_obj *dsl_objs[VGPU_PL_MAX_SETS];
            struct vgpu_sess_pl_meta pmeta;
            memset(&pmeta, 0, sizeof(pmeta));
            for (uint32_t k = 0; k < plr.set_layout_count; k++) {
                struct vgpu_sess_obj *lo = sess_find_obj_any(sess->dsls, VGPU_SESS_MAX_DSLS, d->id, gdsl_ids[k]);
                if (!lo || !lo->handle) { rc = -EINVAL; break; }
                hdsls[k] = lo->handle;
                dsl_objs[k] = lo;
                pmeta.dsl_ids[k] = gdsl_ids[k];
            }
            if (rc != 0) break;
            VkPushConstantRange pcrs[VGPU_PL_MAX_PCRS];
            for (uint32_t k = 0; k < plr.push_const_range_count; k++) {
                if (gpcrs[k].size == 0 || (gpcrs[k].offset & 3U) != 0 || (gpcrs[k].size & 3U) != 0 ||
                    gpcrs[k].size > g_max_push_const_sz ||
                    gpcrs[k].offset > g_max_push_const_sz - gpcrs[k].size) {
                    rc = -EINVAL;
                    break;
                }
                pcrs[k] = (VkPushConstantRange){
                    .stageFlags = gpcrs[k].stage_flags, .offset = gpcrs[k].offset, .size = gpcrs[k].size,
                };
                pmeta.pcrs[k].stage_flags = gpcrs[k].stage_flags;
                pmeta.pcrs[k].offset = gpcrs[k].offset;
                pmeta.pcrs[k].size = gpcrs[k].size;
            }
            if (rc != 0) break;
            pmeta.set_count = plr.set_layout_count;
            pmeta.pcr_count = plr.push_const_range_count;
            VkPipelineLayoutCreateInfo ci = {
                .sType = 30, .pNext = NULL, .flags = plr.flags,
                .setLayoutCount = plr.set_layout_count, .pSetLayouts = plr.set_layout_count ? hdsls : NULL,
                .pushConstantRangeCount = plr.push_const_range_count,
                .pPushConstantRanges = plr.push_const_range_count ? pcrs : NULL,
            };
            VkPipelineLayout pl = 0;
            VkResult vr = vk.CreatePipelineLayout(d->dev, &ci, NULL, &pl);
            if (vr != 0 || !pl) { rc = (vr < 0) ? vr : -EINVAL; break; }
            struct vgpu_pipe_layout_meta *plm = calloc(1, sizeof(*plm));
            if (!plm) { vk.DestroyPipelineLayout(d->dev, pl, NULL); rc = -ENOMEM; break; }
            plm->flags = plr.flags;
            plm->set_layout_count = plr.set_layout_count;
            for (uint32_t k = 0; k < plr.set_layout_count; k++) {
                plm->set_layout_ids[k] = gdsl_ids[k];
                dsl_objs[k]->refcnt++;
            }
            plm->push_const_range_count = plr.push_const_range_count;
            for (uint32_t k = 0; k < plr.push_const_range_count; k++) plm->push_ranges[k] = gpcrs[k];
            struct vgpu_sess_obj *slot = &sess->pipe_layouts[i];
            slot->in_use = 1;
            slot->alive = plr.alive ? 1 : 0;
            slot->refcnt = plr.alive ? 1U : 0U;
            slot->id = plr.layout_id;
            slot->dev_id = d->id;
            slot->parent_id = (uint64_t)plr.set_layout_count;
            slot->handle = pl;
            slot->meta = plm;
            sess->pl_meta[i] = pmeta;
        }

        // 5. Replay Compute Pipelines (bumping shader + layout refcnts!)
        for (uint32_t i = 0; i < sh.pipeline_count && rc == 0; i++) {
            struct vgpu_ckpt_pipeline_rec pr;
            if (ckpt_read_all(fd, &pr, sizeof(pr)) != 0) { rc = -EIO; break; }
            pr.entry_name[sizeof(pr.entry_name) - 1] = '\0';
            if (pr.pipeline_id == 0 || pr.spec_map_count > VGPU_CKPT_MAX_SPEC_ENTRIES ||
                pr.spec_data_size > VGPU_CKPT_MAX_SPEC_DATA) {
                rc = -EINVAL; break;
            }
            struct vgpu_sess_dev *d = sess_find_dev(sess, pr.dev_id);
            struct vgpu_sess_obj *sm = sess_find_obj_any(sess->shaders, VGPU_SESS_MAX_SHADERS, pr.dev_id, pr.shader_id);
            struct vgpu_sess_obj *pl = sess_find_obj_any(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, pr.dev_id, pr.layout_id);
            if (!d || !d->dev || !sm || !sm->handle || !pl || !pl->handle) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->pipelines, VGPU_SESS_MAX_PIPES, d->id, pr.pipeline_id)) {
                rc = -EEXIST; break;
            }

            struct vgpu_vk_spec_map_entry *gmap = NULL;
            uint8_t *sdata = NULL;
            VkSpecializationMapEntry smap[VGPU_CKPT_MAX_SPEC_ENTRIES];
            VkSpecializationInfo sinfo;
            const void *pspec = NULL;
            if (pr.spec_map_count > 0) {
                gmap = malloc((size_t)pr.spec_map_count * sizeof(*gmap));
                if (!gmap || ckpt_read_all(fd, gmap, (size_t)pr.spec_map_count * sizeof(*gmap)) != 0) {
                    free(gmap); rc = -EIO; break;
                }
            }
            if (pr.spec_data_size > 0) {
                sdata = malloc(pr.spec_data_size);
                if (!sdata || ckpt_read_all(fd, sdata, pr.spec_data_size) != 0) {
                    free(gmap); free(sdata); rc = -EIO; break;
                }
            }
            if (pr.spec_map_count > 0 && pr.spec_data_size > 0) {
                for (uint32_t k = 0; k < pr.spec_map_count; k++) {
                    if (gmap[k].offset > pr.spec_data_size || gmap[k].size > pr.spec_data_size - gmap[k].offset) {
                        rc = -EINVAL; break;
                    }
                    smap[k] = (VkSpecializationMapEntry){
                        .constantID = gmap[k].constant_id, .offset = gmap[k].offset, .size = (size_t)gmap[k].size,
                    };
                }
                if (rc != 0) { free(gmap); free(sdata); break; }
                sinfo = (VkSpecializationInfo){
                    .mapEntryCount = pr.spec_map_count, .pMapEntries = smap,
                    .dataSize = pr.spec_data_size, .pData = sdata,
                };
                pspec = &sinfo;
            }
            VkComputePipelineCreateInfo ci = {
                .sType = 29, .pNext = NULL, .flags = pr.flags,
                .stage = {
                    .sType = 18, .pNext = NULL, .flags = pr.stage_flags,
                    .stage = 0x20, .module = sm->handle,
                    .pName = pr.entry_name[0] ? pr.entry_name : "main",
                    .pSpecializationInfo = pspec,
                },
                .layout = pl->handle,
                .basePipelineHandle = 0, .basePipelineIndex = -1,
            };
            VkPipeline hp = 0;
            VkResult vr = vk.CreateComputePipelines(d->dev, 0, 1, &ci, NULL, &hp);
            if (vr != 0 || !hp) { free(gmap); free(sdata); rc = (vr < 0) ? vr : -EINVAL; break; }
            struct vgpu_pipeline_meta *pm = calloc(1, sizeof(*pm));
            if (!pm) { vk.DestroyPipeline(d->dev, hp, NULL); free(gmap); free(sdata); rc = -ENOMEM; break; }
            pm->shader_id = sm->id;
            pm->layout_id = pl->id;
            pm->flags = pr.flags;
            pm->stage_flags = pr.stage_flags;
            pm->spec_map_count = pr.spec_map_count;
            pm->spec_data_size = pr.spec_data_size;
            memcpy(pm->entry_name, pr.entry_name, sizeof(pm->entry_name));
            pm->spec_map = gmap;
            pm->spec_data = sdata;
            sm->refcnt++;
            pl->refcnt++;
            if (sm->meta) {
                pm->access_map = ((const struct vgpu_shader_meta *)sm->meta)->access_map;
            } else {
                pm->access_map.conservative = 1;
            }
            struct vgpu_sess_obj *slot = &sess->pipelines[i];
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = pr.pipeline_id; slot->dev_id = d->id;
            slot->parent_id = pl->parent_id; slot->handle = hp; slot->meta = pm;
        }

        // 6. Replay Device Memories & VRAM Contents
        for (uint32_t i = 0; i < sh.mem_count && rc == 0; i++) {
            rc = ckpt_restore_one_mem(fd, sess, host_ps, &total_orig);
            if (rc == 0) total_mems++;
        }

        // 7. Replay Buffers & BindBufferMemory
        for (uint32_t i = 0; i < sh.buf_count && rc == 0; i++) {
            struct vgpu_ckpt_buf_rec br;
            if (ckpt_read_all(fd, &br, sizeof(br)) != 0) { rc = -EIO; break; }
            if (br.buf_id == 0 || br.size == 0) { rc = -EINVAL; break; }
            struct vgpu_sess_dev *d = sess_find_dev(sess, br.dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (sess_find_buf(sess, d->id, br.buf_id)) { rc = -EEXIST; break; }
            uint32_t ext_htypes = 0;
            if (g_has_dmabuf_ext && g_has_dma_heap) ext_htypes |= VK_EXT_MEM_HANDLE_DMABUF_BIT;
            else if (g_has_ext_mem_host) ext_htypes |= VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT;
            VkExternalMemoryBufferCreateInfo embi = {
                .sType = VK_STYPE_EXTERNAL_MEMORY_BUFFER_CI, .pNext = NULL, .handleTypes = ext_htypes,
            };
            VkBufferCreateInfo bci = {
                .sType = 12, .pNext = ext_htypes ? &embi : NULL, .flags = br.flags,
                .size = br.size, .usage = br.usage | 0x3U, .sharingMode = br.sharing_mode,
            };
            VkBuffer hbuf = 0;
            VkResult vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf);
            if (vr != 0 && ext_htypes) { bci.pNext = NULL; vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf); }
            if (vr != 0) {
                bci.usage = br.usage; bci.pNext = ext_htypes ? &embi : NULL;
                vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf);
                if (vr != 0 && ext_htypes) { bci.pNext = NULL; vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf); }
            }
            if (vr != 0 || !hbuf) { rc = (vr < 0) ? vr : -EINVAL; break; }
            struct vgpu_sess_buf *bs = &sess->bufs[i];
            bs->in_use = 1;
            bs->id = br.buf_id;
            bs->dev_id = d->id;
            bs->buf = hbuf;
            bs->size = br.size;
            bs->usage = br.usage;
            bs->sharing_mode = br.sharing_mode;
            bs->flags = br.flags;
            if (br.bound_mem_id != 0) {
                struct vgpu_sess_mem *m = sess_find_mem(sess, d->id, br.bound_mem_id);
                if (!m || !m->mem || br.bound_mem_offset >= m->alloc_sz || br.size > m->alloc_sz - br.bound_mem_offset) {
                    rc = -EINVAL; break;
                }
                vr = vk.BindBufferMemory(d->dev, hbuf, m->mem, br.bound_mem_offset);
                if (vr != 0) { rc = (vr < 0) ? vr : -EINVAL; break; }
                bs->mem_id = m->id;
                bs->mem_offset = br.bound_mem_offset;
                bs->ever_bound = 1;
            }
        }

        // 8. Replay Descriptor Pools
        for (uint32_t i = 0; i < sh.desc_pool_count && rc == 0; i++) {
            struct vgpu_ckpt_desc_pool_rec dpr;
            if (ckpt_read_all(fd, &dpr, sizeof(dpr)) != 0) { rc = -EIO; break; }
            if (dpr.pool_id == 0 || dpr.max_sets == 0 || dpr.max_sets > 4096U ||
                dpr.pool_size_count > VGPU_CKPT_MAX_POOL_SIZES) {
                rc = -EINVAL; break;
            }
            struct vgpu_sess_dev *d = sess_find_dev(sess, dpr.dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->desc_pools, VGPU_SESS_MAX_DESC_POOLS, d->id, dpr.pool_id)) {
                rc = -EEXIST; break;
            }
            struct vgpu_vk_desc_pool_size gps[VGPU_CKPT_MAX_POOL_SIZES];
            VkDescriptorPoolSize ps[VGPU_CKPT_MAX_POOL_SIZES];
            if (dpr.pool_size_count > 0 &&
                ckpt_read_all(fd, gps, (size_t)dpr.pool_size_count * sizeof(*gps)) != 0) {
                rc = -EIO; break;
            }
            for (uint32_t k = 0; k < dpr.pool_size_count; k++) {
                if (gps[k].descriptor_count == 0 || gps[k].descriptor_count > 16384U) { rc = -EINVAL; break; }
                ps[k] = (VkDescriptorPoolSize){ .type = gps[k].type, .descriptorCount = gps[k].descriptor_count };
            }
            if (rc != 0) break;
            VkDescriptorPoolCreateInfo ci = {
                .sType = 33, .pNext = NULL, .flags = dpr.flags,
                .maxSets = dpr.max_sets, .poolSizeCount = dpr.pool_size_count,
                .pPoolSizes = dpr.pool_size_count ? ps : NULL,
            };
            VkDescriptorPool dp = 0;
            VkResult vr = vk.CreateDescriptorPool(d->dev, &ci, NULL, &dp);
            if (vr != 0 || !dp) { rc = (vr < 0) ? vr : -EINVAL; break; }
            struct vgpu_desc_pool_meta *dpm = calloc(1, sizeof(*dpm));
            if (!dpm) { vk.DestroyDescriptorPool(d->dev, dp, NULL); rc = -ENOMEM; break; }
            dpm->flags = dpr.flags;
            dpm->max_sets = dpr.max_sets;
            dpm->pool_size_count = dpr.pool_size_count;
            for (uint32_t k = 0; k < dpr.pool_size_count; k++) dpm->pool_sizes[k] = gps[k];
            struct vgpu_sess_obj *slot = &sess->desc_pools[i];
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = dpr.pool_id; slot->dev_id = d->id;
            slot->parent_id = (uint64_t)dpr.flags; slot->handle = dp; slot->meta = dpm;
        }

        // 9. Replay Descriptor Sets & Descriptor Buffer Writes (bumping DSL refcnt!)
        for (uint32_t i = 0; i < sh.desc_set_count && rc == 0; i++) {
            struct vgpu_ckpt_desc_set_rec dsr;
            if (ckpt_read_all(fd, &dsr, sizeof(dsr)) != 0) { rc = -EIO; break; }
            if (dsr.set_id == 0 || dsr.write_count > VGPU_CKPT_MAX_DS_WRITES) { rc = -EINVAL; break; }
            struct vgpu_sess_dev *d = sess_find_dev(sess, dsr.dev_id);
            struct vgpu_sess_obj *po = sess_find_obj(sess->desc_pools, VGPU_SESS_MAX_DESC_POOLS, dsr.dev_id, dsr.pool_id);
            struct vgpu_sess_obj *lo = sess_find_obj_any(sess->dsls, VGPU_SESS_MAX_DSLS, dsr.dev_id, dsr.dsl_id);
            if (!d || !d->dev || !po || !lo || !lo->handle) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->desc_sets, VGPU_SESS_MAX_DESC_SETS, d->id, dsr.set_id)) {
                rc = -EEXIST; break;
            }

            struct vgpu_ckpt_desc_write_rec *wrecs = NULL;
            if (dsr.write_count > 0) {
                wrecs = malloc((size_t)dsr.write_count * sizeof(*wrecs));
                if (!wrecs || ckpt_read_all(fd, wrecs, (size_t)dsr.write_count * sizeof(*wrecs)) != 0) {
                    free(wrecs); rc = -EIO; break;
                }
            }
            VkDescriptorSetLayout hdsl = lo->handle;
            VkDescriptorSet hset = 0;
            VkDescriptorSetAllocateInfo ai = {
                .sType = 34, .pNext = NULL, .descriptorPool = po->handle,
                .descriptorSetCount = 1, .pSetLayouts = &hdsl,
            };
            VkResult vr = vk.AllocateDescriptorSets(d->dev, &ai, &hset);
            if (vr != 0 || !hset) { free(wrecs); rc = (vr < 0) ? vr : -EINVAL; break; }

            struct vgpu_desc_set_meta *dsm = calloc(1, sizeof(*dsm));
            if (!dsm) { free(wrecs); rc = -ENOMEM; break; }
            dsm->dsl_id = lo->id;
            dsm->write_count = dsr.write_count;
            dsm->write_cap = dsr.write_count;
            dsm->writes = wrecs;
            lo->refcnt++;

            struct vgpu_sess_obj *slot = &sess->desc_sets[i];
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = dsr.set_id; slot->dev_id = d->id; slot->parent_id = po->id;
            slot->handle = hset; slot->meta = dsm;
            memset(&sess->ds_meta[i], 0, sizeof(sess->ds_meta[i]));
            sess->ds_meta[i].dsl_id = lo->id;

            if (dsr.write_count > 0) {
                ptrdiff_t dsl_idx = lo - sess->dsls;
                if (dsl_idx < 0 || dsl_idx >= VGPU_SESS_MAX_DSLS) {
                    rc = -EINVAL;
                    break;
                }
                const struct vgpu_sess_dsl_meta *dsl_m = &sess->dsl_meta[dsl_idx];
                VkWriteDescriptorSet writes[VGPU_CKPT_MAX_DS_WRITES];
                VkDescriptorBufferInfo binfos[VGPU_CKPT_MAX_DS_WRITES];
                uint32_t nw = 0;
                for (uint32_t w = 0; w < dsr.write_count; w++) {
                    const struct vgpu_ckpt_desc_write_rec *wr = &wrecs[w];
                    int dsl_match = 0;
                    uint32_t expected_dtype = 0;
                    for (uint32_t bi = 0; bi < dsl_m->count; bi++) {
                        if (dsl_m->ents[bi].binding == wr->binding) {
                            if (wr->elem < dsl_m->ents[bi].descriptor_count) {
                                expected_dtype = dsl_m->ents[bi].descriptor_type;
                                dsl_match = 1;
                            }
                            break;
                        }
                    }
                    if (!dsl_match) {
                        rc = -EINVAL;
                        break;
                    }
                    if (wr->buf_id == UINT64_MAX) {
                        struct vgpu_ds_binding *be = NULL;
                        for (uint32_t j = 0; j < sess->ds_meta[i].count; j++) {
                            if (sess->ds_meta[i].ents[j].binding == wr->binding &&
                                sess->ds_meta[i].ents[j].elem == wr->elem) {
                                be = &sess->ds_meta[i].ents[j];
                                break;
                            }
                        }
                        if (!be) {
                            if (sess->ds_meta[i].count >= VGPU_DS_TRACK_MAX) {
                                rc = -EINVAL;
                                break;
                            }
                            be = &sess->ds_meta[i].ents[sess->ds_meta[i].count++];
                        }
                        be->buf_id = UINT64_MAX;
                        be->offset = 0;
                        be->range = 0;
                        be->binding = wr->binding;
                        be->elem = wr->elem;
                        be->whole_size = 0;
                        continue;
                    }
                    struct vgpu_sess_buf *bo = sess_find_buf(sess, d->id, wr->buf_id);
                    if (!bo || !bo->buf || bo->mem_id == 0) {
                        rc = -EINVAL;
                        break;
                    }
                    if (wr->descriptor_type < 6U || wr->descriptor_type > 9U ||
                        wr->descriptor_type != expected_dtype) {
                        rc = -EINVAL;
                        break;
                    }
                    if (wr->offset > bo->size ||
                        (wr->range != UINT64_MAX && (wr->range == 0 || wr->range > bo->size - wr->offset))) {
                        rc = -EINVAL;
                        break;
                    }
                    struct vgpu_ds_binding *be = NULL;
                    for (uint32_t j = 0; j < sess->ds_meta[i].count; j++) {
                        if (sess->ds_meta[i].ents[j].binding == wr->binding &&
                            sess->ds_meta[i].ents[j].elem == wr->elem) {
                            be = &sess->ds_meta[i].ents[j];
                            break;
                        }
                    }
                    if (!be) {
                        if (sess->ds_meta[i].count >= VGPU_DS_TRACK_MAX) {
                            rc = -EINVAL;
                            break;
                        }
                        be = &sess->ds_meta[i].ents[sess->ds_meta[i].count++];
                    }
                    binfos[nw] = (VkDescriptorBufferInfo){ .buffer = bo->buf, .offset = wr->offset, .range = wr->range };
                    writes[nw] = (VkWriteDescriptorSet){
                        .sType = 35, .pNext = NULL, .dstSet = hset,
                        .dstBinding = wr->binding, .dstArrayElement = wr->elem,
                        .descriptorCount = 1, .descriptorType = wr->descriptor_type,
                        .pImageInfo = NULL, .pBufferInfo = &binfos[nw], .pTexelBufferView = NULL,
                    };
                    uint64_t rsz = (wr->range == UINT64_MAX) ? (bo->size - wr->offset) : wr->range;
                    be->buf_id = wr->buf_id;
                    be->offset = wr->offset;
                    be->range = rsz;
                    be->binding = wr->binding;
                    be->elem = wr->elem;
                    be->whole_size = (wr->range == UINT64_MAX) ? 1U : 0U;
                    be->descriptor_type = (uint8_t)wr->descriptor_type;
                    nw++;
                }
                if (rc == 0 && nw > 0) vk.UpdateDescriptorSets(d->dev, nw, writes, 0, NULL);
            }
        }

        // 10. Replay Fences with exact signaled/unsignaled state
        for (uint32_t i = 0; i < sh.fence_count && rc == 0; i++) {
            struct vgpu_ckpt_fence_rec fr;
            if (ckpt_read_all(fd, &fr, sizeof(fr)) != 0) { rc = -EIO; break; }
            if (fr.fence_id == 0) { rc = -EINVAL; break; }
            struct vgpu_sess_dev *d = sess_find_dev(sess, fr.dev_id);
            if (!d || !d->dev) { rc = -EINVAL; break; }
            if (sess_find_obj_any(sess->fences, VGPU_SESS_MAX_FENCES, d->id, fr.fence_id)) {
                rc = -EEXIST; break;
            }
            VkFenceCreateInfo ci = { .sType = 8, .pNext = NULL, .flags = fr.signaled ? 1U : 0U };
            VkFence hf = 0;
            VkResult vr = vk.CreateFence(d->dev, &ci, NULL, &hf);
            if (vr != 0 || !hf) { rc = (vr < 0) ? vr : -ENOMEM; break; }
            struct vgpu_sess_obj *slot = &sess->fences[i];
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = fr.fence_id; slot->dev_id = d->id;
            slot->parent_id = fr.signaled ? 2U : 0U; slot->handle = hf;
        }

        // 11. Multi-generation checkpoint preservation:
        // Keep alive==0 PipelineLayout host handles alive when refcnt > 0 (recorded cmdbufs may reuse them);
        // destroy temporary Shader/DSL host handles (no cmdbuf needs them) while keeping metadata when refcnt > 0.
        if (rc == 0) {
            for (int i = 0; i < VGPU_SESS_MAX_PIPE_LAY; i++) {
                struct vgpu_sess_obj *o = &sess->pipe_layouts[i];
                if (o->in_use && !o->alive && o->refcnt == 0) {
                    struct vgpu_sess_dev *d = sess_find_dev(sess, o->dev_id);
                    if (d && d->dev && o->handle) vk.DestroyPipelineLayout(d->dev, o->handle, NULL);
                    o->handle = 0;
                    sess_free_pipe_layout_meta(o);
                    memset(o, 0, sizeof(*o));
                    memset(&sess->pl_meta[i], 0, sizeof(sess->pl_meta[i]));
                }
            }
            for (int i = 0; i < VGPU_SESS_MAX_DSLS; i++) {
                struct vgpu_sess_obj *o = &sess->dsls[i];
                if (o->in_use && !o->alive) {
                    struct vgpu_sess_dev *d = sess_find_dev(sess, o->dev_id);
                    if (d && d->dev && o->handle) vk.DestroyDescriptorSetLayout(d->dev, o->handle, NULL);
                    o->handle = 0;
                    if (o->refcnt == 0) {
                        sess_free_dsl_meta(o);
                        memset(o, 0, sizeof(*o));
                        memset(&sess->dsl_meta[i], 0, sizeof(sess->dsl_meta[i]));
                    }
                }
            }
            for (int i = 0; i < VGPU_SESS_MAX_SHADERS; i++) {
                struct vgpu_sess_obj *o = &sess->shaders[i];
                if (o->in_use && !o->alive) {
                    struct vgpu_sess_dev *d = sess_find_dev(sess, o->dev_id);
                    if (d && d->dev && o->handle) vk.DestroyShaderModule(d->dev, o->handle, NULL);
                    o->handle = 0;
                    if (o->refcnt == 0) {
                        if (o->parent_id > 0) {
                            vram_release(o->parent_id);
                            o->parent_id = 0;
                        }
                        sess_free_shader_meta(o);
                        memset(o, 0, sizeof(*o));
                    }
                }
            }
        }
    }

    // Verify we consumed the exact file (no trailing garbage)
    if (rc == 0) {
        off_t pos = lseek(fd, 0, SEEK_CUR);
        if (pos < 0 || (uint64_t)pos != file_sz) rc = -EINVAL;
    }
    close(fd);

    // Register all restored sessions atomically (checking for duplicate session_id & capacity!)
    if (rc == 0) {
        pthread_mutex_lock(&g_sessions_mu);
        uint32_t free_slots = 0;
        for (uint32_t k = 0; k < VGPU_CKPT_MAX_SESSIONS; k++) {
            if (!g_sessions[k]) free_slots++;
        }
        if (free_slots < created_cnt) {
            rc = -ENOSPC;
        }
        for (uint32_t i = 0; i < created_cnt && rc == 0; i++) {
            for (uint32_t k = 0; k < VGPU_CKPT_MAX_SESSIONS; k++) {
                if (g_sessions[k] && g_sessions[k]->session_id == created[i]->session_id) {
                    rc = -EEXIST;
                    break;
                }
            }
            for (uint32_t j = 0; j < i && rc == 0; j++) {
                if (created[j]->session_id == created[i]->session_id) {
                    rc = -EEXIST;
                    break;
                }
            }
        }
        if (rc == 0) {
            uint32_t max_sid = 0;
            for (uint32_t i = 0; i < created_cnt; i++) {
                (void)vgpu_reg_session_locked(created[i]);
                if (created[i]->session_id > max_sid) max_sid = created[i]->session_id;
            }
            if (max_sid >= g_next_session_id) {
                g_next_session_id = max_sid + 1U;
                if (g_next_session_id == 0U) g_next_session_id = 1U;
            }
        }
        pthread_mutex_unlock(&g_sessions_mu);
    }

    // Atomic full rollback on ANY error (frees all Vulkan objects + restores g_total_vram_bytes!)
    if (rc != 0) {
        for (uint32_t i = 0; i < created_cnt; i++) {
            pthread_mutex_destroy(&created[i]->mu);
            sess_cleanup(created[i]);
        }
        return rc;
    }

    if (stats_out) {
        memset(stats_out, 0, sizeof(*stats_out));
        stats_out->staged_sessions = created_cnt;
        stats_out->mem_count = total_mems;
        stats_out->total_vram_orig = total_orig;
        stats_out->img_bytes = file_sz;
    }
    return 0;
}

static uint32_t vgpu_ckpt_drop_staged_sessions(void) {
    struct vgpu_vk_session *to_free[VGPU_CKPT_MAX_SESSIONS];
    uint32_t n = 0;
    pthread_mutex_lock(&g_sessions_mu);
    for (uint32_t i = 0; i < VGPU_CKPT_MAX_SESSIONS; i++) {
        if (g_sessions[i] && g_sessions[i]->state == VGPU_SESS_STATE_STAGED_REPLAY) {
            to_free[n++] = g_sessions[i];
            g_sessions[i] = NULL;
        }
    }
    pthread_mutex_unlock(&g_sessions_mu);
    for (uint32_t i = 0; i < n; i++) {
        pthread_mutex_destroy(&to_free[i]->mu);
        sess_cleanup(to_free[i]);
    }
    return n;
}

static void vgpu_ctl_handle_client(int cfd) {
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct vgpu_ctl_hdr req;
    if (read_exact(cfd, &req, sizeof(req)) != 0) return;
    if (req.magic != VGPU_CTL_MAGIC || req.payload_len > 4096U) return;

    char pbuf[4097];
    memset(pbuf, 0, sizeof(pbuf));
    if (req.payload_len > 0) {
        if (read_exact(cfd, pbuf, req.payload_len) != 0) return;
    }
    pbuf[req.payload_len] = '\0';

    struct vgpu_ctl_stats_resp stats;
    memset(&stats, 0, sizeof(stats));
    int32_t st = 0;

    if (req.op == VGPU_CTL_OP_STATUS) {
        pthread_mutex_lock(&g_sessions_mu);
        for (uint32_t i = 0; i < VGPU_CKPT_MAX_SESSIONS; i++) {
            struct vgpu_vk_session *s = g_sessions[i];
            if (!s) continue;
            if (s->state == VGPU_SESS_STATE_ACTIVE) stats.active_sessions++;
            else if (s->state == VGPU_SESS_STATE_STAGED_REPLAY) stats.staged_sessions++;
        }
        pthread_mutex_unlock(&g_sessions_mu);
        pthread_mutex_lock(&g_vram_mu);
        stats.total_vram_orig = g_total_vram_bytes;
        pthread_mutex_unlock(&g_vram_mu);
    } else if (req.op == VGPU_CTL_OP_DUMP_SESSIONS) {
        st = vgpu_ckpt_dump_all_sessions(pbuf, &stats);
    } else if (req.op == VGPU_CTL_OP_RESTORE_REPLAY) {
        st = vgpu_ckpt_restore_replay(pbuf, &stats);
    } else if (req.op == VGPU_CTL_OP_DROP_STAGED) {
        stats.staged_sessions = vgpu_ckpt_drop_staged_sessions();
    } else {
        st = -ENOSYS;
    }

    struct vgpu_ctl_hdr resp = {
        .magic = VGPU_CTL_MAGIC,
        .op = req.op,
        .payload_len = (uint32_t)sizeof(stats),
        .status = st,
    };
    if (write_exact(cfd, &resp, sizeof(resp)) == 0) {
        (void)write_exact(cfd, &stats, sizeof(stats));
    }
}
