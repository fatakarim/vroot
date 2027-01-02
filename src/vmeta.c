// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// vmeta.c - Zero-Dependency Auto-Growing Persistent Virtual Ownership & Mode Store (upper/.vroot_meta).
// Persists fchown/fchownat/fchmod/fchmodat (non-root UID/GID + 07777 suid/sgid/sticky bits)
// across container restarts, snapshots, clones, checkpoints, and live migrations using a
// two-region MAP_SHARED open-addressing hash table (2048 -> 4096 -> ... -> 65536 slots)
// with cross-process auto-remap, tombstone reclamation, and 4K/16K/64K page portability.
#include "vroot.h"
#include <sys/file.h>

#define VMETA_MAGIC      0x334154454D5256ULL // "VRMETA3"
#define VMETA_MAGIC_V2   0x324154454D5256ULL // "VRMETA2"
#define VMETA_VERSION    3U
#define VMETA_INIT_SLOTS 2048U
#define VMETA_MAX_SLOTS  65536U
#define VMETA_SLOTS_OFF  65536UL // Aligned for 4 KiB, 16 KiB, AND 64 KiB host kernels!

#ifndef F_DUPFD_CLOEXEC
#define F_DUPFD_CLOEXEC 1030
#endif

struct vmeta_slot_v2 {
    uint64_t hash;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;
    uint32_t flags;
    char     path[120];
};

struct vmeta_slot {
    uint64_t hash;   // 0 = empty, 1 = tombstone, >= 2 = live entry
    uint64_t hl_ino; // VMETA_HAS_HL: target hl_ino; VMETA_IS_HL_INODE: refcount nlink
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;   // guest low 12 bits (07777: rwx + suid/sgid/sticky)
    uint32_t flags;  // VMETA_HAS_* | VMETA_IS_HL_INODE
    char     path[120];
};

struct vmeta_tbl_desc {
    uint64_t off;
    uint32_t cap;
    uint32_t init_live;
    uint32_t sync_pending;
    uint32_t _pad;
};

struct vmeta_header {
    uint64_t magic;
    uint32_t version;
    volatile int32_t lock;
    uint32_t capacity;
    uint32_t count;
    uint32_t used;
    uint32_t gen;
    uint32_t hl_count;
    uint32_t tbl_ver;      // 1 = crash-atomic ping-pong tbl[active_idx & 1]
    uint64_t next_hl_ino;
    volatile uint64_t lock_tok;
    volatile uint32_t active_idx;
    uint32_t _pad2;
    struct vmeta_tbl_desc tbl[2];
};

static struct vmeta_header *g_vmeta_hdr = NULL;
static size_t g_vmeta_hdr_len = 0;
static struct vmeta_slot *g_vmeta_slots = NULL;
static uint32_t g_vmeta_local_cap = 0;
static uint64_t g_vmeta_local_off = 0;
static size_t g_vmeta_local_len = 0;
static int g_vmeta_readonly = 0;
static volatile int g_vmeta_local_lock = 0;
// C-11: Lock-free atomic range snapshots so vmeta_is_internal_vma() is 100% async-signal-safe (zero locks in sig 63!)
static uintptr_t g_vmeta_hdr_lo_snap = 0;
static uintptr_t g_vmeta_hdr_hi_snap = 0;
static uintptr_t g_vmeta_slots_lo_snap = 0;
static uintptr_t g_vmeta_slots_hi_snap = 0;

static void vmeta_publish_vma_snaps(void) {
    uintptr_t hlo = g_vmeta_hdr ? (uintptr_t)g_vmeta_hdr : 0;
    uintptr_t hhi = (hlo && g_vmeta_hdr_len > 0) ? (hlo + g_vmeta_hdr_len) : 0;
    uintptr_t slo = g_vmeta_slots ? (uintptr_t)g_vmeta_slots : 0;
    uintptr_t shi = (slo && g_vmeta_local_len > 0) ? (slo + g_vmeta_local_len) : 0;
    __atomic_store_n(&g_vmeta_hdr_hi_snap, hhi, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_hdr_lo_snap, hlo, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_slots_hi_snap, shi, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_slots_lo_snap, slo, __ATOMIC_RELEASE);
}

void vmeta_reset_local_lock(void) {
    g_vmeta_local_lock = 0;
}

static int vmeta_valid_cap(uint32_t cap);
static int vmeta_ensure_slots_locked(void);

static void vmeta_sync_active_hdr_locked(void) {
    if (!g_vmeta_hdr || g_vmeta_readonly) return;
    if (__atomic_load_n(&g_vmeta_hdr->tbl_ver, __ATOMIC_ACQUIRE) != 1U) return;
    uint32_t idx = __atomic_load_n(&g_vmeta_hdr->active_idx, __ATOMIC_ACQUIRE) & 1U;
    struct vmeta_tbl_desc *t = &g_vmeta_hdr->tbl[idx];
    if (t->sync_pending && vmeta_valid_cap(t->cap)) {
        __atomic_store_n(&g_vmeta_hdr->capacity, t->cap, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vmeta_hdr->count, t->init_live, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vmeta_hdr->used, t->init_live, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_vmeta_hdr->gen, 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&t->sync_pending, 0U, __ATOMIC_RELEASE);
    }
}

static int vmeta_lock_try_recover_dead(uint64_t my_tok, int32_t my_pid) {
    uint64_t holder = __atomic_load_n(&g_vmeta_hdr->lock_tok, __ATOMIC_RELAXED);
    if (holder == my_tok) {
        vmeta_sync_active_hdr_locked();
        return 1;
    }
    if (holder == 0ULL) return 0;
    int32_t hpid = (int32_t)(uint32_t)(holder >> 32);
    int dead = (hpid <= 1 || hpid == my_pid || k_owner_is_dead_or_recycled(holder));
    if (!dead) return 0;
    if (__atomic_compare_exchange_n(&g_vmeta_hdr->lock_tok, &holder, my_tok,
                                    0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        __atomic_store_n(&g_vmeta_hdr->lock, my_pid, __ATOMIC_RELAXED);
        vmeta_sync_active_hdr_locked();
        return 1;
    }
    return 0;
}

static void vmeta_lock(void) {
    k_lock(&g_vmeta_local_lock);
    if (g_vmeta_readonly || !g_vmeta_hdr) return;
    uint64_t my_tok = k_self_shared_token();
    int32_t my_pid = (int32_t)(uint32_t)(my_tok >> 32);
    unsigned int yields = 0;
    for (;;) {
        uint64_t zero = 0ULL;
        if (__atomic_compare_exchange_n(&g_vmeta_hdr->lock_tok, &zero, my_tok,
                                        0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_store_n(&g_vmeta_hdr->lock, my_pid, __ATOMIC_RELAXED);
            vmeta_sync_active_hdr_locked();
            return;
        }
        for (int s = 0; s < 256; s++) {
            if (__atomic_load_n(&g_vmeta_hdr->lock_tok, __ATOMIC_RELAXED) == 0ULL) break;
            __asm__ volatile("yield");
        }
        zero = 0ULL;
        if (__atomic_compare_exchange_n(&g_vmeta_hdr->lock_tok, &zero, my_tok,
                                        0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_store_n(&g_vmeta_hdr->lock, my_pid, __ATOMIC_RELAXED);
            vmeta_sync_active_hdr_locked();
            return;
        }
        if (yields < 8U) {
            svc1(__NR_sched_yield, 0);
        } else {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = 200000;
            svc2(__NR_nanosleep, (long)&ts, 0);
        }
        yields++;
        if (yields >= 8U && ((yields - 8U) & 63U) == 0) {
            if (vmeta_lock_try_recover_dead(my_tok, my_pid)) return;
        }
    }
}

static void vmeta_unlock(void) {
    if (!g_vmeta_readonly && g_vmeta_hdr) {
        __atomic_store_n(&g_vmeta_hdr->lock, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vmeta_hdr->lock_tok, 0ULL, __ATOMIC_RELEASE);
    }
    k_unlock(&g_vmeta_local_lock);
}

static int vmeta_open_backing_svc(int flags) {
    size_t mlen = 0;
    const char *mbase = vroot_meta_base(&mlen);
    if (mlen == 0) return -1;
    char mpath[MAX_PATH];
    k_strlcpy(mpath, mbase, sizeof(mpath));
    size_t pos = k_strlen(mpath);
    k_strlcpy(mpath + pos, "/.vroot_meta", sizeof(mpath) - pos);
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)mpath, flags | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return fd;
    struct stat st;
    if (svc2(__NR_fstat, fd, (long)&st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        svc1(__NR_close, fd);
        return -EPERM;
    }
    return fd;
}

int vmeta_internal_fd(void) {
    // Backing FD is never kept open in guest FD table (H5.1)!
    return -1;
}

int vmeta_is_internal_vma(uintptr_t start, uintptr_t end) {
    // C-11 / BG-4: 100% lock-free & async-signal-safe (called from checkpoint signal 63 handler!)
    uintptr_t hlo = __atomic_load_n(&g_vmeta_hdr_lo_snap, __ATOMIC_ACQUIRE);
    uintptr_t hhi = __atomic_load_n(&g_vmeta_hdr_hi_snap, __ATOMIC_ACQUIRE);
    if (hlo && hhi > hlo && start < hhi && end > hlo) return 1;
    uintptr_t slo = __atomic_load_n(&g_vmeta_slots_lo_snap, __ATOMIC_ACQUIRE);
    uintptr_t shi = __atomic_load_n(&g_vmeta_slots_hi_snap, __ATOMIC_ACQUIRE);
    if (slo && shi > slo && start < shi && end > slo) return 1;
    return 0;
}

int vmeta_has_entries(void) {
    if (!g_vmeta_hdr) return 0;
    return __atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) > 0;
}

int vmeta_has_hl(void) {
    if (!g_vmeta_hdr) return 0;
    return __atomic_load_n(&g_vmeta_hdr->hl_count, __ATOMIC_ACQUIRE) > 0;
}

int vmeta_hl_is_locked(void) {
    if (!g_vmeta_hdr) return 0;
    return __atomic_load_n(&g_vmeta_hdr->lock, __ATOMIC_ACQUIRE) != 0;
}

int vmeta_is_writable_ready(void) {
    if (!g_vmeta_hdr || g_vmeta_readonly) return 0;
    if (g_vstate && g_vstate->read_only) return 0;
    return 1;
}

int vmeta_ever_had_hl(void) {
    if (!g_vmeta_hdr) return 0;
    return __atomic_load_n(&g_vmeta_hdr->next_hl_ino, __ATOMIC_ACQUIRE) > VMETA_HL_INO_BASE;
}

static int vmeta_valid_cap(uint32_t cap) {
    return cap >= VMETA_INIT_SLOTS && cap <= VMETA_MAX_SLOTS && (cap & (cap - 1U)) == 0;
}

static void vmeta_read_active_desc(const struct vmeta_header *hdr, uint64_t *off_out, uint32_t *cap_out) {
    if (__atomic_load_n(&hdr->tbl_ver, __ATOMIC_ACQUIRE) == 1U) {
        uint32_t idx = __atomic_load_n(&hdr->active_idx, __ATOMIC_ACQUIRE) & 1U;
        uint64_t off = hdr->tbl[idx].off;
        uint32_t cap = hdr->tbl[idx].cap;
        if (off >= VMETA_SLOTS_OFF && (off & (VMETA_SLOTS_OFF - 1ULL)) == 0 && vmeta_valid_cap(cap)) {
            *off_out = off;
            *cap_out = cap;
            return;
        }
    }
    *off_out = VMETA_SLOTS_OFF;
    *cap_out = __atomic_load_n(&hdr->capacity, __ATOMIC_ACQUIRE);
}

static int vmeta_ensure_slots_locked(void) {
    if (!g_vmeta_hdr) return -1;
    uint64_t off = VMETA_SLOTS_OFF;
    uint32_t cap = 0;
    vmeta_read_active_desc(g_vmeta_hdr, &off, &cap);
    if (!vmeta_valid_cap(cap)) return -1;
    if (g_vmeta_slots && g_vmeta_local_cap == cap && g_vmeta_local_off == off) return 0;

    int fd = vmeta_open_backing_svc(g_vmeta_readonly ? O_RDONLY : O_RDWR);
    if (fd < 0) return -1;
    size_t slen = (size_t)k_page_up((uintptr_t)cap * sizeof(struct vmeta_slot));
    int prot = g_vmeta_readonly ? PROT_READ : (PROT_READ | PROT_WRITE);
    long m = svc6(__NR_mmap, 0, (long)slen, prot, MAP_SHARED, fd, (long)off);
    svc1(__NR_close, fd);
    if (m < 0 && m > -4096) return -1;

    if (g_vmeta_slots && g_vmeta_local_len > 0) {
        svc2(__NR_munmap, (long)g_vmeta_slots, (long)g_vmeta_local_len);
    }
    g_vmeta_slots = (struct vmeta_slot *)m;
    g_vmeta_local_cap = cap;
    g_vmeta_local_off = off;
    g_vmeta_local_len = slen;
    vmeta_publish_vma_snaps();
    return 0;
}

static inline uint64_t vmeta_align_64k(uint64_t v) {
    return (v + (VMETA_SLOTS_OFF - 1ULL)) & ~(VMETA_SLOTS_OFF - 1ULL);
}

static int vmeta_rehash_or_grow_locked(void) {
    if (g_vmeta_readonly) return -1;
    uint64_t cur_off = VMETA_SLOTS_OFF;
    uint32_t old_cap = 0;
    vmeta_read_active_desc(g_vmeta_hdr, &cur_off, &old_cap);
    if (!vmeta_valid_cap(old_cap)) return -1;
    if (vmeta_ensure_slots_locked() != 0) return -1;

    uint32_t new_cap = old_cap;
    if (g_vmeta_hdr->count * 2U >= old_cap && old_cap < VMETA_MAX_SLOTS) {
        new_cap = old_cap * 2U;
    } else if (old_cap >= VMETA_MAX_SLOTS &&
               g_vmeta_hdr->used <= g_vmeta_hdr->count &&
               g_vmeta_hdr->count >= old_cap - 1U) {
        return -1;
    }

    size_t tbl_bytes = (size_t)new_cap * sizeof(struct vmeta_slot);
    size_t new_slen = (size_t)k_page_up((uintptr_t)tbl_bytes);
    size_t old_slen = (size_t)k_page_up((uintptr_t)old_cap * sizeof(struct vmeta_slot));
    uint64_t new_64k = vmeta_align_64k((uint64_t)new_slen);
    uint64_t old_64k = vmeta_align_64k((uint64_t)old_slen);
    uint64_t next_off = (cur_off >= VMETA_SLOTS_OFF + new_64k) ? VMETA_SLOTS_OFF : (cur_off + old_64k);

    int fd = vmeta_open_backing_svc(O_RDWR);
    if (fd < 0) return -1;
    struct stat cur_st;
    if (svc2(__NR_fstat, fd, (long)&cur_st) != 0) {
        svc1(__NR_close, fd);
        return -1;
    }
    if ((uint64_t)cur_st.st_size < next_off + (uint64_t)new_slen) {
        if (svc2(__NR_ftruncate, fd, (long)(next_off + (uint64_t)new_slen)) != 0) {
            svc1(__NR_close, fd);
            return -1;
        }
    }
    long nm = svc6(__NR_mmap, 0, (long)new_slen, PROT_READ | PROT_WRITE,
                   MAP_SHARED, fd, (long)next_off);
    svc1(__NR_close, fd);
    if (nm < 0 && nm > -4096) return -1;

    struct vmeta_slot *ns = (struct vmeta_slot *)nm;
    k_memset(ns, 0, new_slen);

    uint32_t live = 0;
    uint32_t mask = new_cap - 1U;
    for (uint32_t i = 0; i < old_cap; i++) {
        uint64_t sh = g_vmeta_slots[i].hash;
        if (sh < 2ULL || g_vmeta_slots[i].flags == 0) continue;
        uint32_t idx = (uint32_t)(sh & mask);
        for (uint32_t p = 0; p < new_cap; p++) {
            uint32_t pos = (idx + p) & mask;
            if (ns[pos].hash == 0) {
                k_memcpy(&ns[pos], &g_vmeta_slots[i], sizeof(ns[pos]));
                live++;
                break;
            }
        }
    }

    // Legacy v3 upgrade into ping-pong descriptors on first rehash/grow: publish current table at [0]
    if (__atomic_load_n(&g_vmeta_hdr->tbl_ver, __ATOMIC_ACQUIRE) != 1U) {
        g_vmeta_hdr->active_idx = 0U;
        g_vmeta_hdr->tbl[0].off = cur_off;
        g_vmeta_hdr->tbl[0].cap = old_cap;
        g_vmeta_hdr->tbl[0].init_live = g_vmeta_hdr->count;
        g_vmeta_hdr->tbl[0].sync_pending = 0U;
        __atomic_store_n(&g_vmeta_hdr->tbl_ver, 1U, __ATOMIC_RELEASE);
    }

    uint32_t next_idx = (__atomic_load_n(&g_vmeta_hdr->active_idx, __ATOMIC_RELAXED) ^ 1U) & 1U;
    g_vmeta_hdr->tbl[next_idx].off = next_off;
    g_vmeta_hdr->tbl[next_idx].cap = new_cap;
    g_vmeta_hdr->tbl[next_idx].init_live = live;
    g_vmeta_hdr->tbl[next_idx].sync_pending = 1U;

    // Single atomic flip commits the non-overlapping target region; SIGKILL before this leaves
    // the old table 100% intact, and SIGKILL right after completes sync_pending on next lock!
    __atomic_store_n(&g_vmeta_hdr->active_idx, next_idx, __ATOMIC_RELEASE);

    if (g_vmeta_slots && g_vmeta_local_len > 0) {
        svc2(__NR_munmap, (long)g_vmeta_slots, (long)g_vmeta_local_len);
    }
    g_vmeta_slots = ns;
    g_vmeta_local_cap = new_cap;
    g_vmeta_local_off = next_off;
    g_vmeta_local_len = new_slen;
    vmeta_publish_vma_snaps();
    vmeta_sync_active_hdr_locked();
    return 0;
}

static __attribute__((noinline)) void vmeta_migrate_legacy_once(const char *dst_path) {
    // Seamlessly migrate legacy upper/.vroot_meta into isolated host meta_dir/.vroot_meta
    // only when dst_path does not exist yet and legacy file is a verified regular nlink==1 file.
    if (g_meta_dir_len == 0 || g_upper_len == 0) return;
    struct stat dst_st;
    if (lstat(dst_path, &dst_st) == 0) return;
    static char src_path[MAX_PATH];
    static char tmp_path[MAX_PATH];
    snprintf(src_path, sizeof(src_path), "%s/.vroot_meta", g_upper);
    int sfd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return;
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode) || sst.st_nlink != 1 ||
        sst.st_size < (off_t)VMETA_SLOTS_OFF || sst.st_size > (off_t)(32ULL * 1024ULL * 1024ULL)) {
        close(sfd);
        return;
    }
    snprintf(tmp_path, sizeof(tmp_path), "%s/.vroot_meta.mig.%d", g_meta_dir, (int)getpid());
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) { close(sfd); return; }
    uint8_t buf[2048];
    int ok = 1;
    for (;;) {
        ssize_t nr = read(sfd, buf, sizeof(buf));
        if (nr == 0) break;
        if (nr < 0) { if (errno == EINTR) continue; ok = 0; break; }
        ssize_t off = 0;
        while (off < nr) {
            ssize_t nw = write(dfd, buf + off, (size_t)(nr - off));
            if (nw < 0) { if (errno == EINTR) continue; ok = 0; break; }
            off += nw;
        }
        if (!ok) break;
    }
    close(sfd);
    close(dfd);
    if (ok) {
        if (link(tmp_path, dst_path) != 0 && errno != EEXIST) {
            (void)rename(tmp_path, dst_path);
        }
    }
    (void)unlink(tmp_path);
}

static __attribute__((noinline)) int vmeta_upgrade_v2_to_v3_locked(
    int fd, struct vmeta_header *hdr, size_t file_sz
) {
    uint32_t old_cap = hdr->capacity;
    if (!vmeta_valid_cap(old_cap)) return 0;
    size_t old_slen = (size_t)k_page_up((uintptr_t)old_cap * sizeof(struct vmeta_slot_v2));
    if (file_sz < VMETA_SLOTS_OFF + old_slen) return 0;
    void *old_m = mmap(NULL, old_slen, PROT_READ, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
    if (old_m == MAP_FAILED) return 0;

    size_t new_slen = (size_t)k_page_up((uintptr_t)old_cap * sizeof(struct vmeta_slot));
    void *tmp_m = mmap(NULL, new_slen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp_m == MAP_FAILED) {
        munmap(old_m, old_slen);
        return 0;
    }

    const struct vmeta_slot_v2 *v2 = (const struct vmeta_slot_v2 *)old_m;
    struct vmeta_slot *ns = (struct vmeta_slot *)tmp_m;
    uint32_t mask = old_cap - 1U;
    uint32_t live = 0;
    for (uint32_t i = 0; i < old_cap; i++) {
        uint64_t sh = v2[i].hash;
        if (sh < 2ULL || v2[i].flags == 0) continue;
        uint32_t idx = (uint32_t)(sh & mask);
        for (uint32_t p = 0; p < old_cap; p++) {
            uint32_t pos = (idx + p) & mask;
            if (ns[pos].hash == 0) {
                ns[pos].hash = sh;
                ns[pos].hl_ino = 0;
                ns[pos].uid = v2[i].uid;
                ns[pos].gid = v2[i].gid;
                ns[pos].mode = v2[i].mode;
                ns[pos].flags = v2[i].flags & (VMETA_HAS_UID | VMETA_HAS_GID | VMETA_HAS_MODE);
                k_memcpy(ns[pos].path, v2[i].path, sizeof(ns[pos].path));
                ns[pos].path[119] = '\0';
                live++;
                break;
            }
        }
    }
    munmap(old_m, old_slen);

    if (file_sz < VMETA_SLOTS_OFF + new_slen) {
        if (ftruncate(fd, (off_t)(VMETA_SLOTS_OFF + new_slen)) != 0) {
            munmap(tmp_m, new_slen);
            return 0;
        }
    }
    void *sm = mmap(NULL, new_slen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
    if (sm == MAP_FAILED) {
        munmap(tmp_m, new_slen);
        return 0;
    }
    k_memcpy(sm, ns, (size_t)old_cap * sizeof(struct vmeta_slot));
    munmap(tmp_m, new_slen);

    uint32_t old_gen = hdr->gen;
    k_memset(hdr, 0, sizeof(*hdr));
    hdr->magic = VMETA_MAGIC;
    hdr->version = VMETA_VERSION;
    hdr->capacity = old_cap;
    hdr->count = live;
    hdr->used = live;
    hdr->gen = old_gen + 1U;
    hdr->hl_count = 0;
    hdr->tbl_ver = 1U;
    hdr->next_hl_ino = VMETA_HL_INO_BASE;
    hdr->active_idx = 0U;
    hdr->tbl[0].off = VMETA_SLOTS_OFF;
    hdr->tbl[0].cap = old_cap;
    hdr->tbl[0].init_live = live;
    hdr->tbl[0].sync_pending = 0U;
    g_vmeta_slots = (struct vmeta_slot *)sm;
    g_vmeta_local_cap = old_cap;
    g_vmeta_local_off = VMETA_SLOTS_OFF;
    g_vmeta_local_len = new_slen;
    return 1;
}

void vmeta_init(void) {
    size_t mlen = 0;
    const char *mbase = vroot_meta_base(&mlen);
    if (mlen == 0) return;
    char mpath[MAX_PATH];
    snprintf(mpath, sizeof(mpath), "%s/.vroot_meta", mbase);
    vmeta_migrate_legacy_once(mpath);
    int fd = open(mpath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;

    // H5.1: Serialize concurrent cold-start initialization across processes via flock()!
    (void)flock(fd, LOCK_EX);

    size_t hdr_len = g_page_size;
    size_t init_slen = (size_t)k_page_up((uintptr_t)VMETA_INIT_SLOTS * sizeof(struct vmeta_slot));
    size_t min_file = VMETA_SLOTS_OFF + init_slen;
    struct stat st;
    int fresh = 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return;
    }
    if ((size_t)st.st_size < min_file) {
        if (ftruncate(fd, (off_t)min_file) != 0) {
            (void)flock(fd, LOCK_UN);
            close(fd);
            return;
        }
        fresh = 1;
    }
    void *hm = mmap(NULL, hdr_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (hm == MAP_FAILED) {
        (void)flock(fd, LOCK_UN);
        close(fd);
        return;
    }

    struct vmeta_header *hdr = (struct vmeta_header *)hm;
    int existing_v3 = 0;
    if (!fresh && hdr->magic == VMETA_MAGIC_V2 && hdr->version == 2U &&
        vmeta_valid_cap(hdr->capacity) && vmeta_upgrade_v2_to_v3_locked(fd, hdr, (size_t)st.st_size)) {
        // In-place VRMETA2 -> VRMETA3 upgrade completed cleanly under flock(LOCK_EX).
    } else if (fresh || hdr->magic != VMETA_MAGIC || hdr->version != VMETA_VERSION || !vmeta_valid_cap(hdr->capacity)) {
        struct stat cur_st;
        if (fstat(fd, &cur_st) != 0 ||
            ((size_t)cur_st.st_size < min_file && ftruncate(fd, (off_t)min_file) != 0)) {
            munmap(hm, hdr_len);
            (void)flock(fd, LOCK_UN);
            close(fd);
            return;
        }
        void *sm = mmap(NULL, init_slen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
        if (sm == MAP_FAILED) {
            munmap(hm, hdr_len);
            (void)flock(fd, LOCK_UN);
            close(fd);
            return;
        }
        k_memset(sm, 0, init_slen);
        k_memset(hdr, 0, sizeof(*hdr));
        hdr->magic = VMETA_MAGIC;
        hdr->version = VMETA_VERSION;
        hdr->capacity = VMETA_INIT_SLOTS;
        hdr->count = 0;
        hdr->used = 0;
        hdr->gen = 1;
        hdr->hl_count = 0;
        hdr->tbl_ver = 1U;
        hdr->next_hl_ino = VMETA_HL_INO_BASE;
        hdr->active_idx = 0U;
        hdr->tbl[0].off = VMETA_SLOTS_OFF;
        hdr->tbl[0].cap = VMETA_INIT_SLOTS;
        hdr->tbl[0].init_live = 0U;
        hdr->tbl[0].sync_pending = 0U;
        g_vmeta_slots = (struct vmeta_slot *)sm;
        g_vmeta_local_cap = VMETA_INIT_SLOTS;
        g_vmeta_local_off = VMETA_SLOTS_OFF;
        g_vmeta_local_len = init_slen;
    } else {
        existing_v3 = 1;
    }

    // Drop flock BEFORE acquiring vmeta_lock() (avoids lock-order inversion), then map the active
    // descriptor under vmeta_lock() and never ftruncate below the current backing file size!
    (void)flock(fd, LOCK_UN);
    g_vmeta_readonly = 0;
    g_vmeta_hdr = hdr;
    g_vmeta_hdr_len = hdr_len;
    if (existing_v3) {
        uint64_t lsm = k_async_sig_shield_enter();
        vmeta_lock();
        uint64_t off = VMETA_SLOTS_OFF;
        uint32_t cur_cap = 0;
        vmeta_read_active_desc(hdr, &off, &cur_cap);
        if (!vmeta_valid_cap(cur_cap)) {
            vmeta_unlock();
            k_async_sig_shield_exit(lsm);
            munmap(hm, hdr_len);
            g_vmeta_hdr = NULL;
            g_vmeta_hdr_len = 0;
            close(fd);
            return;
        }
        size_t slen = (size_t)k_page_up((uintptr_t)cur_cap * sizeof(struct vmeta_slot));
        struct stat cur_st;
        if (fstat(fd, &cur_st) != 0 ||
            ((uint64_t)cur_st.st_size < off + (uint64_t)slen &&
             ftruncate(fd, (off_t)(off + (uint64_t)slen)) != 0)) {
            vmeta_unlock();
            k_async_sig_shield_exit(lsm);
            munmap(hm, hdr_len);
            g_vmeta_hdr = NULL;
            g_vmeta_hdr_len = 0;
            close(fd);
            return;
        }
        void *sm = mmap(NULL, slen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)off);
        if (sm == MAP_FAILED) {
            vmeta_unlock();
            k_async_sig_shield_exit(lsm);
            munmap(hm, hdr_len);
            g_vmeta_hdr = NULL;
            g_vmeta_hdr_len = 0;
            close(fd);
            return;
        }
        g_vmeta_slots = (struct vmeta_slot *)sm;
        g_vmeta_local_cap = cur_cap;
        g_vmeta_local_off = off;
        g_vmeta_local_len = slen;
        vmeta_unlock();
        k_async_sig_shield_exit(lsm);
    }
    close(fd);
    vmeta_publish_vma_snaps();
}

void vmeta_init_ro(void) {
    size_t mlen = 0;
    const char *mbase = vroot_meta_base(&mlen);
    if (mlen == 0) return;
    char mpath[MAX_PATH];
    snprintf(mpath, sizeof(mpath), "%s/.vroot_meta", mbase);
    int fd = open(mpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && g_meta_dir_len > 0 && g_upper_len > 0) {
        snprintf(mpath, sizeof(mpath), "%s/.vroot_meta", g_upper);
        fd = open(mpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (fd < 0) return;
    struct stat st;
    size_t hdr_len = g_page_size;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || (size_t)st.st_size < VMETA_SLOTS_OFF) {
        close(fd);
        return;
    }
    void *hm = mmap(NULL, hdr_len, PROT_READ, MAP_SHARED, fd, 0);
    if (hm == MAP_FAILED) {
        close(fd);
        return;
    }
    struct vmeta_header *hdr = (struct vmeta_header *)hm;
    uint64_t off = VMETA_SLOTS_OFF;
    uint32_t cap = 0;
    if (hdr->magic != VMETA_MAGIC || hdr->version != VMETA_VERSION) {
        munmap(hm, hdr_len);
        close(fd);
        return;
    }
    vmeta_read_active_desc(hdr, &off, &cap);
    if (!vmeta_valid_cap(cap)) {
        munmap(hm, hdr_len);
        close(fd);
        return;
    }
    size_t slen = (size_t)k_page_up((uintptr_t)cap * sizeof(struct vmeta_slot));
    if ((uint64_t)st.st_size < off + (uint64_t)slen) {
        munmap(hm, hdr_len);
        close(fd);
        return;
    }
    void *sm = mmap(NULL, slen, PROT_READ, MAP_SHARED, fd, (off_t)off);
    close(fd);
    if (sm == MAP_FAILED) {
        munmap(hm, hdr_len);
        return;
    }
    g_vmeta_readonly = 1;
    g_vmeta_hdr = hdr;
    g_vmeta_hdr_len = hdr_len;
    g_vmeta_slots = (struct vmeta_slot *)sm;
    g_vmeta_local_cap = cap;
    g_vmeta_local_off = off;
    g_vmeta_local_len = slen;
    vmeta_publish_vma_snaps();
}

static uint64_t vmeta_norm_hash(const char *gpath, char key_out[120]) {
    if (!gpath || !gpath[0]) {
        key_out[0] = '\0';
        return 0;
    }
    size_t len = k_strlen(gpath);
    while (len > 1 && gpath[len - 1] == '/') len--;

    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)gpath[i];
        h *= 1099511628211ULL;
    }
    if (h < 2ULL) h += 2ULL;

    if (len < 120) {
        k_memcpy(key_out, gpath, len);
        key_out[len] = '\0';
    } else {
        k_memcpy(key_out, gpath + (len - 119), 119);
        key_out[119] = '\0';
    }
    return h;
}

static int vmeta_find_locked(uint64_t h, const char key[120], int *first_free_out) {
    uint32_t cap = g_vmeta_local_cap;
    uint32_t mask = cap - 1U;
    uint32_t idx = (uint32_t)(h & mask);
    int first_free = -1;
    for (uint32_t probe = 0; probe < cap; probe++) {
        uint32_t pos = (idx + probe) & mask;
        uint64_t sh = g_vmeta_slots[pos].hash;
        if (sh == 0) {
            if (first_free < 0) first_free = (int)pos;
            if (first_free_out) *first_free_out = first_free;
            return -1;
        }
        if (sh == 1) {
            if (first_free < 0) first_free = (int)pos;
            continue;
        }
        if (sh == h && k_strcmp(g_vmeta_slots[pos].path, key) == 0) {
            return (int)pos;
        }
    }
    if (first_free_out) *first_free_out = first_free;
    return -1;
}

static int vmeta_upsert_locked(uint64_t h, const char key[120]) {
    if (vmeta_ensure_slots_locked() != 0) return -1;
    int free_pos = -1;
    int pos = vmeta_find_locked(h, key, &free_pos);
    if (pos >= 0) return pos;

    // Trigger dynamic rehash/growth at >= 70% load factor (live + tombstones)
    if (g_vmeta_hdr->used * 10U >= g_vmeta_hdr->capacity * 7U) {
        if (vmeta_rehash_or_grow_locked() == 0) {
            free_pos = -1;
            pos = vmeta_find_locked(h, key, &free_pos);
            if (pos >= 0) return pos;
        }
    }
    if (free_pos < 0) return -1;
    int was_empty = (g_vmeta_slots[free_pos].hash == 0);
    k_memset(&g_vmeta_slots[free_pos], 0, sizeof(g_vmeta_slots[free_pos]));
    g_vmeta_slots[free_pos].hash = h;
    k_strlcpy(g_vmeta_slots[free_pos].path, key, sizeof(g_vmeta_slots[free_pos].path));
    __atomic_add_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
    if (was_empty) __atomic_add_fetch(&g_vmeta_hdr->used, 1, __ATOMIC_RELEASE);
    return free_pos;
}

static uint64_t vmeta_hl_inode_key(uint64_t ino, char key_out[120]) {
    static const char hex[] = "0123456789abcdef";
    key_out[0] = '\x01';
    key_out[1] = 'h';
    key_out[2] = 'l';
    key_out[3] = ':';
    for (int i = 15; i >= 0; i--) {
        key_out[4 + (15 - i)] = hex[(ino >> (i * 4)) & 0xf];
    }
    key_out[20] = '\0';
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < 20; i++) {
        h ^= (unsigned char)key_out[i];
        h *= 1099511628211ULL;
    }
    if (h < 2ULL) h += 2ULL;
    return h;
}

int vmeta_parse_hl_gpath(const char *gpath, uint64_t *ino_out) {
    if (!gpath || k_strncmp(gpath, "/.vroot_hl/", 11) != 0) return 0;
    const char *p = gpath + 11;
    uint64_t v = 0;
    for (int i = 0; i < 16; i++) {
        char c = p[i];
        uint64_t nib = 0;
        if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') nib = (uint64_t)(c - 'a' + 10);
        else return 0;
        v = (v << 4) | nib;
    }
    if (p[16] == '\0') {
        if (ino_out) *ino_out = v;
        return 1;
    }
    if (k_strcmp(p + 16, " (deleted)") == 0) {
        if (ino_out) *ino_out = v;
        return 2;
    }
    return 0;
}

static void vmeta_delete_locked(uint64_t h, const char key[120]) {
    int pos = vmeta_find_locked(h, key, NULL);
    if (pos >= 0) {
        g_vmeta_slots[pos].hash = 1ULL;
        g_vmeta_slots[pos].flags = 0;
        g_vmeta_slots[pos].hl_ino = 0;
        if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
    }
}

uint64_t vmeta_hl_lock_enter(void) {
    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    return sm;
}

void vmeta_hl_lock_exit(uint64_t saved_mask) {
    vmeta_unlock();
    k_async_sig_shield_exit(saved_mask);
}

int vmeta_hl_path_ok(const char *gpath) {
    if (!gpath || !gpath[0]) return 0;
    size_t len = k_strlen(gpath);
    while (len > 1 && gpath[len - 1] == '/') len--;
    return (len > 0 && len < 120);
}

int vmeta_hl_reserve_slots_locked(uint32_t needed) {
    if (!g_vmeta_hdr || g_vmeta_readonly) return -EIO;
    if (vmeta_ensure_slots_locked() != 0) return -EIO;
    if (((uint64_t)g_vmeta_hdr->used + needed) * 10ULL >= (uint64_t)g_vmeta_hdr->capacity * 7ULL ||
        ((uint64_t)g_vmeta_hdr->count + needed) >= (uint64_t)g_vmeta_hdr->capacity) {
        (void)vmeta_rehash_or_grow_locked();
    }
    if (((uint64_t)g_vmeta_hdr->used + needed) >= (uint64_t)g_vmeta_hdr->capacity) {
        return -ENOSPC;
    }
    return 0;
}

struct vmeta_move_item {
    struct vmeta_slot slot;
    char path[256];
};

int vmeta_hl_has_subtree(const char *gpath) {
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return 0;
    if (__atomic_load_n(&g_vmeta_hdr->hl_count, __ATOMIC_ACQUIRE) == 0) return 0;
    size_t glen = k_strlen(gpath);
    while (glen > 1 && gpath[glen - 1] == '/') glen--;
    uint64_t sm = vmeta_hl_lock_enter();
    int found = (vmeta_hl_lookup_path_locked(gpath) != 0);
    if (!found && vmeta_ensure_slots_locked() == 0) {
        int is_root = (glen == 1 && gpath[0] == '/');
        uint32_t cap = g_vmeta_local_cap;
        for (uint32_t i = 0; i < cap; i++) {
            if (g_vmeta_slots[i].hash < 2ULL || !(g_vmeta_slots[i].flags & VMETA_HAS_HL)) continue;
            const char *sp = g_vmeta_slots[i].path;
            if (sp[0] != '/') continue;
            if (is_root || (k_strncmp(sp, gpath, glen) == 0 && sp[glen] == '/')) {
                found = 1;
                break;
            }
        }
    }
    vmeta_hl_lock_exit(sm);
    return found;
}

int vmeta_hl_can_rename_locked(const char *old_gpath, const char *new_gpath, int is_exchange) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !old_gpath || !new_gpath || !old_gpath[0] || !new_gpath[0]) {
        return 0;
    }
    if (__atomic_load_n(&g_vmeta_hdr->hl_count, __ATOMIC_ACQUIRE) == 0) return 0;
    if (vmeta_ensure_slots_locked() != 0) return -EIO;

    size_t olen = k_strlen(old_gpath);
    while (olen > 1 && old_gpath[olen - 1] == '/') olen--;
    size_t nlen = k_strlen(new_gpath);
    while (nlen > 1 && new_gpath[nlen - 1] == '/') nlen--;

    char okey[120], nkey[120];
    uint64_t oh = vmeta_norm_hash(old_gpath, okey);
    uint64_t nh = vmeta_norm_hash(new_gpath, nkey);
    if (!oh || !nh) return -EINVAL;

    if (vmeta_hl_path_ok(old_gpath)) {
        int opos = vmeta_find_locked(oh, okey, NULL);
        if (opos >= 0 && (g_vmeta_slots[opos].flags & VMETA_HAS_HL)) {
            if (!vmeta_hl_path_ok(new_gpath)) return -ENAMETOOLONG;
        }
    }
    if (is_exchange && vmeta_hl_path_ok(new_gpath)) {
        int npos = vmeta_find_locked(nh, nkey, NULL);
        if (npos >= 0 && (g_vmeta_slots[npos].flags & VMETA_HAS_HL)) {
            if (!vmeta_hl_path_ok(old_gpath)) return -ENAMETOOLONG;
        }
    }

    uint32_t cap = g_vmeta_local_cap;
    for (uint32_t i = 0; i < cap; i++) {
        if (g_vmeta_slots[i].hash < 2ULL || !(g_vmeta_slots[i].flags & VMETA_HAS_HL)) continue;
        const char *sp = g_vmeta_slots[i].path;
        if (sp[0] != '/') continue;
        if (olen > 1 && olen < 119 && k_strncmp(sp, old_gpath, olen) == 0 && sp[olen] == '/') {
            size_t slen = k_strlen(sp + olen);
            if (nlen == 0 || nlen + slen >= 120) return -ENAMETOOLONG;
        } else if (is_exchange && nlen > 1 && nlen < 119 && k_strncmp(sp, new_gpath, nlen) == 0 && sp[nlen] == '/') {
            size_t slen = k_strlen(sp + nlen);
            if (olen == 0 || olen + slen >= 120) return -ENAMETOOLONG;
        }
    }
    return vmeta_hl_reserve_slots_locked(is_exchange ? 2U : 1U);
}

uint64_t vmeta_hl_lookup_path_locked(const char *gpath) {
    if (!g_vmeta_hdr || !gpath || !gpath[0] || !vmeta_hl_path_ok(gpath)) return 0;
    if (__atomic_load_n(&g_vmeta_hdr->hl_count, __ATOMIC_ACQUIRE) == 0) return 0;
    if (vmeta_ensure_slots_locked() != 0) return 0;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return 0;
    int pos = vmeta_find_locked(h, key, NULL);
    if (pos >= 0 && (g_vmeta_slots[pos].flags & VMETA_HAS_HL)) {
        return g_vmeta_slots[pos].hl_ino;
    }
    return 0;
}

uint64_t vmeta_hl_lookup_path(const char *gpath) {
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return 0;
    if (__atomic_load_n(&g_vmeta_hdr->hl_count, __ATOMIC_ACQUIRE) == 0) return 0;
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t ino = vmeta_hl_lookup_path_locked(gpath);
    vmeta_hl_lock_exit(sm);
    return ino;
}

uint64_t vmeta_hl_alloc_ino_locked(void) {
    if (!g_vmeta_hdr || g_vmeta_readonly) return 0;
    if (g_vmeta_hdr->next_hl_ino < VMETA_HL_INO_BASE) {
        g_vmeta_hdr->next_hl_ino = VMETA_HL_INO_BASE;
    }
    uint64_t ino = g_vmeta_hdr->next_hl_ino;
    __atomic_store_n(&g_vmeta_hdr->next_hl_ino, ino + 1ULL, __ATOMIC_RELEASE);
    return ino;
}

int vmeta_hl_promote_and_link_locked(const char *g1, const char *g2, uint64_t new_ino) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !g1 || !g2 || !new_ino) return -EINVAL;
    if (!vmeta_hl_path_ok(g1) || !vmeta_hl_path_ok(g2)) return -ENAMETOOLONG;
    if (vmeta_ensure_slots_locked() != 0) return -EIO;
    char k1[120], k2[120], ki[120];
    uint64_t h1 = vmeta_norm_hash(g1, k1);
    uint64_t h2 = vmeta_norm_hash(g2, k2);
    uint64_t hi = vmeta_hl_inode_key(new_ino, ki);
    if (!h1 || !h2 || !hi) return -EINVAL;

    uint32_t saved_uid = 0, saved_gid = 0, saved_mode = 0, saved_flags = 0;
    int had_old = 0;
    int old_p1 = vmeta_find_locked(h1, k1, NULL);
    if (old_p1 >= 0 && g_vmeta_slots[old_p1].flags != 0) {
        had_old = 1;
        saved_uid = g_vmeta_slots[old_p1].uid;
        saved_gid = g_vmeta_slots[old_p1].gid;
        saved_mode = g_vmeta_slots[old_p1].mode;
        saved_flags = g_vmeta_slots[old_p1].flags & (VMETA_HAS_UID | VMETA_HAS_GID | VMETA_HAS_MODE);
    }

    int pi = vmeta_upsert_locked(hi, ki);
    if (pi < 0) return -ENOSPC;
    g_vmeta_slots[pi].uid = saved_uid;
    g_vmeta_slots[pi].gid = saved_gid;
    g_vmeta_slots[pi].mode = saved_mode;
    g_vmeta_slots[pi].flags = VMETA_IS_HL_INODE | saved_flags;
    g_vmeta_slots[pi].hl_ino = 2ULL;

    int p1 = vmeta_upsert_locked(h1, k1);
    if (p1 < 0) {
        vmeta_delete_locked(hi, ki);
        return -ENOSPC;
    }
    g_vmeta_slots[p1].uid = 0;
    g_vmeta_slots[p1].gid = 0;
    g_vmeta_slots[p1].mode = 0;
    g_vmeta_slots[p1].flags = VMETA_HAS_HL;
    g_vmeta_slots[p1].hl_ino = new_ino;

    int p2 = vmeta_upsert_locked(h2, k2);
    if (p2 < 0) {
        if (had_old) {
            int rp1 = vmeta_find_locked(h1, k1, NULL);
            if (rp1 >= 0) {
                g_vmeta_slots[rp1].uid = saved_uid;
                g_vmeta_slots[rp1].gid = saved_gid;
                g_vmeta_slots[rp1].mode = saved_mode;
                g_vmeta_slots[rp1].flags = saved_flags;
                g_vmeta_slots[rp1].hl_ino = 0;
            }
        } else {
            vmeta_delete_locked(h1, k1);
        }
        vmeta_delete_locked(hi, ki);
        return -ENOSPC;
    }
    g_vmeta_slots[p2].uid = 0;
    g_vmeta_slots[p2].gid = 0;
    g_vmeta_slots[p2].mode = 0;
    g_vmeta_slots[p2].flags = VMETA_HAS_HL;
    g_vmeta_slots[p2].hl_ino = new_ino;

    __atomic_add_fetch(&g_vmeta_hdr->hl_count, 2U, __ATOMIC_RELEASE);
    return 0;
}

int vmeta_hl_add_link_locked(const char *g2, uint64_t hl_ino) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !g2 || !hl_ino) return -EINVAL;
    if (!vmeta_hl_path_ok(g2)) return -ENAMETOOLONG;
    if (vmeta_ensure_slots_locked() != 0) return -EIO;
    char k2[120], ki[120];
    uint64_t h2 = vmeta_norm_hash(g2, k2);
    uint64_t hi = vmeta_hl_inode_key(hl_ino, ki);
    if (!h2 || !hi) return -EINVAL;
    if (vmeta_find_locked(hi, ki, NULL) < 0) return -ENOENT;
    int p2 = vmeta_upsert_locked(h2, k2);
    if (p2 < 0) return -ENOSPC;
    g_vmeta_slots[p2].uid = 0;
    g_vmeta_slots[p2].gid = 0;
    g_vmeta_slots[p2].mode = 0;
    g_vmeta_slots[p2].flags = VMETA_HAS_HL;
    g_vmeta_slots[p2].hl_ino = hl_ino;
    // Re-lookup inode slot in case vmeta_upsert_locked rehashed/grew the table!
    int pi = vmeta_find_locked(hi, ki, NULL);
    if (pi < 0) {
        vmeta_delete_locked(h2, k2);
        return -ENOENT;
    }
    g_vmeta_slots[pi].hl_ino++;
    __atomic_add_fetch(&g_vmeta_hdr->hl_count, 1U, __ATOMIC_RELEASE);
    return 0;
}

uint64_t vmeta_hl_unlink_locked(const char *gpath) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return 0;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return 0;
    if (vmeta_ensure_slots_locked() != 0) return 0;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return 0;
    int pos = vmeta_find_locked(h, key, NULL);
    if (pos < 0) return 0;
    uint32_t fl = g_vmeta_slots[pos].flags;
    uint64_t ino = g_vmeta_slots[pos].hl_ino;
    if ((fl & VMETA_HAS_HL) && !vmeta_hl_path_ok(gpath)) return 0;
    vmeta_delete_locked(h, key);
    if (!(fl & VMETA_HAS_HL) || ino == 0) return 0;
    if (g_vmeta_hdr->hl_count > 0) __atomic_sub_fetch(&g_vmeta_hdr->hl_count, 1U, __ATOMIC_RELEASE);
    char ki[120];
    uint64_t hi = vmeta_hl_inode_key(ino, ki);
    int pi = vmeta_find_locked(hi, ki, NULL);
    if (pi >= 0 && (g_vmeta_slots[pi].flags & VMETA_IS_HL_INODE)) {
        if (g_vmeta_slots[pi].hl_ino > 1ULL) {
            g_vmeta_slots[pi].hl_ino--;
            return 0;
        }
        vmeta_delete_locked(hi, ki);
        return ino;
    }
    return 0;
}

void vmeta_set_owner_ex_locked(const char *gpath, uid_t uid, gid_t gid, int is_dir) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (uid == (uid_t)-1 && gid == (gid_t)-1) return;

    uint64_t direct_ino = 0;
    int hl_parse = vmeta_parse_hl_gpath(gpath, &direct_ino);
    if (hl_parse == 2) return;
    int is_hl_fd = (hl_parse == 1);
    int path_ok_hl = vmeta_hl_path_ok(gpath);
    char key[120];
    uint64_t h = is_hl_fd ? vmeta_hl_inode_key(direct_ino, key) : vmeta_norm_hash(gpath, key);
    if (!h) return;

    if (vmeta_ensure_slots_locked() == 0) {
        int pos = -1;
        if (is_hl_fd) {
            pos = vmeta_find_locked(h, key, NULL);
            if (pos >= 0 && !(g_vmeta_slots[pos].flags & VMETA_IS_HL_INODE)) pos = -1;
        } else {
            int cur = vmeta_find_locked(h, key, NULL);
            if (cur >= 0 && (g_vmeta_slots[cur].flags & VMETA_HAS_HL) && g_vmeta_slots[cur].hl_ino != 0) {
                if (path_ok_hl) {
                    char ikey[120];
                    uint64_t ih = vmeta_hl_inode_key(g_vmeta_slots[cur].hl_ino, ikey);
                    pos = vmeta_find_locked(ih, ikey, NULL);
                }
            } else if (!(cur >= 0 && (g_vmeta_slots[cur].flags & VMETA_HAS_HL))) {
                pos = vmeta_upsert_locked(h, key);
            }
        }
        if (pos >= 0) {
            if (uid != (uid_t)-1) {
                g_vmeta_slots[pos].uid = (uint32_t)uid;
                g_vmeta_slots[pos].flags |= VMETA_HAS_UID;
            }
            if (gid != (gid_t)-1) {
                g_vmeta_slots[pos].gid = (uint32_t)gid;
                g_vmeta_slots[pos].flags |= VMETA_HAS_GID;
            }
            if (!is_dir && (g_vmeta_slots[pos].flags & VMETA_HAS_MODE)) {
                // Match Linux should_remove_suid(): clear S_ISUID always, and clear S_ISGID
                // on non-directories when S_IXGRP (00010) is set.
                uint32_t m = g_vmeta_slots[pos].mode;
                m &= ~04000U;
                if (m & 00010U) m &= ~02000U;
                g_vmeta_slots[pos].mode = m;
            }
        }
    }
}

void vmeta_set_owner_locked(const char *gpath, uid_t uid, gid_t gid) {
    vmeta_set_owner_ex_locked(gpath, uid, gid, 0);
}

void vmeta_set_owner_ex(const char *gpath, uid_t uid, gid_t gid, int is_dir) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (uid == (uid_t)-1 && gid == (gid_t)-1) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    vmeta_set_owner_ex_locked(gpath, uid, gid, is_dir);
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

void vmeta_set_owner(const char *gpath, uid_t uid, gid_t gid) {
    vmeta_set_owner_ex(gpath, uid, gid, 0);
}

void vmeta_set_mode_locked(const char *gpath, uint32_t mode_bits) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;

    uint64_t direct_ino = 0;
    int hl_parse = vmeta_parse_hl_gpath(gpath, &direct_ino);
    if (hl_parse == 2) return;
    int is_hl_fd = (hl_parse == 1);
    int path_ok_hl = vmeta_hl_path_ok(gpath);
    char key[120];
    uint64_t h = is_hl_fd ? vmeta_hl_inode_key(direct_ino, key) : vmeta_norm_hash(gpath, key);
    if (!h) return;

    if (vmeta_ensure_slots_locked() == 0) {
        int pos = -1;
        if (is_hl_fd) {
            pos = vmeta_find_locked(h, key, NULL);
            if (pos >= 0 && !(g_vmeta_slots[pos].flags & VMETA_IS_HL_INODE)) pos = -1;
        } else {
            int cur = vmeta_find_locked(h, key, NULL);
            if (cur >= 0 && (g_vmeta_slots[cur].flags & VMETA_HAS_HL) && g_vmeta_slots[cur].hl_ino != 0) {
                if (path_ok_hl) {
                    char ikey[120];
                    uint64_t ih = vmeta_hl_inode_key(g_vmeta_slots[cur].hl_ino, ikey);
                    pos = vmeta_find_locked(ih, ikey, NULL);
                }
            } else if (!(cur >= 0 && (g_vmeta_slots[cur].flags & VMETA_HAS_HL))) {
                pos = vmeta_upsert_locked(h, key);
            }
        }
        if (pos >= 0) {
            g_vmeta_slots[pos].mode = mode_bits & 07777U;
            g_vmeta_slots[pos].flags |= VMETA_HAS_MODE;
        }
    }
}

void vmeta_set_mode(const char *gpath, uint32_t mode_bits) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    vmeta_set_mode_locked(gpath, mode_bits);
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

int vmeta_lookup_ext(const char *gpath, uint32_t *uid_out, uint32_t *gid_out,
                     uint32_t *mode_out, uint32_t *flags_out,
                     uint64_t *hl_ino_out, uint64_t *hl_nlink_out) {
    if (hl_ino_out) *hl_ino_out = 0;
    if (hl_nlink_out) *hl_nlink_out = 0;
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return 0;

    uint64_t parsed_ino = 0;
    int hl_parse = vmeta_parse_hl_gpath(gpath, &parsed_ino);
    int is_hl_fd = (hl_parse != 0);
    if (!is_hl_fd && __atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return 0;

    char key[120];
    uint64_t h = is_hl_fd ? vmeta_hl_inode_key(parsed_ino, key) : vmeta_norm_hash(gpath, key);
    if (!h) return 0;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    int found = 0;
    if (is_hl_fd) {
        if (uid_out)   *uid_out   = 0;
        if (gid_out)   *gid_out   = 0;
        if (mode_out)  *mode_out  = 0;
        if (flags_out) *flags_out = VMETA_HAS_HL;
        if (hl_ino_out) *hl_ino_out = parsed_ino;
        if (hl_parse == 1 && vmeta_ensure_slots_locked() == 0) {
            int pi = vmeta_find_locked(h, key, NULL);
            if (pi >= 0 && (g_vmeta_slots[pi].flags & VMETA_IS_HL_INODE)) {
                uint32_t mfl = g_vmeta_slots[pi].flags & (VMETA_HAS_UID | VMETA_HAS_GID | VMETA_HAS_MODE);
                if (uid_out)      *uid_out      = g_vmeta_slots[pi].uid;
                if (gid_out)      *gid_out      = g_vmeta_slots[pi].gid;
                if (mode_out)     *mode_out     = g_vmeta_slots[pi].mode;
                if (flags_out)    *flags_out    = mfl | VMETA_HAS_HL;
                if (hl_nlink_out) *hl_nlink_out = g_vmeta_slots[pi].hl_ino;
            }
        }
        found = 1;
    } else if (vmeta_ensure_slots_locked() == 0) {
        int pos = vmeta_find_locked(h, key, NULL);
        if (pos >= 0 && g_vmeta_slots[pos].flags != 0) {
            if ((g_vmeta_slots[pos].flags & VMETA_HAS_HL) && g_vmeta_slots[pos].hl_ino != 0) {
                if (vmeta_hl_path_ok(gpath)) {
                    uint64_t target_ino = g_vmeta_slots[pos].hl_ino;
                    char ikey[120];
                    uint64_t ih = vmeta_hl_inode_key(target_ino, ikey);
                    int pi = vmeta_find_locked(ih, ikey, NULL);
                    if (pi >= 0 && (g_vmeta_slots[pi].flags & VMETA_IS_HL_INODE)) {
                        uint32_t mfl = g_vmeta_slots[pi].flags & (VMETA_HAS_UID | VMETA_HAS_GID | VMETA_HAS_MODE);
                        if (uid_out)      *uid_out      = g_vmeta_slots[pi].uid;
                        if (gid_out)      *gid_out      = g_vmeta_slots[pi].gid;
                        if (mode_out)     *mode_out     = g_vmeta_slots[pi].mode;
                        if (flags_out)    *flags_out    = mfl | VMETA_HAS_HL;
                        if (hl_ino_out)   *hl_ino_out   = target_ino;
                        if (hl_nlink_out) *hl_nlink_out = g_vmeta_slots[pi].hl_ino;
                        found = 1;
                    }
                }
            } else {
                if (uid_out)   *uid_out   = g_vmeta_slots[pos].uid;
                if (gid_out)   *gid_out   = g_vmeta_slots[pos].gid;
                if (mode_out)  *mode_out  = g_vmeta_slots[pos].mode;
                if (flags_out) *flags_out = g_vmeta_slots[pos].flags;
                found = 1;
            }
        }
    }
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
    return found;
}

int vmeta_lookup(const char *gpath, uint32_t *uid_out, uint32_t *gid_out,
                 uint32_t *mode_out, uint32_t *flags_out) {
    return vmeta_lookup_ext(gpath, uid_out, gid_out, mode_out, flags_out, NULL, NULL);
}

void vmeta_delete(const char *gpath) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;
    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    (void)vmeta_hl_unlink_locked(gpath);
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

uint64_t vmeta_rename_hl_locked(const char *old_gpath, const char *new_gpath) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !old_gpath || !new_gpath || !old_gpath[0] || !new_gpath[0]) return 0;
    if (g_vstate && g_vstate->read_only) return 0;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return 0;

    char okey[120], nkey[120];
    uint64_t oh = vmeta_norm_hash(old_gpath, okey);
    uint64_t nh = vmeta_norm_hash(new_gpath, nkey);
    if (!oh || !nh || (oh == nh && k_strcmp(okey, nkey) == 0)) return 0;

    size_t olen = k_strlen(old_gpath);
    while (olen > 1 && old_gpath[olen - 1] == '/') olen--;
    size_t nlen = k_strlen(new_gpath);
    while (nlen > 1 && new_gpath[nlen - 1] == '/') nlen--;

    uint64_t drop_ino = 0;
    if (vmeta_ensure_slots_locked() == 0) {
        // 1. Atomically move exact entry old_gpath -> new_gpath (handling HL overwrites cleanly!)
        int opos = vmeta_find_locked(oh, okey, NULL);
        int npos = vmeta_find_locked(nh, nkey, NULL);
        int op_hl = (opos >= 0 && (g_vmeta_slots[opos].flags & VMETA_HAS_HL));
        int np_hl = (npos >= 0 && (g_vmeta_slots[npos].flags & VMETA_HAS_HL));
        int old_ok_hl = vmeta_hl_path_ok(old_gpath);
        int new_ok_hl = vmeta_hl_path_ok(new_gpath);
        if (op_hl && !old_ok_hl) opos = -1;
        if (np_hl && !new_ok_hl) npos = -1;
        if (opos >= 0 && npos >= 0 && op_hl && np_hl &&
            g_vmeta_slots[opos].hl_ino == g_vmeta_slots[npos].hl_ino) {
            return 0;
        }
        if (npos >= 0 && np_hl) {
            drop_ino = vmeta_hl_unlink_locked(new_gpath);
            opos = vmeta_find_locked(oh, okey, NULL);
            if (opos >= 0 && (g_vmeta_slots[opos].flags & VMETA_HAS_HL) && !old_ok_hl) opos = -1;
        }
        if (opos >= 0 && g_vmeta_slots[opos].flags != 0) {
            if ((g_vmeta_slots[opos].flags & VMETA_HAS_HL) && !new_ok_hl) {
                return drop_ino;
            }
            struct vmeta_slot saved;
            k_memcpy(&saved, &g_vmeta_slots[opos], sizeof(saved));
            vmeta_delete_locked(oh, okey);
            int dst_pos = vmeta_upsert_locked(nh, nkey);
            if (dst_pos >= 0) {
                g_vmeta_slots[dst_pos].uid = saved.uid;
                g_vmeta_slots[dst_pos].gid = saved.gid;
                g_vmeta_slots[dst_pos].mode = saved.mode;
                g_vmeta_slots[dst_pos].flags = saved.flags;
                g_vmeta_slots[dst_pos].hl_ino = saved.hl_ino;
            }
        } else if (npos >= 0) {
            vmeta_delete_locked(nh, nkey);
        }

        // 2. Move all direct/nested child entries under old_gpath/... -> new_gpath/... via anon mmap (no 512 cap!)
        if (olen > 1 && olen < 119 && nlen < 119) {
            uint32_t cap = g_vmeta_local_cap;
            uint32_t match_cnt = 0;
            for (uint32_t i = 0; i < cap; i++) {
                if (g_vmeta_slots[i].hash < 2ULL || g_vmeta_slots[i].flags == 0) continue;
                const char *sp = g_vmeta_slots[i].path;
                if (sp[0] == '/' && k_strncmp(sp, old_gpath, olen) == 0 && sp[olen] == '/') {
                    size_t slen = k_strlen(sp + olen);
                    if (nlen + slen < sizeof(((struct vmeta_move_item *)0)->path)) match_cnt++;
                }
            }
            if (match_cnt > 0) {
                size_t msz = (size_t)k_page_up((uintptr_t)match_cnt * sizeof(struct vmeta_move_item));
                long mm = svc6(__NR_mmap, 0, (long)msz, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (!(mm < 0 && mm > -4096) && mm != 0) {
                    struct vmeta_move_item *mv = (struct vmeta_move_item *)mm;
                    uint32_t nmoved = 0;
                    for (uint32_t i = 0; i < cap && nmoved < match_cnt; i++) {
                        if (g_vmeta_slots[i].hash < 2ULL || g_vmeta_slots[i].flags == 0) continue;
                        const char *sp = g_vmeta_slots[i].path;
                        if (sp[0] == '/' && k_strncmp(sp, old_gpath, olen) == 0 && sp[olen] == '/') {
                            size_t slen = k_strlen(sp + olen);
                            if (nlen + slen < sizeof(mv[0].path)) {
                                k_memcpy(&mv[nmoved].slot, &g_vmeta_slots[i], sizeof(mv[0].slot));
                                k_memcpy(mv[nmoved].path, new_gpath, nlen);
                                k_memcpy(mv[nmoved].path + nlen, sp + olen, slen + 1);
                                g_vmeta_slots[i].hash = 1ULL;
                                g_vmeta_slots[i].flags = 0;
                                g_vmeta_slots[i].hl_ino = 0;
                                if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
                                nmoved++;
                            }
                        }
                    }
                    for (uint32_t k = 0; k < nmoved; k++) {
                        char ck[120];
                        uint64_t ch = vmeta_norm_hash(mv[k].path, ck);
                        if (!ch) continue;
                        int cpos = vmeta_upsert_locked(ch, ck);
                        if (cpos >= 0) {
                            g_vmeta_slots[cpos].uid = mv[k].slot.uid;
                            g_vmeta_slots[cpos].gid = mv[k].slot.gid;
                            g_vmeta_slots[cpos].mode = mv[k].slot.mode;
                            g_vmeta_slots[cpos].flags = mv[k].slot.flags;
                            g_vmeta_slots[cpos].hl_ino = mv[k].slot.hl_ino;
                        }
                    }
                    svc2(__NR_munmap, mm, (long)msz);
                }
            }
        }
    }
    return drop_ino;
}

void vmeta_rename(const char *old_gpath, const char *new_gpath) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !old_gpath || !new_gpath || !old_gpath[0] || !new_gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    (void)vmeta_rename_hl_locked(old_gpath, new_gpath);
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

void vmeta_swap_locked(const char *g1, const char *g2) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !g1 || !g2 || !g1[0] || !g2[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;

    char k1[120], k2[120];
    uint64_t h1 = vmeta_norm_hash(g1, k1);
    uint64_t h2 = vmeta_norm_hash(g2, k2);
    if (!h1 || !h2 || (h1 == h2 && k_strcmp(k1, k2) == 0)) return;

    if (vmeta_ensure_slots_locked() == 0) {
        int p1 = vmeta_find_locked(h1, k1, NULL);
        int p2 = vmeta_find_locked(h2, k2, NULL);
        int has1 = (p1 >= 0 && g_vmeta_slots[p1].flags != 0);
        int has2 = (p2 >= 0 && g_vmeta_slots[p2].flags != 0);
        if (has1 && (g_vmeta_slots[p1].flags & VMETA_HAS_HL) && !vmeta_hl_path_ok(g1)) has1 = 0;
        if (has2 && (g_vmeta_slots[p2].flags & VMETA_HAS_HL) && !vmeta_hl_path_ok(g2)) has2 = 0;
        struct vmeta_slot s1, s2;
        if (has1) k_memcpy(&s1, &g_vmeta_slots[p1], sizeof(s1));
        if (has2) k_memcpy(&s2, &g_vmeta_slots[p2], sizeof(s2));
        if (has1) vmeta_delete_locked(h1, k1);
        if (has2) vmeta_delete_locked(h2, k2);
        if (has2) {
            int np1 = vmeta_upsert_locked(h1, k1);
            if (np1 >= 0) {
                g_vmeta_slots[np1].uid = s2.uid;
                g_vmeta_slots[np1].gid = s2.gid;
                g_vmeta_slots[np1].mode = s2.mode;
                g_vmeta_slots[np1].flags = s2.flags;
                g_vmeta_slots[np1].hl_ino = s2.hl_ino;
            }
        }
        if (has1) {
            int np2 = vmeta_upsert_locked(h2, k2);
            if (np2 >= 0) {
                g_vmeta_slots[np2].uid = s1.uid;
                g_vmeta_slots[np2].gid = s1.gid;
                g_vmeta_slots[np2].mode = s1.mode;
                g_vmeta_slots[np2].flags = s1.flags;
                g_vmeta_slots[np2].hl_ino = s1.hl_ino;
            }
        }
        // Swap all child entries under g1/... <-> g2/... for directory RENAME_EXCHANGE via anon mmap (no 512 cap!)
        size_t l1 = k_strlen(k1), l2 = k_strlen(k2);
        if (l1 > 1 && l2 > 1 && l1 < 119 && l2 < 119) {
            uint32_t cap = g_vmeta_local_cap;
            uint32_t match_cnt = 0;
            for (uint32_t i = 0; i < cap; i++) {
                if (g_vmeta_slots[i].hash < 2ULL || g_vmeta_slots[i].flags == 0) continue;
                const char *sp = g_vmeta_slots[i].path;
                if (sp[0] == '/' && k_strncmp(sp, k1, l1) == 0 && sp[l1] == '/') {
                    if (l2 + k_strlen(sp + l1) < sizeof(((struct vmeta_move_item *)0)->path)) match_cnt++;
                } else if (sp[0] == '/' && k_strncmp(sp, k2, l2) == 0 && sp[l2] == '/') {
                    if (l1 + k_strlen(sp + l2) < sizeof(((struct vmeta_move_item *)0)->path)) match_cnt++;
                }
            }
            if (match_cnt > 0) {
                size_t msz = (size_t)k_page_up((uintptr_t)match_cnt * sizeof(struct vmeta_move_item));
                long mm = svc6(__NR_mmap, 0, (long)msz, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (!(mm < 0 && mm > -4096) && mm != 0) {
                    struct vmeta_move_item *sw = (struct vmeta_move_item *)mm;
                    uint32_t nsw = 0;
                    for (uint32_t i = 0; i < cap && nsw < match_cnt; i++) {
                        if (g_vmeta_slots[i].hash < 2ULL || g_vmeta_slots[i].flags == 0) continue;
                        const char *sp = g_vmeta_slots[i].path;
                        const char *dst_pref = NULL;
                        size_t src_len = 0, dst_len = 0;
                        if (sp[0] == '/' && k_strncmp(sp, k1, l1) == 0 && sp[l1] == '/') {
                            dst_pref = k2; src_len = l1; dst_len = l2;
                        } else if (sp[0] == '/' && k_strncmp(sp, k2, l2) == 0 && sp[l2] == '/') {
                            dst_pref = k1; src_len = l2; dst_len = l1;
                        }
                        if (dst_pref) {
                            size_t slen = k_strlen(sp + src_len);
                            if (dst_len + slen < sizeof(sw[0].path)) {
                                k_memcpy(&sw[nsw].slot, &g_vmeta_slots[i], sizeof(sw[0].slot));
                                k_memcpy(sw[nsw].path, dst_pref, dst_len);
                                k_memcpy(sw[nsw].path + dst_len, sp + src_len, slen + 1);
                                g_vmeta_slots[i].hash = 1ULL;
                                g_vmeta_slots[i].flags = 0;
                                g_vmeta_slots[i].hl_ino = 0;
                                if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
                                nsw++;
                            }
                        }
                    }
                    for (uint32_t k = 0; k < nsw; k++) {
                        char ck[120];
                        uint64_t ch = vmeta_norm_hash(sw[k].path, ck);
                        if (!ch) continue;
                        int cpos = vmeta_upsert_locked(ch, ck);
                        if (cpos >= 0) {
                            g_vmeta_slots[cpos].uid = sw[k].slot.uid;
                            g_vmeta_slots[cpos].gid = sw[k].slot.gid;
                            g_vmeta_slots[cpos].mode = sw[k].slot.mode;
                            g_vmeta_slots[cpos].flags = sw[k].slot.flags;
                            g_vmeta_slots[cpos].hl_ino = sw[k].slot.hl_ino;
                        }
                    }
                    svc2(__NR_munmap, mm, (long)msz);
                }
            }
        }
    }
}

void vmeta_swap(const char *g1, const char *g2) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !g1 || !g2 || !g1[0] || !g2[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    vmeta_swap_locked(g1, g2);
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}
