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

#define VMETA_MAGIC      0x324154454D5256ULL // "VRMETA2"
#define VMETA_VERSION    2U
#define VMETA_INIT_SLOTS 2048U
#define VMETA_MAX_SLOTS  65536U
#define VMETA_SLOTS_OFF  65536UL // Aligned for 4 KiB, 16 KiB, AND 64 KiB host kernels!

#ifndef F_DUPFD_CLOEXEC
#define F_DUPFD_CLOEXEC 1030
#endif

struct vmeta_slot {
    uint64_t hash;   // 0 = empty, 1 = tombstone, >= 2 = live entry
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;   // guest low 12 bits (07777: rwx + suid/sgid/sticky)
    uint32_t flags;  // VMETA_HAS_UID | VMETA_HAS_GID | VMETA_HAS_MODE
    char     path[120];
};

struct vmeta_header {
    uint64_t magic;
    uint32_t version;
    volatile int32_t lock;
    uint32_t capacity;
    uint32_t count;
    uint32_t used;
    uint32_t gen;
};

static int g_vmeta_fd = -1;
static struct vmeta_header *g_vmeta_hdr = NULL;
static size_t g_vmeta_hdr_len = 0;
static struct vmeta_slot *g_vmeta_slots = NULL;
static uint32_t g_vmeta_local_cap = 0;
static size_t g_vmeta_local_len = 0;

int vmeta_internal_fd(void) {
    return g_vmeta_fd;
}

int vmeta_is_internal_vma(uintptr_t start, uintptr_t end) {
    if (g_vmeta_hdr && g_vmeta_hdr_len > 0) {
        uintptr_t lo = (uintptr_t)g_vmeta_hdr;
        if (start < lo + g_vmeta_hdr_len && end > lo) return 1;
    }
    if (g_vmeta_slots && g_vmeta_local_len > 0) {
        uintptr_t lo = (uintptr_t)g_vmeta_slots;
        if (start < lo + g_vmeta_local_len && end > lo) return 1;
    }
    return 0;
}

int vmeta_has_entries(void) {
    if (!g_vmeta_hdr) return 0;
    return __atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) > 0;
}

static int vmeta_valid_cap(uint32_t cap) {
    return cap >= VMETA_INIT_SLOTS && cap <= VMETA_MAX_SLOTS && (cap & (cap - 1U)) == 0;
}

static int vmeta_ensure_slots_locked(void) {
    if (!g_vmeta_hdr || g_vmeta_fd < 0) return -1;
    uint32_t cap = __atomic_load_n(&g_vmeta_hdr->capacity, __ATOMIC_ACQUIRE);
    if (!vmeta_valid_cap(cap)) return -1;
    if (g_vmeta_slots && g_vmeta_local_cap == cap) return 0;

    size_t slen = (size_t)k_page_up((uintptr_t)cap * sizeof(struct vmeta_slot));
    long m = svc6(__NR_mmap, 0, (long)slen, PROT_READ | PROT_WRITE, MAP_SHARED, g_vmeta_fd, (long)VMETA_SLOTS_OFF);
    if (m < 0 && m > -4096) return -1;

    if (g_vmeta_slots && g_vmeta_local_len > 0) {
        svc2(__NR_munmap, (long)g_vmeta_slots, (long)g_vmeta_local_len);
    }
    g_vmeta_slots = (struct vmeta_slot *)m;
    g_vmeta_local_cap = cap;
    g_vmeta_local_len = slen;
    return 0;
}

static int vmeta_rehash_or_grow_locked(void) {
    uint32_t old_cap = g_vmeta_hdr->capacity;
    if (!vmeta_valid_cap(old_cap)) return -1;
    uint32_t new_cap = old_cap;
    if (g_vmeta_hdr->count * 2U >= old_cap) {
        if (old_cap >= VMETA_MAX_SLOTS) return -1;
        new_cap = old_cap * 2U;
    }

    size_t new_slen = (size_t)k_page_up((uintptr_t)new_cap * sizeof(struct vmeta_slot));
    long tmp_m = svc6(__NR_mmap, 0, (long)new_slen, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp_m < 0 && tmp_m > -4096) return -1;
    struct vmeta_slot *ns = (struct vmeta_slot *)tmp_m;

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

    if (new_cap > old_cap) {
        if (svc2(__NR_ftruncate, g_vmeta_fd, (long)(VMETA_SLOTS_OFF + new_slen)) != 0) {
            svc2(__NR_munmap, tmp_m, (long)new_slen);
            return -1;
        }
        long nm = svc6(__NR_mmap, 0, (long)new_slen, PROT_READ | PROT_WRITE,
                       MAP_SHARED, g_vmeta_fd, (long)VMETA_SLOTS_OFF);
        if (nm < 0 && nm > -4096) {
            svc2(__NR_munmap, tmp_m, (long)new_slen);
            return -1;
        }
        if (g_vmeta_slots && g_vmeta_local_len > 0) {
            svc2(__NR_munmap, (long)g_vmeta_slots, (long)g_vmeta_local_len);
        }
        g_vmeta_slots = (struct vmeta_slot *)nm;
        g_vmeta_local_cap = new_cap;
        g_vmeta_local_len = new_slen;
    }

    k_memcpy(g_vmeta_slots, ns, (size_t)new_cap * sizeof(struct vmeta_slot));
    svc2(__NR_munmap, tmp_m, (long)new_slen);

    __atomic_store_n(&g_vmeta_hdr->capacity, new_cap, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_hdr->count, live, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_hdr->used, live, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_vmeta_hdr->gen, 1, __ATOMIC_RELEASE);
    return 0;
}

void vmeta_init(void) {
    if (g_upper_len == 0) return;
    char mpath[MAX_PATH];
    snprintf(mpath, sizeof(mpath), "%s/.vroot_meta", g_upper);
    int fd = open(mpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;

    // Move internal store FD above 300 so guest FDs never collide with it
    int hfd = fcntl(fd, F_DUPFD_CLOEXEC, 300);
    if (hfd >= 0) {
        close(fd);
        fd = hfd;
    }

    size_t hdr_len = g_page_size;
    size_t init_slen = (size_t)k_page_up((uintptr_t)VMETA_INIT_SLOTS * sizeof(struct vmeta_slot));
    size_t min_file = VMETA_SLOTS_OFF + init_slen;
    struct stat st;
    int fresh = 0;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size < min_file) {
        if (ftruncate(fd, (off_t)min_file) != 0) {
            close(fd);
            return;
        }
        fresh = 1;
    }
    void *hm = mmap(NULL, hdr_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (hm == MAP_FAILED) {
        close(fd);
        return;
    }

    struct vmeta_header *hdr = (struct vmeta_header *)hm;
    if (fresh || hdr->magic != VMETA_MAGIC || hdr->version != VMETA_VERSION || !vmeta_valid_cap(hdr->capacity)) {
        if ((size_t)st.st_size < min_file) {
            if (ftruncate(fd, (off_t)min_file) != 0) {
                munmap(hm, hdr_len);
                close(fd);
                return;
            }
        }
        void *sm = mmap(NULL, init_slen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
        if (sm == MAP_FAILED) {
            munmap(hm, hdr_len);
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
        g_vmeta_slots = (struct vmeta_slot *)sm;
        g_vmeta_local_cap = VMETA_INIT_SLOTS;
        g_vmeta_local_len = init_slen;
    } else {
        size_t slen = (size_t)k_page_up((uintptr_t)hdr->capacity * sizeof(struct vmeta_slot));
        if ((size_t)st.st_size < VMETA_SLOTS_OFF + slen) {
            if (ftruncate(fd, (off_t)(VMETA_SLOTS_OFF + slen)) != 0) {
                munmap(hm, hdr_len);
                close(fd);
                return;
            }
        }
        void *sm = mmap(NULL, slen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
        if (sm == MAP_FAILED) {
            munmap(hm, hdr_len);
            close(fd);
            return;
        }
        g_vmeta_slots = (struct vmeta_slot *)sm;
        g_vmeta_local_cap = hdr->capacity;
        g_vmeta_local_len = slen;
    }

    g_vmeta_fd = fd;
    g_vmeta_hdr = hdr;
    g_vmeta_hdr_len = hdr_len;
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

void vmeta_set_owner(const char *gpath, uid_t uid, gid_t gid) {
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (uid == (uid_t)-1 && gid == (gid_t)-1) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta_hdr->lock);
    int pos = vmeta_upsert_locked(h, key);
    if (pos >= 0) {
        if (uid != (uid_t)-1) {
            g_vmeta_slots[pos].uid = (uint32_t)uid;
            g_vmeta_slots[pos].flags |= VMETA_HAS_UID;
        }
        if (gid != (gid_t)-1) {
            g_vmeta_slots[pos].gid = (uint32_t)gid;
            g_vmeta_slots[pos].flags |= VMETA_HAS_GID;
        }
    }
    k_unlock((volatile int *)&g_vmeta_hdr->lock);
    k_async_sig_shield_exit(sm);
}

void vmeta_set_mode(const char *gpath, uint32_t mode_bits) {
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta_hdr->lock);
    int pos = vmeta_upsert_locked(h, key);
    if (pos >= 0) {
        g_vmeta_slots[pos].mode = mode_bits & 07777U;
        g_vmeta_slots[pos].flags |= VMETA_HAS_MODE;
    }
    k_unlock((volatile int *)&g_vmeta_hdr->lock);
    k_async_sig_shield_exit(sm);
}

int vmeta_lookup(const char *gpath, uint32_t *uid_out, uint32_t *gid_out,
                 uint32_t *mode_out, uint32_t *flags_out) {
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return 0;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return 0;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return 0;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta_hdr->lock);
    int found = 0;
    if (vmeta_ensure_slots_locked() == 0) {
        int pos = vmeta_find_locked(h, key, NULL);
        if (pos >= 0 && g_vmeta_slots[pos].flags != 0) {
            if (uid_out)   *uid_out   = g_vmeta_slots[pos].uid;
            if (gid_out)   *gid_out   = g_vmeta_slots[pos].gid;
            if (mode_out)  *mode_out  = g_vmeta_slots[pos].mode;
            if (flags_out) *flags_out = g_vmeta_slots[pos].flags;
            found = 1;
        }
    }
    k_unlock((volatile int *)&g_vmeta_hdr->lock);
    k_async_sig_shield_exit(sm);
    return found;
}

void vmeta_delete(const char *gpath) {
    if (!g_vmeta_hdr || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta_hdr->lock);
    if (vmeta_ensure_slots_locked() == 0) {
        int pos = vmeta_find_locked(h, key, NULL);
        if (pos >= 0) {
            g_vmeta_slots[pos].hash = 1ULL; // tombstone
            g_vmeta_slots[pos].flags = 0;
            if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
        }
    }
    k_unlock((volatile int *)&g_vmeta_hdr->lock);
    k_async_sig_shield_exit(sm);
}

void vmeta_rename(const char *old_gpath, const char *new_gpath) {
    if (!g_vmeta_hdr || !old_gpath || !new_gpath || !old_gpath[0] || !new_gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;
    uint32_t u = 0, g = 0, m = 0, fl = 0;
    if (!vmeta_lookup(old_gpath, &u, &g, &m, &fl)) {
        vmeta_delete(new_gpath);
        return;
    }
    vmeta_delete(old_gpath);
    vmeta_delete(new_gpath);
    if (fl & (VMETA_HAS_UID | VMETA_HAS_GID)) {
        vmeta_set_owner(new_gpath, (fl & VMETA_HAS_UID) ? (uid_t)u : (uid_t)-1,
                                   (fl & VMETA_HAS_GID) ? (gid_t)g : (gid_t)-1);
    }
    if (fl & VMETA_HAS_MODE) {
        vmeta_set_mode(new_gpath, m);
    }
}
