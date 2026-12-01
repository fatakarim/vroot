// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// vmeta.c - Zero-Dependency Persistent Virtual Ownership & Mode Store (upper/.vroot_meta).
// Persists fchown/fchownat/fchmod/fchmodat (including setuid/setgid/sticky bits and non-root
// UIDs/GIDs) across container restarts, snapshots, clones, checkpoints, and live migrations
// using a MAP_SHARED open-addressing hash table without SQLite or host root privileges.
#include "vroot.h"

#define VMETA_MAGIC   0x314154454D5256ULL // "VRMETA1"
#define VMETA_VERSION 1U
#define VMETA_SLOTS   2048U

struct vmeta_slot {
    uint64_t hash;   // 0 = empty, 1 = tombstone, >= 2 = live entry
    uint32_t uid;
    uint32_t gid;
    uint32_t mode;   // guest low 12 bits (07777: rwx + suid/sgid/sticky)
    uint32_t flags;  // VMETA_HAS_UID | VMETA_HAS_GID | VMETA_HAS_MODE
    char     path[120];
};

struct vmeta_table {
    uint64_t magic;
    uint32_t version;
    volatile int32_t lock;
    uint32_t count;
    uint32_t _pad;
    struct vmeta_slot slots[VMETA_SLOTS];
};

static struct vmeta_table *g_vmeta = NULL;
static size_t g_vmeta_map_len = 0;

void *vmeta_mapping_base(size_t *out_len) {
    if (out_len) *out_len = g_vmeta_map_len;
    return (void *)g_vmeta;
}

int vmeta_has_entries(void) {
    if (!g_vmeta) return 0;
    return __atomic_load_n(&g_vmeta->count, __ATOMIC_ACQUIRE) > 0;
}

void vmeta_init(void) {
    if (g_upper_len == 0) return;
    char mpath[MAX_PATH];
    snprintf(mpath, sizeof(mpath), "%s/.vroot_meta", g_upper);
    int fd = open(mpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;

    size_t want_len = (size_t)k_page_up(sizeof(struct vmeta_table));
    struct stat st;
    int fresh = 0;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size < want_len) {
        if (ftruncate(fd, (off_t)want_len) != 0) {
            close(fd);
            return;
        }
        fresh = 1;
    }
    void *m = mmap(NULL, want_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return;

    struct vmeta_table *tbl = (struct vmeta_table *)m;
    if (fresh || tbl->magic != VMETA_MAGIC || tbl->version != VMETA_VERSION) {
        k_memset(tbl, 0, sizeof(*tbl));
        tbl->magic = VMETA_MAGIC;
        tbl->version = VMETA_VERSION;
    } else {
        // Clear any stale lock left by a hard-killed prior process at container startup
        __atomic_store_n(&tbl->lock, 0, __ATOMIC_RELEASE);
    }
    g_vmeta = tbl;
    g_vmeta_map_len = want_len;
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
    uint32_t idx = (uint32_t)(h & (VMETA_SLOTS - 1U));
    int first_free = -1;
    for (uint32_t probe = 0; probe < VMETA_SLOTS; probe++) {
        uint32_t pos = (idx + probe) & (VMETA_SLOTS - 1U);
        uint64_t sh = g_vmeta->slots[pos].hash;
        if (sh == 0) {
            if (first_free < 0) first_free = (int)pos;
            if (first_free_out) *first_free_out = first_free;
            return -1;
        }
        if (sh == 1) {
            if (first_free < 0) first_free = (int)pos;
            continue;
        }
        if (sh == h && k_strcmp(g_vmeta->slots[pos].path, key) == 0) {
            return (int)pos;
        }
    }
    if (first_free_out) *first_free_out = first_free;
    return -1;
}

void vmeta_set_owner(const char *gpath, uid_t uid, gid_t gid) {
    if (!g_vmeta || !gpath || !gpath[0]) return;
    if (uid == (uid_t)-1 && gid == (gid_t)-1) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta->lock);
    int free_pos = -1;
    int pos = vmeta_find_locked(h, key, &free_pos);
    if (pos < 0 && free_pos >= 0 && g_vmeta->count < (VMETA_SLOTS - 64U)) {
        pos = free_pos;
        k_memset(&g_vmeta->slots[pos], 0, sizeof(g_vmeta->slots[pos]));
        g_vmeta->slots[pos].hash = h;
        k_strlcpy(g_vmeta->slots[pos].path, key, sizeof(g_vmeta->slots[pos].path));
        __atomic_add_fetch(&g_vmeta->count, 1, __ATOMIC_RELEASE);
    }
    if (pos >= 0) {
        if (uid != (uid_t)-1) {
            g_vmeta->slots[pos].uid = (uint32_t)uid;
            g_vmeta->slots[pos].flags |= VMETA_HAS_UID;
        }
        if (gid != (gid_t)-1) {
            g_vmeta->slots[pos].gid = (uint32_t)gid;
            g_vmeta->slots[pos].flags |= VMETA_HAS_GID;
        }
    }
    k_unlock((volatile int *)&g_vmeta->lock);
    k_async_sig_shield_exit(sm);
}

void vmeta_set_mode(const char *gpath, uint32_t mode_bits) {
    if (!g_vmeta || !gpath || !gpath[0]) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta->lock);
    int free_pos = -1;
    int pos = vmeta_find_locked(h, key, &free_pos);
    if (pos < 0 && free_pos >= 0 && g_vmeta->count < (VMETA_SLOTS - 64U)) {
        pos = free_pos;
        k_memset(&g_vmeta->slots[pos], 0, sizeof(g_vmeta->slots[pos]));
        g_vmeta->slots[pos].hash = h;
        k_strlcpy(g_vmeta->slots[pos].path, key, sizeof(g_vmeta->slots[pos].path));
        __atomic_add_fetch(&g_vmeta->count, 1, __ATOMIC_RELEASE);
    }
    if (pos >= 0) {
        g_vmeta->slots[pos].mode = mode_bits & 07777U;
        g_vmeta->slots[pos].flags |= VMETA_HAS_MODE;
    }
    k_unlock((volatile int *)&g_vmeta->lock);
    k_async_sig_shield_exit(sm);
}

int vmeta_lookup(const char *gpath, uint32_t *uid_out, uint32_t *gid_out,
                 uint32_t *mode_out, uint32_t *flags_out) {
    if (!g_vmeta || !gpath || !gpath[0]) return 0;
    if (__atomic_load_n(&g_vmeta->count, __ATOMIC_ACQUIRE) == 0) return 0;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return 0;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta->lock);
    int pos = vmeta_find_locked(h, key, NULL);
    int found = 0;
    if (pos >= 0 && g_vmeta->slots[pos].flags != 0) {
        if (uid_out)   *uid_out   = g_vmeta->slots[pos].uid;
        if (gid_out)   *gid_out   = g_vmeta->slots[pos].gid;
        if (mode_out)  *mode_out  = g_vmeta->slots[pos].mode;
        if (flags_out) *flags_out = g_vmeta->slots[pos].flags;
        found = 1;
    }
    k_unlock((volatile int *)&g_vmeta->lock);
    k_async_sig_shield_exit(sm);
    return found;
}

void vmeta_delete(const char *gpath) {
    if (!g_vmeta || !gpath || !gpath[0]) return;
    if (__atomic_load_n(&g_vmeta->count, __ATOMIC_ACQUIRE) == 0) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    k_lock((volatile int *)&g_vmeta->lock);
    int pos = vmeta_find_locked(h, key, NULL);
    if (pos >= 0) {
        g_vmeta->slots[pos].hash = 1ULL; // tombstone
        g_vmeta->slots[pos].flags = 0;
        if (g_vmeta->count > 0) __atomic_sub_fetch(&g_vmeta->count, 1, __ATOMIC_RELEASE);
    }
    k_unlock((volatile int *)&g_vmeta->lock);
    k_async_sig_shield_exit(sm);
}

void vmeta_rename(const char *old_gpath, const char *new_gpath) {
    if (!g_vmeta || !old_gpath || !new_gpath || !old_gpath[0] || !new_gpath[0]) return;
    if (__atomic_load_n(&g_vmeta->count, __ATOMIC_ACQUIRE) == 0) return;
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
