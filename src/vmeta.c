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

static struct vmeta_header *g_vmeta_hdr = NULL;
static size_t g_vmeta_hdr_len = 0;
static struct vmeta_slot *g_vmeta_slots = NULL;
static uint32_t g_vmeta_local_cap = 0;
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

static void vmeta_lock(void) {
    k_lock(&g_vmeta_local_lock);
    if (g_vmeta_readonly || !g_vmeta_hdr) return;
    int32_t my_pid = (int32_t)svc1(__NR_getpid, 0);
    if (my_pid <= 0) my_pid = 1;
    int spins = 0;
    for (;;) {
        int32_t zero = 0;
        if (__atomic_compare_exchange_n(&g_vmeta_hdr->lock, &zero, my_pid,
                                        1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        if (++spins >= 20000) {
            int32_t holder = __atomic_load_n(&g_vmeta_hdr->lock, __ATOMIC_RELAXED);
            int dead = (holder < 0);
            if (!dead && holder > 0 && holder != my_pid) {
                char pst = 0;
                int s_rc = k_read_pid_stat(holder, &pst, NULL);
                if (s_rc == -ENOENT || (s_rc == 0 && (pst == 'Z' || pst == 'X' || pst == 'x'))) {
                    dead = 1;
                } else if (svc_no_eintr2(__NR_kill, holder, 0) == -ESRCH) {
                    dead = 1;
                }
            }
            if (dead) {
                // Previous lock holder died/zombied (or corrupted lock to negative) — recover instead of deadlocking.
                if (__atomic_compare_exchange_n(&g_vmeta_hdr->lock, &holder, my_pid,
                                                0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    return;
                }
            }
            svc1(__NR_sched_yield, 0);
            spins = 0;
        }
    }
}

static void vmeta_unlock(void) {
    if (!g_vmeta_readonly && g_vmeta_hdr) {
        __atomic_store_n(&g_vmeta_hdr->lock, 0, __ATOMIC_RELEASE);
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

static int vmeta_valid_cap(uint32_t cap) {
    return cap >= VMETA_INIT_SLOTS && cap <= VMETA_MAX_SLOTS && (cap & (cap - 1U)) == 0;
}

static int vmeta_ensure_slots_locked(void) {
    if (!g_vmeta_hdr) return -1;
    uint32_t cap = __atomic_load_n(&g_vmeta_hdr->capacity, __ATOMIC_ACQUIRE);
    if (!vmeta_valid_cap(cap)) return -1;
    if (g_vmeta_slots && g_vmeta_local_cap == cap) return 0;

    int fd = vmeta_open_backing_svc(g_vmeta_readonly ? O_RDONLY : O_RDWR);
    if (fd < 0) return -1;
    size_t slen = (size_t)k_page_up((uintptr_t)cap * sizeof(struct vmeta_slot));
    int prot = g_vmeta_readonly ? PROT_READ : (PROT_READ | PROT_WRITE);
    long m = svc6(__NR_mmap, 0, (long)slen, prot, MAP_SHARED, fd, (long)VMETA_SLOTS_OFF);
    svc1(__NR_close, fd);
    if (m < 0 && m > -4096) return -1;

    if (g_vmeta_slots && g_vmeta_local_len > 0) {
        svc2(__NR_munmap, (long)g_vmeta_slots, (long)g_vmeta_local_len);
    }
    g_vmeta_slots = (struct vmeta_slot *)m;
    g_vmeta_local_cap = cap;
    g_vmeta_local_len = slen;
    vmeta_publish_vma_snaps();
    return 0;
}

static int vmeta_rehash_or_grow_locked(void) {
    if (g_vmeta_readonly) return -1;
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
        int fd = vmeta_open_backing_svc(O_RDWR);
        if (fd < 0) {
            svc2(__NR_munmap, tmp_m, (long)new_slen);
            return -1;
        }
        if (svc2(__NR_ftruncate, fd, (long)(VMETA_SLOTS_OFF + new_slen)) != 0) {
            svc1(__NR_close, fd);
            svc2(__NR_munmap, tmp_m, (long)new_slen);
            return -1;
        }
        long nm = svc6(__NR_mmap, 0, (long)new_slen, PROT_READ | PROT_WRITE,
                       MAP_SHARED, fd, (long)VMETA_SLOTS_OFF);
        svc1(__NR_close, fd);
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
        vmeta_publish_vma_snaps();
    }

    k_memcpy(g_vmeta_slots, ns, (size_t)new_cap * sizeof(struct vmeta_slot));
    svc2(__NR_munmap, tmp_m, (long)new_slen);

    __atomic_store_n(&g_vmeta_hdr->capacity, new_cap, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_hdr->count, live, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vmeta_hdr->used, live, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_vmeta_hdr->gen, 1, __ATOMIC_RELEASE);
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
    if (fresh || hdr->magic != VMETA_MAGIC || hdr->version != VMETA_VERSION || !vmeta_valid_cap(hdr->capacity)) {
        if ((size_t)st.st_size < min_file) {
            if (ftruncate(fd, (off_t)min_file) != 0) {
                munmap(hm, hdr_len);
                (void)flock(fd, LOCK_UN);
                close(fd);
                return;
            }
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
        g_vmeta_slots = (struct vmeta_slot *)sm;
        g_vmeta_local_cap = VMETA_INIT_SLOTS;
        g_vmeta_local_len = init_slen;
    } else {
        size_t slen = (size_t)k_page_up((uintptr_t)hdr->capacity * sizeof(struct vmeta_slot));
        if ((size_t)st.st_size < VMETA_SLOTS_OFF + slen) {
            if (ftruncate(fd, (off_t)(VMETA_SLOTS_OFF + slen)) != 0) {
                munmap(hm, hdr_len);
                (void)flock(fd, LOCK_UN);
                close(fd);
                return;
            }
        }
        void *sm = mmap(NULL, slen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
        if (sm == MAP_FAILED) {
            munmap(hm, hdr_len);
            (void)flock(fd, LOCK_UN);
            close(fd);
            return;
        }
        g_vmeta_slots = (struct vmeta_slot *)sm;
        g_vmeta_local_cap = hdr->capacity;
        g_vmeta_local_len = slen;
    }

    // Close backing FD immediately after mmap (MAP_SHARED stays live; zero leaked FD in guest!)
    (void)flock(fd, LOCK_UN);
    close(fd);
    g_vmeta_readonly = 0;
    g_vmeta_hdr = hdr;
    g_vmeta_hdr_len = hdr_len;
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
    if (hdr->magic != VMETA_MAGIC || hdr->version != VMETA_VERSION || !vmeta_valid_cap(hdr->capacity)) {
        munmap(hm, hdr_len);
        close(fd);
        return;
    }
    size_t slen = (size_t)k_page_up((uintptr_t)hdr->capacity * sizeof(struct vmeta_slot));
    if ((size_t)st.st_size < VMETA_SLOTS_OFF + slen) {
        munmap(hm, hdr_len);
        close(fd);
        return;
    }
    void *sm = mmap(NULL, slen, PROT_READ, MAP_SHARED, fd, (off_t)VMETA_SLOTS_OFF);
    close(fd);
    if (sm == MAP_FAILED) {
        munmap(hm, hdr_len);
        return;
    }
    g_vmeta_readonly = 1;
    g_vmeta_hdr = hdr;
    g_vmeta_hdr_len = hdr_len;
    g_vmeta_slots = (struct vmeta_slot *)sm;
    g_vmeta_local_cap = hdr->capacity;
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

void vmeta_set_owner(const char *gpath, uid_t uid, gid_t gid) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (uid == (uid_t)-1 && gid == (gid_t)-1) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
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
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

void vmeta_set_mode(const char *gpath, uint32_t mode_bits) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    int pos = vmeta_upsert_locked(h, key);
    if (pos >= 0) {
        g_vmeta_slots[pos].mode = mode_bits & 07777U;
        g_vmeta_slots[pos].flags |= VMETA_HAS_MODE;
    }
    vmeta_unlock();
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
    vmeta_lock();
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
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
    return found;
}

void vmeta_delete(const char *gpath) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !gpath || !gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;
    char key[120];
    uint64_t h = vmeta_norm_hash(gpath, key);
    if (!h) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    if (vmeta_ensure_slots_locked() == 0) {
        int pos = vmeta_find_locked(h, key, NULL);
        if (pos >= 0) {
            g_vmeta_slots[pos].hash = 1ULL; // tombstone
            g_vmeta_slots[pos].flags = 0;
            if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
        }
    }
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

static void vmeta_delete_locked(uint64_t h, const char key[120]) {
    int pos = vmeta_find_locked(h, key, NULL);
    if (pos >= 0) {
        g_vmeta_slots[pos].hash = 1ULL;
        g_vmeta_slots[pos].flags = 0;
        if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
    }
}

void vmeta_rename(const char *old_gpath, const char *new_gpath) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !old_gpath || !new_gpath || !old_gpath[0] || !new_gpath[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;

    char okey[120], nkey[120];
    uint64_t oh = vmeta_norm_hash(old_gpath, okey);
    uint64_t nh = vmeta_norm_hash(new_gpath, nkey);
    if (!oh || !nh || (oh == nh && k_strcmp(okey, nkey) == 0)) return;

    size_t olen = k_strlen(old_gpath);
    while (olen > 1 && old_gpath[olen - 1] == '/') olen--;
    size_t nlen = k_strlen(new_gpath);
    while (nlen > 1 && new_gpath[nlen - 1] == '/') nlen--;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    if (vmeta_ensure_slots_locked() == 0) {
        // 1. Atomically move exact entry old_gpath -> new_gpath
        int opos = vmeta_find_locked(oh, okey, NULL);
        if (opos >= 0 && g_vmeta_slots[opos].flags != 0) {
            struct vmeta_slot saved = g_vmeta_slots[opos];
            vmeta_delete_locked(oh, okey);
            int npos = vmeta_upsert_locked(nh, nkey);
            if (npos >= 0) {
                g_vmeta_slots[npos].uid = saved.uid;
                g_vmeta_slots[npos].gid = saved.gid;
                g_vmeta_slots[npos].mode = saved.mode;
                g_vmeta_slots[npos].flags = saved.flags;
            }
        } else {
            vmeta_delete_locked(nh, nkey);
        }

        // 2. Move direct/nested child entries under old_gpath/... -> new_gpath/... (M-05: raised cap 64 -> 512)
        if (olen > 1 && olen < 119 && nlen < 119) {
            static struct vmeta_slot moved[512];
            static char moved_paths[512][256];
            int nmoved = 0;
            uint32_t cap = g_vmeta_local_cap;
            for (uint32_t i = 0; i < cap && nmoved < 512; i++) {
                if (g_vmeta_slots[i].hash < 2ULL || g_vmeta_slots[i].flags == 0) continue;
                const char *sp = g_vmeta_slots[i].path;
                if (sp[0] == '/' && k_strncmp(sp, old_gpath, olen) == 0 && sp[olen] == '/') {
                    moved[nmoved] = g_vmeta_slots[i];
                    size_t slen = k_strlen(sp + olen);
                    if (nlen + slen < sizeof(moved_paths[0])) {
                        k_memcpy(moved_paths[nmoved], new_gpath, nlen);
                        k_memcpy(moved_paths[nmoved] + nlen, sp + olen, slen + 1);
                        g_vmeta_slots[i].hash = 1ULL;
                        g_vmeta_slots[i].flags = 0;
                        if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
                        nmoved++;
                    }
                }
            }
            for (int k = 0; k < nmoved; k++) {
                char ck[120];
                uint64_t ch = vmeta_norm_hash(moved_paths[k], ck);
                if (!ch) continue;
                int cpos = vmeta_upsert_locked(ch, ck);
                if (cpos >= 0) {
                    g_vmeta_slots[cpos].uid = moved[k].uid;
                    g_vmeta_slots[cpos].gid = moved[k].gid;
                    g_vmeta_slots[cpos].mode = moved[k].mode;
                    g_vmeta_slots[cpos].flags = moved[k].flags;
                }
            }
        }
    }
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}

void vmeta_swap(const char *g1, const char *g2) {
    if (!g_vmeta_hdr || g_vmeta_readonly || !g1 || !g2 || !g1[0] || !g2[0]) return;
    if (g_vstate && g_vstate->read_only) return;
    if (__atomic_load_n(&g_vmeta_hdr->count, __ATOMIC_ACQUIRE) == 0) return;

    char k1[120], k2[120];
    uint64_t h1 = vmeta_norm_hash(g1, k1);
    uint64_t h2 = vmeta_norm_hash(g2, k2);
    if (!h1 || !h2 || (h1 == h2 && k_strcmp(k1, k2) == 0)) return;

    uint64_t sm = k_async_sig_shield_enter();
    vmeta_lock();
    if (vmeta_ensure_slots_locked() == 0) {
        int p1 = vmeta_find_locked(h1, k1, NULL);
        int p2 = vmeta_find_locked(h2, k2, NULL);
        int has1 = (p1 >= 0 && g_vmeta_slots[p1].flags != 0);
        int has2 = (p2 >= 0 && g_vmeta_slots[p2].flags != 0);
        struct vmeta_slot s1, s2;
        if (has1) s1 = g_vmeta_slots[p1];
        if (has2) s2 = g_vmeta_slots[p2];
        if (has1) vmeta_delete_locked(h1, k1);
        if (has2) vmeta_delete_locked(h2, k2);
        if (has2) {
            int np1 = vmeta_upsert_locked(h1, k1);
            if (np1 >= 0) {
                g_vmeta_slots[np1].uid = s2.uid;
                g_vmeta_slots[np1].gid = s2.gid;
                g_vmeta_slots[np1].mode = s2.mode;
                g_vmeta_slots[np1].flags = s2.flags;
            }
        }
        if (has1) {
            int np2 = vmeta_upsert_locked(h2, k2);
            if (np2 >= 0) {
                g_vmeta_slots[np2].uid = s1.uid;
                g_vmeta_slots[np2].gid = s1.gid;
                g_vmeta_slots[np2].mode = s1.mode;
                g_vmeta_slots[np2].flags = s1.flags;
            }
        }
        // M-05: Also swap child entries under g1/... <-> g2/... for directory RENAME_EXCHANGE!
        size_t l1 = k_strlen(k1), l2 = k_strlen(k2);
        if (l1 > 1 && l2 > 1 && l1 < 119 && l2 < 119) {
            static struct vmeta_slot sw_slots[512];
            static char sw_paths[512][256];
            int nsw = 0;
            uint32_t cap = g_vmeta_local_cap;
            for (uint32_t i = 0; i < cap && nsw < 512; i++) {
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
                    if (dst_len + slen < sizeof(sw_paths[0])) {
                        sw_slots[nsw] = g_vmeta_slots[i];
                        k_memcpy(sw_paths[nsw], dst_pref, dst_len);
                        k_memcpy(sw_paths[nsw] + dst_len, sp + src_len, slen + 1);
                        g_vmeta_slots[i].hash = 1ULL;
                        g_vmeta_slots[i].flags = 0;
                        if (g_vmeta_hdr->count > 0) __atomic_sub_fetch(&g_vmeta_hdr->count, 1, __ATOMIC_RELEASE);
                        nsw++;
                    }
                }
            }
            for (int k = 0; k < nsw; k++) {
                char ck[120];
                uint64_t ch = vmeta_norm_hash(sw_paths[k], ck);
                if (!ch) continue;
                int cpos = vmeta_upsert_locked(ch, ck);
                if (cpos >= 0) {
                    g_vmeta_slots[cpos].uid = sw_slots[k].uid;
                    g_vmeta_slots[cpos].gid = sw_slots[k].gid;
                    g_vmeta_slots[cpos].mode = sw_slots[k].mode;
                    g_vmeta_slots[cpos].flags = sw_slots[k].flags;
                }
            }
        }
    }
    vmeta_unlock();
    k_async_sig_shield_exit(sm);
}
