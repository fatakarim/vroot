// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// src/vtid.c - Virtual TID Table (vtid <-> host_tid) for Lab Exp #1
// Maintains stable process-local virtual TIDs and clear_child_tid addresses across
// clone(CLONE_THREAD), set_tid_address, tgkill/sched/priority, /proc/self/task, and
// Mini-CRIU v6 multithread checkpoint/restore without TID drift.
//
// Honest non-goal: kernel-level FUTEX_LOCK_PI / robust_list futexes compare raw kernel
// current->pid against guest RAM words and remain out of scope without root.

#include "vroot.h"

struct vtid_entry {
    int32_t  in_use;
    int32_t  vtid;
    volatile int32_t host_tid;
    int32_t  is_main;
    uint64_t clear_child_tid;
    uint64_t gen;   // monotonic slot generation: guards commit/abort and recycled host_tid lookups
    uint64_t alt_sp;
    uint64_t alt_size;
    int32_t  alt_flags;
    int32_t  _alt_pad;
};

static struct vtid_entry g_vtid_table[MAX_VTIDS];
static uint64_t g_vtid_boot_buf[MAX_VTIDS][VTID_BOOT_BUF_WORDS];
static uint64_t g_vtid_gen_seq = 2;
static volatile int g_vtid_lock = 0;
static int32_t g_vtid_main_vtid = 0;
static int32_t g_vtid_main_host_tid = 0;
static int32_t g_vtid_next = 100001;
static int32_t g_vtid_initialized = 0;
static uintptr_t g_vtid_boot_altstack = 0;
static uintptr_t g_vtid_boot_map_lo = 0;
static size_t g_vtid_boot_map_sz = 0;
static size_t g_vtid_boot_stride = 0;

static void vtid_clear_slot_locked(int i) {
    g_vtid_table[i].in_use = 0;
    g_vtid_table[i].vtid = 0;
    __atomic_store_n(&g_vtid_table[i].host_tid, 0, __ATOMIC_RELEASE);
    g_vtid_table[i].clear_child_tid = 0;
    g_vtid_table[i].gen = 0;
    g_vtid_table[i].alt_sp = 0;
    g_vtid_table[i].alt_size = 0;
    g_vtid_table[i].alt_flags = SS_DISABLE;
}

// Newest (highest generation) live slot for host_tid; older slots holding the same recycled
// host_tid are dead threads whose reap raced a new clone() and are evicted when evict != 0.
static int vtid_find_host_locked(int32_t htid, int evict) {
    int best = -1;
    for (int i = 1; i < MAX_VTIDS; i++) {
        if (!g_vtid_table[i].in_use ||
            __atomic_load_n(&g_vtid_table[i].host_tid, __ATOMIC_ACQUIRE) != htid) continue;
        if (best < 0 || g_vtid_table[i].gen > g_vtid_table[best].gen) {
            if (best >= 0 && evict) vtid_clear_slot_locked(best);
            best = i;
        } else if (evict) {
            vtid_clear_slot_locked(i);
        }
    }
    return best;
}

// Slot i resolved by vtid is stale if a newer generation slot already owns its host_tid.
static int vtid_superseded_locked(int i, int32_t h) {
    for (int j = 1; j < MAX_VTIDS; j++) {
        if (j != i && g_vtid_table[j].in_use &&
            __atomic_load_n(&g_vtid_table[j].host_tid, __ATOMIC_ACQUIRE) == h &&
            g_vtid_table[j].gen > g_vtid_table[i].gen) {
            return 1;
        }
    }
    return 0;
}

static void vtid_ensure_main_locked(void) {
    if (g_vtid_initialized) return;
    int32_t my_pid = (int32_t)svc1(__NR_getpid, 0);
    if (my_pid <= 0) my_pid = 1;
    int32_t main_vt = (g_vstate && g_vstate->init_pid > 0)
                          ? (int32_t)vpid_from_host((pid_t)my_pid)
                          : my_pid;
    k_memset(g_vtid_table, 0, sizeof(g_vtid_table));
    g_vtid_table[0].in_use = 1;
    g_vtid_table[0].vtid = main_vt;
    g_vtid_table[0].host_tid = my_pid;
    g_vtid_table[0].is_main = 1;
    g_vtid_table[0].clear_child_tid = 0;
    g_vtid_table[0].gen = 1;
    g_vtid_table[0].alt_sp = 0;
    g_vtid_table[0].alt_size = 0;
    g_vtid_table[0].alt_flags = SS_DISABLE;
    g_vtid_gen_seq = 2;
    g_vtid_main_vtid = main_vt;
    g_vtid_main_host_tid = my_pid;
    g_vtid_next = (main_vt >= 100000 && main_vt < 0x3f000000) ? (main_vt + 1) : 100001;
    g_vtid_initialized = 1;
}

// Read live kernel host TIDs from /proc/self/task in O(1) syscalls (no per-thread tgkill storm!).
static int vtid_read_live_host_tids(int32_t *out, int max_out) {
    int tfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (tfd < 0) return -1;
    int cnt = 0;
    char dbuf[2048];
    for (;;) {
        long n = svc3(__NR_getdents64, tfd, (long)dbuf, (long)sizeof(dbuf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(dbuf + pos);
            if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                int32_t tid = (int32_t)k_atou(d->d_name);
                if (tid > 0 && cnt < max_out) out[cnt++] = tid;
            }
            pos += d->d_reclen;
        }
    }
    svc1(__NR_close, tfd);
    return cnt;
}

static void vtid_gc_with_live_locked(const int32_t *live, int nlive) {
    if (nlive <= 0) return;
    for (int i = 1; i < MAX_VTIDS; i++) {
        if (!g_vtid_table[i].in_use) continue;
        int32_t htid = __atomic_load_n(&g_vtid_table[i].host_tid, __ATOMIC_ACQUIRE);
        if (htid <= 0) continue; // Reserved slot mid-clone(): never reap!
        int alive = 0;
        for (int k = 0; k < nlive; k++) {
            if (live[k] == htid) { alive = 1; break; }
        }
        if (!alive) vtid_clear_slot_locked(i);
    }
    // Drop older duplicates whose host_tid was recycled by a newer-generation live slot.
    for (int k = 0; k < nlive; k++) (void)vtid_find_host_locked(live[k], 1);
}

void vtid_reset_on_fork_or_exec(void) {
    g_vtid_lock = 0;
    k_memset(g_vtid_table, 0, sizeof(g_vtid_table));
    g_vtid_main_vtid = 0;
    g_vtid_main_host_tid = 0;
    g_vtid_next = 100001;
    g_vtid_initialized = 0;
}

int32_t vtid_main_vtid(void) {
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int32_t r = g_vtid_main_vtid;
    k_unlock_shield(&g_vtid_lock, sm);
    return r;
}

int32_t vtid_main_host_tid(void) {
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int32_t r = g_vtid_main_host_tid;
    k_unlock_shield(&g_vtid_lock, sm);
    return r;
}

int32_t vtid_current(void) {
    int32_t htid = (int32_t)svc1(__NR_gettid, 0);
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int32_t res = htid;
    if (htid == g_vtid_main_host_tid) {
        res = g_vtid_main_vtid;
    } else {
        int i = vtid_find_host_locked(htid, 1);
        if (i > 0) res = g_vtid_table[i].vtid;
    }
    k_unlock_shield(&g_vtid_lock, sm);
    return res;
}

int32_t vtid_to_host(int32_t vtid) {
    if (vtid <= 0) return vtid;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int32_t res = vtid;
    if (vtid == g_vtid_main_vtid) {
        res = g_vtid_main_host_tid;
    } else {
        int found = 0;
        for (int i = 1; i < MAX_VTIDS; i++) {
            if (g_vtid_table[i].in_use && g_vtid_table[i].vtid == vtid) {
                int32_t h = __atomic_load_n(&g_vtid_table[i].host_tid, __ATOMIC_ACQUIRE);
                if (h > 0) {
                    if (vtid_superseded_locked(i, h)) {
                        vtid_clear_slot_locked(i);
                        res = -1;
                        found = 1;
                    } else {
                        res = h;
                        found = 1;
                    }
                }
                break;
            }
        }
        if (!found && g_vstate && g_vstate->init_pid > 0 && vtid == 1) {
            res = (int32_t)g_vstate->init_pid;
        }
    }
    k_unlock_shield(&g_vtid_lock, sm);
    return res;
}

int vtid_lookup_own_host(int32_t vtid, int32_t *host_out) {
    if (vtid <= 0) return 0;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int found = 0;
    int32_t res = 0;
    if (vtid == g_vtid_main_vtid) {
        res = g_vtid_main_host_tid;
        found = 1;
    } else {
        for (int i = 1; i < MAX_VTIDS; i++) {
            if (g_vtid_table[i].in_use && g_vtid_table[i].vtid == vtid) {
                int32_t h = __atomic_load_n(&g_vtid_table[i].host_tid, __ATOMIC_ACQUIRE);
                if (h > 0) {
                    if (vtid_superseded_locked(i, h)) vtid_clear_slot_locked(i);
                    else { res = h; found = 1; }
                }
                break;
            }
        }
    }
    k_unlock_shield(&g_vtid_lock, sm);
    if (found && host_out) *host_out = res;
    return found;
}

int32_t vtid_from_host(int32_t host_tid) {
    if (host_tid <= 0) return host_tid;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int32_t res = host_tid;
    if (host_tid == g_vtid_main_host_tid) {
        res = g_vtid_main_vtid;
    } else {
        int i = vtid_find_host_locked(host_tid, 1);
        if (i > 0) res = g_vtid_table[i].vtid;
    }
    k_unlock_shield(&g_vtid_lock, sm);
    return res;
}

static int vtid_in_use_locked(int32_t candidate) {
    if (candidate == g_vtid_main_vtid || candidate <= 1) return 1;
    for (int i = 1; i < MAX_VTIDS; i++) {
        if (g_vtid_table[i].in_use && g_vtid_table[i].vtid == candidate) return 1;
    }
    return 0;
}

int vtid_reserve_slot(uint64_t clear_child_tid, int32_t *vtid_out, uint64_t *gen_out,
                      volatile int32_t **host_tid_ptr_out, uint64_t **boot_buf_out) {
    int32_t live[MAX_VTIDS];
    int nlive = -1;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int used = 0, free_slot = -1;
    for (int i = 1; i < MAX_VTIDS; i++) {
        if (g_vtid_table[i].in_use) used++;
        else if (free_slot < 0) free_slot = i;
    }
    if (used >= 32 || free_slot < 0) {
        // Release lock while reading /proc/self/task so we never hold g_vtid_lock across openat!
        k_unlock_shield(&g_vtid_lock, sm);
        nlive = vtid_read_live_host_tids(live, MAX_VTIDS);
        k_lock_shield(&g_vtid_lock, &sm);
        vtid_ensure_main_locked();
        if (nlive > 0) vtid_gc_with_live_locked(live, nlive);
        free_slot = -1;
        for (int i = 1; i < MAX_VTIDS; i++) {
            if (!g_vtid_table[i].in_use) { free_slot = i; break; }
        }
    }
    if (free_slot < 0) {
        k_unlock_shield(&g_vtid_lock, sm);
        return -1;
    }
    int32_t cand = g_vtid_next;
    for (int tries = 0; tries < 4096; tries++) {
        if (cand < 100001 || cand > 0x3effffff) cand = 100001;
        if (!vtid_in_use_locked(cand)) break;
        cand++;
    }
    g_vtid_next = (cand >= 0x3effffff) ? 100001 : (cand + 1);
    g_vtid_table[free_slot].in_use = 1;
    g_vtid_table[free_slot].vtid = cand;
    __atomic_store_n(&g_vtid_table[free_slot].host_tid, 0, __ATOMIC_RELEASE);
    g_vtid_table[free_slot].is_main = 0;
    g_vtid_table[free_slot].clear_child_tid = clear_child_tid;
    g_vtid_table[free_slot].gen = g_vtid_gen_seq++;
    g_vtid_table[free_slot].alt_sp = 0;
    g_vtid_table[free_slot].alt_size = 0;
    g_vtid_table[free_slot].alt_flags = SS_DISABLE;
    if (vtid_out) *vtid_out = cand;
    if (gen_out) *gen_out = g_vtid_table[free_slot].gen;
    if (host_tid_ptr_out) *host_tid_ptr_out = &g_vtid_table[free_slot].host_tid;
    if (boot_buf_out) *boot_buf_out = g_vtid_boot_buf[free_slot];
    k_unlock_shield(&g_vtid_lock, sm);
    return free_slot;
}

void vtid_commit_or_abort_slot(int slot, int32_t expected_vtid, uint64_t expected_gen, int32_t host_tid) {
    if (slot <= 0 || slot >= MAX_VTIDS) return;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    // The child may already have exited and been reaped (and the slot reused by another thread)
    // before the parent commits: only touch the slot if it is still the one we reserved.
    if (!g_vtid_table[slot].in_use || g_vtid_table[slot].vtid != expected_vtid ||
        g_vtid_table[slot].gen != expected_gen) {
        k_unlock_shield(&g_vtid_lock, sm);
        return;
    }
    if (host_tid <= 0) {
        vtid_clear_slot_locked(slot);
    } else {
        // Evict any older dead slot that held the same recycled host_tid (never a newer generation!)
        for (int i = 1; i < MAX_VTIDS; i++) {
            if (i != slot && g_vtid_table[i].in_use &&
                __atomic_load_n(&g_vtid_table[i].host_tid, __ATOMIC_ACQUIRE) == host_tid &&
                g_vtid_table[i].gen < expected_gen) {
                vtid_clear_slot_locked(i);
            }
        }
        __atomic_store_n(&g_vtid_table[slot].host_tid, host_tid, __ATOMIC_RELEASE);
    }
    k_unlock_shield(&g_vtid_lock, sm);
}

void vtid_set_clear_child_tid(uint64_t ctid_addr) {
    int32_t htid = (int32_t)svc1(__NR_gettid, 0);
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int i = (htid == g_vtid_main_host_tid) ? 0 : vtid_find_host_locked(htid, 1);
    if (i >= 0) g_vtid_table[i].clear_child_tid = ctid_addr;
    k_unlock_shield(&g_vtid_lock, sm);
}

int vtid_lookup_by_host_for_ckpt(int32_t host_tid, int32_t *vtid_out, uint64_t *ctid_out) {
    // Called only from perform_live_checkpoint_coord() while all sibling threads are quiesced.
    // g_vtid_lock is signal-shielded, so no thread can hold it during VROOT_CKPT_SIG!
    if (ctid_out) *ctid_out = 0;
    if (!g_vtid_initialized) {
        int32_t my_pid = (int32_t)svc1(__NR_getpid, 0);
        int32_t main_vt = (g_vstate && g_vstate->init_pid > 0 && my_pid == (int32_t)g_vstate->init_pid)
                              ? 1
                              : my_pid;
        if (vtid_out) *vtid_out = (host_tid == my_pid) ? main_vt : host_tid;
        return 0;
    }
    if (g_vtid_table[0].in_use &&
        __atomic_load_n(&g_vtid_table[0].host_tid, __ATOMIC_ACQUIRE) == host_tid) {
        if (vtid_out) *vtid_out = g_vtid_table[0].vtid;
        if (ctid_out) *ctid_out = g_vtid_table[0].clear_child_tid;
        return 1;
    }
    int i = vtid_find_host_locked(host_tid, 0);
    if (i > 0) {
        if (vtid_out) *vtid_out = g_vtid_table[i].vtid;
        if (ctid_out) *ctid_out = g_vtid_table[i].clear_child_tid;
        return 1;
    }
    if (vtid_out) *vtid_out = host_tid;
    return 0;
}

void vtid_restore_begin(int32_t main_vtid, int32_t main_host_tid, uint64_t main_ctid, int32_t max_vtid) {
    g_vtid_lock = 0;
    k_memset(g_vtid_table, 0, sizeof(g_vtid_table));
    if (main_vtid <= 0) main_vtid = main_host_tid;
    g_vtid_table[0].in_use = 1;
    g_vtid_table[0].vtid = main_vtid;
    __atomic_store_n(&g_vtid_table[0].host_tid, main_host_tid, __ATOMIC_RELEASE);
    g_vtid_table[0].is_main = 1;
    g_vtid_table[0].clear_child_tid = main_ctid;
    g_vtid_table[0].gen = 1;
    g_vtid_table[0].alt_sp = 0;
    g_vtid_table[0].alt_size = 0;
    g_vtid_table[0].alt_flags = SS_DISABLE;
    g_vtid_gen_seq = 2;
    g_vtid_main_vtid = main_vtid;
    g_vtid_main_host_tid = main_host_tid;
    g_vtid_next = (max_vtid >= 100001 && max_vtid < 0x3effffff) ? (max_vtid + 1) : 100001;
    g_vtid_initialized = 1;
}

int vtid_restore_worker(int32_t vtid, int32_t host_tid, uint64_t ctid) {
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    // If spawn_restore_sibling()'s clone() was intercepted by vroot seccomp and pre-allocated
    // a temporary vtid for this host_tid, overwrite that exact slot in-place so no duplicate exists!
    int target = vtid_find_host_locked(host_tid, 1);
    if (target < 0) {
        for (int i = 1; i < MAX_VTIDS; i++) {
            if (!g_vtid_table[i].in_use) { target = i; break; }
        }
    }
    if (target > 0) {
        g_vtid_table[target].in_use = 1;
        g_vtid_table[target].vtid = (vtid > 0) ? vtid : host_tid;
        __atomic_store_n(&g_vtid_table[target].host_tid, host_tid, __ATOMIC_RELEASE);
        g_vtid_table[target].is_main = 0;
        g_vtid_table[target].clear_child_tid = ctid;
        g_vtid_table[target].gen = g_vtid_gen_seq++;
        g_vtid_table[target].alt_sp = 0;
        g_vtid_table[target].alt_size = 0;
        g_vtid_table[target].alt_flags = SS_DISABLE;
        if (g_vtid_table[target].vtid >= g_vtid_next && g_vtid_table[target].vtid < 0x3effffff) {
            g_vtid_next = g_vtid_table[target].vtid + 1;
        }
    }
    k_unlock_shield(&g_vtid_lock, sm);
    return target;
}

int vtid_current_slot(void) {
    int32_t htid = (int32_t)svc1(__NR_gettid, 0);
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int slot = (htid == g_vtid_main_host_tid) ? 0 : vtid_find_host_locked(htid, 1);
    k_unlock_shield(&g_vtid_lock, sm);
    return slot;
}

void vtid_set_slot_altstack(int slot, uint64_t sp, uint64_t size, int32_t flags) {
    if (slot < 0 || slot >= MAX_VTIDS) return;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    if (g_vtid_table[slot].in_use) {
        g_vtid_table[slot].alt_sp = sp;
        g_vtid_table[slot].alt_size = size;
        g_vtid_table[slot].alt_flags = flags;
    }
    k_unlock_shield(&g_vtid_lock, sm);
}

void vtid_set_guest_altstack(uint64_t sp, uint64_t size, int32_t flags) {
    int32_t htid = (int32_t)svc1(__NR_gettid, 0);
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    int slot = (htid == g_vtid_main_host_tid) ? 0 : vtid_find_host_locked(htid, 1);
    if (slot >= 0 && slot < MAX_VTIDS && g_vtid_table[slot].in_use) {
        g_vtid_table[slot].alt_sp = sp;
        g_vtid_table[slot].alt_size = size;
        g_vtid_table[slot].alt_flags = flags;
    }
    k_unlock_shield(&g_vtid_lock, sm);
}

int vtid_get_guest_altstack_by_host(int32_t host_tid, uint64_t *sp_out, uint64_t *size_out, int32_t *flags_out) {
    if (sp_out) *sp_out = 0;
    if (size_out) *size_out = 0;
    if (flags_out) *flags_out = SS_DISABLE;
    if (!g_vtid_initialized) return 0;
    int slot = -1;
    if (g_vtid_table[0].in_use &&
        __atomic_load_n(&g_vtid_table[0].host_tid, __ATOMIC_ACQUIRE) == host_tid) {
        slot = 0;
    } else {
        slot = vtid_find_host_locked(host_tid, 0);
    }
    if (slot >= 0 && slot < MAX_VTIDS && g_vtid_table[slot].in_use) {
        if (sp_out) *sp_out = g_vtid_table[slot].alt_sp;
        if (size_out) *size_out = g_vtid_table[slot].alt_size;
        if (flags_out) *flags_out = g_vtid_table[slot].alt_flags;
        return 1;
    }
    return 0;
}

int vtid_snapshot_live_vtids(int32_t *out_vtids, int max_out) {
    int32_t live[MAX_VTIDS];
    int nlive = vtid_read_live_host_tids(live, MAX_VTIDS);
    if (nlive < 0) return -1;
    uint64_t sm;
    k_lock_shield(&g_vtid_lock, &sm);
    vtid_ensure_main_locked();
    vtid_gc_with_live_locked(live, nlive);
    int out_cnt = 0;
    for (int k = 0; k < nlive && out_cnt < max_out; k++) {
        int32_t htid = live[k];
        int32_t vt = htid;
        if (htid == g_vtid_main_host_tid) {
            vt = g_vtid_main_vtid;
        } else {
            int i = vtid_find_host_locked(htid, 1);
            if (i > 0) vt = g_vtid_table[i].vtid;
        }
        out_vtids[out_cnt++] = vt;
    }
    k_unlock_shield(&g_vtid_lock, sm);
    return out_cnt;
}

uintptr_t vtid_boot_altstack_for_slot(int slot) {
    // Layout: [guard][slot0][guard][slot1]...[slotN-1][guard], all PROT_NONE until a slot is first
    // used, so an overflow of one 16 KiB boot_ss faults instead of corrupting its neighbour.
    if (slot < 0 || slot >= MAX_VTIDS) return 0;
    size_t pg = g_page_size ? g_page_size : 4096U;
    uintptr_t base = __atomic_load_n(&g_vtid_boot_altstack, __ATOMIC_ACQUIRE);
    if (!base) {
        uint64_t sm;
        k_lock_shield(&g_vtid_lock, &sm);
        base = __atomic_load_n(&g_vtid_boot_altstack, __ATOMIC_RELAXED);
        if (!base) {
            size_t stride = (size_t)VTID_BOOT_ALTSTACK_SLOT_SZ + pg;
            size_t map_sz = (size_t)MAX_VTIDS * stride + pg;
            long m = svc6(__NR_mmap, 0, (long)map_sz,
                          PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (!(m < 0 && m > -4096) && m != 0) {
                g_vtid_boot_map_sz = map_sz;
                g_vtid_boot_map_lo = (uintptr_t)m;
                g_vtid_boot_stride = stride;
                base = (uintptr_t)m + pg;
                __atomic_store_n(&g_vtid_boot_altstack, base, __ATOMIC_RELEASE);
            }
        }
        k_unlock_shield(&g_vtid_lock, sm);
    }
    if (!base || !g_vtid_boot_stride) return 0;
    uintptr_t sp = base + (uintptr_t)slot * (uintptr_t)g_vtid_boot_stride;
    // Idempotent: (re-)open only this slot; its guard pages stay PROT_NONE.
    if (svc3(__NR_mprotect, (long)sp, (long)VTID_BOOT_ALTSTACK_SLOT_SZ, PROT_READ | PROT_WRITE) != 0) return 0;
    return sp;
}

int vtid_is_boot_altstack(uintptr_t addr) {
    uintptr_t rw = __atomic_load_n(&g_vtid_boot_altstack, __ATOMIC_ACQUIRE);
    uintptr_t lo = g_vtid_boot_map_lo;
    return (rw && lo && addr >= lo && addr < lo + (uintptr_t)g_vtid_boot_map_sz);
}

int vtid_is_boot_altstack_vma(uintptr_t start, uintptr_t end) {
    uintptr_t rw = __atomic_load_n(&g_vtid_boot_altstack, __ATOMIC_ACQUIRE);
    if (!rw) return 0;
    uintptr_t lo = g_vtid_boot_map_lo;
    size_t sz = g_vtid_boot_map_sz;
    return (lo && sz && start < lo + sz && end > lo);
}

int vtid_boot_altstack_bounds(uintptr_t *lo_out, uintptr_t *hi_out) {
    uintptr_t rw = __atomic_load_n(&g_vtid_boot_altstack, __ATOMIC_ACQUIRE);
    if (!rw || !g_vtid_boot_map_lo || !g_vtid_boot_map_sz) return 0;
    if (lo_out) *lo_out = g_vtid_boot_map_lo;
    if (hi_out) *hi_out = g_vtid_boot_map_lo + g_vtid_boot_map_sz;
    return 1;
}
