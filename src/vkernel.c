// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"
#include "vgpu_proto.h"
#include <sys/wait.h>
#include <sys/vfs.h>
#ifndef ST_RDONLY
#define ST_RDONLY 1UL
#endif
#ifndef SCM_CREDENTIALS
#define SCM_CREDENTIALS 2
#endif
#ifndef SO_DOMAIN
#define SO_DOMAIN 39
#endif
#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
#ifndef MAP_SHARED
#define MAP_SHARED 0x01
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif

// --- Port Mapping Helpers (IPv4 + IPv6!) ---
static uint16_t map_guest_to_host_port(uint16_t gport) {
    if (g_vstate) {
        for (int i = 0; i < g_vstate->port_map_count; i++) {
            if (g_vstate->port_maps[i].guest_port == gport) {
                return g_vstate->port_maps[i].host_port;
            }
        }
    }
    if (gport > 0 && gport < 1024) {
        return (uint16_t)(gport + DEFAULT_PORT_OFFSET);
    }
    return gport;
}

static int vk_has_explicit_port_map(uint16_t gport) {
    if (!g_vstate) return 0;
    for (int i = 0; i < g_vstate->port_map_count; i++) {
        if (g_vstate->port_maps[i].guest_port == gport) return 1;
    }
    return 0;
}

static int vk_should_remap_loopback_port(uint16_t port, uint32_t ipv4_net, int is_v6) {
    if (port == 53 && !vk_has_explicit_port_map(53)) {
        // Never hijack systemd-resolved stub (127.0.0.53:53) or when --no-dns-remap is set
        if (!is_v6 && ipv4_net == htonl(0x7f000035U)) return 0;
        if (g_vstate && g_vstate->no_dns_remap) return 0;
    }
    return 1;
}

static int vk_is_v6_loopback_addr(const struct in6_addr *a) {
    const uint8_t *b = a->s6_addr;
    int z15 = 1;
    for (int i = 0; i < 15; i++) {
        if (b[i] != 0) { z15 = 0; break; }
    }
    if (z15 && b[15] == 1) return 1;
    int z10 = 1;
    for (int i = 0; i < 10; i++) {
        if (b[i] != 0) { z10 = 0; break; }
    }
    return (z10 && b[10] == 0xff && b[11] == 0xff && b[12] == 127);
}

static uint16_t map_host_to_guest_port(uint16_t hport) {
    if (g_vstate) {
        for (int i = 0; i < g_vstate->port_map_count; i++) {
            if (g_vstate->port_maps[i].host_port == hport) {
                return g_vstate->port_maps[i].guest_port;
            }
        }
    }
    if (hport > DEFAULT_PORT_OFFSET && hport < DEFAULT_PORT_OFFSET + 1024) {
        return (uint16_t)(hport - DEFAULT_PORT_OFFSET);
    }
    return hport;
}


static inline int vk_is_ro_guest(const char *gpath) {
    if (!gpath || !gpath[0]) return 0;
    if (ovl_is_dedup_gpath(gpath)) return 1;
    if (!g_vstate) return 0;
    // Per-mount :ro bind enforcement (longest prefix match)
    int best_len = 0;
    int best_ro = 0;
    for (int i = 0; i < g_vstate->bind_count; i++) {
        size_t bl = g_vstate->binds[i].guest_len;
        if (bl > (size_t)best_len &&
            k_strncmp(gpath, g_vstate->binds[i].guest_prefix, bl) == 0 &&
            (gpath[bl] == '\0' || gpath[bl] == '/')) {
            best_len = (int)bl;
            best_ro = g_vstate->binds[i].read_only;
        }
    }
    if (best_len > 0) return best_ro;
    return (g_vstate->read_only && is_rootfs_guest_path(gpath));
}

static void vk_vshm_prune_dead(struct vshm_entry *e) {
    if (!e || !e->in_use) return;
    int dst = 0;
    for (int i = 0; i < e->attach_pid_count; i++) {
        pid_t p = e->attach_pids[i];
        if (p <= 0) continue;
        if (svc_no_eintr2(__NR_kill, (long)p, 0) == -ESRCH) continue;
        e->attach_pids[dst++] = p;
    }
    e->attach_pid_count = dst;
    e->nattch = dst;
}

static void vk_vshm_add_attacher(struct vshm_entry *e, pid_t pid) {
    if (!e || !e->in_use || pid <= 0) return;
    if (e->attach_pid_count >= MAX_VSHM_PIDS) {
        vk_vshm_prune_dead(e);
    }
    if (e->attach_pid_count < MAX_VSHM_PIDS) {
        e->attach_pids[e->attach_pid_count++] = pid;
        e->nattch = e->attach_pid_count;
    } else {
        e->nattch++;
    }
}

static void vk_vshm_remove_attacher(struct vshm_entry *e, pid_t pid) {
    if (!e || !e->in_use) return;
    for (int i = 0; i < e->attach_pid_count; i++) {
        if (e->attach_pids[i] == pid) {
            e->attach_pids[i] = e->attach_pids[e->attach_pid_count - 1];
            e->attach_pid_count--;
            break;
        }
    }
    vk_vshm_prune_dead(e);
}

static __attribute__((noinline)) int vk_pids_prune_locked(void) {
    int dst = 0;
    for (int i = 0; i < g_vstate->tracked_pid_count; i++) {
        pid_t p = g_vstate->tracked_pids[i];
        if (p <= 1) continue;
        long kr = svc_no_eintr2(__NR_kill, (long)p, 0);
        if (kr == -ESRCH) continue;
        g_vstate->tracked_pids[dst++] = p;
    }
    g_vstate->tracked_pid_count = dst;
    return dst;
}

static __attribute__((noinline)) void vk_pids_add_locked(pid_t p) {
    if (p <= 1) return;
    for (int i = 0; i < g_vstate->tracked_pid_count; i++) {
        if (g_vstate->tracked_pids[i] == p) return;
    }
    if (g_vstate->tracked_pid_count >= MAX_TRACKED_PIDS) {
        vk_pids_prune_locked();
    }
    if (g_vstate->tracked_pid_count < MAX_TRACKED_PIDS) {
        g_vstate->tracked_pids[g_vstate->tracked_pid_count++] = p;
    }
}

static __attribute__((noinline)) int vk_pids_allow_clone(void) {
    if (!g_vstate || g_vstate->pids_limit <= 0) return 1;
    uint64_t sm = k_async_sig_shield_enter();
    k_lock_shared(&g_vstate->pids_lock);
    pid_t me = (pid_t)svc1(__NR_getpid, 0);
    vk_pids_add_locked(me);
    if (g_vstate->tracked_pid_count >= g_vstate->pids_limit) {
        vk_pids_prune_locked();
    }
    int ok = (g_vstate->tracked_pid_count < g_vstate->pids_limit);
    k_unlock_shared(&g_vstate->pids_lock);
    k_async_sig_shield_exit(sm);
    return ok;
}

static __attribute__((noinline)) void vk_pids_record_child(pid_t child) {
    if (!g_vstate || g_vstate->pids_limit <= 0 || child <= 1) return;
    uint64_t sm = k_async_sig_shield_enter();
    k_lock_shared(&g_vstate->pids_lock);
    vk_pids_add_locked(child);
    k_unlock_shared(&g_vstate->pids_lock);
    k_async_sig_shield_exit(sm);
}

// --- Exp #4: Virtual PID Table & Socketpair Registry (shared MAP_SHARED g_vstate) ---
static __attribute__((noinline)) void vpid_prune_dead_locked(void) {
    if (!g_vstate) return;
    for (int i = 1; i < MAX_VPIDS; i++) {
        pid_t hp = g_vstate->vpids[i].host_pid;
        if (hp <= 0) continue;
        // Skip reserved slots whose clone hasn't committed host_pid yet (host_pid == -1)
        if (hp == -1) continue;
        if (svc_no_eintr2(__NR_kill, (long)hp, 0) == -ESRCH) {
            k_memset(&g_vstate->vpids[i], 0, sizeof(g_vstate->vpids[i]));
        }
    }
}

static __attribute__((noinline)) pid_t vpid_from_host_locked(pid_t hpid) {
    if (!g_vstate || hpid <= 0) return 0;
    if (g_vstate->init_pid > 0 && hpid == g_vstate->init_pid) return 1;
    for (int i = 0; i < MAX_VPIDS; i++) {
        if (g_vstate->vpids[i].vpid > 0 && g_vstate->vpids[i].host_pid == hpid) {
            return g_vstate->vpids[i].vpid;
        }
    }
    return 0;
}

static __attribute__((noinline)) pid_t vpid_to_host_locked(pid_t vpid) {
    if (!g_vstate || vpid <= 0) return 0;
    if (vpid == 1 && g_vstate->init_pid > 0) return g_vstate->init_pid;
    for (int i = 0; i < MAX_VPIDS; i++) {
        if (g_vstate->vpids[i].vpid == vpid && g_vstate->vpids[i].host_pid > 0) {
            return g_vstate->vpids[i].host_pid;
        }
    }
    return 0;
}

static uint64_t g_fd_ofd_id[CKPT_STAGE_FD_BASE];
static volatile int g_ofd_lock = 0;
static volatile uint64_t g_ofd_local_seq = 1ULL;

uint64_t vofd_alloc_id(void) {
    if (g_vstate) {
        return __atomic_add_fetch(&g_vstate->tree.next_ofd_id, 1ULL, __ATOMIC_RELAXED);
    }
    return __atomic_add_fetch(&g_ofd_local_seq, 1ULL, __ATOMIC_RELAXED);
}

uint64_t vofd_get(int fd) {
    if (fd < 0 || fd >= CKPT_STAGE_FD_BASE) return 0ULL;
    uint64_t sm;
    k_lock_shield(&g_ofd_lock, &sm);
    uint64_t id = g_fd_ofd_id[fd];
    k_unlock_shield(&g_ofd_lock, sm);
    return id;
}

void vofd_set(int fd, uint64_t id) {
    if (fd < 0 || fd >= CKPT_STAGE_FD_BASE) return;
    uint64_t sm;
    k_lock_shield(&g_ofd_lock, &sm);
    g_fd_ofd_id[fd] = id;
    k_unlock_shield(&g_ofd_lock, sm);
}

void vofd_assign_new(int fd) {
    if (fd < 0 || fd >= CKPT_STAGE_FD_BASE) return;
    uint64_t id = vofd_alloc_id();
    uint64_t sm;
    k_lock_shield(&g_ofd_lock, &sm);
    g_fd_ofd_id[fd] = id;
    k_unlock_shield(&g_ofd_lock, sm);
}

void vofd_dup(int oldfd, int newfd) {
    if (oldfd < 0 || oldfd >= CKPT_STAGE_FD_BASE ||
        newfd < 0 || newfd >= CKPT_STAGE_FD_BASE) return;
    uint64_t sm;
    k_lock_shield(&g_ofd_lock, &sm);
    uint64_t id = g_fd_ofd_id[oldfd];
    if (id == 0ULL) {
        id = vofd_alloc_id();
        g_fd_ofd_id[oldfd] = id;
    }
    g_fd_ofd_id[newfd] = id;
    k_unlock_shield(&g_ofd_lock, sm);
}

void vofd_clear(int fd) {
    if (fd < 0 || fd >= CKPT_STAGE_FD_BASE) return;
    uint64_t sm;
    k_lock_shield(&g_ofd_lock, &sm);
    g_fd_ofd_id[fd] = 0ULL;
    k_unlock_shield(&g_ofd_lock, sm);
}

static __attribute__((noinline)) void vofd_stamp_open_fds_for_fork(void) {
    int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return;
    char dbuf[1024];
    int vmeta_fd = vmeta_internal_fd();
    for (;;) {
        long n = svc3(__NR_getdents64, dfd, (long)dbuf, (long)sizeof(dbuf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(dbuf + pos);
            if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                int fd = (int)k_atou(d->d_name);
                if (fd >= 3 && fd < CKPT_STAGE_FD_BASE && fd != dfd && fd != vmeta_fd) {
                    int ovl_int = 0;
                    for (int k = 0; k < MAX_OVL_DIRS; k++) {
                        if (__atomic_load_n(&g_ovl_dirs[k].in_use, __ATOMIC_ACQUIRE) &&
                            __atomic_load_n(&g_ovl_dirs[k].lower_fd, __ATOMIC_RELAXED) == fd) {
                            ovl_int = 1;
                            break;
                        }
                    }
                    if (!ovl_int) {
                        uint64_t sm;
                        k_lock_shield(&g_ofd_lock, &sm);
                        if (g_fd_ofd_id[fd] == 0ULL) g_fd_ofd_id[fd] = vofd_alloc_id();
                        k_unlock_shield(&g_ofd_lock, sm);
                    }
                }
            }
            pos += d->d_reclen;
        }
    }
    svc1(__NR_close, dfd);
}

void vofd_on_exec(void) {
    g_ofd_lock = 0;
    for (int fd = 0; fd < 3; fd++) g_fd_ofd_id[fd] = 0ULL;
    for (int fd = 3; fd < CKPT_STAGE_FD_BASE; fd++) {
        if (g_fd_ofd_id[fd] != 0ULL && svc2(__NR_fcntl, fd, F_GETFD) < 0) {
            g_fd_ofd_id[fd] = 0ULL;
        }
    }
}

pid_t vpid_from_host(pid_t hpid) {
    if (!g_vstate || g_vstate->init_pid <= 0 || hpid <= 0) return hpid;
    if (hpid == g_vstate->init_pid) return 1;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    pid_t vp = vpid_from_host_locked(hpid);
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
    return (vp > 0) ? vp : hpid;
}

pid_t vpid_to_host(pid_t vpid) {
    if (!g_vstate || g_vstate->init_pid <= 0 || vpid <= 0) return vpid;
    if (vpid == 1) return g_vstate->init_pid;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    pid_t hp = vpid_to_host_locked(vpid);
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
    return hp;
}

int vpid_is_tracked_host(pid_t hpid) {
    if (!g_vstate || g_vstate->init_pid <= 0 || hpid <= 0) return 0;
    if (hpid == g_vstate->init_pid) return 1;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    pid_t vp = vpid_from_host_locked(hpid);
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
    return (vp > 0) ? 1 : 0;
}

__attribute__((noinline)) int vpid_host_is_zombie(pid_t hpid) {
    if (hpid <= 0) return 1;
    char sp[64], nb[16];
    k_utoa((unsigned long)(unsigned int)hpid, nb);
    k_strlcpy(sp, "/proc/", sizeof(sp));
    k_strlcpy(sp + 6, nb, sizeof(sp) - 6);
    k_strlcpy(sp + k_strlen(sp), "/stat", sizeof(sp) - k_strlen(sp));
    long fd = svc4(__NR_openat, AT_FDCWD, (long)sp, O_RDONLY | O_CLOEXEC | O_NONBLOCK, 0);
    if (fd < 0) return (fd == -ENOENT) ? 1 : 0;
    char buf[128];
    long n = svc3(__NR_read, fd, (long)buf, (long)(sizeof(buf) - 1));
    svc1(__NR_close, fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char *rp = NULL;
    for (long i = 0; i < n; i++) {
        if (buf[i] == ')') rp = &buf[i];
    }
    if (rp && rp[1] == ' ' && (rp[2] == 'Z' || rp[2] == 'X')) return 1;
    return 0;
}

int vpid_snapshot_tree(struct vpid_entry *out, int max_n) {
    if (!g_vstate || g_vstate->init_pid <= 0 || !out || max_n <= 0) return 0;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    vpid_prune_dead_locked();
    int cnt = 0;
    for (int i = 0; i < MAX_VPIDS && cnt < max_n; i++) {
        if (g_vstate->vpids[i].vpid > 0 && g_vstate->vpids[i].host_pid > 0) {
            if (i > 0 && vpid_host_is_zombie(g_vstate->vpids[i].host_pid)) continue;
            out[cnt++] = g_vstate->vpids[i];
        }
    }
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
    // Insertion sort ascending by vpid so topology is always parent-before-child
    for (int i = 1; i < cnt; i++) {
        struct vpid_entry key = out[i];
        int j = i - 1;
        while (j >= 0 && out[j].vpid > key.vpid) {
            out[j + 1] = out[j];
            j--;
        }
        out[j + 1] = key;
    }
    return cnt;
}

void vpid_reset_for_restore(pid_t init_hpid, int32_t next_vpid) {
    if (!g_vstate) return;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    k_memset(g_vstate->vpids, 0, sizeof(g_vstate->vpids));
    g_vstate->init_pid = init_hpid;
    g_vstate->next_vpid = (next_vpid >= 2) ? next_vpid : 2;
    g_vstate->vpids[0].host_pid = init_hpid;
    g_vstate->vpids[0].vpid = 1;
    g_vstate->vpids[0].parent_vpid = 0;
    g_vstate->vpids[0].pgid_vpid = 1;
    g_vstate->vpids[0].sid_vpid = 1;
    g_vstate->vpids[0].flags = 1;
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
}

int vpid_register_restored(pid_t hpid, pid_t vpid, pid_t parent_vpid, pid_t pgid_vpid, pid_t sid_vpid) {
    if (!g_vstate || hpid <= 0 || vpid <= 0) return -1;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    int slot = -1;
    for (int i = 0; i < MAX_VPIDS; i++) {
        if (g_vstate->vpids[i].vpid == vpid) {
            slot = i;
            break;
        }
        if (slot < 0 && g_vstate->vpids[i].vpid == 0) slot = i;
    }
    if (slot >= 0) {
        g_vstate->vpids[slot].host_pid = hpid;
        g_vstate->vpids[slot].vpid = vpid;
        g_vstate->vpids[slot].parent_vpid = parent_vpid;
        g_vstate->vpids[slot].pgid_vpid = pgid_vpid;
        g_vstate->vpids[slot].sid_vpid = sid_vpid;
        g_vstate->vpids[slot].flags = 1;
        if (g_vstate->next_vpid <= vpid) g_vstate->next_vpid = vpid + 1;
    }
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
    return (slot >= 0) ? 0 : -1;
}

static __attribute__((noinline)) int vpid_reserve_child(pid_t parent_hpid, pid_t *out_vpid) {
    if (!g_vstate || g_vstate->init_pid <= 0) return -1;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    int slot = -1;
    for (int pass = 0; pass < 2 && slot < 0; pass++) {
        if (pass == 1) vpid_prune_dead_locked();
        for (int i = 1; i < MAX_VPIDS; i++) {
            if (g_vstate->vpids[i].vpid == 0) { slot = i; break; }
        }
    }
    if (slot >= 0) {
        if (g_vstate->next_vpid < 2 || g_vstate->next_vpid > 10000000) g_vstate->next_vpid = 2;
        pid_t new_vp = 0;
        for (int tries = 0; tries < 1024; tries++) {
            pid_t cand = g_vstate->next_vpid++;
            if (g_vstate->next_vpid > 10000000) g_vstate->next_vpid = 2;
            int collision = 0;
            for (int k = 0; k < MAX_VPIDS; k++) {
                if (g_vstate->vpids[k].vpid == cand) { collision = 1; break; }
            }
            if (!collision) { new_vp = cand; break; }
        }
        if (new_vp <= 0) {
            slot = -1;
        } else {
            pid_t pvp = vpid_from_host_locked(parent_hpid);
            if (pvp <= 0) pvp = 1;
            pid_t pg = pvp, sid = pvp;
            for (int k = 0; k < MAX_VPIDS; k++) {
                if (g_vstate->vpids[k].vpid == pvp) {
                    pg = g_vstate->vpids[k].pgid_vpid ? g_vstate->vpids[k].pgid_vpid : pvp;
                    sid = g_vstate->vpids[k].sid_vpid ? g_vstate->vpids[k].sid_vpid : pvp;
                    break;
                }
            }
            g_vstate->vpids[slot].host_pid = -1;
            g_vstate->vpids[slot].vpid = new_vp;
            g_vstate->vpids[slot].parent_vpid = pvp;
            g_vstate->vpids[slot].pgid_vpid = pg;
            g_vstate->vpids[slot].sid_vpid = sid;
            g_vstate->vpids[slot].flags = 0;
            if (out_vpid) *out_vpid = new_vp;
        }
    }
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
    return slot;
}

static __attribute__((noinline)) void vpid_commit_child(int slot, pid_t child_hpid) {
    if (!g_vstate || slot <= 0 || slot >= MAX_VPIDS || child_hpid <= 0) return;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    if (g_vstate->vpids[slot].vpid > 0) {
        g_vstate->vpids[slot].host_pid = child_hpid;
        g_vstate->vpids[slot].flags = 1;
    }
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
}

static __attribute__((noinline)) void vpid_abort_child(int slot) {
    if (!g_vstate || slot <= 0 || slot >= MAX_VPIDS) return;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    k_memset(&g_vstate->vpids[slot], 0, sizeof(g_vstate->vpids[slot]));
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
}

static __attribute__((noinline)) void vpid_retire_host(pid_t child_hpid) {
    if (!g_vstate || child_hpid <= 0 || child_hpid == g_vstate->init_pid) return;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->vpid_lock, &_sm);
    for (int i = 1; i < MAX_VPIDS; i++) {
        if (g_vstate->vpids[i].host_pid == child_hpid) {
            k_memset(&g_vstate->vpids[i], 0, sizeof(g_vstate->vpids[i]));
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->vpid_lock, _sm);
}

void vspair_record(uint64_t ino0, uint64_t ino1, int type, int proto) {
    if (!g_vstate || ino0 == 0 || ino1 == 0) return;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->spair_lock, &_sm);
    if (g_vstate->next_spair_id == 0) g_vstate->next_spair_id = 1;
    int slot = -1;
    for (int i = 0; i < MAX_VSPAIRS; i++) {
        if (g_vstate->spairs[i].pair_id == 0) { slot = i; break; }
    }
    if (slot < 0) slot = (int)(g_vstate->next_spair_id % MAX_VSPAIRS);
    g_vstate->spairs[slot].pair_id = g_vstate->next_spair_id++;
    g_vstate->spairs[slot].ino0 = ino0;
    g_vstate->spairs[slot].ino1 = ino1;
    g_vstate->spairs[slot].type = type;
    g_vstate->spairs[slot].protocol = proto;
    k_unlock_shared_shield(&g_vstate->spair_lock, _sm);
}

void vspair_record_with_id(uint64_t pair_id, uint64_t ino0, uint64_t ino1, int type, int proto) {
    if (!g_vstate || pair_id == 0 || ino0 == 0 || ino1 == 0) return;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->spair_lock, &_sm);
    int slot = -1;
    for (int i = 0; i < MAX_VSPAIRS; i++) {
        if (g_vstate->spairs[i].pair_id == pair_id) { slot = i; break; }
        if (slot < 0 && g_vstate->spairs[i].pair_id == 0) slot = i;
    }
    if (slot >= 0) {
        g_vstate->spairs[slot].pair_id = pair_id;
        g_vstate->spairs[slot].ino0 = ino0;
        g_vstate->spairs[slot].ino1 = ino1;
        g_vstate->spairs[slot].type = type;
        g_vstate->spairs[slot].protocol = proto;
        if (g_vstate->next_spair_id <= pair_id) g_vstate->next_spair_id = pair_id + 1;
    }
    k_unlock_shared_shield(&g_vstate->spair_lock, _sm);
}

int vspair_lookup_ino(uint64_t ino, uint64_t *pair_id_out, uint32_t *end_out, int *type_out, int *proto_out) {
    if (!g_vstate || ino == 0) return 0;
    uint64_t _sm;
    k_lock_shared_shield(&g_vstate->spair_lock, &_sm);
    int found = 0;
    for (int i = 0; i < MAX_VSPAIRS; i++) {
        if (g_vstate->spairs[i].pair_id == 0) continue;
        if (g_vstate->spairs[i].ino0 == ino || g_vstate->spairs[i].ino1 == ino) {
            if (pair_id_out) *pair_id_out = g_vstate->spairs[i].pair_id;
            if (end_out) *end_out = (g_vstate->spairs[i].ino0 == ino) ? 0U : 1U;
            if (type_out) *type_out = g_vstate->spairs[i].type;
            if (proto_out) *proto_out = g_vstate->spairs[i].protocol;
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->spair_lock, _sm);
    return found;
}

long __attribute__((noinline)) vk_mmap_shmanon(long a0, long a1, long a2, long a3, long a4, long a5) {
    (void)a4;
    if (g_vstate && (a3 & MAP_TYPE) == MAP_SHARED && (a3 & MAP_ANONYMOUS) && a1 > 0) {
        size_t pg = g_page_size ? g_page_size : 4096U;
        uint64_t pmask = (uint64_t)pg - 1ULL;
        if (a5 < 0 || ((uint64_t)a5 & pmask) != 0) {
            return -EINVAL;
        }
        uint64_t ulen = (uint64_t)a1;
        uint64_t alen = (ulen + pmask) & ~pmask;
        if (alen >= ulen && alen <= (256ULL * 1024ULL * 1024ULL)) {
            unsigned int mflags = MFD_CLOEXEC | ((a2 & PROT_EXEC) ? MFD_EXEC : 0U);
            int mfd = (int)svc2(__NR_memfd_create, (long)"vroot-shma", (long)mflags);
            if (mfd == -EINVAL && (mflags & MFD_EXEC)) {
                mfd = (int)svc2(__NR_memfd_create, (long)"vroot-shma", MFD_CLOEXEC);
            }
            if (mfd >= 0) {
                if (svc2(__NR_ftruncate, mfd, (long)alen) == 0) {
                    long mflags_map = a3 & ~(long)MAP_ANONYMOUS;
                    long addr = svc6(__NR_mmap, a0, (long)alen, a2, mflags_map, mfd, 0);
                    svc1(__NR_close, mfd);
                    return addr;
                }
                svc1(__NR_close, mfd);
            }
        }
    }
    return svc6(__NR_mmap, a0, a1, a2, a3, a4, a5);
}

static void vk_wait_shield_enter(ucontext_t *uc, uint64_t *smask_out,
                                 stack_t *saved_ss_out, int *disabled_ss_out) {
    ckpt_wait_uc_push(uc);
    k_memset(saved_ss_out, 0, sizeof(*saved_ss_out));
    *disabled_ss_out = 0;
    stack_t dis_ss = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
    if (svc2(__NR_sigaltstack, (long)&dis_ss, (long)saved_ss_out) == 0) {
        *disabled_ss_out = 1;
    }
    uint64_t wmask = 0;
    k_memcpy(&wmask, &uc->uc_sigmask, 8);
    wmask &= ~(1ULL << (VROOT_CKPT_SIG - 1));
    *smask_out = 0;
    svc4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&wmask, (long)smask_out, 8);
}

static void vk_wait_shield_exit(uint64_t smask, stack_t *saved_ss, int disabled_ss) {
    svc4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&smask, 0, 8);
    if (disabled_ss && !(saved_ss->ss_flags & SS_DISABLE)) {
        stack_t cur_ss;
        k_memset(&cur_ss, 0, sizeof(cur_ss));
        if (svc2(__NR_sigaltstack, 0, (long)&cur_ss) == 0 &&
            (cur_ss.ss_flags & SS_DISABLE)) {
            saved_ss->ss_flags &= ~(int)SS_ONSTACK;
            (void)svc2(__NR_sigaltstack, (long)saved_ss, 0);
        }
    }
    ckpt_wait_uc_pop();
}

static __attribute__((noinline)) long vk_handle_wait4(ucontext_t *uc, long a0, long a1, long a2, long a3) {
    long qpid = a0;
    if (g_vstate && g_vstate->init_pid > 0) {
        if (qpid > 0) {
            pid_t hp = vpid_to_host((pid_t)qpid);
            if (hp <= 0) return -ECHILD;
            qpid = (long)hp;
        } else if (qpid < -1) {
            pid_t hp = vpid_to_host((pid_t)(-qpid));
            if (hp <= 0) return -ECHILD;
            qpid = -(long)hp;
        }
    }
    long ret;
    if (uc != NULL && (a2 & WNOHANG) == 0) {
        uint64_t smask = 0;
        stack_t saved_ss;
        int disabled_ss = 0;
        vk_wait_shield_enter(uc, &smask, &saved_ss, &disabled_ss);
        ret = svc4(__NR_wait4, qpid, a1, a2, a3);
        vk_wait_shield_exit(smask, &saved_ss, disabled_ss);
    } else {
        ret = svc4(__NR_wait4, qpid, a1, a2, a3);
    }
    if (ret > 0 && g_vstate && g_vstate->init_pid > 0) {
        pid_t hchild = (pid_t)ret;
        pid_t vchild = vpid_from_host(hchild);
        int stopped_or_cont = 0;
        if (a1 != 0) {
            int st = *(int *)a1;
            if (WIFSTOPPED(st) || WIFCONTINUED(st)) stopped_or_cont = 1;
        } else if ((a2 & (WUNTRACED | WCONTINUED)) != 0) {
            stopped_or_cont = 1;
        }
        if (!stopped_or_cont) vpid_retire_host(hchild);
        ret = (long)vchild;
    }
    return ret;
}

static __attribute__((noinline)) long vk_handle_waitid(ucontext_t *uc, long a0, long a1, long a2, long a3, long a4) {
    long qid = a1;
    if (g_vstate && g_vstate->init_pid > 0 && (a0 == P_PID || a0 == P_PGID)) {
        pid_t hp = vpid_to_host((pid_t)qid);
        if (hp <= 0) return -ECHILD;
        qid = (long)hp;
    }
    long ret;
    if (uc != NULL && (a3 & WNOHANG) == 0) {
        uint64_t smask = 0;
        stack_t saved_ss;
        int disabled_ss = 0;
        vk_wait_shield_enter(uc, &smask, &saved_ss, &disabled_ss);
        ret = svc5(__NR_waitid, a0, qid, a2, a3, a4);
        vk_wait_shield_exit(smask, &saved_ss, disabled_ss);
    } else {
        ret = svc5(__NR_waitid, a0, qid, a2, a3, a4);
    }
    if (ret == 0 && a2 != 0 && g_vstate && g_vstate->init_pid > 0) {
        siginfo_t *si = (siginfo_t *)a2;
        if (si->si_pid > 0) {
            pid_t hchild = si->si_pid;
            si->si_pid = vpid_from_host(hchild);
            if (!(a3 & WNOWAIT) &&
                (si->si_code == CLD_EXITED || si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED)) {
                vpid_retire_host(hchild);
            }
        }
    }
    return ret;
}

// --- Built-in Non-Root Syscall Tracer (--trace) ---
static const char *vtrace_name(long nr) {
    switch (nr) {
    case __NR_openat: return "openat";
    case __NR_openat2: return "openat2";
    case __NR_close: return "close";
    case __NR_close_range: return "close_range";
    case __NR_getdents64: return "getdents64";
    case __NR_lseek: return "lseek";
    case __NR_newfstatat: return "newfstatat";
    case __NR_fstat: return "fstat";
    case __NR_statx: return "statx";
    case __NR_faccessat: return "faccessat";
    case __NR_faccessat2: return "faccessat2";
    case __NR_readlinkat: return "readlinkat";
    case __NR_mkdirat: return "mkdirat";
    case __NR_unlinkat: return "unlinkat";
    case __NR_symlinkat: return "symlinkat";
    case __NR_linkat: return "linkat";
    case __NR_mknodat: return "mknodat";
    case __NR_inotify_add_watch: return "inotify_add_watch";
    case __NR_getxattr: return "getxattr";
    case __NR_lgetxattr: return "lgetxattr";
    case __NR_listxattr: return "listxattr";
    case __NR_llistxattr: return "llistxattr";
    case __NR_setxattr: return "setxattr";
    case __NR_lsetxattr: return "lsetxattr";
    case __NR_removexattr: return "removexattr";
    case __NR_lremovexattr: return "lremovexattr";
    case __NR_renameat: return "renameat";
    case __NR_renameat2: return "renameat2";
    case __NR_fchmodat: return "fchmodat";
    case __NR_fchmodat2: return "fchmodat2";
    case __NR_fchmod: return "fchmod";
    case __NR_fchownat: return "fchownat";
    case __NR_fchown: return "fchown";
    case __NR_utimensat: return "utimensat";
    case __NR_truncate: return "truncate";
    case __NR_statfs: return "statfs";
    case __NR_fstatfs: return "fstatfs";
    case __NR_chdir: return "chdir";
    case __NR_getcwd: return "getcwd";
    case __NR_execve: return "execve";
    case __NR_execveat: return "execveat";
    case __NR_clone: return "clone";
    case __NR_clone3: return "clone3";
    case __NR_bind: return "bind";
    case __NR_connect: return "connect";
    case __NR_getsockname: return "getsockname";
    case __NR_getpeername: return "getpeername";
    case __NR_getsockopt: return "getsockopt";
    case __NR_pidfd_open: return "pidfd_open";
    case __NR_sendto: return "sendto";
    case __NR_recvfrom: return "recvfrom";
    case __NR_sendmsg: return "sendmsg";
    case __NR_recvmsg: return "recvmsg";
    case __NR_shmget: return "shmget";
    case __NR_shmat: return "shmat";
    case __NR_shmdt: return "shmdt";
    case __NR_shmctl: return "shmctl";
    case __NR_getpid: return "getpid";
    case __NR_getppid: return "getppid";
    case __NR_kill: return "kill";
    case __NR_tgkill: return "tgkill";
    case __NR_uname: return "uname";
    case __NR_prlimit64: return "prlimit64";
    case __NR_brk: return "brk";
    case __NR_rt_sigaction: return "rt_sigaction";
    case __NR_rt_sigprocmask: return "rt_sigprocmask";
    case __NR_getuid: return "getuid";
    case __NR_geteuid: return "geteuid";
    case __NR_getgid: return "getgid";
    case __NR_getegid: return "getegid";
    default: return NULL;
    }
}

static void vtrace_append(char *buf, size_t bsz, size_t *pos, const char *s) {
    while (*s && *pos + 1 < bsz) buf[(*pos)++] = *s++;
    buf[*pos] = '\0';
}

static void vtrace_emit(long nr, const char *hint, long ret) {
    char line[512];
    char nb[32];
    size_t pos = 0;
    line[0] = '\0';
    vtrace_append(line, sizeof(line), &pos, "[vtrace pid=");
    k_utoa((unsigned long)svc1(__NR_gettid, 0), nb);
    vtrace_append(line, sizeof(line), &pos, nb);
    vtrace_append(line, sizeof(line), &pos, "] ");
    const char *nm = vtrace_name(nr);
    if (nm) {
        vtrace_append(line, sizeof(line), &pos, nm);
    } else {
        vtrace_append(line, sizeof(line), &pos, "sys#");
        k_utoa((unsigned long)nr, nb);
        vtrace_append(line, sizeof(line), &pos, nb);
    }
    vtrace_append(line, sizeof(line), &pos, "(");
    if (hint && hint[0]) {
        vtrace_append(line, sizeof(line), &pos, "\"");
        vtrace_append(line, sizeof(line), &pos, hint);
        vtrace_append(line, sizeof(line), &pos, "\"");
    }
    vtrace_append(line, sizeof(line), &pos, ") = ");
    k_itoa(ret, nb);
    vtrace_append(line, sizeof(line), &pos, nb);
    vtrace_append(line, sizeof(line), &pos, "\n");
    svc3(__NR_write, 2, (long)line, (long)pos);
}

static void apply_vmeta_stat(const char *gpath, struct stat *st) {
    st->st_uid = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    st->st_gid = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    uint32_t u = 0, g = 0, m = 0, fl = 0;
    uint64_t hl_ino = 0, hl_nlink = 0;
    if (gpath && gpath[0] && vmeta_lookup_ext(gpath, &u, &g, &m, &fl, &hl_ino, &hl_nlink)) {
        if (fl & VMETA_HAS_UID)  st->st_uid  = (uid_t)u;
        if (fl & VMETA_HAS_GID)  st->st_gid  = (gid_t)g;
        if (fl & VMETA_HAS_MODE) st->st_mode = (st->st_mode & (mode_t)S_IFMT) | (mode_t)(m & 07777U);
        if (fl & VMETA_HAS_HL) {
            if (hl_ino != 0) st->st_ino = (ino_t)hl_ino;
            if (hl_nlink > 0) st->st_nlink = (nlink_t)hl_nlink;
        }
    }
}

static void apply_vmeta_statx(const char *gpath, struct statx *sx) {
    sx->stx_uid = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    sx->stx_gid = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    uint32_t u = 0, g = 0, m = 0, fl = 0;
    uint64_t hl_ino = 0, hl_nlink = 0;
    if (gpath && gpath[0] && vmeta_lookup_ext(gpath, &u, &g, &m, &fl, &hl_ino, &hl_nlink)) {
        if (fl & VMETA_HAS_UID)  sx->stx_uid  = u;
        if (fl & VMETA_HAS_GID)  sx->stx_gid  = g;
        if (fl & VMETA_HAS_MODE) sx->stx_mode = (uint16_t)((sx->stx_mode & S_IFMT) | (m & 07777U));
        if (fl & VMETA_HAS_HL) {
            if (hl_ino != 0) sx->stx_ino = hl_ino;
            if (hl_nlink > 0) sx->stx_nlink = (uint32_t)hl_nlink;
        }
    }
}

static __attribute__((noinline)) uint64_t vk_hl_dirent_ino(const char *dir_gpath, const char *name) {
    if (!dir_gpath || !name || !name[0]) return 0;
    char child_g[MAX_PATH];
    k_strlcpy(child_g, dir_gpath, sizeof(child_g));
    size_t cl = k_strlen(child_g);
    while (cl > 1 && child_g[cl - 1] == '/') cl--;
    child_g[cl] = '\0';
    if (cl > 1 && cl + 1 < sizeof(child_g)) { child_g[cl++] = '/'; child_g[cl] = '\0'; }
    k_strlcpy(child_g + cl, name, sizeof(child_g) - cl);
    return vmeta_hl_lookup_path(child_g);
}

static __attribute__((noinline)) int vk_fd_host_under_prefix(int fd, const char *pfx, size_t plen) {
    if (plen == 0 || !pfx || fd < 0) return 0;
    char fdpath[64], host_p[MAX_PATH];
    k_strlcpy(fdpath, "/proc/self/fd/", sizeof(fdpath));
    k_utoa((unsigned long)(unsigned int)fd, fdpath + k_strlen(fdpath));
    long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)fdpath, (long)host_p, sizeof(host_p) - 1);
    if (n <= 0) return 0;
    host_p[n] = '\0';
    return (k_strncmp(host_p, pfx, plen) == 0 &&
            (host_p[plen] == '\0' || host_p[plen] == '/'));
}

static void vk_fixup_dedup_dirents(int dirfd, uint8_t *buf, long n) {
    if (g_dedup_dir_len == 0 || g_rootfs_len == 0 || !buf || n <= 0) return;
    int is_lower = -1;
    long pos = 0;
    while (pos + (long)offsetof(struct v_dirent64, d_name) < n) {
        struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
        if (d->d_reclen == 0 || pos + (long)d->d_reclen > n) break;
        if (d->d_type == 10 /* DT_LNK */ || d->d_type == 0 /* DT_UNKNOWN */) {
            if (is_lower < 0) is_lower = vk_fd_host_under_prefix(dirfd, g_rootfs, g_rootfs_len);
            if (is_lower && ovl_is_dedup_pointer_at(dirfd, d->d_name)) {
                d->d_type = 8; /* DT_REG */
            }
        }
        pos += d->d_reclen;
    }
}

static __attribute__((noinline)) long vk_handle_getdents64(long a0, long a1, long a2) {
    if (vproc_dir_is_tracked((int)a0)) {
        return vproc_getdents64((int)a0, (void *)a1, (size_t)a2);
    }
    if (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) <= 0) {
        long r = svc3(__NR_getdents64, a0, a1, a2);
        vk_fixup_dedup_dirents((int)a0, (uint8_t *)a1, r);
        return r;
    }
    uint64_t _sm_243; k_lock_shield(&g_ovl_lock, &_sm_243);
    struct ovl_dir_slot *slot = NULL;
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        if (g_ovl_dirs[i].in_use && g_ovl_dirs[i].fd == (int)a0) {
            slot = &g_ovl_dirs[i];
            break;
        }
    }
    if (!slot) {
        k_unlock_shield(&g_ovl_lock, _sm_243);
        long r = svc3(__NR_getdents64, a0, a1, a2);
        vk_fixup_dedup_dirents((int)a0, (uint8_t *)a1, r);
        return r;
    }
    if (slot->phase >= 3 || a2 <= 0) {
        k_unlock_shield(&g_ovl_lock, _sm_243);
        return 0;
    }
    char tmp[4096];
    uint8_t out_buf[4096];
    size_t out_cap = ((size_t)a2 < sizeof(out_buf)) ? (size_t)a2 : sizeof(out_buf);
    size_t chunk = out_cap;
    size_t out_pos = 0;
    long err = 0;
    while (out_pos == 0 && slot->phase < 3) {
        if (slot->phase == 0) {
            long n = svc3(__NR_getdents64, slot->fd, (long)tmp, (long)chunk);
            if (n < 0) { err = n; break; }
            if (n == 0) {
                if (!slot->open_lower || slot->is_opaque) {
                    slot->phase = 2;
                    continue;
                }
                char lo[MAX_PATH];
                ovl_join(g_rootfs, g_rootfs_len, slot->guest_path, lo, sizeof(lo));
                slot->lower_fd = (int)svc4(__NR_openat, AT_FDCWD, (long)lo, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (slot->lower_fd < 0) {
                    slot->phase = 2;
                    continue;
                }
                slot->phase = 1;
                continue;
            }
            int phase0_is_lower = -1;
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(tmp + pos);
                if (k_strncmp(d->d_name, ".wh.", 4) == 0) {
                    if (k_strncmp(d->d_name, ".wh..wh.", 8) != 0) {
                        if (d->d_name[4] == '~' && k_strlen(d->d_name + 5) == 16) {
                            // H2.4: Hashed whiteout ".wh.~<16hex>" for 252..255-byte filenames
                            uint64_t hh = 0;
                            int valid_hex = 1;
                            for (int hi = 0; hi < 16; hi++) {
                                char c = d->d_name[5 + hi];
                                uint64_t nib = 0;
                                if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
                                else if (c >= 'a' && c <= 'f') nib = (uint64_t)(c - 'a' + 10);
                                else { valid_hex = 0; break; }
                                hh = (hh << 4) | nib;
                            }
                            if (valid_hex) ovl_seen_add_hash(slot, hh);
                        } else {
                            ovl_seen_add(slot, d->d_name + 4);
                        }
                    }
                } else if (k_strncmp(d->d_name, ".vroot_", 7) == 0) {
                    // Hide internal vroot sidecar files (.vroot_meta, .vroot_ovl_shm)
                } else {
                    ovl_seen_add(slot, d->d_name);
                    if (out_pos + d->d_reclen <= out_cap) {
                        k_memcpy(out_buf + out_pos, d, d->d_reclen);
                        if (vmeta_has_hl() && (d->d_type == 8 /* DT_REG */ || d->d_type == 0 /* DT_UNKNOWN */)) {
                            uint64_t hl_ino = vk_hl_dirent_ino(slot->guest_path, d->d_name);
                            if (hl_ino != 0) ((struct v_dirent64 *)(out_buf + out_pos))->d_ino = hl_ino;
                        }
                        if (g_dedup_dir_len > 0 && !slot->open_lower &&
                            (d->d_type == 10 /* DT_LNK */ || d->d_type == 0 /* DT_UNKNOWN */)) {
                            if (phase0_is_lower < 0) {
                                phase0_is_lower = vk_fd_host_under_prefix(slot->fd, g_rootfs, g_rootfs_len);
                            }
                            if (phase0_is_lower && ovl_is_dedup_pointer_at(slot->fd, d->d_name)) {
                                ((struct v_dirent64 *)(out_buf + out_pos))->d_type = 8; /* DT_REG */
                            }
                        }
                        out_pos += d->d_reclen;
                    }
                }
                pos += d->d_reclen;
            }
        } else if (slot->phase == 1) {
            long n = svc3(__NR_getdents64, slot->lower_fd, (long)tmp, (long)chunk);
            if (n <= 0) {
                if (slot->lower_fd >= 0) {
                    svc1(__NR_close, slot->lower_fd);
                    slot->lower_fd = -1;
                }
                slot->phase = 2;
                if (n < 0) { err = n; break; }
                continue;
            }
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(tmp + pos);
                if (!ovl_seen_has(slot, d->d_name)) {
                    ovl_seen_add(slot, d->d_name);
                    if (out_pos + d->d_reclen <= out_cap) {
                        k_memcpy(out_buf + out_pos, d, d->d_reclen);
                        if (g_dedup_dir_len > 0 && (d->d_type == 10 /* DT_LNK */ || d->d_type == 0 /* DT_UNKNOWN */) &&
                            ovl_is_dedup_pointer_at(slot->lower_fd, d->d_name)) {
                            ((struct v_dirent64 *)(out_buf + out_pos))->d_type = 8; /* DT_REG */
                        }
                        out_pos += d->d_reclen;
                    }
                }
                pos += d->d_reclen;
            }
        } else {
            // Phase 2: synthesize direct child --bind mounts (e.g. /run/vgpu.sock, /run/vgpu.token)
            if (!g_vstate || g_vstate->bind_count <= 0) {
                slot->phase = 3;
                break;
            }
            size_t dlen = k_strlen(slot->guest_path);
            while (dlen > 1 && slot->guest_path[dlen - 1] == '/') dlen--;
            while (slot->bind_idx < g_vstate->bind_count) {
                int bi = slot->bind_idx;
                const char *gp = g_vstate->binds[bi].guest_prefix;
                const char *child = NULL;
                if (gp && gp[0] == '/') {
                    if (dlen == 1) {
                        child = gp + 1;
                    } else if (k_strncmp(gp, slot->guest_path, dlen) == 0 && gp[dlen] == '/') {
                        child = gp + dlen + 1;
                    }
                }
                int valid_child = 0;
                if (child && child[0] != '\0') {
                    valid_child = 1;
                    for (const char *p = child; *p; p++) {
                        if (*p == '/') { valid_child = 0; break; }
                    }
                }
                if (valid_child && !ovl_seen_has(slot, child)) {
                    size_t nlen = k_strlen(child);
                    size_t reclen = (offsetof(struct v_dirent64, d_name) + nlen + 1 + 7) & ~(size_t)7;
                    if (out_pos + reclen > out_cap) {
                        if (out_pos == 0) err = -EINVAL;
                        break;
                    }
                    uint8_t dtype = 0; // DT_UNKNOWN
                    struct stat bst;
                    if (svc4(__NR_newfstatat, AT_FDCWD, (long)g_vstate->binds[bi].host_prefix,
                             (long)&bst, AT_SYMLINK_NOFOLLOW) == 0) {
                        dtype = (uint8_t)((bst.st_mode & 0170000U) >> 12);
                    }
                    struct v_dirent64 *de = (struct v_dirent64 *)(out_buf + out_pos);
                    k_memset(de, 0, reclen);
                    de->d_ino = 0x56420000ULL + (uint64_t)bi;
                    de->d_off = 0x70000000LL + (int64_t)bi + 1;
                    de->d_reclen = (uint16_t)reclen;
                    de->d_type = dtype;
                    k_memcpy(de->d_name, child, nlen + 1);
                    ovl_seen_add(slot, child);
                    out_pos += reclen;
                }
                slot->bind_idx++;
            }
            if (slot->bind_idx >= g_vstate->bind_count) {
                slot->phase = 3;
            }
            break;
        }
    }
    k_unlock_shield(&g_ovl_lock, _sm_243);
    if (err == 0 && out_pos > 0) {
        k_memcpy((void *)a1, out_buf, out_pos);
    }
    return (err < 0) ? err : (long)out_pos;
}

// --- Lazy Zero-Overhead Virtual /dev/full (Android SELinux fallback -> ENOSPC on write!) ---
static uint64_t g_devfull_fds[16]; // tracks FDs 0..1023
static volatile int g_devfull_active = 0;
static volatile int g_devfull_filter_installed = 0;
static volatile int g_devfull_lock = 0;

static inline int devfull_fd_is_set(int fd) {
    if (fd < 0 || fd >= 1024) return 0;
    return (int)((__atomic_load_n(&g_devfull_fds[fd >> 6], __ATOMIC_ACQUIRE) >> (fd & 63)) & 1ULL);
}

static void devfull_fd_set(int fd) {
    if (fd < 0 || fd >= 1024) return;
    uint64_t sm;
    k_lock_shield(&g_devfull_lock, &sm);
    uint64_t mask = 1ULL << (fd & 63);
    uint64_t prev = __atomic_fetch_or(&g_devfull_fds[fd >> 6], mask, __ATOMIC_ACQ_REL);
    if (!(prev & mask)) {
        __atomic_add_fetch(&g_devfull_active, 1, __ATOMIC_RELEASE);
    }
    k_unlock_shield(&g_devfull_lock, sm);
}

static void devfull_fd_clear(int fd) {
    if (fd < 0 || fd >= 1024) return;
    uint64_t sm;
    k_lock_shield(&g_devfull_lock, &sm);
    uint64_t mask = 1ULL << (fd & 63);
    uint64_t prev = __atomic_fetch_and(&g_devfull_fds[fd >> 6], ~mask, __ATOMIC_ACQ_REL);
    if (prev & mask) {
        __atomic_sub_fetch(&g_devfull_active, 1, __ATOMIC_RELEASE);
    }
    k_unlock_shield(&g_devfull_lock, sm);
}

static volatile int g_vseccomp_trap_installed = 0;
static volatile int g_vseccomp_trap_lock = 0;

void vkernel_install_vseccomp_trap(void) {
    if (__atomic_load_n(&g_vseccomp_trap_installed, __ATOMIC_ACQUIRE)) return;
    uint64_t sm;
    k_lock_shield(&g_vseccomp_trap_lock, &sm);
    if (!__atomic_load_n(&g_vseccomp_trap_installed, __ATOMIC_ACQUIRE)) {
        uint64_t ip_lo_addr = (uint64_t)(uintptr_t)real_svc_start;
        uint64_t ip_hi_addr = (uint64_t)(uintptr_t)real_svc_end;
        uint32_t hi32 = (uint32_t)(ip_lo_addr >> 32);
        uint32_t lo32_start = (uint32_t)(ip_lo_addr & 0xffffffffULL);
        uint32_t lo32_end = (uint32_t)(ip_hi_addr & 0xffffffffULL);

        struct sock_filter f[24];
        size_t idx = 0;
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigreturn, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi32, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo32_start, 0, 2);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, lo32_end, 1, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

        // C-13: Trap ALL guest syscalls outside real_svc_start..end (including clone(CLONE_THREAD))
        // so guest seccomp filters are 100% enforced!
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);

        struct sock_fprog prog = { .len = (unsigned short)idx, .filter = f };
        (void)svc5(__NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (svc3(277 /* __NR_seccomp */, 1 /* SECCOMP_SET_MODE_FILTER */,
                 1 /* SECCOMP_FILTER_FLAG_TSYNC */, (long)&prog) == 0) {
            __atomic_store_n(&g_vseccomp_trap_installed, 1, __ATOMIC_RELEASE);
        } else if (svc5(__NR_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (long)&prog, 0, 0) == 0) {
            __atomic_store_n(&g_vseccomp_trap_installed, 1, __ATOMIC_RELEASE);
        }
    }
    k_unlock_shield(&g_vseccomp_trap_lock, sm);
}

void vkernel_on_exec_devfull(void) {
    g_devfull_lock = 0;
    g_vseccomp_trap_lock = 0;
    if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) <= 0) return;
    for (int fd = 0; fd < 1024; fd++) {
        if (devfull_fd_is_set(fd)) {
            long fl = svc3(__NR_fcntl, fd, F_GETFD, 0);
            if (fl < 0 || (fl & FD_CLOEXEC)) {
                devfull_fd_clear(fd);
            }
        }
    }
}

// Virtual O_PATH|O_NOFOLLOW symlink FD table (Linux 5.15 USER_NOTIF ADDFD rejects O_PATH FDs
// with -EBADF, and retrying O_RDONLY|O_NOFOLLOW returns -ELOOP on symlinks). Backed by a real
// confined /dev/null FD so close/dup/poll/fcntl slot allocation stay kernel-coherent with zero CONTINUE.
#define MAX_VOPATH_SYMS 16
struct vopath_sym_entry {
    int in_use;
    int fd;
    int cloexec;
    struct stat st;
    char target[MAX_PATH];
};
static struct vopath_sym_entry g_vopath_syms[MAX_VOPATH_SYMS];
static volatile int g_vopath_active = 0;
static volatile int g_vopath_lock = 0;

static void vopath_sym_clear(int fd) {
    if (fd < 0 || __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) <= 0) return;
    uint64_t sm;
    k_lock_shield(&g_vopath_lock, &sm);
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use && g_vopath_syms[i].fd == fd) {
            g_vopath_syms[i].in_use = 0;
            g_vopath_syms[i].fd = -1;
            __atomic_sub_fetch(&g_vopath_active, 1, __ATOMIC_RELEASE);
            break;
        }
    }
    k_unlock_shield(&g_vopath_lock, sm);
}

static void vopath_sym_set_cloexec(int fd, int cloexec) {
    if (fd < 0 || __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) <= 0) return;
    uint64_t sm;
    k_lock_shield(&g_vopath_lock, &sm);
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use && g_vopath_syms[i].fd == fd) {
            g_vopath_syms[i].cloexec = cloexec ? 1 : 0;
            break;
        }
    }
    k_unlock_shield(&g_vopath_lock, sm);
}

static void vopath_sym_dup(int oldfd, int newfd, int cloexec_mode, int cloexec_val) {
    if (newfd < 0 || __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) <= 0) return;
    if (oldfd == newfd) {
        if (cloexec_mode) vopath_sym_set_cloexec(newfd, cloexec_val);
        return;
    }
    uint64_t sm;
    k_lock_shield(&g_vopath_lock, &sm);
    int src = -1, dst = -1, free_i = -1;
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use) {
            if (g_vopath_syms[i].fd == oldfd) src = i;
            if (g_vopath_syms[i].fd == newfd) dst = i;
        } else if (free_i < 0) {
            free_i = i;
        }
    }
    if (src < 0) {
        if (dst >= 0) {
            g_vopath_syms[dst].in_use = 0;
            g_vopath_syms[dst].fd = -1;
            __atomic_sub_fetch(&g_vopath_active, 1, __ATOMIC_RELEASE);
        }
    } else {
        int slot = (dst >= 0) ? dst : free_i;
        if (slot >= 0) {
            int was_used = g_vopath_syms[slot].in_use;
            if (slot != src) k_memcpy(&g_vopath_syms[slot], &g_vopath_syms[src], sizeof(g_vopath_syms[0]));
            g_vopath_syms[slot].in_use = 1;
            g_vopath_syms[slot].fd = newfd;
            g_vopath_syms[slot].cloexec = cloexec_mode ? (cloexec_val ? 1 : 0) : 0;
            if (!was_used) __atomic_add_fetch(&g_vopath_active, 1, __ATOMIC_RELEASE);
        }
    }
    k_unlock_shield(&g_vopath_lock, sm);
}

void vkernel_on_exec_vopath_sym(void) {
    g_vopath_lock = 0;
    if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) <= 0) return;
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use && g_vopath_syms[i].cloexec) {
            g_vopath_syms[i].in_use = 0;
            g_vopath_syms[i].fd = -1;
            __atomic_sub_fetch(&g_vopath_active, 1, __ATOMIC_RELEASE);
        }
    }
}

static long vopath_sym_open(const char *gpath, const char *hpath, long flags) {
    if (flags & O_DIRECTORY) return -ENOTDIR;
    if (is_vroot_hl_path(gpath) || is_vroot_internal_sidecar(gpath)) return -EACCES;
    struct stat lst;
    if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)hpath, (long)&lst, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISLNK(lst.st_mode)) {
        return -EBADF;
    }
    apply_vmeta_stat(gpath, &lst);
    char raw_tgt[MAX_PATH];
    long rn = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)hpath, (long)raw_tgt, sizeof(raw_tgt) - 1);
    if (rn < 0) return -EBADF;
    raw_tgt[rn] = '\0';
    if (g_dedup_dir_len > 0 && ovl_parse_dedup_target(raw_tgt, (size_t)rn, NULL, 0)) {
        return -ELOOP;
    }
    char out_tgt[MAX_PATH];
    host_to_guest(raw_tgt, out_tgt, sizeof(out_tgt));
    long clo = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    long fd = svc4(__NR_openat, AT_FDCWD, (long)"/dev/null", O_RDONLY | clo, 0);
    if (fd < 0) return fd;
    uint64_t sm;
    k_lock_shield(&g_vopath_lock, &sm);
    int slot = -1;
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use && g_vopath_syms[i].fd == (int)fd) { slot = i; break; }
        if (!g_vopath_syms[i].in_use && slot < 0) slot = i;
    }
    if (slot < 0) {
        k_unlock_shield(&g_vopath_lock, sm);
        svc1(__NR_close, fd);
        return -EMFILE;
    }
    int was_used = g_vopath_syms[slot].in_use;
    g_vopath_syms[slot].in_use = 1;
    g_vopath_syms[slot].fd = (int)fd;
    g_vopath_syms[slot].cloexec = clo ? 1 : 0;
    k_memcpy(&g_vopath_syms[slot].st, &lst, sizeof(lst));
    k_strlcpy(g_vopath_syms[slot].target, out_tgt, sizeof(g_vopath_syms[slot].target));
    if (!was_used) __atomic_add_fetch(&g_vopath_active, 1, __ATOMIC_RELEASE);
    k_unlock_shield(&g_vopath_lock, sm);
    return fd;
}

static int vopath_sym_readlink(int fd, char *buf, size_t bufsz, long *out_len) {
    if (fd < 0 || __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) <= 0) return 0;
    int found = 0;
    char tgt[MAX_PATH];
    uint64_t sm;
    k_lock_shield(&g_vopath_lock, &sm);
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use && g_vopath_syms[i].fd == fd) {
            k_strlcpy(tgt, g_vopath_syms[i].target, sizeof(tgt));
            found = 1;
            break;
        }
    }
    k_unlock_shield(&g_vopath_lock, sm);
    if (!found) return 0;
    size_t len = k_strlen(tgt);
    if (len > bufsz) len = bufsz;
    if (len > 0 && buf) k_memcpy(buf, tgt, len);
    *out_len = (long)len;
    return 1;
}

static int vopath_sym_get_stat(int fd, struct stat *st_out) {
    if (fd < 0 || __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) <= 0) return 0;
    int found = 0;
    uint64_t sm;
    k_lock_shield(&g_vopath_lock, &sm);
    for (int i = 0; i < MAX_VOPATH_SYMS; i++) {
        if (g_vopath_syms[i].in_use && g_vopath_syms[i].fd == fd) {
            if (st_out) k_memcpy(st_out, &g_vopath_syms[i].st, sizeof(*st_out));
            found = 1;
            break;
        }
    }
    k_unlock_shield(&g_vopath_lock, sm);
    return found;
}

static int vk_parse_proc_exe_path(const char *p, long *pid_out, int *is_self_out) {
    if (!p || k_strncmp(p, "/proc/", 6) != 0) return 0;
    const char *s = p + 6;
    if (k_strcmp(s, "self/exe") == 0 || k_strcmp(s, "thread-self/exe") == 0) {
        *pid_out = 0;
        *is_self_out = 1;
        return 1;
    }
    if (*s < '0' || *s > '9') return 0;
    long v = 0;
    while (*s >= '0' && *s <= '9') {
        if (v < 100000000L) v = v * 10L + (long)(*s - '0');
        s++;
    }
    if (k_strcmp(s, "/exe") == 0) {
        *pid_out = v;
        *is_self_out = 0;
        return 1;
    }
    if (k_strncmp(s, "/task/", 6) == 0 && s[6] >= '0' && s[6] <= '9') {
        const char *t = s + 6;
        while (*t >= '0' && *t <= '9') t++;
        if (k_strcmp(t, "/exe") == 0) {
            *pid_out = v;
            *is_self_out = 0;
            return 1;
        }
    }
    return 0;
}

static long vk_readlink_proc_exe(long qpid, int is_self, char *buf, size_t bufsz) {
    long hpid = svc1(__NR_getpid, 0);
    if (!is_self) {
        if (g_vstate && g_vstate->init_pid > 0) {
            pid_t hp = vpid_to_host((pid_t)qpid);
            if (hp <= 0) return -ENOENT;
            hpid = (long)hp;
        } else {
            if (qpid <= 0 || !vproc_pid_in_container(qpid)) return -ENOENT;
            hpid = qpid;
        }
    }
    char gexe[MAX_PATH], hexe[MAX_PATH];
    uint64_t edev = 0, eino = 0;
    int has_stat = 0;
    gexe[0] = '\0';
    hexe[0] = '\0';
    if (!vproc_lookup_exe(hpid, gexe, sizeof(gexe), hexe, sizeof(hexe), &edev, &eino, &has_stat) || !gexe[0]) {
        return -ENOENT;
    }
    int is_deleted = 0;
    if (has_stat && hexe[0]) {
        struct stat est;
        if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)hexe, (long)&est, 0) != 0 ||
            (uint64_t)est.st_dev != edev || (uint64_t)est.st_ino != eino) {
            is_deleted = 1;
        }
    }
    if (!is_deleted && g_upper_len > 0 && is_overlay_path(gexe) && ovl_is_hidden_lower(gexe)) {
        is_deleted = 1;
    }
    char out[MAX_PATH + 16];
    k_strlcpy(out, gexe, sizeof(out));
    if (is_deleted) {
        size_t gl = k_strlen(out);
        if (gl + 10 < sizeof(out)) k_memcpy(out + gl, " (deleted)", 11);
    }
    size_t olen = k_strlen(out);
    if (olen > bufsz) olen = bufsz;
    if (olen > 0 && buf) k_memcpy(buf, out, olen);
    return (long)olen;
}

static __attribute__((noinline)) void vk_devfull_install_filter(void) {
    if (__atomic_load_n(&g_devfull_filter_installed, __ATOMIC_ACQUIRE)) return;
    uint64_t sm;
    k_lock_shield(&g_devfull_lock, &sm);
    if (!__atomic_load_n(&g_devfull_filter_installed, __ATOMIC_ACQUIRE)) {
        uint64_t ip_lo_addr = (uint64_t)(uintptr_t)real_svc_start;
        uint64_t ip_hi_addr = (uint64_t)(uintptr_t)real_svc_end;
        uint32_t hi32 = (uint32_t)(ip_lo_addr >> 32);
        uint32_t lo32_start = (uint32_t)(ip_lo_addr & 0xffffffffULL);
        uint32_t lo32_end = (uint32_t)(ip_hi_addr & 0xffffffffULL);

        struct sock_filter f[32];
        size_t idx = 0;
        // Skip internal real_svc6() calls
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi32, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo32_start, 0, 2);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, lo32_end, 1, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        // MAN-6: Also trap __NR_close so closing a virtual /dev/full FD clears g_devfull_fds in Direct Mode!
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write, 8, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_writev, 7, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pwrite64, 6, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pwritev, 5, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pwritev2, 4, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_dup, 3, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_dup3, 2, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fcntl, 1, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

        struct sock_fprog prog = { .len = (unsigned short)idx, .filter = f };
        (void)svc5(__NR_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (svc3(277 /* __NR_seccomp */, 1 /* SECCOMP_SET_MODE_FILTER */,
                 1 /* SECCOMP_FILTER_FLAG_TSYNC */, (long)&prog) == 0) {
            __atomic_store_n(&g_devfull_filter_installed, 1, __ATOMIC_RELEASE);
        } else if (svc5(__NR_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (long)&prog, 0, 0) == 0) {
            __atomic_store_n(&g_devfull_filter_installed, 1, __ATOMIC_RELEASE);
        }
    }
    k_unlock_shield(&g_devfull_lock, sm);
}

static __attribute__((noinline)) long vk_open_virtual_devfull(long flags) {
    // Open /dev/zero as backing chrdev (read() yields infinite zeros, fstat() is S_IFCHR)
    // and lazily install a minimal TRAP filter so write*() returns -ENOSPC!
    long zflags = (flags & (O_ACCMODE | O_CLOEXEC | O_NONBLOCK));
    long fd = svc4(__NR_openat, AT_FDCWD, (long)"/dev/zero", zflags, 0);
    if (fd < 0) return fd;
    vk_devfull_install_filter();
    devfull_fd_set((int)fd);
    return fd;
}

int vkernel_is_devfull_fd(int fd) {
    return devfull_fd_is_set(fd);
}

long vkernel_open_virtual_devfull(long flags) {
    return vk_open_virtual_devfull(flags);
}

void vkernel_mark_devfull_fd(int fd) {
    vk_devfull_install_filter();
    devfull_fd_set(fd);
}

void vkernel_clear_devfull_fd(int fd) {
    devfull_fd_clear(fd);
}

// --- AF_UNIX Path Mapping & Reverse-Mapping (for sendto/sendmsg + getsockname/getpeername/recvfrom/recvmsg) ---
static void vunix_record_map(const char *host_sock, const char *guest_sock, int is_bound) {
    if (!g_vstate || !host_sock || !guest_sock || !host_sock[0] || !guest_sock[0]) return;
    uint64_t _sm_505; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_505);
    int slot = -1;
    int empty = -1;
    for (int i = 0; i < MAX_VUNIX_MAPS; i++) {
        if (g_vstate->vunix_maps[i].host_path[0]) {
            if (k_strcmp(g_vstate->vunix_maps[i].host_path, host_sock) == 0) {
                slot = i;
                break;
            }
        } else if (empty < 0) {
            empty = i;
        }
    }
    if (slot < 0) {
        if (empty >= 0) {
            slot = empty;
            g_vstate->unix_map_next++;
        } else {
            slot = g_vstate->unix_map_next % MAX_VUNIX_MAPS;
            g_vstate->unix_map_next++;
        }
        g_vstate->vunix_maps[slot].is_bound = 0;
        g_vstate->vunix_maps[slot].bind_host_pid = 0;
    }
    k_strlcpy(g_vstate->vunix_maps[slot].host_path, host_sock, sizeof(g_vstate->vunix_maps[slot].host_path));
    k_strlcpy(g_vstate->vunix_maps[slot].guest_path, guest_sock, sizeof(g_vstate->vunix_maps[slot].guest_path));
    if (is_bound) {
        g_vstate->vunix_maps[slot].is_bound = 1;
        g_vstate->vunix_maps[slot].bind_host_pid = (pid_t)svc1(__NR_getpid, 0);
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_505);
}

static void vunix_mark_bound(const char *host_sock) {
    if (!g_vstate || !host_sock || !host_sock[0]) return;
    pid_t me = (pid_t)svc1(__NR_getpid, 0);
    uint64_t _sm_536; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_536);
    for (int i = 0; i < MAX_VUNIX_MAPS; i++) {
        if (g_vstate->vunix_maps[i].host_path[0] &&
            k_strcmp(g_vstate->vunix_maps[i].host_path, host_sock) == 0) {
            g_vstate->vunix_maps[i].is_bound = 1;
            g_vstate->vunix_maps[i].bind_host_pid = me;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_536);
}

static int vunix_record_peer_connect(const char *host_sock, pid_t *hpid_out) {
    if (!g_vstate || !host_sock || !host_sock[0]) return -1;
    pid_t me = (pid_t)svc1(__NR_getpid, 0);
    uid_t vu = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    gid_t vg = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    uint64_t _sm_p; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_p);
    int slot = g_vstate->unix_peer_next % MAX_VUNIX_PEERS;
    g_vstate->unix_peer_next = (g_vstate->unix_peer_next + 1) % MAX_VUNIX_PEERS;
    k_strlcpy(g_vstate->vunix_peers[slot].host_path, host_sock, sizeof(g_vstate->vunix_peers[slot].host_path));
    g_vstate->vunix_peers[slot].client_host_pid = me;
    g_vstate->vunix_peers[slot].client_vuid = vu;
    g_vstate->vunix_peers[slot].client_vgid = vg;
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_p);
    if (hpid_out) *hpid_out = me;
    return slot;
}

static void vunix_clear_peer_connect(int slot, pid_t host_pid) {
    if (!g_vstate || slot < 0 || slot >= MAX_VUNIX_PEERS || host_pid <= 0) return;
    uint64_t _sm_p; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_p);
    if (g_vstate->vunix_peers[slot].client_host_pid == host_pid) {
        g_vstate->vunix_peers[slot].client_host_pid = 0;
        g_vstate->vunix_peers[slot].host_path[0] = '\0';
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_p);
}

static int vunix_lookup_peer_connect(const char *host_sock, pid_t *pid_out, uid_t *uid_out, gid_t *gid_out) {
    if (!g_vstate || !host_sock || !host_sock[0]) return 0;
    int found = 0;
    uint64_t _sm_p; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_p);
    int next = g_vstate->unix_peer_next;
    for (int k = 1; k <= MAX_VUNIX_PEERS; k++) {
        int idx = (next - k + MAX_VUNIX_PEERS) % MAX_VUNIX_PEERS;
        const struct vunix_peer_entry *pe = &g_vstate->vunix_peers[idx];
        if (pe->client_host_pid > 0 && k_strcmp(pe->host_path, host_sock) == 0) {
            if (pid_out) *pid_out = pe->client_host_pid;
            if (uid_out) *uid_out = pe->client_vuid;
            if (gid_out) *gid_out = pe->client_vgid;
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_p);
    return found;
}

static int vunix_lookup_bound_pid(const char *host_sock, pid_t *pid_out) {
    if (!g_vstate || !host_sock || !host_sock[0]) return 0;
    int found = 0;
    uint64_t _sm_b; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_b);
    for (int i = 0; i < MAX_VUNIX_MAPS; i++) {
        if (g_vstate->vunix_maps[i].is_bound && g_vstate->vunix_maps[i].bind_host_pid > 0 &&
            k_strcmp(g_vstate->vunix_maps[i].host_path, host_sock) == 0) {
            if (pid_out) *pid_out = g_vstate->vunix_maps[i].bind_host_pid;
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_b);
    return found;
}

static int vunix_record_scm_cred(pid_t host_pid, uid_t vuid, gid_t vgid) {
    if (!g_vstate || host_pid <= 0) return -1;
    uint64_t _sm; k_lock_shared_shield(&g_vstate->unix_lock, &_sm);
    int slot = g_vstate->unix_scm_next % MAX_VUNIX_SCM;
    g_vstate->unix_scm_next = (g_vstate->unix_scm_next + 1) % MAX_VUNIX_SCM;
    g_vstate->vunix_scms[slot].host_pid = host_pid;
    g_vstate->vunix_scms[slot].vuid = vuid;
    g_vstate->vunix_scms[slot].vgid = vgid;
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm);
    return slot;
}

static void vunix_clear_scm_cred(int slot, pid_t host_pid) {
    if (!g_vstate || slot < 0 || slot >= MAX_VUNIX_SCM || host_pid <= 0) return;
    uint64_t _sm; k_lock_shared_shield(&g_vstate->unix_lock, &_sm);
    if (g_vstate->vunix_scms[slot].host_pid == host_pid) {
        g_vstate->vunix_scms[slot].host_pid = 0;
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm);
}

static int vk_fd_is_unix_sock(int fd) {
    if (fd < 0) return 0;
    int dom = -1;
    socklen_t dl = sizeof(dom);
    return (svc5(__NR_getsockopt, fd, SOL_SOCKET, SO_DOMAIN, (long)&dom, (long)&dl) == 0 &&
            dom == AF_UNIX);
}

static int vk_cmsg_has_scm_creds(const struct msghdr *msg) {
    if (!msg || !msg->msg_control || msg->msg_controllen < sizeof(struct cmsghdr)) return 0;
    size_t ctot = (size_t)msg->msg_controllen;
    if (ctot > 65536U) ctot = 65536U;
    const size_t align = sizeof(size_t);
    size_t off = 0;
    while (off + sizeof(struct cmsghdr) <= ctot) {
        const struct cmsghdr *cm = (const struct cmsghdr *)((const uint8_t *)msg->msg_control + off);
        size_t clen = (size_t)cm->cmsg_len;
        if (clen < sizeof(struct cmsghdr) || clen > ctot - off) break;
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS) return 1;
        size_t step = (clen + align - 1U) & ~(align - 1U);
        if (step < sizeof(struct cmsghdr) || step > ctot - off) break;
        off += step;
    }
    return 0;
}

static int vunix_lookup_scm_cred(pid_t *pid_io, uid_t *uid_out, gid_t *gid_out) {
    if (!g_vstate) return 0;
    int found = 0;
    uint64_t _sm; k_lock_shared_shield(&g_vstate->unix_lock, &_sm);
    int next = g_vstate->unix_scm_next;
    for (int k = 1; k <= MAX_VUNIX_SCM; k++) {
        int idx = (next - k + MAX_VUNIX_SCM) % MAX_VUNIX_SCM;
        const struct vunix_scm_entry *se = &g_vstate->vunix_scms[idx];
        if (se->host_pid > 0) {
            if (pid_io) *pid_io = se->host_pid;
            if (uid_out) *uid_out = se->vuid;
            if (gid_out) *gid_out = se->vgid;
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm);
    return found;
}

static int vk_guest_mount_id(const char *gpath) {
    if (!g_vstate || g_vstate->bind_count <= 0 || !gpath || !gpath[0]) return -1;
    int best = -1;
    size_t best_len = 0;
    for (int i = 0; i < g_vstate->bind_count; i++) {
        size_t gl = g_vstate->binds[i].guest_len;
        if (gl > best_len &&
            k_strncmp(gpath, g_vstate->binds[i].guest_prefix, gl) == 0 &&
            (gpath[gl] == '\0' || gpath[gl] == '/')) {
            best = i;
            best_len = gl;
        }
    }
    return best;
}

static int vk_parse_self_fd_path(const char *gpath, int *fd_out) {
    if (!gpath || k_strncmp(gpath, "/proc/", 6) != 0) return 0;
    const char *p = gpath + 6;
    const char *rest = NULL;
    if (k_strncmp(p, "self/fd/", 8) == 0) {
        rest = p + 8;
    } else if (k_strncmp(p, "thread-self/fd/", 15) == 0) {
        rest = p + 15;
    } else if (*p >= '0' && *p <= '9') {
        long val = 0;
        while (*p >= '0' && *p <= '9') {
            if (val < 100000000L) val = val * 10L + (long)(*p - '0');
            p++;
        }
        if (k_strncmp(p, "/fd/", 4) != 0) return 0;
        long my_h = svc1(__NR_getpid, 0);
        long my_v = (g_vstate && g_vstate->init_pid > 0) ? (long)vpid_from_host((pid_t)my_h) : my_h;
        if (val != my_h && val != my_v) return 0;
        rest = p + 4;
    } else {
        return 0;
    }
    if (!rest || *rest < '0' || *rest > '9') return 0;
    long fd = 0;
    while (*rest >= '0' && *rest <= '9') {
        if (fd < 1000000L) fd = fd * 10L + (long)(*rest - '0');
        rest++;
    }
    if (*rest != '\0' || fd < 0) return 0;
    if (fd_out) *fd_out = (int)fd;
    return 1;
}

static int vk_rewrite_send_scm_creds(const struct msghdr *msg, uint8_t *ctrl_buf, size_t cap,
                                     int *changed_out, int *slot_out, pid_t *hpid_out) {
    struct vk_ucred { pid_t pid; uid_t uid; gid_t gid; };
    *changed_out = 0;
    if (slot_out) *slot_out = -1;
    if (hpid_out) *hpid_out = 0;
    if (!vk_cmsg_has_scm_creds(msg)) return 0;
    size_t ctot = (size_t)msg->msg_controllen;
    if (ctot > cap) return -EINVAL;
    const size_t align = sizeof(size_t);
    k_memcpy(ctrl_buf, msg->msg_control, ctot);
    pid_t my_h = (pid_t)svc1(__NR_getpid, 0);
    pid_t my_v = (g_vstate && g_vstate->init_pid > 0) ? vpid_from_host(my_h) : my_h;
    uid_t vu = __atomic_load_n(&g_virt_uid, __ATOMIC_RELAXED);
    uid_t veu = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    uid_t vsu = __atomic_load_n(&g_virt_suid, __ATOMIC_RELAXED);
    gid_t vg = __atomic_load_n(&g_virt_gid, __ATOMIC_RELAXED);
    gid_t veg = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    gid_t vsg = __atomic_load_n(&g_virt_sgid, __ATOMIC_RELAXED);
    const size_t hdr_len = (sizeof(struct cmsghdr) + align - 1U) & ~(align - 1U);
    size_t off = 0;
    while (off + sizeof(struct cmsghdr) <= ctot) {
        struct cmsghdr *cm = (struct cmsghdr *)(ctrl_buf + off);
        size_t clen = (size_t)cm->cmsg_len;
        if (clen < sizeof(struct cmsghdr) || clen > ctot - off) break;
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS) {
            if (clen < hdr_len + sizeof(struct vk_ucred)) return -EINVAL;
            struct vk_ucred *ucr = (struct vk_ucred *)(ctrl_buf + off + hdr_len);
            if (veu != 0) {
                int pid_ok = (ucr->pid == my_h || ucr->pid == my_v);
                int uid_ok = (ucr->uid == vu || ucr->uid == veu || ucr->uid == vsu);
                int gid_ok = (ucr->gid == vg || ucr->gid == veg || ucr->gid == vsg);
                if (!pid_ok || !uid_ok || !gid_ok) return -EPERM;
            }
            uid_t orig_uid = ucr->uid;
            gid_t orig_gid = ucr->gid;
            ucr->pid = my_h;
            ucr->uid = g_host_uid;
            ucr->gid = g_host_gid;
            if (g_vstate && g_vstate->sandbox) {
                int sl = vunix_record_scm_cred(my_h, orig_uid, orig_gid);
                if (slot_out) *slot_out = sl;
                if (hpid_out) *hpid_out = my_h;
            }
            *changed_out = 1;
        }
        size_t step = (clen + align - 1U) & ~(align - 1U);
        if (step < sizeof(struct cmsghdr) || step > ctot - off) break;
        off += step;
    }
    return 0;
}

static void vk_unmap_recv_scm_creds(struct msghdr *msg) {
    struct vk_ucred { pid_t pid; uid_t uid; gid_t gid; };
    if (!msg || !msg->msg_control || msg->msg_controllen < sizeof(struct cmsghdr)) return;
    size_t ctot = (size_t)msg->msg_controllen;
    const size_t align = sizeof(size_t);
    const size_t hdr_len = (sizeof(struct cmsghdr) + align - 1U) & ~(align - 1U);
    size_t off = 0;
    while (off + sizeof(struct cmsghdr) <= ctot) {
        struct cmsghdr *cm = (struct cmsghdr *)((uint8_t *)msg->msg_control + off);
        size_t clen = (size_t)cm->cmsg_len;
        if (clen < sizeof(struct cmsghdr) || clen > ctot - off) break;
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS &&
            clen >= hdr_len + sizeof(struct vk_ucred)) {
            struct vk_ucred *ucr = (struct vk_ucred *)((uint8_t *)msg->msg_control + off + hdr_len);
            uid_t vuid = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
            gid_t vgid = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
            if (g_vstate && g_vstate->sandbox && g_vstate->sandbox_sup_pid > 0 &&
                ucr->pid == g_vstate->sandbox_sup_pid) {
                pid_t orig_hp = ucr->pid;
                if (vunix_lookup_scm_cred(&orig_hp, &vuid, &vgid)) {
                    ucr->pid = orig_hp;
                    if (ucr->uid == g_host_uid) ucr->uid = vuid;
                    if (ucr->gid == g_host_gid) ucr->gid = vgid;
                }
            } else {
                (void)vproc_lookup_creds(ucr->pid, &vuid, &vgid);
                if (ucr->uid == g_host_uid) ucr->uid = vuid;
                if (ucr->gid == g_host_gid) ucr->gid = vgid;
            }
            if (ucr->pid > 0 && g_vstate && g_vstate->init_pid > 0) {
                pid_t vp = vpid_from_host(ucr->pid);
                if (vp > 0) ucr->pid = vp;
            }
        }
        size_t step = (clen + align - 1U) & ~(align - 1U);
        if (step < sizeof(struct cmsghdr) || step > ctot - off) break;
        off += step;
    }
}

static void vunix_remove_map(const char *host_sock) {
    if (!g_vstate || !host_sock || !host_sock[0] || g_vstate->unix_map_next == 0) return;
    uint64_t _sm_549; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_549);
    for (int i = 0; i < MAX_VUNIX_MAPS; i++) {
        if (g_vstate->vunix_maps[i].host_path[0] &&
            k_strcmp(g_vstate->vunix_maps[i].host_path, host_sock) == 0) {
            g_vstate->vunix_maps[i].host_path[0] = '\0';
            g_vstate->vunix_maps[i].guest_path[0] = '\0';
            g_vstate->vunix_maps[i].is_bound = 0;
            g_vstate->vunix_maps[i].bind_host_pid = 0;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->unix_lock, _sm_549);
}

static __attribute__((noinline)) int vunix_is_socket_placeholder(const char *gpath) {
    if (!gpath || !gpath[0]) return 0;
    // Fast zero-syscall exit for standalone containers that have never bound any Unix socket
    if (g_sock_dir_ephemeral && (!g_vstate || g_vstate->unix_map_next == 0)) return 0;
    char usock[108];
    remap_unix_path(gpath, usock, sizeof(usock));
    if (g_vstate && g_vstate->unix_map_next > 0) {
        int hit = 0;
        uint64_t _sm_570; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_570);
        for (int i = 0; i < MAX_VUNIX_MAPS; i++) {
            if (g_vstate->vunix_maps[i].is_bound &&
                k_strcmp(g_vstate->vunix_maps[i].host_path, usock) == 0) {
                hit = 1;
                break;
            }
        }
        k_unlock_shared_shield(&g_vstate->unix_lock, _sm_570);
        if (hit) return 1;
    }
    // Cross-process / >64-socket fallback: probe backing <sock_dir>/vr-<hash>.sock directly
    struct stat ust;
    if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)usock, (long)&ust, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISSOCK(ust.st_mode)) {
        return 1;
    }
    return 0;
}

static __attribute__((noinline)) void vunix_rename_or_swap(const char *g1, const char *g2, int is_exchange) {
    if (!g1 || !g1[0] || !g2 || !g2[0]) return;
    if (g_sock_dir_ephemeral && (!g_vstate || g_vstate->unix_map_next == 0)) return;
    char u1[108], u2[108];
    remap_unix_path(g1, u1, sizeof(u1));
    remap_unix_path(g2, u2, sizeof(u2));
    if (k_strcmp(u1, u2) == 0) return;

    struct stat st1, st2;
    int ex1 = (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)u1, (long)&st1, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st1.st_mode));
    int ex2 = (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)u2, (long)&st2, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st2.st_mode));
    if (!ex1 && !ex2) return;

    if (!is_exchange) {
        if (ex1) {
            if (svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)u1, AT_FDCWD, (long)u2, 0) == 0) {
                vunix_remove_map(u2);
                vunix_remove_map(u1);
                vunix_record_map(u2, g2, 1);
            }
        } else if (ex2) {
            // Regular file renamed over an existing Unix socket placeholder -> clean up stale backing socket
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)u2, 0);
            vunix_remove_map(u2);
        }
    } else {
        if (ex1 && ex2) {
            if (svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)u1, AT_FDCWD, (long)u2, 2 /* RENAME_EXCHANGE */) == 0) {
                vunix_remove_map(u1);
                vunix_remove_map(u2);
                vunix_record_map(u1, g1, 1);
                vunix_record_map(u2, g2, 1);
            }
        } else if (ex1) {
            if (svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)u1, AT_FDCWD, (long)u2, 0) == 0) {
                vunix_remove_map(u1);
                vunix_record_map(u2, g2, 1);
            }
        } else if (ex2) {
            if (svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)u2, AT_FDCWD, (long)u1, 0) == 0) {
                vunix_remove_map(u2);
                vunix_record_map(u1, g1, 1);
            }
        }
    }
}

static __attribute__((noinline)) int vunix_translate_addr(
    const struct sockaddr_un *su, socklen_t alen, int is_bind,
    struct sockaddr_un *out_su, socklen_t *out_len,
    char *gsock_out, size_t gsz, char *hsock_out, size_t hsz) {
    char raw_sun[MAX_PATH];
    size_t plen = (size_t)(alen - (socklen_t)offsetof(struct sockaddr_un, sun_path));
    if (plen >= sizeof(raw_sun)) plen = sizeof(raw_sun) - 1;
    k_memcpy(raw_sun, su->sun_path, plen);
    raw_sun[plen] = '\0';
    // Resolve container path (returns negative errno on ENAMETOOLONG, etc.)
    int rc = resolve_path(AT_FDCWD, raw_sun, hsock_out, hsz, gsock_out, gsz, 0);
    if (rc < 0) return rc;
    k_memset(out_su, 0, sizeof(*out_su));
    out_su->sun_family = AF_UNIX;
    if (!is_bind && k_strlen(hsock_out) < sizeof(out_su->sun_path)) {
        struct stat hst;
        if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)hsock_out, (long)&hst, 0) == 0 && S_ISSOCK(hst.st_mode)) {
            k_strlcpy(out_su->sun_path, hsock_out, sizeof(out_su->sun_path));
            *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + k_strlen(out_su->sun_path) + 1);
            vunix_record_map(out_su->sun_path, raw_sun, 0);
            return 1; // direct host socket
        }
    }
    remap_unix_path(gsock_out, out_su->sun_path, sizeof(out_su->sun_path));
    *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + k_strlen(out_su->sun_path) + 1);
    vunix_record_map(out_su->sun_path, raw_sun, 0);
    return 0;
}

static __attribute__((noinline)) void vunix_reverse_sockaddr(struct sockaddr *sa, socklen_t *alen_ptr, socklen_t orig_cap) {
    if (!sa || !alen_ptr) return;
    socklen_t alen = *alen_ptr;
    const socklen_t hdr = (socklen_t)offsetof(struct sockaddr_un, sun_path);
    if (alen <= hdr || sa->sa_family != AF_UNIX) return;
    struct sockaddr_un *su = (struct sockaddr_un *)sa;
    if (su->sun_path[0] == '\0') return; // abstract socket
    char cur_hp[108];
    size_t plen = (size_t)(alen - hdr);
    if (plen >= sizeof(cur_hp)) plen = sizeof(cur_hp) - 1;
    k_memcpy(cur_hp, su->sun_path, plen);
    cur_hp[plen] = '\0';

    char mapped[108];
    int found = 0;
    if (g_vstate) {
        uint64_t _sm_682; k_lock_shared_shield(&g_vstate->unix_lock, &_sm_682);
        for (int i = 0; i < MAX_VUNIX_MAPS; i++) {
            if (g_vstate->vunix_maps[i].host_path[0] &&
                k_strcmp(g_vstate->vunix_maps[i].host_path, cur_hp) == 0) {
                k_strlcpy(mapped, g_vstate->vunix_maps[i].guest_path, sizeof(mapped));
                found = 1;
                break;
            }
        }
        k_unlock_shared_shield(&g_vstate->unix_lock, _sm_682);
    }
    if (!found) {
        char gtmp[MAX_PATH];
        if (host_to_guest(cur_hp, gtmp, sizeof(gtmp))) {
            k_strlcpy(mapped, gtmp, sizeof(mapped));
            found = 1;
        }
    }
    if (!found) return;
    size_t mlen = k_strlen(mapped);
    socklen_t full_len = hdr + (socklen_t)mlen + 1;
    if (orig_cap > hdr) {
        size_t avail = (size_t)(orig_cap - hdr);
        if (avail > sizeof(su->sun_path)) avail = sizeof(su->sun_path);
        size_t cp = (mlen + 1 <= avail) ? (mlen + 1) : avail;
        k_memcpy(su->sun_path, mapped, cp);
    }
    *alen_ptr = full_len;
}

static void vnet_record_bound(uint16_t host_port, uint32_t ip_net, int overwrite) {
    if (!g_vstate || host_port == 0 || ip_net == 0) return;
    uint64_t _sm_714; k_lock_shared_shield(&g_vstate->vnet_lock, &_sm_714);
    int slot = -1;
    for (int i = 0; i < MAX_VNET_BOUND_PORTS; i++) {
        if (g_vstate->vnet_bound[i].port == host_port) {
            slot = i;
            if (!overwrite) {
                k_unlock_shared_shield(&g_vstate->vnet_lock, _sm_714);
                return;
            }
            break;
        }
    }
    if (slot < 0) {
        slot = g_vstate->vnet_bound_next % MAX_VNET_BOUND_PORTS;
        g_vstate->vnet_bound_next++;
    }
    g_vstate->vnet_bound[slot].port = host_port;
    g_vstate->vnet_bound[slot].ip = ip_net;
    k_unlock_shared_shield(&g_vstate->vnet_lock, _sm_714);
}

static uint32_t vnet_lookup_bound_ip(uint16_t host_port) {
    if (!g_vstate || host_port == 0 || g_vstate->vnet_bound_next == 0) return 0;
    uint32_t ip = 0;
    uint64_t _sm_738; k_lock_shared_shield(&g_vstate->vnet_lock, &_sm_738);
    for (int i = 0; i < MAX_VNET_BOUND_PORTS; i++) {
        if (g_vstate->vnet_bound[i].port == host_port) {
            ip = g_vstate->vnet_bound[i].ip;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->vnet_lock, _sm_738);
    return ip;
}

static __attribute__((noinline)) long vnet_connect_with_fallback(
    long fd, struct sockaddr_in *sin, uint32_t primary_ip, uint32_t fallback_ip) {
    sin->sin_addr.s_addr = primary_ip;
    long ret = svc3(__NR_connect, fd, (long)sin, (long)sizeof(*sin));
    if (ret == -ECONNREFUSED) {
        struct sockaddr unspec;
        k_memset(&unspec, 0, sizeof(unspec));
        unspec.sa_family = AF_UNSPEC;
        (void)svc3(__NR_connect, fd, (long)&unspec, (long)sizeof(unspec));
        sin->sin_addr.s_addr = fallback_ip;
        return svc3(__NR_connect, fd, (long)sin, (long)sizeof(*sin));
    }
    if (ret == -EINPROGRESS) {
        // Non-blocking connect (Go/Node/libuv/Tokio): loopback RST arrives in <0.1ms.
        // Wait up to 2ms for POLLOUT and inspect SO_ERROR so we can reset via AF_UNSPEC
        // (Linux tcp_disconnect — preserves FD, setsockopt & epoll!) and retry fallback_ip.
        struct pollfd pfd;
        pfd.fd = (int)fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 2000000; // 2 ms
        long pr = svc5(__NR_ppoll, (long)&pfd, 1, (long)&ts, 0, 8);
        if (pr > 0) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (svc5(__NR_getsockopt, fd, SOL_SOCKET, SO_ERROR, (long)&so_err, (long)&slen) == 0) {
                if (so_err == ECONNREFUSED) {
                    struct sockaddr unspec;
                    k_memset(&unspec, 0, sizeof(unspec));
                    unspec.sa_family = AF_UNSPEC;
                    (void)svc3(__NR_connect, fd, (long)&unspec, (long)sizeof(unspec));
                    sin->sin_addr.s_addr = fallback_ip;
                    return svc3(__NR_connect, fd, (long)sin, (long)sizeof(*sin));
                }
                return so_err ? -(long)so_err : 0;
            }
        }
    }
    return ret;
}

static __attribute__((noinline)) long vk_linkat_copy_fallback(const char *p1, const char *p2, int follow) {
    struct stat st;
    int st_flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
    long sr = svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&st, st_flags);
    if (sr < 0) return sr;
    // POSIX link(symlink, dst) without AT_SYMLINK_FOLLOW links the symlink itself!
    if (!follow && S_ISLNK(st.st_mode)) {
        char lbuf[MAX_PATH];
        long ln = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)p1, (long)lbuf, sizeof(lbuf) - 1);
        if (ln < 0) return ln;
        lbuf[ln] = '\0';
        return svc_no_eintr3(__NR_symlinkat, (long)lbuf, AT_FDCWD, (long)p2);
    }
    if (S_ISDIR(st.st_mode)) return -EPERM;
    if (!S_ISREG(st.st_mode)) return -EACCES;
    int sfd = (int)svc4(__NR_openat, AT_FDCWD, (long)p1, O_RDONLY | O_CLOEXEC, 0);
    if (sfd < 0) return sfd;
    mode_t fmode = (st.st_mode & 0777) | 0600;
    int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)p2, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, fmode);
    if (dfd < 0) { svc1(__NR_close, sfd); return dfd; }
    int copy_err = ovl_copy_fd_data(sfd, dfd);
    // Restore exact mode unaffected by host umask (e.g. Termux 0077)
    if (copy_err == 0) svc2(__NR_fchmod, dfd, fmode);
    svc1(__NR_close, dfd);
    svc1(__NR_close, sfd);
    if (copy_err < 0) {
        svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p2, 0);
        return copy_err;
    }
    return 0;
}

static __attribute__((noinline)) void vk_unlink_vhl_blob(uint64_t hl_ino) {
    if (hl_ino == 0 || g_upper_len == 0) return;
    char blob[MAX_PATH];
    ovl_hl_backing_path(hl_ino, blob, sizeof(blob));
    svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)blob, 0);
}

static __attribute__((noinline)) long vk_linkat_virtual(
    const char *g1, const char *g2, const char *p1, const char *p2, int follow
) {
    (void)p1;
    char blob[MAX_PATH], src_up[MAX_PATH];
    struct stat st;
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t existing_ino = vmeta_hl_lookup_path_locked(g1);
    if (!vmeta_hl_path_ok(g1) || !vmeta_hl_path_ok(g2)) {
        if (existing_ino != 0) {
            ovl_hl_backing_path(existing_ino, blob, sizeof(blob));
            vmeta_hl_lock_exit(sm);
            long cr = vk_linkat_copy_fallback(blob, p2, 1);
            if (cr == 0) {
                ovl_clear_whiteout(g2);
                ovl_bump_gen();
            }
            return cr;
        }
        ovl_join(g_upper, g_upper_len, g1, src_up, sizeof(src_up));
        vmeta_hl_lock_exit(sm);
        if (ovl_is_host_vhl_path(src_up)) return -ENOENT;
        long cr = vk_linkat_copy_fallback(src_up, p2, follow);
        if (cr == 0) {
            ovl_clear_whiteout(g2);
            ovl_bump_gen();
        }
        return cr;
    }
    src_up[0] = '\0';
    if (existing_ino == 0) {
        // Re-resolve non-VHL source path inside <upper> under vmeta_hl_lock so a concurrent
        // unlink/rename cannot leave p1 pointing at a sibling's .vroot_hl/<X> blob during RENAME_EXCHANGE!
        ovl_join(g_upper, g_upper_len, g1, src_up, sizeof(src_up));
        if (ovl_is_host_vhl_path(src_up)) {
            vmeta_hl_lock_exit(sm);
            return -ENOENT;
        }
        int st_flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
        long sr = svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)src_up, (long)&st, st_flags);
        if (sr < 0) {
            vmeta_hl_lock_exit(sm);
            return sr;
        }
        if (!follow && S_ISLNK(st.st_mode)) {
            vmeta_hl_lock_exit(sm);
            long cr = vk_linkat_copy_fallback(p1, p2, 0);
            if (cr == 0) {
                ovl_clear_whiteout(g2);
                ovl_bump_gen();
            }
            return cr;
        }
        if (S_ISDIR(st.st_mode)) {
            vmeta_hl_lock_exit(sm);
            return -EPERM;
        }
        if (!S_ISREG(st.st_mode)) {
            vmeta_hl_lock_exit(sm);
            return -EACCES;
        }
    }

    int rsv = vmeta_hl_reserve_slots_locked(existing_ino != 0 ? 1U : 3U);
    if (rsv < 0) {
        vmeta_hl_lock_exit(sm);
        return rsv;
    }

    ovl_join(g_upper, g_upper_len, "/.vroot_hl", blob, sizeof(blob));
    long mkr = svc_no_eintr3(__NR_mkdirat, AT_FDCWD, (long)blob, 0700);
    if (mkr < 0 && mkr != -EEXIST) {
        vmeta_hl_lock_exit(sm);
        return mkr;
    }

    // Atomically claim destination stub so concurrent O_EXCL / linkat races yield strict 1 winner!
    int fd2 = (int)svc4(__NR_openat, AT_FDCWD, (long)p2,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd2 < 0) {
        vmeta_hl_lock_exit(sm);
        return fd2;
    }
    svc1(__NR_close, fd2);

    if (existing_ino != 0) {
        int ar = vmeta_hl_add_link_locked(g2, existing_ino);
        if (ar < 0) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p2, 0);
            vmeta_hl_lock_exit(sm);
            return ar;
        }
    } else {
        uint64_t new_ino = vmeta_hl_alloc_ino_locked();
        if (new_ino == 0) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p2, 0);
            vmeta_hl_lock_exit(sm);
            return -EIO;
        }
        ovl_hl_backing_path(new_ino, blob, sizeof(blob));
        int stub_fd = (int)svc4(__NR_openat, AT_FDCWD, (long)blob,
                                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (stub_fd < 0) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p2, 0);
            vmeta_hl_lock_exit(sm);
            return stub_fd;
        }
        svc1(__NR_close, stub_fd);
        // Atomic RENAME_EXCHANGE keeps stub at src_up continuously present (0-ns disappearance window
        // under concurrent --sandbox-strict ptrace/USER_NOTIF races on shared source paths!).
        long rr = svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)src_up, AT_FDCWD, (long)blob, 2 /* RENAME_EXCHANGE */);
        if (rr == -EINVAL || rr == -ENOSYS || rr == -EOPNOTSUPP) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)blob, 0);
            rr = svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)src_up, AT_FDCWD, (long)blob, 0);
            if (rr >= 0) {
                int fd1 = (int)svc4(__NR_openat, AT_FDCWD, (long)src_up,
                                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd1 < 0) {
                    (void)svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)blob, AT_FDCWD, (long)src_up, 0);
                    rr = fd1;
                } else {
                    svc1(__NR_close, fd1);
                }
            }
        } else if (rr < 0) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)blob, 0);
        }
        if (rr < 0) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p2, 0);
            vmeta_hl_lock_exit(sm);
            return rr;
        }
        int pr = vmeta_hl_promote_and_link_locked(g1, g2, new_ino);
        if (pr < 0) {
            if (svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)blob, AT_FDCWD, (long)src_up, 2 /* RENAME_EXCHANGE */) == 0) {
                svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)blob, 0);
            } else {
                svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)src_up, 0);
                (void)svc_no_eintr5(__NR_renameat2, AT_FDCWD, (long)blob, AT_FDCWD, (long)src_up, 0);
            }
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p2, 0);
            vmeta_hl_lock_exit(sm);
            return pr;
        }
    }

    ovl_clear_whiteout(g2);
    ovl_bump_gen();
    vmeta_hl_lock_exit(sm);
    return 0;
}

static __attribute__((noinline)) long vk_ovl_open_write_locked(
    const char *gpath, char *up, size_t up_sz, long flags, long mode, int *need_clear_wh_out
) {
    if (need_clear_wh_out) *need_clear_wh_out = 0;
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t hl_ino = vmeta_hl_lookup_path_locked(gpath);
    long open_flags = flags;
    int was_absent = 0;
    if (hl_ino != 0) {
        if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
            vmeta_hl_lock_exit(sm);
            return -EEXIST;
        }
        ovl_hl_backing_path(hl_ino, up, up_sz);
        // Strip O_CREAT so a concurrent unlink cannot cause openat() to recreate an orphan .vroot_hl blob.
        open_flags &= ~(long)(O_CREAT | O_EXCL);
    } else {
        struct stat ust;
        if (!ovl_lstat_exists(up, &ust)) {
            was_absent = 1;
        } else if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
            vmeta_hl_lock_exit(sm);
            return -EEXIST;
        }
    }
    long ret = svc4(__NR_openat, AT_FDCWD, (long)up, open_flags, mode);
    vmeta_hl_lock_exit(sm);
    if (ret >= 0 && was_absent && need_clear_wh_out) *need_clear_wh_out = 1;
    return ret;
}

static __attribute__((noinline)) long vk_ovl_open_read_locked(
    const char *gpath, const char *p1, char *up, size_t up_sz, long flags, long mode
) {
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t hl_ino = vmeta_hl_lookup_path_locked(gpath);
    const char *target = p1;
    long open_flags = flags;
    if (hl_ino != 0) {
        ovl_hl_backing_path(hl_ino, up, up_sz);
        target = up;
        open_flags &= ~(long)(O_CREAT | O_EXCL);
    } else if (ovl_is_host_vhl_path(p1)) {
        struct stat ust;
        if (ovl_lstat_exists(up, &ust)) {
            if (S_ISFIFO(ust.st_mode)) {
                vmeta_hl_lock_exit(sm);
                return svc4(__NR_openat, AT_FDCWD, (long)up, open_flags, mode);
            }
            target = up;
        } else {
            vmeta_hl_lock_exit(sm);
            return -ENOENT;
        }
    } else if (k_strcmp(p1, up) != 0 && ovl_lstat_exists(up, NULL)) {
        target = up;
    }
    long ret = svc4(__NR_openat, AT_FDCWD, (long)target, open_flags, mode);
    vmeta_hl_lock_exit(sm);
    return ret;
}

static __attribute__((noinline)) long vk_ovl_fchmodat_locked(
    const char *gpath, char *p1, size_t p1_sz, long mode, uint32_t vmeta_mode
) {
    if (vmeta_hl_lookup_path(gpath) == 0) {
        int cu = ovl_copy_up(gpath, 0);
        if (cu < 0) return cu;
    }
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t hl_ino = vmeta_hl_lookup_path_locked(gpath);
    if (hl_ino != 0) ovl_hl_backing_path(hl_ino, p1, p1_sz);
    else ovl_join(g_upper, g_upper_len, gpath, p1, p1_sz);
    long ret = svc_no_eintr4(__NR_fchmodat, AT_FDCWD, (long)p1, mode, 0);
    if (ret == -EPERM) ret = 0;
    if (ret == 0) vmeta_set_mode_locked(gpath, vmeta_mode);
    vmeta_hl_lock_exit(sm);
    return ret;
}

static __attribute__((noinline)) long vk_linkat_materialize_fd(int self_fd, const char *dst_path) {
    struct stat ost;
    if (svc2(__NR_fstat, self_fd, (long)&ost) != 0 || !S_ISREG(ost.st_mode) || ost.st_nlink != 0) {
        return -ENOENT;
    }
    int wfd = (int)svc4(__NR_openat, AT_FDCWD, (long)dst_path,
                        O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                        (ost.st_mode & 0777) | 0600);
    if (wfd < 0) return wfd;
    char cbuf[8192];
    off_t off = 0;
    long copy_err = 0;
    for (;;) {
        long nr_r = svc_no_eintr4(__NR_pread64, self_fd, (long)cbuf, (long)sizeof(cbuf), (long)off);
        if (nr_r == 0) break;
        if (nr_r < 0) { copy_err = nr_r; break; }
        long wr_off = 0;
        while (wr_off < nr_r) {
            long nw = svc_no_eintr3(__NR_write, wfd, (long)(cbuf + wr_off), nr_r - wr_off);
            if (nw <= 0) { copy_err = (nw < 0) ? nw : -EIO; break; }
            wr_off += nw;
        }
        if (copy_err < 0) break;
        off += (off_t)nr_r;
    }
    svc1(__NR_close, wfd);
    if (copy_err < 0) {
        (void)svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)dst_path, 0);
        return copy_err;
    }
    return 0;
}

static __attribute__((noinline)) long vk_linkat_self_fd(
    int self_fd, const char *p1, char *p2, size_t p2_sz, const char *g2, long flags
) {
    char fd_gpath[MAX_PATH];
    if (get_dirfd_guest_path(self_fd, fd_gpath, sizeof(fd_gpath))) {
        size_t flen = k_strlen(fd_gpath);
        if (flen > 10 && k_strcmp(fd_gpath + flen - 10, " (deleted)") == 0) {
            fd_gpath[flen - 10] = '\0';
        }
        if (vk_is_ro_guest(fd_gpath)) return -EROFS;
        if (vk_guest_mount_id(fd_gpath) != vk_guest_mount_id(g2)) return -EXDEV;
    }
    int dst_ovl = (g_upper_len > 0 && is_overlay_path(g2));
    if (dst_ovl) {
        char up2[MAX_PATH], lo2[MAX_PATH];
        ovl_join(g_upper, g_upper_len, g2, up2, sizeof(up2));
        ovl_join(g_rootfs, g_rootfs_len, g2, lo2, sizeof(lo2));
        if (ovl_lstat_exists(up2, NULL) || (!ovl_is_hidden_lower(g2) && ovl_lstat_exists(lo2, NULL))) {
            return -EEXIST;
        }
        if (!ovl_parent_exists(g2)) return -ENOENT;
        ovl_mkdir_parents(up2);
        k_strlcpy(p2, up2, p2_sz);
    }
    long r = svc_no_eintr5(__NR_linkat, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, flags);
    if (r == -EACCES || r == -EPERM || r == -EXDEV || r == -ENOENT) {
        long mrc = vk_linkat_materialize_fd(self_fd, p2);
        if (mrc == 0 || mrc != -ENOENT) r = mrc;
    }
    if (r == 0) {
        if (dst_ovl) ovl_clear_whiteout(g2);
        ovl_bump_gen();
    }
    return r;
}

static __attribute__((noinline)) long vk_ovl_fchownat_locked(
    const char *gpath, char *p1, size_t p1_sz, int follow, uid_t uid, gid_t gid
) {
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t hl_ino = vmeta_hl_lookup_path_locked(gpath);
    int is_dir = 0;
    if (hl_ino == 0) {
        struct stat cst;
        int st_flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
        ovl_join(g_upper, g_upper_len, gpath, p1, p1_sz);
        if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&cst, st_flags) != 0) {
            int ok_lower = 0;
            if (!ovl_is_hidden_lower(gpath)) {
                ovl_join(g_rootfs, g_rootfs_len, gpath, p1, p1_sz);
                if (g_dedup_dir_len > 0) (void)ovl_resolve_dedup_lower(p1, p1, p1_sz);
                if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&cst, st_flags) == 0) {
                    ok_lower = 1;
                }
            }
            if (!ok_lower) {
                vmeta_hl_lock_exit(sm);
                return -ENOENT;
            }
        }
        is_dir = S_ISDIR(cst.st_mode);
    }
    vmeta_set_owner_ex_locked(gpath, uid, gid, is_dir);
    vmeta_hl_lock_exit(sm);
    return 0;
}

static __attribute__((noinline)) long vk_ovl_utimensat_locked(
    const char *gpath, char *p1, size_t p1_sz, long times_ptr, long flags
) {
    if (vmeta_hl_lookup_path(gpath) == 0) {
        int cu = ovl_copy_up(gpath, 0);
        if (cu < 0) return cu;
    }
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t hl_ino = vmeta_hl_lookup_path_locked(gpath);
    if (hl_ino != 0) ovl_hl_backing_path(hl_ino, p1, p1_sz);
    else ovl_join(g_upper, g_upper_len, gpath, p1, p1_sz);
    long ret = svc_no_eintr4(__NR_utimensat, AT_FDCWD, (long)p1, times_ptr, flags);
    vmeta_hl_lock_exit(sm);
    return ret;
}

static __attribute__((noinline)) long vk_ovl_truncate_locked(
    const char *gpath, char *p1, size_t p1_sz, long length
) {
    if (vmeta_hl_lookup_path(gpath) == 0) {
        int cu = ovl_copy_up(gpath, (length == 0));
        if (cu < 0) return cu;
    }
    uint64_t sm = vmeta_hl_lock_enter();
    uint64_t hl_ino = vmeta_hl_lookup_path_locked(gpath);
    if (hl_ino != 0) ovl_hl_backing_path(hl_ino, p1, p1_sz);
    else ovl_join(g_upper, g_upper_len, gpath, p1, p1_sz);
    long ret = svc2(__NR_truncate, (long)p1, length);
    vmeta_hl_lock_exit(sm);
    return ret;
}

static __attribute__((noinline)) long vk_handle_sendmmsg(long a0, long a1, long a2, long a3) {
    if (a1 && a2 > 0 && a2 <= 32) {
        struct mmsghdr *vec = (struct mmsghdr *)a1;
        struct mmsghdr copy[32];
        struct sockaddr_in s4[32];
        struct sockaddr_in6 s6[32];
        uint8_t scm_buf[4][512];
        int scm_slots[4] = { -1, -1, -1, -1 };
        pid_t scm_hpids[4] = { 0, 0, 0, 0 };
        int scm_used = 0;
        int any_mod = 0;
        unsigned int vlen = (unsigned int)a2;
        for (unsigned int k = 0; k < vlen; k++) {
            copy[k] = vec[k];
            struct msghdr *m = &copy[k].msg_hdr;
            if (m->msg_name && m->msg_namelen >= sizeof(sa_family_t)) {
                sa_family_t fam = ((const struct sockaddr *)m->msg_name)->sa_family;
                if (fam == AF_INET && m->msg_namelen >= sizeof(struct sockaddr_in)) {
                    k_memcpy(&s4[k], m->msg_name, sizeof(s4[k]));
                    uint16_t port = ntohs(s4[k].sin_port);
                    uint16_t mp = map_guest_to_host_port(port);
                    if (mp != port && ((ntohl(s4[k].sin_addr.s_addr) >> 24) == 127) &&
                        vk_should_remap_loopback_port(port, s4[k].sin_addr.s_addr, 0)) {
                        s4[k].sin_port = htons(mp);
                        m->msg_name = &s4[k];
                        m->msg_namelen = sizeof(s4[k]);
                        any_mod = 1;
                    }
                } else if (fam == AF_INET6 && m->msg_namelen >= sizeof(struct sockaddr_in6)) {
                    k_memcpy(&s6[k], m->msg_name, sizeof(s6[k]));
                    uint16_t port = ntohs(s6[k].sin6_port);
                    uint16_t mp = map_guest_to_host_port(port);
                    // M-07: Validate full IPv6 ::1 (all 15 leading zeros) and ::ffff:127/8!
                    if (mp != port && vk_is_v6_loopback_addr(&s6[k].sin6_addr) &&
                        vk_should_remap_loopback_port(port, 0, 1)) {
                        s6[k].sin6_port = htons(mp);
                        m->msg_name = &s6[k];
                        m->msg_namelen = sizeof(s6[k]);
                        any_mod = 1;
                    }
                }
            }
            if (m->msg_control && m->msg_controllen > 0) {
                if (vk_cmsg_has_scm_creds(m) &&
                    (scm_used >= 4 || m->msg_controllen > sizeof(scm_buf[0]))) {
                    for (int si = 0; si < scm_used; si++) vunix_clear_scm_cred(scm_slots[si], scm_hpids[si]);
                    return -EINVAL;
                }
                if (scm_used < 4 && m->msg_controllen <= sizeof(scm_buf[0])) {
                    int scm_chg = 0;
                    int src = vk_rewrite_send_scm_creds(m, scm_buf[scm_used], sizeof(scm_buf[0]),
                                                        &scm_chg, &scm_slots[scm_used], &scm_hpids[scm_used]);
                    if (src < 0) {
                        for (int si = 0; si < scm_used; si++) vunix_clear_scm_cred(scm_slots[si], scm_hpids[si]);
                        return src;
                    }
                    if (scm_chg) {
                        m->msg_control = scm_buf[scm_used];
                        scm_used++;
                        any_mod = 1;
                    }
                }
            }
        }
        int rec_slot = -1;
        pid_t rec_hp = 0;
        if (scm_used == 0 && g_vstate && g_vstate->sandbox && vk_fd_is_unix_sock((int)a0)) {
            rec_hp = (pid_t)svc1(__NR_getpid, 0);
            rec_slot = vunix_record_scm_cred(
                rec_hp,
                __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED),
                __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED));
        }
        if (any_mod) {
            long r = svc4(__NR_sendmmsg, a0, (long)copy, a2, a3);
            if (r < 0) {
                for (int si = 0; si < scm_used; si++) vunix_clear_scm_cred(scm_slots[si], scm_hpids[si]);
                vunix_clear_scm_cred(rec_slot, rec_hp);
            } else if (r > 0) {
                for (long k = 0; k < r; k++) vec[k].msg_len = copy[k].msg_len;
            }
            return r;
        }
        long r = svc4(__NR_sendmmsg, a0, a1, a2, a3);
        if (r < 0) vunix_clear_scm_cred(rec_slot, rec_hp);
        return r;
    }
    return svc4(__NR_sendmmsg, a0, a1, a2, a3);
}

// --- Virtual Kernel Syscall Core (shared by Zero-SIGSYS Rewriter & SIGSYS Fallback) ---
// --- Modular Virtual Kernel Subsystem Handlers (Stage 2B-2) ---
static __attribute__((noinline)) void vk_trace_emit_host(long nr, const char *p1, long ret) {
    char g_hint[MAX_PATH];
    g_hint[0] = '\0';
    if (p1 && p1[0]) host_to_guest(p1, g_hint, sizeof(g_hint));
    vtrace_emit(nr, g_hint, ret);
}

#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif

struct vk_k_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    uint64_t mask;
};

static struct vk_k_sigaction g_guest_sigact[65];
static volatile int g_guest_sigact_lock = 0;
static volatile int g_guest_used_altstack = 0;

static void vroot_sig_trampoline(int sig, siginfo_t *info, void *uctx) {
    if (sig <= 0 || sig > 64) return;
    struct vk_k_sigaction gs;
    k_memcpy(&gs, &g_guest_sigact[sig], sizeof(gs));
    void (*fn3)(int, siginfo_t *, void *) = (void (*)(int, siginfo_t *, void *))gs.handler;
    void (*fn1)(int) = (void (*)(int))gs.handler;
    if (!fn3 || gs.handler == (void *)SIG_DFL || gs.handler == (void *)SIG_IGN) return;

    ucontext_t *uc = (ucontext_t *)uctx;
    stack_t saved_ss;
    int hid_boot_ss = 0;
    if (uc && !(uc->uc_stack.ss_flags & SS_DISABLE) &&
        vtid_is_boot_altstack((uintptr_t)uc->uc_stack.ss_sp)) {
        saved_ss = uc->uc_stack;
        uc->uc_stack.ss_sp = NULL;
        uc->uc_stack.ss_flags = SS_DISABLE;
        uc->uc_stack.ss_size = 0;
        hid_boot_ss = 1;
    }

    if (gs.flags & SA_SIGINFO) fn3(sig, info, uctx);
    else fn1(sig);

    // Keep boot_ss armed across rt_sigreturn unless the guest handler installed a new altstack.
    if (hid_boot_ss && uc && (uc->uc_stack.ss_flags & SS_DISABLE) && uc->uc_stack.ss_sp == NULL) {
        stack_t cur_ss;
        k_memset(&cur_ss, 0, sizeof(cur_ss));
        if (svc2(__NR_sigaltstack, 0, (long)&cur_ss) == 0 &&
            !(cur_ss.ss_flags & SS_DISABLE) &&
            vtid_is_boot_altstack((uintptr_t)cur_ss.ss_sp)) {
            uc->uc_stack = saved_ss;
        }
    }
}

void vkernel_reset_sigactions_on_exec(void) {
    g_guest_sigact_lock = 0;
    g_guest_used_altstack = 0;
    for (int sig = 1; sig <= 64; sig++) {
        if (g_guest_sigact[sig].handler != (void *)SIG_IGN) {
            k_memset(&g_guest_sigact[sig], 0, sizeof(g_guest_sigact[sig]));
        }
    }
}

static void vk_on_guest_enable_altstack(void) {
    if (__atomic_exchange_n(&g_guest_used_altstack, 1, __ATOMIC_ACQ_REL) != 0) return;
    uint64_t sm;
    k_lock_shield(&g_guest_sigact_lock, &sm);
    for (int sig = 1; sig <= 64; sig++) {
        struct vk_k_sigaction *gs = &g_guest_sigact[sig];
        if (!gs->handler || gs->handler == (void *)SIG_DFL || gs->handler == (void *)SIG_IGN) continue;
        if (!(gs->flags & SA_ONSTACK)) continue;
        struct vk_k_sigaction reg_ksa = *gs;
        reg_ksa.mask &= ~(1ULL << (SIGSYS - 1));
        reg_ksa.mask &= ~(1ULL << (VROOT_CKPT_SIG - 1));
        reg_ksa.mask &= ~(1ULL << (VROOT_KILL_THREAD_SIG - 1));
        reg_ksa.handler = (void *)vroot_sig_trampoline;
        reg_ksa.flags = (reg_ksa.flags | SA_SIGINFO) & ~(unsigned long)SA_RESTORER;
        reg_ksa.restorer = NULL;
        (void)svc4(__NR_rt_sigaction, sig, (long)&reg_ksa, 0, 8);
    }
    k_unlock_shield(&g_guest_sigact_lock, sm);
}

static long vk_rt_sigaction_impl(int sig, const void *act, void *oldact, size_t sigsetsize) {
    if (sig <= 0 || sig > 64 || sigsetsize != 8) return -EINVAL;
    struct vk_k_sigaction in_ksa, reg_ksa, kern_old, prev_saved;
    int wrap = 0;
    if (act) {
        k_memcpy(&in_ksa, act, sizeof(in_ksa));
        reg_ksa = in_ksa;
        // Never allow guest signal handlers to block SIGSYS, checkpoint, or thread-reap signals!
        reg_ksa.mask &= ~(1ULL << (SIGSYS - 1));
        reg_ksa.mask &= ~(1ULL << (VROOT_CKPT_SIG - 1));
        reg_ksa.mask &= ~(1ULL << (VROOT_KILL_THREAD_SIG - 1));
        if (in_ksa.handler != (void *)SIG_DFL && in_ksa.handler != (void *)SIG_IGN &&
            (in_ksa.flags & (SA_SIGINFO | SA_ONSTACK)) != 0) {
            wrap = 1;
            reg_ksa.handler = (void *)vroot_sig_trampoline;
            reg_ksa.flags = (reg_ksa.flags | SA_SIGINFO) & ~(unsigned long)SA_RESTORER;
            reg_ksa.restorer = NULL;
        }
    }
    k_memset(&kern_old, 0, sizeof(kern_old));
    uint64_t sm;
    k_lock_shield(&g_guest_sigact_lock, &sm);
    if (wrap && (in_ksa.flags & SA_ONSTACK) &&
        !__atomic_load_n(&g_guest_used_altstack, __ATOMIC_ACQUIRE)) {
        // Keep SA_ONSTACK signals off vroot's hidden 16 KiB boot_ss until guest registers a real altstack.
        reg_ksa.flags &= ~(unsigned long)SA_ONSTACK;
    }
    prev_saved = g_guest_sigact[sig];
    long r = svc4(__NR_rt_sigaction, sig, act ? (long)&reg_ksa : 0,
                  oldact ? (long)&kern_old : 0, (long)sigsetsize);
    if (r == 0 && act) {
        if (wrap) g_guest_sigact[sig] = in_ksa;
        else k_memset(&g_guest_sigact[sig], 0, sizeof(g_guest_sigact[sig]));
    }
    k_unlock_shield(&g_guest_sigact_lock, sm);
    if (r == 0 && oldact) {
        if (kern_old.handler == (void *)vroot_sig_trampoline) {
            k_memcpy(oldact, &prev_saved, sizeof(prev_saved));
        } else {
            k_memcpy(oldact, &kern_old, sizeof(kern_old));
        }
    }
    return r;
}

int vkernel_ckpt_get_sigaction(int sig, void *ka_out) {
    if (sig <= 0 || sig > 64 || !ka_out) return -1;
    struct vk_k_sigaction kern_ka, saved;
    k_memset(&kern_ka, 0, sizeof(kern_ka));
    if (svc4(__NR_rt_sigaction, sig, 0, (long)&kern_ka, 8) != 0) return -1;
    if (kern_ka.handler == (void *)vroot_sig_trampoline) {
        k_memcpy(&saved, &g_guest_sigact[sig], sizeof(saved));
        k_memcpy(ka_out, &saved, sizeof(saved));
    } else {
        k_memcpy(ka_out, &kern_ka, sizeof(kern_ka));
    }
    return 0;
}

void vkernel_ckpt_set_sigaction(int sig, const void *ka_in) {
    if (sig <= 0 || sig > 64 || !ka_in) return;
    (void)vk_rt_sigaction_impl(sig, ka_in, NULL, 8);
}

void vkernel_mark_guest_altstack_used(void) {
    vk_on_guest_enable_altstack();
}

static __attribute__((noinline)) int vk_ops_proc_sig(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5,
    int is_fast_path, int *need_fallback, ucontext_t *uc, long *ret_out
) {
    (void)a5;
    long ret = -ENOSYS;
    switch (nr) {
    case __NR_getpid: {
        long p = svc1(__NR_getpid, 0);
        if (g_vstate && g_vstate->init_pid > 0) ret = (long)vpid_from_host((pid_t)p);
        else ret = p;
        break;
    }
    case __NR_getppid: {
        long p = svc1(__NR_getppid, 0);
        if (g_vstate && g_vstate->init_pid > 0) {
            long me = svc1(__NR_getpid, 0);
            if (me == (long)g_vstate->init_pid) ret = 0;
            else {
                pid_t vp = vpid_from_host((pid_t)p);
                ret = (vp > 0 && vp != (pid_t)p) ? (long)vp : ((p == (long)g_vstate->init_pid) ? 1 : p);
            }
        } else {
            ret = p;
        }
        break;
    }
    case __NR_kill: {
        long target = a0;
        if (g_vstate && g_vstate->init_pid > 0) {
            if (target > 0) {
                pid_t hp = vpid_to_host((pid_t)target);
                if (hp <= 0) { ret = -ESRCH; break; }
                target = (long)hp;
            } else if (target < -1) {
                pid_t hp = vpid_to_host((pid_t)(-target));
                if (hp > 0) target = -(long)hp;
            }
        }
        ret = svc_no_eintr2(__NR_kill, target, a1);
        break;
    }
    case __NR_gettid:
        ret = (long)vtid_current();
        break;
    case __NR_set_tid_address:
        (void)svc1(__NR_set_tid_address, a0);
        vtid_set_clear_child_tid((uint64_t)a0);
        ret = (long)vtid_current();
        break;
    case __NR_tgkill: {
        long tgid = a0, tid = a1;
        if (tgid > 0 && (tgid == (long)vtid_main_vtid() || tgid == (long)vtid_main_host_tid())) {
            tgid = (long)vtid_main_host_tid();
            tid = (long)vtid_to_host((int32_t)tid);
        } else if (g_vstate && g_vstate->init_pid > 0 && tgid > 0) {
            pid_t hp = vpid_to_host((pid_t)tgid);
            if (hp <= 0) { ret = -ESRCH; break; }
            tgid = (long)hp;
            if (tid == a0) tid = tgid;
        } else {
            tid = (long)vtid_to_host((int32_t)tid);
        }
        ret = svc_no_eintr3(__NR_tgkill, tgid, tid, a2);
        break;
    }
    case __NR_tkill: {
        // Promote verified in-process tkill(vtid, sig) (e.g. musl pthread_kill) to
        // tgkill(my_real_pid, host_tid, sig) — strictly safer (pins tgid) and works under
        // --sandbox-strict while foreign/raw tkill() still hits --sandbox's -EPERM!
        int32_t own_htid = 0;
        if (vtid_lookup_own_host((int32_t)a0, &own_htid)) {
            ret = svc_no_eintr3(__NR_tgkill, (long)vtid_main_host_tid(), (long)own_htid, a1);
        } else {
            ret = svc2(__NR_tkill, a0, a1);
        }
        break;
    }
    case __NR_rt_tgsigqueueinfo: {
        long tgid = a0, tid = a1;
        if (tgid > 0 && (tgid == (long)vtid_main_vtid() || tgid == (long)vtid_main_host_tid())) {
            tgid = (long)vtid_main_host_tid();
            tid = (long)vtid_to_host((int32_t)tid);
        } else if (g_vstate && g_vstate->init_pid > 0 && tgid > 0) {
            pid_t hp = vpid_to_host((pid_t)tgid);
            if (hp <= 0) { ret = -ESRCH; break; }
            tgid = (long)hp;
            if (tid == a0) tid = tgid;
        } else {
            tid = (long)vtid_to_host((int32_t)tid);
        }
        ret = svc4(__NR_rt_tgsigqueueinfo, tgid, tid, a2, a3);
        break;
    }
    case __NR_getpgid: {
        long target = a0;
        if (g_vstate && g_vstate->init_pid > 0 && target > 0) {
            pid_t hp = vpid_to_host((pid_t)target);
            if (hp <= 0) { ret = -ESRCH; break; }
            target = (long)hp;
        }
        long pg = svc1(__NR_getpgid, target);
        ret = (pg > 0 && g_vstate && g_vstate->init_pid > 0) ? (long)vpid_from_host((pid_t)pg) : pg;
        break;
    }
    case __NR_setpgid: {
        long pid = a0, pgid = a1;
        if (g_vstate && g_vstate->init_pid > 0) {
            if (pid > 0) {
                pid_t hp = vpid_to_host((pid_t)pid);
                if (hp <= 0) { ret = -ESRCH; break; }
                pid = (long)hp;
            }
            if (pgid > 0) {
                pid_t hp = vpid_to_host((pid_t)pgid);
                if (hp > 0) pgid = (long)hp;
            }
        }
        ret = svc2(__NR_setpgid, pid, pgid);
        break;
    }
    case __NR_getsid: {
        long target = a0;
        if (g_vstate && g_vstate->init_pid > 0 && target > 0) {
            pid_t hp = vpid_to_host((pid_t)target);
            if (hp <= 0) { ret = -ESRCH; break; }
            target = (long)hp;
        }
        long sid = svc1(__NR_getsid, target);
        ret = (sid > 0 && g_vstate && g_vstate->init_pid > 0) ? (long)vpid_from_host((pid_t)sid) : sid;
        break;
    }
    case __NR_wait4:
        if (is_fast_path || !uc) { if (need_fallback) *need_fallback = 1; *ret_out = 0; return 1; }
        ret = vk_handle_wait4(uc, a0, a1, a2, a3);
        break;
    case __NR_waitid:
        if (is_fast_path || !uc) { if (need_fallback) *need_fallback = 1; *ret_out = 0; return 1; }
        ret = vk_handle_waitid(uc, a0, a1, a2, a3, a4);
        break;
    case __NR_mmap:
        ret = vk_handle_mmap(a0, a1, a2, a3, a4, a5);
        break;
    case __NR_ioctl: {
        unsigned int req = (unsigned int)a1;
        if (g_vstate && g_vstate->init_pid > 0 && a2) {
            if (req == 0x540FU) {
                ret = svc3(__NR_ioctl, a0, a1, a2);
                if (ret == 0) *(pid_t *)a2 = vpid_from_host(*(pid_t *)a2);
                break;
            }
            if (req == 0x5410U) {
                pid_t pg = vpid_to_host(*(pid_t *)a2);
                if (pg <= 0) pg = *(pid_t *)a2;
                ret = svc3(__NR_ioctl, a0, a1, (long)&pg);
                break;
            }
        }
        ret = svc3(__NR_ioctl, a0, a1, a2);
        break;
    }

    case __NR_getuid:  ret = (long)__atomic_load_n(&g_virt_uid, __ATOMIC_RELAXED);  break;
    case __NR_geteuid: ret = (long)__atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED); break;
    case __NR_getgid:  ret = (long)__atomic_load_n(&g_virt_gid, __ATOMIC_RELAXED);  break;
    case __NR_getegid: ret = (long)__atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED); break;
    case __NR_getresuid:
        if (a0) *(uid_t *)a0 = __atomic_load_n(&g_virt_uid, __ATOMIC_RELAXED);
        if (a1) *(uid_t *)a1 = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
        if (a2) *(uid_t *)a2 = __atomic_load_n(&g_virt_suid, __ATOMIC_RELAXED);
        ret = 0;
        break;
    case __NR_getresgid:
        if (a0) *(gid_t *)a0 = __atomic_load_n(&g_virt_gid, __ATOMIC_RELAXED);
        if (a1) *(gid_t *)a1 = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
        if (a2) *(gid_t *)a2 = __atomic_load_n(&g_virt_sgid, __ATOMIC_RELAXED);
        ret = 0;
        break;
    case __NR_setuid:
        __atomic_store_n(&g_virt_uid, (uid_t)a0, __ATOMIC_RELAXED); __atomic_store_n(&g_virt_euid, (uid_t)a0, __ATOMIC_RELAXED); __atomic_store_n(&g_virt_suid, (uid_t)a0, __ATOMIC_RELAXED);
        vproc_publish_creds();
        ret = 0;
        break;
    case __NR_setgid:
        __atomic_store_n(&g_virt_gid, (gid_t)a0, __ATOMIC_RELAXED); __atomic_store_n(&g_virt_egid, (gid_t)a0, __ATOMIC_RELAXED); __atomic_store_n(&g_virt_sgid, (gid_t)a0, __ATOMIC_RELAXED);
        vproc_publish_creds();
        ret = 0;
        break;
    case __NR_setreuid:
        if ((int)a0 != -1) __atomic_store_n(&g_virt_uid, (uid_t)a0, __ATOMIC_RELAXED);
        if ((int)a1 != -1) { __atomic_store_n(&g_virt_euid, (uid_t)a1, __ATOMIC_RELAXED); __atomic_store_n(&g_virt_suid, (uid_t)a1, __ATOMIC_RELAXED); }
        vproc_publish_creds();
        ret = 0;
        break;
    case __NR_setregid:
        if ((int)a0 != -1) __atomic_store_n(&g_virt_gid, (gid_t)a0, __ATOMIC_RELAXED);
        if ((int)a1 != -1) { __atomic_store_n(&g_virt_egid, (gid_t)a1, __ATOMIC_RELAXED); __atomic_store_n(&g_virt_sgid, (gid_t)a1, __ATOMIC_RELAXED); }
        vproc_publish_creds();
        ret = 0;
        break;
    case __NR_setresuid:
        if ((int)a0 != -1) __atomic_store_n(&g_virt_uid, (uid_t)a0, __ATOMIC_RELAXED);
        if ((int)a1 != -1) __atomic_store_n(&g_virt_euid, (uid_t)a1, __ATOMIC_RELAXED);
        if ((int)a2 != -1) __atomic_store_n(&g_virt_suid, (uid_t)a2, __ATOMIC_RELAXED);
        vproc_publish_creds();
        ret = 0;
        break;
    case __NR_setresgid:
        if ((int)a0 != -1) __atomic_store_n(&g_virt_gid, (gid_t)a0, __ATOMIC_RELAXED);
        if ((int)a1 != -1) __atomic_store_n(&g_virt_egid, (gid_t)a1, __ATOMIC_RELAXED);
        if ((int)a2 != -1) __atomic_store_n(&g_virt_sgid, (gid_t)a2, __ATOMIC_RELAXED);
        vproc_publish_creds();
        ret = 0;
        break;
    case __NR_setfsuid:
        ret = (long)__atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
        break;
    case __NR_setfsgid:
        ret = (long)__atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
        break;
    case __NR_setgroups:
        ret = 0;
        break;
    case __NR_getgroups:
        if (a0 > 0 && a1) { ((gid_t *)a1)[0] = __atomic_load_n(&g_virt_gid, __ATOMIC_RELAXED); ret = 1; }
        else ret = 1;
        break;
    case __NR_capget: {
        // Linux capability header/data ABI
        struct vcap_hdr { uint32_t version; int pid; };
        struct vcap_data { uint32_t effective; uint32_t permitted; uint32_t inheritable; };
        if (!a0) { ret = -EFAULT; break; }
        struct vcap_hdr *hdr = (struct vcap_hdr *)a0;
        if (hdr->version != 0x20080522U && hdr->version != 0x20071026U && hdr->version != 0x19980330U) {
            hdr->version = 0x20080522U; // _LINUX_CAPABILITY_VERSION_3
            ret = a1 ? -EINVAL : 0;
            break;
        }
        if (a1) {
            struct vcap_data *d = (struct vcap_data *)a1;
            d[0].effective = 0xffffffffU;
            d[0].permitted = 0xffffffffU;
            d[0].inheritable = 0;
            if (hdr->version != 0x19980330U) {
                d[1].effective = 0x000001ffU;
                d[1].permitted = 0x000001ffU;
                d[1].inheritable = 0;
            }
        }
        ret = 0;
        break;
    }
    case __NR_capset:
        ret = 0;
        break;

    case __NR_uname:
        ret = svc1(__NR_uname, a0);
        if (ret == 0 && a0 && g_vstate) {
            struct utsname *u = (struct utsname *)a0;
            k_strlcpy(u->nodename, g_vstate->hostname, sizeof(u->nodename));
        }
        break;
    case __NR_sethostname:
        if (a0 && a1 > 0 && g_vstate) {
            size_t n = (size_t)a1;
            if (n >= sizeof(g_vstate->hostname)) n = sizeof(g_vstate->hostname) - 1;
            k_memcpy(g_vstate->hostname, (const char *)a0, n);
            g_vstate->hostname[n] = '\0';
        }
        ret = 0;
        break;

    case __NR_mount:
    case __NR_umount2:
        ret = 0;
        break;
    case __NR_chroot:
        // Never pretend chroot() succeeded without isolating the virtual root!
        ret = -EPERM;
        break;

    case __NR_brk:
        ret = 0;
        break;

    case __NR_rt_sigaction:
        if (a0 == SIGSYS) {
            ret = vseccomp_rt_sigaction((const void *)a1, (void *)a2, (size_t)a3);
        } else if (a0 == VROOT_CKPT_SIG || a0 == VROOT_KILL_THREAD_SIG ||
            (g_vstate && g_vstate->debug && a0 == SIGTRAP)) {
            ret = 0;
        } else {
            ret = vk_rt_sigaction_impl((int)a0, (const void *)a1, (void *)a2, (size_t)a3);
        }
        break;
    case __NR_rt_sigprocmask: {
        if (is_fast_path || !uc) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
        if ((size_t)a3 != 8) { ret = -EINVAL; break; }
        // Kernel saves the guest thread's real mask in uc->uc_sigmask across SIGSYS and
        // restores it on rt_sigreturn; syscall edits inside the handler would be lost.
        uint64_t old_mask = 0;
        k_memcpy(&old_mask, &uc->uc_sigmask, 8);
        if (a1) {
            uint64_t in_mask = *(const uint64_t *)a1;
            uint64_t new_mask = old_mask;
            if (a0 == SIG_BLOCK) {
                new_mask = old_mask | in_mask;
            } else if (a0 == SIG_UNBLOCK) {
                new_mask = old_mask & ~in_mask;
            } else if (a0 == SIG_SETMASK) {
                new_mask = in_mask;
            } else {
                ret = -EINVAL;
                break;
            }
            new_mask &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
            new_mask &= ~(1ULL << (SIGSYS - 1));
            new_mask &= ~(1ULL << (VROOT_CKPT_SIG - 1));
            new_mask &= ~(1ULL << (VROOT_KILL_THREAD_SIG - 1));
            k_memcpy(&uc->uc_sigmask, &new_mask, 8);
        }
        if (a2) k_memcpy((void *)a2, &old_mask, 8);
        ret = 0;
        break;
    }

    case __NR_clone3:
        if (is_fast_path) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
        ret = -ENOSYS;
        break;
    case __NR_clone: {
        if (is_fast_path || !uc) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
        unsigned long flags = (unsigned long)a0;
        long orig_stack = a1;
        if (g_vstate && g_vstate->pids_limit > 0 && !g_vstate->sandbox && !vk_pids_allow_clone()) {
            ret = -EAGAIN;
            break;
        }
        if (flags & CLONE_THREAD) {
            // Lab Exp #1: Intercept CLONE_THREAD to allocate a stable Virtual TID, record
            // CLONE_CHILD_CLEARTID for restore, write vtid to *ptid/*ctid, and restore uc_sigmask!
            // If orig_stack == 0, resolve the guest SP (never inherit real_svc_clone_thread's
            // g_vk_stack_arena frame!) and forbid targeting protected vroot VMAs.
            size_t pg = g_page_size ? g_page_size : 4096U;
            uint64_t child_stack = (orig_stack != 0) ? (uint64_t)orig_stack : uc->uc_mcontext.sp;
            if (child_stack < (uint64_t)pg) {
                ret = -EINVAL;
                break;
            }
            uintptr_t cs_lo = k_page_down((uintptr_t)(child_stack - 1ULL));
            uintptr_t cs_hi = cs_lo + pg;
            int is_internal_restore = (g_self_lo && g_self_hi &&
                                       uc->uc_mcontext.pc >= g_self_lo &&
                                       uc->uc_mcontext.pc < g_self_hi &&
                                       ckpt_is_restore_stack_addr((uintptr_t)child_stack));
            if (cs_hi < cs_lo || (!is_internal_restore && vroot_vma_overlaps_protected(cs_lo, cs_hi))) {
                ret = -EFAULT;
                break;
            }
            int32_t vtid = 0;
            uint64_t vtid_gen = 0;
            volatile int32_t *slot_htid_ptr = NULL;
            uint64_t *boot_buf_ptr = NULL;
            uint64_t clear_ctid = (flags & CLONE_CHILD_CLEARTID) ? (uint64_t)a4 : 0ULL;
            int vslot = vtid_reserve_slot(clear_ctid, &vtid, &vtid_gen, &slot_htid_ptr, &boot_buf_ptr);
            if (vslot < 0) {
                ret = -EAGAIN;
                break;
            }
            struct clone_thr_ctx ctx;
            k_memset(&ctx, 0, sizeof(ctx));
            for (int r = 0; r < 31; r++) ctx.regs32[r] = uc->uc_mcontext.regs[r];
            ctx.regs32[31] = uc->uc_mcontext.pc;
            volatile int32_t child_done = 0;
            ctx.slot_host_tid = slot_htid_ptr;
            ctx.ptid = (flags & CLONE_PARENT_SETTID) ? (int32_t *)(uintptr_t)a2 : NULL;
            ctx.ctid = (flags & CLONE_CHILD_SETTID) ? (int32_t *)(uintptr_t)a4 : NULL;
            ctx.done = &child_done;
            ctx.vtid = vtid;
            uint64_t csm = 0;
            k_memcpy(&csm, &uc->uc_sigmask, 8);
            csm &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) |
                     (1ULL << (SIGSYS - 1))  | (1ULL << (VROOT_CKPT_SIG - 1)) |
                     (1ULL << (VROOT_KILL_THREAD_SIG - 1)));
            ctx.child_sigmask = csm;
            ctx.boot_buf = boot_buf_ptr;
            boot_buf_ptr[0] = csm;
            boot_buf_ptr[1] = uc->uc_mcontext.regs[1];
            boot_buf_ptr[2] = uc->uc_mcontext.regs[2];
            boot_buf_ptr[3] = uc->uc_mcontext.regs[3];
            boot_buf_ptr[4] = uc->uc_mcontext.regs[8];
            uintptr_t bss = vtid_boot_altstack_for_slot(vslot);
            if (bss) {
                ctx.boot_ss.ss_sp = (void *)bss;
                ctx.boot_ss.ss_flags = 0;
                ctx.boot_ss.ss_size = VTID_BOOT_ALTSTACK_SLOT_SZ;
            } else {
                ctx.boot_ss.ss_sp = NULL;
                ctx.boot_ss.ss_flags = SS_DISABLE;
                ctx.boot_ss.ss_size = 0;
            }
            // Strip kernel SETTID flags so kernel does not overwrite our vtid with raw host_tid;
            // keep CLONE_CHILD_CLEARTID intact so kernel still clears *ctid + futex_wake on exit!
            unsigned long kflags = flags & ~(unsigned long)(CLONE_PARENT_SETTID | CLONE_CHILD_SETTID);
            long hret = real_svc_clone_thread((long)kflags, (long)child_stack, a2, a3, a4, &ctx);
            if (hret > 0) {
                vtid_commit_or_abort_slot(vslot, vtid, vtid_gen, (int32_t)hret);
                ret = (long)vtid;
            } else {
                vtid_commit_or_abort_slot(vslot, vtid, vtid_gen, 0);
                ret = hret;
            }
            break;
        }
        if ((flags & CLONE_VM) && !(flags & CLONE_VFORK) && orig_stack == 0) {
            ret = -EINVAL; // Never let bare CLONE_VM inherit vroot's SIGSYS stack slot!
            break;
        }
        if ((flags & CLONE_VFORK) && !(flags & CLONE_THREAD)) {
            flags &= ~(unsigned long)(CLONE_VM | CLONE_VFORK);
            a1 = 0; // Keep child on parent stack copy while inside SIGSYS handler!
        } else if (!(flags & (CLONE_THREAD | CLONE_VM)) && orig_stack != 0) {
            a1 = 0; // Non-VM clone with custom stack: switch SP safely in uc on rt_sigreturn!
        }
        // Exp #4: Pause fork() while multi-process checkpoint freeze barrier is active;
        // park directly at backed-up guest `svc #0` PC so concurrent fork churn never traps in vroot!
        if (g_vstate && __atomic_load_n(&g_vstate->tree.freeze_in_progress, __ATOMIC_ACQUIRE)) {
            ckpt_tree_wait_freeze_at_clone(uc);
            *ret_out = 0;
            return 1;
        }
        int vpid_slot = -1;
        pid_t res_vpid = 0;
        if (!(flags & (CLONE_THREAD | CLONE_VM))) {
            vofd_stamp_open_fds_for_fork();
        }
        if (g_vstate && g_vstate->init_pid > 0) {
            vpid_slot = vpid_reserve_child((pid_t)svc1(__NR_getpid, 0), &res_vpid);
            if (vpid_slot < 0) {
                ret = -EAGAIN;
                break;
            }
        }
        ret = svc5(__NR_clone, (long)flags, a1, a2, a3, a4);
        if (ret < 0) {
            if (vpid_slot >= 0) vpid_abort_child(vpid_slot);
            break;
        }
        if (ret > 0) {
            if (vpid_slot >= 0) {
                vpid_commit_child(vpid_slot, (pid_t)ret);
                if ((flags & CLONE_PARENT_SETTID) && a2 != 0) *(pid_t *)a2 = res_vpid;
                ret = (long)res_vpid;
            }
            if (g_vstate && !g_vstate->sandbox) {
                // Keep real host child PID inside tracked_pids[]? Wait: vkernel_state tracked_pids stores host PIDs
                // because vk_pids_prune_locked calls kill(p, 0); pass committed host_pid (via vpid_to_host if mapped)
                pid_t hp_track = (vpid_slot >= 0) ? vpid_to_host(res_vpid) : (pid_t)ret;
                if (hp_track > 1) vk_pids_record_child(hp_track);
            }
        } else if (ret == 0) {
            if (vpid_slot >= 0) {
                vpid_commit_child(vpid_slot, (pid_t)svc1(__NR_getpid, 0));
                if ((flags & CLONE_CHILD_SETTID) && a4 != 0) *(pid_t *)a4 = res_vpid;
            }
        }
        if (ret == 0 && !(flags & (CLONE_THREAD | CLONE_VM))) {
            // C-14: Reset all process-local spinlocks in newly forked child so any lock held by
            // a sibling thread in the multithreaded parent never deadlocks the child!
            ovl_atfork_reset_child();
            g_shm_att_lock = 0;
            g_devfull_lock = 0;
            g_vopath_lock = 0;
            g_ofd_lock = 0;
            vmeta_reset_local_lock();
            vseccomp_reset_lock();
            g_guest_sigact_lock = 0;
            vroot_rewriter_reset_lock();
            vroot_exec_stage_reset_lock();
            __atomic_store_n(&g_vgpu_icd_table, 0ULL, __ATOMIC_RELEASE);
            vtid_reset_on_fork_or_exec();
            ckpt_wait_uc_reset_all();
            vproc_record_cmdline(NULL, 0);
            if (orig_stack == 0) {
                stack_t cur_ss;
                k_memset(&cur_ss, 0, sizeof(cur_ss));
                if (svc2(__NR_sigaltstack, 0, (long)&cur_ss) == 0 &&
                    !(cur_ss.ss_flags & SS_DISABLE) && cur_ss.ss_sp != NULL &&
                    !vtid_is_boot_altstack((uintptr_t)cur_ss.ss_sp) &&
                    cur_ss.ss_sp != (void *)g_altstack_mem) {
                    vtid_set_slot_altstack(0, (uint64_t)(uintptr_t)cur_ss.ss_sp,
                                           (uint64_t)cur_ss.ss_size,
                                           (int32_t)(cur_ss.ss_flags & ~SS_ONSTACK));
                } else {
                    uintptr_t bss0 = vtid_boot_altstack_for_slot(0);
                    if (bss0) {
                        stack_t bss = { .ss_sp = (void *)bss0, .ss_flags = 0, .ss_size = VTID_BOOT_ALTSTACK_SLOT_SZ };
                        svc2(__NR_sigaltstack, (long)&bss, 0);
                        if (uc) {
                            uc->uc_stack.ss_sp = bss.ss_sp;
                            uc->uc_stack.ss_flags = 0;
                            uc->uc_stack.ss_size = bss.ss_size;
                        }
                    }
                }
            }
            // H-08: Record child PID in vshm attach_pids[] across fork() ONLY if process actually has attached SHM!
            if (g_vstate) {
                int has_att = 0;
                for (int k = 0; k < MAX_VSHM_ATTACH; k++) {
                    if (g_shm_attaches[k].addr != NULL) { has_att = 1; break; }
                }
                if (has_att) {
                    pid_t my_pid = (pid_t)svc1(__NR_getpid, 0);
                    uint64_t _sm_1169; k_lock_shared_shield(&g_vstate->shm_lock, &_sm_1169);
                    for (int k = 0; k < MAX_VSHM_ATTACH; k++) {
                        if (g_shm_attaches[k].addr != NULL) {
                            int sid = g_shm_attaches[k].shmid;
                            for (int s = 0; s < MAX_VSHM; s++) {
                                if (g_vstate->shms[s].in_use && g_vstate->shms[s].id == sid) {
                                    vk_vshm_add_attacher(&g_vstate->shms[s], my_pid);
                                    break;
                                }
                            }
                        }
                    }
                    k_unlock_shared_shield(&g_vstate->shm_lock, _sm_1169);
                }
            }
        }
        if (ret == 0 && orig_stack != 0 && !(flags & CLONE_VM)) {
            // Newly forked process (isolated CoW memory!) may use a tiny posix_spawn child_stack:
            // arm private g_altstack_mem for this child until its execve() resets SS_DISABLE!
            // CRITICAL: Linux arm64 sys_rt_sigreturn() calls restore_altstack(&uc->uc_stack),
            // which would undo sigaltstack() unless uc->uc_stack is updated too!
            stack_t ss = { .ss_sp = g_altstack_mem, .ss_flags = 0, .ss_size = ALTSTACK_SZ };
            svc2(__NR_sigaltstack, (long)&ss, 0);
            uc->uc_stack.ss_sp = g_altstack_mem;
            uc->uc_stack.ss_flags = 0;
            uc->uc_stack.ss_size = ALTSTACK_SZ;
            uc->uc_mcontext.sp = (uint64_t)orig_stack;
        }
        break;
    }
    case __NR_execve: {
        if (is_fast_path || !uc) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
        if (g_vstate && g_vstate->trace) vtrace_emit(nr, (const char *)a0, 0);
        int rc = stage_execve((const char *)a0, (char *const *)a1, (char *const *)a2);
        if (rc < 0) {
            ret = rc;
        } else {
            uc->uc_mcontext.pc = (uint64_t)(uintptr_t)in_process_execve_trampoline;
            uc->uc_mcontext.sp = (uint64_t)(uintptr_t)(g_loader_stack_mem + LOADER_STACK_SZ - 16);
            { *ret_out = 0; return 1; }
        }
        break;
    }
    case __NR_execveat: {
        if (is_fast_path || !uc) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
        const char *path = (const char *)a1;
        int eflags = (int)a4;
        char full[MAX_PATH];
        if ((eflags & AT_EMPTY_PATH) && (!path || path[0] == '\0')) {
            // H-12: Support fexecve / AT_EMPTY_PATH via /proc/self/fd/<dirfd>
            if (!get_dirfd_guest_path((int)a0, full, sizeof(full))) { ret = -EBADF; break; }
            path = full;
        } else if (path && path[0] != '/') {
            if ((int)a0 != AT_FDCWD) {
                if (!get_dirfd_guest_path((int)a0, full, sizeof(full))) { ret = -EBADF; break; }
                size_t l = k_strlen(full);
                if (l > 1) {
                    if (l + 1 >= sizeof(full)) { ret = -ENAMETOOLONG; break; }
                    full[l++] = '/';
                    full[l] = '\0';
                }
                if (l + k_strlen(path) >= sizeof(full)) { ret = -ENAMETOOLONG; break; }
                k_strlcpy(full + l, path, sizeof(full) - l);
                path = full;
            }
        }
        if (eflags & AT_SYMLINK_NOFOLLOW) {
            char hchk[MAX_PATH];
            int crc = resolve_path(AT_FDCWD, path, hchk, sizeof(hchk), NULL, 0, 0);
            if (crc < 0) { ret = crc; break; }
            struct stat lst;
            if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)hchk, (long)&lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(lst.st_mode)) {
                ret = -ELOOP;
                break;
            }
        }
        int rc = stage_execve(path, (char *const *)a2, (char *const *)a3);
        if (rc < 0) {
            ret = rc;
        } else {
            uc->uc_mcontext.pc = (uint64_t)(uintptr_t)in_process_execve_trampoline;
            uc->uc_mcontext.sp = (uint64_t)(uintptr_t)(g_loader_stack_mem + LOADER_STACK_SZ - 16);
            { *ret_out = 0; return 1; }
        }
        break;
    }


    case __NR_accept:
        ret = svc4(__NR_accept4, a0, a1, a2, 0);
        break;
    case __NR_prlimit64:
        ret = svc4(__NR_prlimit64, a0, a1, a2, a3);
        if (ret == -EPERM && (a0 == 0 || a0 == svc1(__NR_getpid, 0))) ret = 0; // Nginx/Redis try raising own RLIMIT_NOFILE
        break;
    case __NR_getpriority: {
        long who = a1;
        if (a0 == 0 /* PRIO_PROCESS */ && who > 0) who = (long)vtid_to_host((int32_t)who);
        ret = svc2(__NR_getpriority, a0, who);
        break;
    }
    case __NR_setpriority: {
        long who = a1;
        if (a0 == 0 /* PRIO_PROCESS */ && who > 0) who = (long)vtid_to_host((int32_t)who);
        ret = svc3(__NR_setpriority, a0, who, a2);
        break;
    }
    case __NR_sched_getscheduler: {
        long pid = (a0 > 0) ? (long)vtid_to_host((int32_t)a0) : a0;
        ret = svc1(__NR_sched_getscheduler, pid);
        break;
    }
    case __NR_sched_setscheduler: {
        long pid = (a0 > 0) ? (long)vtid_to_host((int32_t)a0) : a0;
        ret = svc3(__NR_sched_setscheduler, pid, a1, a2);
        break;
    }
    case __NR_sched_getparam: {
        long pid = (a0 > 0) ? (long)vtid_to_host((int32_t)a0) : a0;
        ret = svc2(__NR_sched_getparam, pid, a1);
        break;
    }
    case __NR_sched_setparam: {
        long pid = (a0 > 0) ? (long)vtid_to_host((int32_t)a0) : a0;
        ret = svc2(__NR_sched_setparam, pid, a1);
        break;
    }
    case __NR_sched_getaffinity: {
        long pid = (a0 > 0) ? (long)vtid_to_host((int32_t)a0) : a0;
        ret = svc3(__NR_sched_getaffinity, pid, a1, a2);
        break;
    }
    case __NR_sched_setaffinity: {
        long pid = (a0 > 0) ? (long)vtid_to_host((int32_t)a0) : a0;
        ret = svc3(__NR_sched_setaffinity, pid, a1, a2);
        break;
    }
    case __NR_sigaltstack: {
        ret = svc2(__NR_sigaltstack, a0, a1);
        if (ret == 0) {
            if (a1 != 0) {
                stack_t *oss = (stack_t *)(uintptr_t)a1;
                if (!(oss->ss_flags & SS_DISABLE) && vtid_is_boot_altstack((uintptr_t)oss->ss_sp)) {
                    oss->ss_sp = NULL;
                    oss->ss_flags = SS_DISABLE;
                    oss->ss_size = 0;
                }
            }
            if (a0 != 0) {
                const stack_t *nss = (const stack_t *)(uintptr_t)a0;
                if (nss->ss_flags & SS_DISABLE) {
                    vtid_set_guest_altstack(0ULL, 0ULL, SS_DISABLE);
                    int vslot = vtid_current_slot();
                    uintptr_t bss = (vslot >= 0) ? vtid_boot_altstack_for_slot(vslot) : 0;
                    if (bss) {
                        stack_t bs = { .ss_sp = (void *)bss, .ss_flags = 0, .ss_size = VTID_BOOT_ALTSTACK_SLOT_SZ };
                        if (svc2(__NR_sigaltstack, (long)&bs, 0) == 0 && uc != NULL) {
                            uc->uc_stack.ss_sp = bs.ss_sp;
                            uc->uc_stack.ss_flags = 0;
                            uc->uc_stack.ss_size = bs.ss_size;
                        }
                    } else if (uc != NULL) {
                        uc->uc_stack.ss_sp = NULL;
                        uc->uc_stack.ss_flags = SS_DISABLE;
                        uc->uc_stack.ss_size = 0;
                    }
                } else {
                    vtid_set_guest_altstack((uint64_t)(uintptr_t)nss->ss_sp,
                                            (uint64_t)nss->ss_size,
                                            (int32_t)(nss->ss_flags & ~SS_ONSTACK));
                    vk_on_guest_enable_altstack();
                    if (uc != NULL) {
                        uc->uc_stack.ss_sp = nss->ss_sp;
                        uc->uc_stack.ss_flags = nss->ss_flags;
                        uc->uc_stack.ss_size = nss->ss_size;
                    }
                }
            }
        }
        break;
    }
    case __NR_mlock:
    case __NR_mlockall:
    case __NR_set_robust_list:
    case __NR_membarrier:
        ret = 0;
        break;
    case __NR_prctl:
        if (a0 == VROOT_PR_SET_GPU_TABLE) {
            uintptr_t tbl = (uintptr_t)a1;
            if (tbl == 0) {
                __atomic_store_n(&g_vgpu_icd_table, 0ULL, __ATOMIC_RELEASE);
                ret = 0;
            } else if ((tbl & 7UL) != 0 || tbl >= (1ULL << 52) ||
                       vroot_vma_overlaps_protected(tbl, tbl + sizeof(struct vgpu_icd_ckpt_table))) {
                ret = -EFAULT;
            } else {
                __atomic_store_n(&g_vgpu_icd_table, tbl, __ATOMIC_RELEASE);
                ret = 0;
            }
        } else if (a0 == PR_SET_NO_NEW_PRIVS) {
            ret = vseccomp_prctl_nnp(1, a1, a2, a3, a4);
        } else if (a0 == PR_GET_NO_NEW_PRIVS) {
            ret = vseccomp_prctl_nnp(0, a1, a2, a3, a4);
        } else if (a0 == PR_GET_SECCOMP) {
            ret = vseccomp_get_mode();
        } else if (a0 == PR_SET_SECCOMP) {
            ret = vseccomp_prctl_set(a1, (void *)a2);
        } else {
            ret = svc5(__NR_prctl, a0, a1, a2, a3, a4);
        }
        break;
    case __NR_seccomp:
        ret = vseccomp_syscall((unsigned int)a0, (unsigned int)a1, (void *)a2);
        break;
    case __NR_munmap:
        ret = svc2(__NR_munmap, a0, a1);
        if (ret == 0 && a0 != 0 && a1 > 0 && g_vstate && g_vstate->anon_exec) {
            vroot_rw_invalidate_anon_range((uintptr_t)a0, (uintptr_t)a0 + (size_t)k_page_up((uintptr_t)a1));
        }
        break;
    case __NR_mprotect:
        ret = vroot_rw_handle_mprotect(a0, a1, a2);
        break;
    case __NR_mremap:
        ret = vroot_rw_handle_mremap(a0, a1, a2, a3, a4);
        break;
    case __NR_rseq:
    case 425: // __NR_io_uring_setup
        ret = -ENOSYS;
        break;

    default:
        return 0;
    }
    if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, NULL, ret);
    *ret_out = ret;
    return 1;
}

#ifndef F_SETFD
#define F_SETFD 2
#endif
#ifndef RLIMIT_NOFILE
#define RLIMIT_NOFILE 7
#endif

static int vk_is_internal_fd(int fd, int skip_dfd) {
    if (fd < 0) return 0;
    if (fd == skip_dfd) return 1;
    if (fd == vmeta_internal_fd()) return 1;
    if (ovl_is_internal_lower_fd(fd)) return 1;
    return 0;
}

static __attribute__((noinline)) long vk_validate_open_how(
    const void *u_how, size_t usize, struct vroot_open_how *out
) {
    if (!u_how) return -EFAULT;
    if (usize < VROOT_OPEN_HOW_VER0_SIZE) return -EINVAL;
    size_t max_sz = (g_page_size > 0) ? g_page_size : 4096UL;
    if (usize > max_sz) return -E2BIG;

    k_memcpy(out, u_how, sizeof(*out));
    const uint8_t *tail = (const uint8_t *)u_how;
    for (size_t i = VROOT_OPEN_HOW_VER0_SIZE; i < usize; i++) {
        if (tail[i] != 0) return -E2BIG;
    }

    if ((out->flags & ~VROOT_VALID_OPEN_FLAGS_AARCH64) != 0ULL) return -EINVAL;
    if ((out->resolve & ~VROOT_RESOLVE_ALL) != 0ULL) return -EINVAL;
    if ((out->resolve & (VROOT_RESOLVE_BENEATH | VROOT_RESOLVE_IN_ROOT)) ==
        (VROOT_RESOLVE_BENEATH | VROOT_RESOLVE_IN_ROOT)) {
        return -EINVAL;
    }
    if (out->flags & (uint64_t)O_PATH) {
        uint64_t opath_ok = (uint64_t)O_PATH | (uint64_t)O_DIRECTORY |
                            (uint64_t)O_NOFOLLOW | (uint64_t)O_CLOEXEC;
        if ((out->flags & ~opath_ok) != 0ULL) return -EINVAL;
    }
    if (out->flags & 0x400000ULL /* __O_TMPFILE */) {
        if ((out->flags & 0x404000ULL) != 0x404000ULL) return -EINVAL;
        if (out->flags & (uint64_t)O_CREAT) return -EINVAL;
        uint64_t acc = out->flags & 3ULL;
        if (acc != (uint64_t)O_WRONLY && acc != (uint64_t)O_RDWR) return -EINVAL;
    }
    int need_mode = ((out->flags & ((uint64_t)O_CREAT | 0x400000ULL)) != 0ULL);
    if (!need_mode) {
        if (out->mode != 0ULL) return -EINVAL;
    } else {
        if ((out->mode & ~07777ULL) != 0ULL) return -EINVAL;
    }
    if (out->resolve & VROOT_RESOLVE_CACHED) {
        if (out->flags & ((uint64_t)O_CREAT | (uint64_t)O_TRUNC | 0x400000ULL)) {
            return -EINVAL;
        }
        return -EAGAIN;
    }
    return 0;
}

static __attribute__((noinline)) long vk_finish_open_resolved(
    long nr, const char *raw_open_p, char *p1, size_t p1_sz, const char *gpath,
    long a2, long a3, int is_fast_path, int *need_fallback, int *early_ret
) {
    (void)p1_sz;
    long ret = -ENOSYS;
    *early_ret = 0;

    if (is_vroot_internal_sidecar(gpath)) return -EACCES;
    // POSIX: open("path/", O_CREAT) on a path with trailing slash must fail with -EISDIR!
    if ((a2 & O_CREAT) && raw_open_p) {
        size_t rl = k_strlen(raw_open_p);
        if (rl > 0 && raw_open_p[rl - 1] == '/') return -EISDIR;
    }
    // Hardware GPU device (/dev/kgsl-3d0) requires explicit --gpu opt-in!
    if (k_strcmp(gpath, "/dev/kgsl-3d0") == 0 && !(g_vstate && g_vstate->gpu)) {
        return -EACCES;
    }
    // Virtual /dev/full fallback when Android SELinux blocks host /dev/full
    if (k_strcmp(gpath, "/dev/full") == 0) {
        ret = svc4(__NR_openat, AT_FDCWD, (long)p1, a2, a3);
        if (ret == -EACCES || ret == -EPERM || ret == -ENOENT) {
            ret = vk_open_virtual_devfull(a2);
        }
        return ret;
    }
    if (is_fast_path && g_vstate && g_vstate->init_pid > 0 &&
        (k_strcmp(gpath, "/proc") == 0 || k_strcmp(gpath, "/proc/") == 0)) {
        if (need_fallback) *need_fallback = 1;
        *early_ret = 1;
        return 0;
    }
    // Virtual /proc PID namespace access check & synthetic files (/proc/stat, /proc/<pid>/stat, status, hostname)
    if (k_strncmp(gpath, "/proc", 5) == 0) {
        if (g_vstate && g_vstate->init_pid > 0) {
            int vprc = vproc_check_guest_path(gpath);
            if (vprc < 0) return vprc;
        }
        int vfd = vproc_try_open_virtual(gpath, p1, a2);
        if (vfd >= 0) return vfd;
        if (g_vstate && g_vstate->sandbox && vproc_is_maps_path(gpath)) return -EACCES;
    }
    // On Android PTYs, opening /proc/self/fd/0..2 by path can fail with EACCES under SELinux;
    // duping the fd directly always works on both PTY and pipes!
    if (k_strcmp(p1, "/proc/self/fd/0") == 0 ||
        k_strcmp(p1, "/proc/self/fd/1") == 0 ||
        k_strcmp(p1, "/proc/self/fd/2") == 0) {
        int src_fd = p1[14] - '0';
        int cmd = (a2 & O_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD;
        ret = svc3(__NR_fcntl, src_fd, cmd, 0);
        if (ret >= 0 && ret < CKPT_STAGE_FD_BASE) vofd_dup(src_fd, (int)ret);
        if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, p1, ret);
        *early_ret = 1;
        return ret;
    }
    if (((a2 & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) && vk_is_ro_guest(gpath)) {
        return -EROFS;
    }
    if (g_dedup_dir_len > 0 && !(g_upper_len > 0 && is_overlay_path(gpath)) &&
        ((a2 & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) &&
        k_strncmp(p1, g_dedup_dir, g_dedup_dir_len) == 0 &&
        (p1[g_dedup_dir_len] == '\0' || p1[g_dedup_dir_len] == '/')) {
        return -EROFS;
    }
    if (g_upper_len > 0 && is_overlay_path(gpath)) {
        char up[MAX_PATH], lo[MAX_PATH];
        ovl_join(g_upper, g_upper_len, gpath, up, sizeof(up));
        int want_write = (a2 & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0;
        if (want_write) {
            struct stat ust, lst;
            int up_ex = ovl_lstat_exists(up, &ust);
            int lo_ex = 0;
            if (!up_ex && !ovl_is_hidden_lower(gpath)) {
                ovl_join(g_rootfs, g_rootfs_len, gpath, lo, sizeof(lo));
                lo_ex = ovl_lstat_exists(lo, &lst);
            }
            if ((a2 & O_CREAT) && (a2 & O_EXCL) && (up_ex || lo_ex)) {
                return -EEXIST;
            }
            if (!up_ex) {
                if (lo_ex) {
                    int skip_data = ((a2 & O_TRUNC) != 0) && ((a2 & O_APPEND) == 0);
                    int cu = ovl_copy_up(gpath, skip_data);
                    if (cu < 0) return cu;
                } else if (a2 & O_CREAT) {
                    if (!ovl_parent_exists(gpath)) return -ENOENT;
                    ovl_mkdir_parents(up);
                }
            }
            int clear_wh = !up_ex;
            if ((up_ex && S_ISFIFO(ust.st_mode)) || !vmeta_is_writable_ready()) {
                if (up_ex && vmeta_has_hl()) {
                    uint64_t hl_ino = vmeta_hl_lookup_path(gpath);
                    if (hl_ino != 0) ovl_hl_backing_path(hl_ino, up, sizeof(up));
                }
                ret = svc4(__NR_openat, AT_FDCWD, (long)up, a2, a3);
            } else {
                int cleared_race = 0;
                ret = vk_ovl_open_write_locked(gpath, up, sizeof(up), a2, a3, &cleared_race);
                if (cleared_race) clear_wh = 1;
            }
            if (ret >= 0 && clear_wh) {
                // H-10: Clear whiteout ONLY after openat(O_CREAT) succeeds!
                if (a2 & O_CREAT) ovl_clear_whiteout(gpath);
                ovl_bump_gen();
            }
        } else {
            int is_vhl = ovl_is_host_vhl_path(p1);
            int in_up = (k_strcmp(p1, up) == 0);
            int use_locked = 0;
            if (vmeta_is_writable_ready() && !(a2 & O_DIRECTORY)) {
                if (is_vhl) {
                    use_locked = 1;
                } else if (in_up && vmeta_has_hl()) {
                    struct stat rust;
                    if (ovl_lstat_exists(up, &rust) && S_ISREG(rust.st_mode)) use_locked = 1;
                }
            }
            if (use_locked) {
                ret = vk_ovl_open_read_locked(gpath, p1, up, sizeof(up), a2, a3);
            } else {
                ret = svc4(__NR_openat, AT_FDCWD, (long)p1, a2, a3);
                if ((ret >= 0 || ret == -ENOENT) && in_up && !(a2 & O_DIRECTORY) &&
                    vmeta_is_writable_ready() && (vmeta_has_hl() || vmeta_hl_is_locked())) {
                    int need_reopen = (ret == -ENOENT);
                    if (!need_reopen && ret >= 0) {
                        struct stat ost;
                        if (svc2(__NR_fstat, ret, (long)&ost) == 0 && S_ISREG(ost.st_mode)) {
                            need_reopen = 1;
                        }
                    }
                    if (need_reopen) {
                        if (ret >= 0) svc1(__NR_close, ret);
                        ret = vk_ovl_open_read_locked(gpath, p1, up, sizeof(up), a2, a3);
                    }
                }
            }
        }
        if (ret >= 0 && !want_write) {
            int in_upper = (k_strcmp(p1, up) == 0);
            int has_bind = ovl_has_child_bind(gpath);
            if (in_upper || has_bind) {
                struct stat ost;
                if (svc2(__NR_fstat, ret, (long)&ost) == 0 && S_ISDIR(ost.st_mode)) {
                    int open_lower = 0;
                    if (in_upper) {
                        struct stat ust;
                        if (ovl_lstat_exists(up, &ust) && S_ISDIR(ust.st_mode)) open_lower = 1;
                    }
                    if (open_lower || has_bind) {
                        if (is_fast_path) {
                            svc1(__NR_close, ret);
                            if (need_fallback) *need_fallback = 1;
                            *early_ret = 1;
                            return 0;
                        }
                        ovl_dir_track((int)ret, gpath, open_lower);
                    }
                }
            }
        }
        return ret;
    }

    ret = svc4(__NR_openat, AT_FDCWD, (long)p1, a2, a3);
    if (ret >= 0 && g_vstate && g_vstate->init_pid > 0 &&
        (k_strcmp(gpath, "/proc") == 0 || k_strcmp(gpath, "/proc/") == 0)) {
        vproc_dir_track_kind((int)ret, VPROC_DIR_ROOT);
    } else if (ret >= 0 && k_strncmp(gpath, "/proc/", 6) == 0) {
        const char *pp = gpath + 6;
        const char *psl = NULL;
        for (size_t pi = 0; pp[pi]; pi++) {
            if (pp[pi] == '/') { psl = pp + pi; break; }
        }
        if (psl && (k_strcmp(psl, "/task") == 0 || k_strcmp(psl, "/task/") == 0)) {
            size_t plen = (size_t)(psl - pp);
            int is_my_task = ((plen == 4 && k_strncmp(pp, "self", 4) == 0) ||
                              (plen == 11 && k_strncmp(pp, "thread-self", 11) == 0));
            if (!is_my_task && plen > 0 && pp[0] >= '0' && pp[0] <= '9') {
                int32_t qpid = (int32_t)k_atou(pp);
                if (qpid == vtid_main_vtid() || qpid == vtid_main_host_tid()) is_my_task = 1;
            }
            if (is_my_task) vproc_dir_track_kind((int)ret, VPROC_DIR_TASK);
        }
    } else if (ret >= 0 && ovl_has_child_bind(gpath)) {
        struct stat ost;
        if (svc2(__NR_fstat, ret, (long)&ost) == 0 && S_ISDIR(ost.st_mode)) {
            if (is_fast_path) {
                svc1(__NR_close, ret);
                if (need_fallback) *need_fallback = 1;
                *early_ret = 1;
                return 0;
            }
            ovl_dir_track((int)ret, gpath, 0);
        }
    }
    return ret;
}

static __attribute__((noinline)) long vk_handle_close_range(
    uint32_t first, uint32_t last, uint32_t flags
) {
    if (first > last) return -EINVAL;
    if ((flags & ~(VROOT_CLOSE_RANGE_UNSHARE | VROOT_CLOSE_RANGE_CLOEXEC)) != 0U) return -EINVAL;

    if (flags & VROOT_CLOSE_RANGE_UNSHARE) {
        // Ask the kernel to unshare the FD table without closing anything if >= 5.9 supports it;
        // on < 5.9 (-ENOSYS), proceed conservatively within the current task's FD table.
        (void)svc3(__NR_close_range, 0x7FFFFFFEU, 0x7FFFFFFEU, VROOT_CLOSE_RANGE_UNSHARE);
    }

    int cloexec_only = (flags & VROOT_CLOSE_RANGE_CLOEXEC) != 0U;
    int procfd_ok = 1;
    for (int pass = 0; pass < 512; pass++) {
        int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/fd",
                            O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd < 0) {
            procfd_ok = 0;
            break;
        }
        int batch[128];
        int cnt = 0;
        char dbuf[1024];
        for (;;) {
            long n = svc3(__NR_getdents64, dfd, (long)dbuf, (long)sizeof(dbuf));
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(dbuf + pos);
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    uint64_t ufd = k_atou(d->d_name);
                    if (ufd <= 0x7FFFFFFFULL) {
                        int fd = (int)ufd;
                        uint32_t u32 = (uint32_t)fd;
                        if (u32 >= first && u32 <= last && !vk_is_internal_fd(fd, dfd)) {
                            if (cloexec_only) {
                                long fdf = svc2(__NR_fcntl, fd, F_GETFD);
                                if (fdf >= 0 && (fdf & FD_CLOEXEC) == 0) {
                                    if (cnt < 128) batch[cnt++] = fd;
                                }
                            } else {
                                if (cnt < 128) batch[cnt++] = fd;
                            }
                        }
                    }
                }
                pos += d->d_reclen;
            }
            if (cnt >= 128) break;
        }
        svc1(__NR_close, dfd);
        if (cnt == 0) break;
        for (int i = 0; i < cnt; i++) {
            int fd = batch[i];
            if (cloexec_only) {
                (void)svc3(__NR_fcntl, fd, F_SETFD, FD_CLOEXEC);
                vopath_sym_set_cloexec(fd, 1);
            } else {
                vproc_dir_close(fd);
                ovl_dir_close_slot(fd);
                vopath_sym_clear(fd);
                if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0) {
                    devfull_fd_clear(fd);
                }
                if (svc1(__NR_close, fd) == 0) vofd_clear((int)fd);
            }
        }
        if (cnt < 128) break;
    }

    if (!procfd_ok) {
        struct { uint64_t cur; uint64_t max; } rl = { 1024ULL, 1024ULL };
        (void)svc4(__NR_prlimit64, 0, RLIMIT_NOFILE, 0, (long)&rl);
        uint32_t cap = (rl.cur > 0ULL && rl.cur <= 65536ULL) ? (uint32_t)rl.cur : 65536U;
        uint32_t hi = (last < cap) ? last : cap;
        for (uint32_t ufd = first; ufd <= hi; ufd++) {
            int fd = (int)ufd;
            if (vk_is_internal_fd(fd, -1)) continue;
            if (cloexec_only) {
                long fdf = svc2(__NR_fcntl, fd, F_GETFD);
                if (fdf >= 0 && (fdf & FD_CLOEXEC) == 0) {
                    (void)svc3(__NR_fcntl, fd, F_SETFD, FD_CLOEXEC);
                }
            } else {
                if (svc2(__NR_fcntl, fd, F_GETFD) >= 0) {
                    vproc_dir_close(fd);
                    ovl_dir_close_slot(fd);
                    if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0) {
                        devfull_fd_clear(fd);
                    }
                    if (svc1(__NR_close, fd) == 0) vofd_clear(fd);
                }
            }
        }
    }
    return 0;
}

static __attribute__((noinline)) int vk_ops_fs_read_fd(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5,
    int is_fast_path, int *need_fallback, long *ret_out
) {
    (void)a5;
    long ret = -ENOSYS;
    char p1[MAX_PATH];
    p1[0] = '\0';
    switch (nr) {
    case __NR_openat: {
        if (is_fast_path && (a2 & O_DIRECTORY)) {
            if (need_fallback) *need_fallback = 1;
            { *ret_out = 0; return 1; }
        }
        // H-12: POSIX requires O_CREAT|O_EXCL not to follow a dangling symlink!
        int follow = !((a2 & O_NOFOLLOW) != 0 || ((a2 & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)));
        char gpath[MAX_PATH];
        const char *raw_open_p = (const char *)a1;
        int rc = resolve_path((int)a0, raw_open_p, p1, sizeof(p1), gpath, sizeof(gpath), follow);
        if (rc < 0) { ret = rc; break; }
        int early_ret = 0;
        ret = vk_finish_open_resolved(nr, raw_open_p, p1, sizeof(p1), gpath, a2, a3,
                                      is_fast_path, need_fallback, &early_ret);
        if (early_ret) { *ret_out = ret; return 1; }
        if (ret == -EBADF && (a2 & (O_PATH | O_NOFOLLOW)) == (O_PATH | O_NOFOLLOW) &&
            g_vstate && g_vstate->sandbox) {
            if (is_fast_path) {
                if (need_fallback) *need_fallback = 1;
                { *ret_out = 0; return 1; }
            }
            ret = vopath_sym_open(gpath, p1, a2);
        }
        if (ret >= 0 && ret < CKPT_STAGE_FD_BASE) vofd_assign_new((int)ret);
        break;
    }
    case __NR_openat2: {
        struct vroot_open_how how;
        long vrc = vk_validate_open_how((const void *)a2, (size_t)a3, &how);
        if (vrc < 0) { ret = vrc; break; }
        if (is_fast_path && (how.flags & (uint64_t)O_DIRECTORY)) {
            if (need_fallback) *need_fallback = 1;
            { *ret_out = 0; return 1; }
        }
        int follow = !((how.flags & (uint64_t)O_NOFOLLOW) != 0ULL ||
                       ((how.flags & (uint64_t)(O_CREAT | O_EXCL)) == (uint64_t)(O_CREAT | O_EXCL)));
        char gpath[MAX_PATH];
        const char *raw_open_p = (const char *)a1;
        int rc = resolve_path_openat2((int)a0, raw_open_p, how.resolve,
                                      p1, sizeof(p1), gpath, sizeof(gpath), follow);
        if (rc < 0) { ret = rc; break; }
        long open_flags = (long)how.flags;
        if (how.resolve & VROOT_RESOLVE_NO_SYMLINKS) open_flags |= O_NOFOLLOW;
        int early_ret = 0;
        ret = vk_finish_open_resolved(nr, raw_open_p, p1, sizeof(p1), gpath,
                                      open_flags, (long)how.mode,
                                      is_fast_path, need_fallback, &early_ret);
        if (early_ret) { *ret_out = ret; return 1; }
        if (ret == -EBADF && (open_flags & (O_PATH | O_NOFOLLOW)) == (O_PATH | O_NOFOLLOW) &&
            g_vstate && g_vstate->sandbox) {
            if (is_fast_path) {
                if (need_fallback) *need_fallback = 1;
                { *ret_out = 0; return 1; }
            }
            ret = vopath_sym_open(gpath, p1, open_flags);
        }
        if (ret >= 0 && ret < CKPT_STAGE_FD_BASE) vofd_assign_new((int)ret);
        break;
    }
    case __NR_close_range:
        if (is_fast_path) {
            if (need_fallback) *need_fallback = 1;
            { *ret_out = 0; return 1; }
        }
        ret = vk_handle_close_range((uint32_t)a0, (uint32_t)a1, (uint32_t)a2);
        break;
    case __NR_getdents64: {
        if (is_fast_path) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
        ret = vk_handle_getdents64(a0, a1, a2);
        break;
    }
    case __NR_lseek: {
        if (a1 == 0 && a2 == SEEK_SET && __atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) > 0) {
            if (is_fast_path) { if (need_fallback) *need_fallback = 1; { *ret_out = 0; return 1; } }
            uint64_t _sm_1374; k_lock_shield(&g_ovl_lock, &_sm_1374);
            for (int i = 0; i < MAX_OVL_DIRS; i++) {
                if (g_ovl_dirs[i].in_use && g_ovl_dirs[i].fd == (int)a0) {
                    if (g_ovl_dirs[i].lower_fd >= 0) {
                        svc1(__NR_close, g_ovl_dirs[i].lower_fd);
                        g_ovl_dirs[i].lower_fd = -1;
                    }
                    g_ovl_dirs[i].phase = 0;
                    g_ovl_dirs[i].bind_idx = 0;
                    g_ovl_dirs[i].seen_count = 0;
                    // H-10: Clear seen_ext hash table on rewinddir so >2048-entry lower dirs aren't dropped!
                    if (g_ovl_dirs[i].seen_ext && g_ovl_dirs[i].seen_cap > 0) {
                        k_memset(g_ovl_dirs[i].seen_ext, 0, (size_t)g_ovl_dirs[i].seen_cap * sizeof(uint64_t));
                    }
                    break;
                }
            }
            k_unlock_shield(&g_ovl_lock, _sm_1374);
        }
        ret = svc3(__NR_lseek, a0, a1, a2);
        break;
    }
    case __NR_close:
        if (is_fast_path && (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) > 0 ||
                             vproc_dir_is_tracked((int)a0) ||
                             __atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0 ||
                             __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0)) {
            if (need_fallback) *need_fallback = 1;
            { *ret_out = 0; return 1; }
        }
        if (!is_fast_path) {
            vproc_dir_close((int)a0);
            ovl_dir_close_slot((int)a0);
            vopath_sym_clear((int)a0);
            if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0) {
                devfull_fd_clear((int)a0);
            }
        }
        ret = svc1(__NR_close, a0);
        if (ret == 0) vofd_clear((int)a0);
        break;
    case __NR_write:
    case __NR_writev:
    case __NR_pwrite64:
    case __NR_pwritev:
    case __NR_pwritev2:
        if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0 && devfull_fd_is_set((int)a0)) {
            ret = -ENOSPC;
            break;
        }
        ret = svc6(nr, a0, a1, a2, a3, a4, a5);
        break;
    case __NR_dup:
        ret = svc1(__NR_dup, a0);
        if (ret >= 0) {
            vofd_dup((int)a0, (int)ret);
            if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0 && devfull_fd_is_set((int)a0)) {
                devfull_fd_set((int)ret);
            }
            if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0) {
                vopath_sym_dup((int)a0, (int)ret, 1, 0);
            }
            if (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) > 0) {
                ovl_dir_dup_slot((int)a0, (int)ret);
            }
            vproc_dir_dup_slot((int)a0, (int)ret);
        }
        break;
    case __NR_dup3:
        ret = svc3(__NR_dup3, a0, a1, a2);
        if (ret >= 0) {
            vofd_dup((int)a0, (int)ret);
            if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0) {
                if (devfull_fd_is_set((int)a0)) devfull_fd_set((int)ret);
                else devfull_fd_clear((int)ret);
            }
            if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0) {
                vopath_sym_dup((int)a0, (int)ret, 1, (a2 & O_CLOEXEC) != 0);
            }
            if (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) > 0) {
                ovl_dir_dup_slot((int)a0, (int)ret);
            }
            vproc_dir_dup_slot((int)a0, (int)ret);
        }
        break;
    case __NR_fcntl:
        ret = svc3(__NR_fcntl, a0, a1, a2);
        if (ret >= 0 && a1 == F_SETFD && __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0) {
            vopath_sym_set_cloexec((int)a0, (a2 & FD_CLOEXEC) != 0);
        }
        if (ret >= 0 && (a1 == F_DUPFD || a1 == F_DUPFD_CLOEXEC)) {
            vofd_dup((int)a0, (int)ret);
            if (__atomic_load_n(&g_devfull_active, __ATOMIC_ACQUIRE) > 0 && devfull_fd_is_set((int)a0)) {
                devfull_fd_set((int)ret);
            }
            if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0) {
                vopath_sym_dup((int)a0, (int)ret, 1, a1 == F_DUPFD_CLOEXEC);
            }
            if (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) > 0) {
                ovl_dir_dup_slot((int)a0, (int)ret);
            }
            vproc_dir_dup_slot((int)a0, (int)ret);
        }
        break;
    case __NR_faccessat:
    case __NR_faccessat2: {
        // Android seccomp blocks faccessat2 (439); polyfill via faccessat (48)!
        int follow = (nr == __NR_faccessat2) ? !((a3 & AT_SYMLINK_NOFOLLOW) != 0) : 1;
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), follow);
        if (rc == 0 && is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
        if (rc == 0) rc = vproc_check_guest_path(gpath);
        ret = (rc < 0) ? rc : svc_no_eintr3(__NR_faccessat, AT_FDCWD, (long)p1, a2);
        if (ret == -EACCES && k_strcmp(gpath, "/proc/stat") == 0 && (a2 & (W_OK | X_OK)) == 0) {
            ret = 0;
        }
        if (ret == -EACCES && (a2 & X_OK) && g_vstate && g_vstate->anon_exec) {
            struct stat ast;
            if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&ast,
                              follow ? 0 : AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(ast.st_mode)) {
                apply_vmeta_stat(gpath, &ast);
                if ((ast.st_mode & 0111) != 0 &&
                    ((a2 & ~X_OK) == 0 || svc_no_eintr3(__NR_faccessat, AT_FDCWD, (long)p1, a2 & ~X_OK) == 0)) {
                    ret = 0;
                }
            }
        }
        break;
    }
    case __NR_newfstatat: {
        char gpath[MAX_PATH];
        gpath[0] = '\0';
        if ((a3 & AT_EMPTY_PATH) && (!a1 || ((const char *)a1)[0] == '\0')) {
            if (a2 && __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0 &&
                vopath_sym_get_stat((int)a0, (struct stat *)a2)) {
                ret = 0;
                break;
            }
            ret = svc_no_eintr4(__NR_newfstatat, a0, a1, a2, a3);
            if (ret == 0 && a2) {
                struct stat *st = (struct stat *)a2;
                if (vmeta_has_entries() || vmeta_ever_had_hl() || (S_ISREG(st->st_mode) && st->st_size == 0)) {
                    (void)get_dirfd_guest_path((int)a0, gpath, sizeof(gpath));
                }
            }
        } else {
            int follow = !((a3 & AT_SYMLINK_NOFOLLOW) != 0);
            int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), follow);
            if (rc == 0 && is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
            if (rc == 0) rc = vproc_check_guest_path(gpath);
            ret = (rc < 0) ? rc : svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, a2, a3);
        }
        if (ret == -EACCES && a2 && k_strcmp(gpath, "/proc/stat") == 0) {
            struct stat *st = (struct stat *)a2;
            k_memset(st, 0, sizeof(*st));
            st->st_mode = S_IFREG | 0444;
            st->st_nlink = 1;
            st->st_blksize = 4096;
            ret = 0;
        }
        if (ret == 0 && a2) {
            struct stat *st = (struct stat *)a2;
            apply_vmeta_stat(gpath, st);
            if (S_ISREG(st->st_mode) && st->st_size == 0 && gpath[0] && vunix_is_socket_placeholder(gpath)) {
                st->st_mode = (st->st_mode & ~S_IFMT) | S_IFSOCK;
            }
        }
        break;
    }
    case __NR_fstat:
        if (a1 && __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0 &&
            vopath_sym_get_stat((int)a0, (struct stat *)a1)) {
            ret = 0;
            break;
        }
        ret = svc2(__NR_fstat, a0, a1);
        if (ret == 0 && a1) {
            struct stat *st = (struct stat *)a1;
            char gpath[MAX_PATH];
            gpath[0] = '\0';
            if (vmeta_has_entries() || vmeta_ever_had_hl() || (S_ISREG(st->st_mode) && st->st_size == 0)) {
                (void)get_dirfd_guest_path((int)a0, gpath, sizeof(gpath));
            }
            apply_vmeta_stat(gpath, st);
            if (S_ISREG(st->st_mode) && st->st_size == 0 && gpath[0] && vunix_is_socket_placeholder(gpath)) {
                st->st_mode = (st->st_mode & ~S_IFMT) | S_IFSOCK;
            }
        }
        break;
    case __NR_statx: {
        char gpath[MAX_PATH];
        gpath[0] = '\0';
        if ((a2 & AT_EMPTY_PATH) && (!a1 || ((const char *)a1)[0] == '\0')) {
            if (a4 && __atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0) {
                struct stat vst;
                if (vopath_sym_get_stat((int)a0, &vst)) {
                    struct statx *sx = (struct statx *)a4;
                    k_memset(sx, 0, sizeof(*sx));
                    sx->stx_mask = 0x000007ffU;
                    sx->stx_blksize = (uint32_t)vst.st_blksize;
                    sx->stx_nlink = (uint32_t)vst.st_nlink;
                    sx->stx_uid = vst.st_uid;
                    sx->stx_gid = vst.st_gid;
                    sx->stx_mode = (uint16_t)vst.st_mode;
                    sx->stx_ino = (uint64_t)vst.st_ino;
                    sx->stx_size = (uint64_t)vst.st_size;
                    sx->stx_blocks = (uint64_t)vst.st_blocks;
                    ret = 0;
                    break;
                }
            }
            ret = svc_no_eintr5(__NR_statx, a0, a1, a2, a3, a4);
            if (ret == 0 && a4) {
                struct statx *sx = (struct statx *)a4;
                if (vmeta_has_entries() || vmeta_ever_had_hl() || (S_ISREG(sx->stx_mode) && sx->stx_size == 0)) {
                    (void)get_dirfd_guest_path((int)a0, gpath, sizeof(gpath));
                }
            }
        } else {
            int follow = !((a2 & AT_SYMLINK_NOFOLLOW) != 0);
            int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), follow);
            if (rc == 0 && is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
            if (rc == 0) rc = vproc_check_guest_path(gpath);
            ret = (rc < 0) ? rc : svc_no_eintr5(__NR_statx, AT_FDCWD, (long)p1, a2, a3, a4);
        }
        if (ret == -EACCES && a4 && k_strcmp(gpath, "/proc/stat") == 0) {
            struct statx *sx = (struct statx *)a4;
            k_memset(sx, 0, sizeof(*sx));
            sx->stx_mask = 0x000007ffU; // STATX_BASIC_STATS
            sx->stx_blksize = 4096;
            sx->stx_nlink = 1;
            sx->stx_mode = S_IFREG | 0444;
            ret = 0;
        }
        if (ret == 0 && a4) {
            struct statx *sx = (struct statx *)a4;
            apply_vmeta_statx(gpath, sx);
            if (S_ISREG(sx->stx_mode) && sx->stx_size == 0 && gpath[0] && vunix_is_socket_placeholder(gpath)) {
                sx->stx_mode = (uint16_t)((sx->stx_mode & ~S_IFMT) | S_IFSOCK);
            }
        }
        break;
    }
    case __NR_readlinkat: {
        const char *in = (const char *)a1;
        if ((ssize_t)a3 <= 0) { ret = -EINVAL; break; }
        if (in && in[0] == '\0') {
            long vr = 0;
            if (vopath_sym_readlink((int)a0, (char *)a2, (size_t)a3, &vr)) {
                ret = vr;
                break;
            }
            char tmp[MAX_PATH];
            long n = svc_no_eintr4(__NR_readlinkat, a0, (long)"", (long)tmp, sizeof(tmp) - 1);
            if (n < 0) { ret = n; break; }
            tmp[n] = '\0';
            if (g_dedup_dir_len > 0 && ovl_parse_dedup_target(tmp, (size_t)n, NULL, 0)) {
                ret = -EINVAL;
                break;
            }
            char out[MAX_PATH];
            host_to_guest(tmp, out, sizeof(out));
            if (is_vroot_hl_path(out)) { ret = -EACCES; break; }
            size_t olen = k_strlen(out);
            if (olen > (size_t)a3) olen = (size_t)a3;
            k_memcpy((void *)a2, out, olen);
            ret = (long)olen;
            break;
        }
        {
            long ex_pid = 0;
            int ex_self = 0;
            if (vk_parse_proc_exe_path(in, &ex_pid, &ex_self)) {
                ret = vk_readlink_proc_exe(ex_pid, ex_self, (char *)a2, (size_t)a3);
                break;
            }
            if (in && (int)a0 >= 0 && in[0] != '/' && k_strcmp(in, "exe") == 0) {
                char dg[MAX_PATH];
                if (get_dirfd_guest_path((int)a0, dg, sizeof(dg)) && k_strncmp(dg, "/proc/", 6) == 0) {
                    char joined[MAX_PATH];
                    size_t dl = k_strlen(dg);
                    if (dl + 5 < sizeof(joined)) {
                        k_memcpy(joined, dg, dl);
                        k_memcpy(joined + dl, "/exe", 5);
                        if (vk_parse_proc_exe_path(joined, &ex_pid, &ex_self)) {
                            ret = vk_readlink_proc_exe(ex_pid, ex_self, (char *)a2, (size_t)a3);
                            break;
                        }
                    }
                }
            }
        }
        if (in && (k_strcmp(in, "/proc/self") == 0 || k_strcmp(in, "/proc/thread-self") == 0) &&
            g_vstate && g_vstate->init_pid > 0 && svc1(__NR_getpid, 0) == (long)g_vstate->init_pid) {
            if (a3 > 0) ((char *)a2)[0] = '1';
            ret = (a3 > 0) ? 1 : 0;
            break;
        }
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a0, in, p1, sizeof(p1), gpath, sizeof(gpath), 0);
        if (rc == 0) {
            long ex_pid = 0;
            int ex_self = 0;
            if (vk_parse_proc_exe_path(gpath, &ex_pid, &ex_self)) {
                ret = vk_readlink_proc_exe(ex_pid, ex_self, (char *)a2, (size_t)a3);
                break;
            }
        }
        if (rc == 0 && is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
        if (rc == 0) rc = vproc_check_guest_path(gpath);
        if (rc < 0) { ret = rc; break; }
        char tmp[MAX_PATH];
        long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)p1, (long)tmp, sizeof(tmp) - 1);
        if (n < 0) { ret = n; break; }
        tmp[n] = '\0';
        char out[MAX_PATH];
        host_to_guest(tmp, out, sizeof(out));
        size_t olen = k_strlen(out);
        if (olen > (size_t)a3) olen = (size_t)a3;
        k_memcpy((void *)a2, out, olen);
        ret = (long)olen;
        break;
    }

    case __NR_statfs: {
        char gpath[MAX_PATH];
        int rc = resolve_path(AT_FDCWD, (const char *)a0, p1, sizeof(p1), gpath, sizeof(gpath), 1);
        if (rc == 0 && is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
        ret = (rc < 0) ? rc : svc_no_eintr2(__NR_statfs, (long)p1, a1);
        if (ret == 0 && a1) {
            if (g_upper_len > 0 && is_overlay_path(gpath)) {
                (void)svc_no_eintr2(__NR_statfs, (long)g_upper, a1);
            }
            if (vk_is_ro_guest(gpath)) {
                ((struct statfs *)(uintptr_t)a1)->f_flags |= ST_RDONLY;
            }
        }
        break;
    }
    case __NR_fstatfs: {
        ret = svc2(__NR_fstatfs, a0, a1);
        if (ret == 0 && a1) {
            char gpath[MAX_PATH];
            gpath[0] = '\0';
            if (get_dirfd_guest_path((int)a0, gpath, sizeof(gpath))) {
                if (g_upper_len > 0 && is_overlay_path(gpath)) {
                    (void)svc_no_eintr2(__NR_statfs, (long)g_upper, a1);
                }
                if (vk_is_ro_guest(gpath)) {
                    ((struct statfs *)(uintptr_t)a1)->f_flags |= ST_RDONLY;
                }
            }
        }
        break;
    }
    case __NR_chdir: {
        char gpath[MAX_PATH];
        int rc = resolve_path(AT_FDCWD, (const char *)a0, p1, sizeof(p1), gpath, sizeof(gpath), 1);
        if (rc == 0 && is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
        ret = (rc < 0) ? rc : k_chdir_path(p1);
        break;
    }
    case __NR_getcwd: {
        char host_cwd[MAX_PATH], guest_cwd[MAX_PATH];
        long r2 = svc2(__NR_getcwd, (long)host_cwd, sizeof(host_cwd));
        if (r2 < 0) { ret = r2; break; }
        host_to_guest(host_cwd, guest_cwd, sizeof(guest_cwd));
        size_t l = k_strlen(guest_cwd) + 1;
        if (l > (size_t)a1) { ret = -ERANGE; break; }
        k_memcpy((void *)a0, guest_cwd, l);
        ret = (long)l;
        break;
    }

    // --- Networking: IPv4 + IPv6 port map + AF_UNIX short-path remap! ---
    default:
        return 0;
    }
    if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, p1, ret);
    *ret_out = ret;
    return 1;
}

// Returns:
//   1  -> Fast Mode lower-layer overlay FD was copied up; up_out holds upper host path & gp_out holds guest path
//   2  -> Fast Mode lower-layer overlay FD is already whited-out (hidden lower): caller must NOT mutate host rootfs
//   0  -> Not a Fast Mode lower-layer overlay FD (upper, unlinked, memfd, bind, or --sandbox)
//  <0  -> Negative errno (-EROFS, -EBADF, etc.)
static __attribute__((noinline)) int vk_fd_prepare_lower_copyup(
    int fd, char *up_out, size_t usz, char *gp_out, size_t gsz, int *has_gp_out)
{
    *has_gp_out = 0;
    gp_out[0] = '\0';
    up_out[0] = '\0';
    if (fd < 0) return 0;

    char fdpath[64], host_p[MAX_PATH];
    k_strlcpy(fdpath, "/proc/self/fd/", sizeof(fdpath));
    k_utoa((unsigned long)(unsigned int)fd, fdpath + k_strlen(fdpath));
    long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)fdpath, (long)host_p, sizeof(host_p) - 1);
    if (n <= 0) return 0;
    host_p[n] = '\0';

    int is_deleted = (n > 10 && k_strcmp(host_p + n - 10, " (deleted)") == 0);
    if (!is_deleted && host_to_guest(host_p, gp_out, gsz)) {
        *has_gp_out = 1;
        if (vk_is_ro_guest(gp_out)) return -EROFS;
    }

    if (!(g_vstate && g_vstate->sandbox) && g_upper_len > 0 && g_rootfs_len > 0 &&
        !is_deleted && *has_gp_out && is_overlay_path(gp_out) &&
        k_strncmp(host_p, g_rootfs, g_rootfs_len) == 0 &&
        (host_p[g_rootfs_len] == '/' || host_p[g_rootfs_len] == '\0')) {
        long fl = svc3(__NR_fcntl, fd, F_GETFL, 0);
        if (fl < 0) return (int)fl;
        if (fl & O_PATH) return -EBADF;
        uint64_t hl_ino = vmeta_has_hl() ? vmeta_hl_lookup_path(gp_out) : 0;
        if (hl_ino != 0) {
            ovl_hl_backing_path(hl_ino, up_out, usz);
            return 1;
        }
        int cu = ovl_copy_up(gp_out, 0);
        if (cu == -ENOENT) return 2;
        if (cu < 0) return cu;
        ovl_join(g_upper, g_upper_len, gp_out, up_out, usz);
        return 1;
    }
    return 0;
}

static __attribute__((noinline)) long vk_fd_fchmod(int fd, long raw_mode) {
    if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0 && vopath_sym_get_stat(fd, NULL)) {
        return -EBADF;
    }
    char gpath[MAX_PATH], up_p[MAX_PATH];
    int has_gp = 0;
    int cr = vk_fd_prepare_lower_copyup(fd, up_p, sizeof(up_p), gpath, sizeof(gpath), &has_gp);
    if (cr < 0) return cr;
    if (cr == 2) {
        if (has_gp) vmeta_set_mode(gpath, (uint32_t)(raw_mode & 07777));
        return 0;
    }
    long mode = (raw_mode & 0777) | 0600;
    long ret = (cr == 1)
        ? svc_no_eintr4(__NR_fchmodat, AT_FDCWD, (long)up_p, mode, 0)
        : svc2(__NR_fchmod, fd, mode);
    if (ret == -EPERM) ret = 0;
    if (ret == 0 && has_gp) {
        vmeta_set_mode(gpath, (uint32_t)(raw_mode & 07777));
    }
    return ret;
}

static __attribute__((noinline)) long vk_fd_utimensat(int fd, long ts_ptr, long flags) {
    if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0 && vopath_sym_get_stat(fd, NULL)) {
        return -EBADF;
    }
    if (flags != 0) return -EINVAL;
    char gpath[MAX_PATH], up_p[MAX_PATH];
    int has_gp = 0;
    int cr = vk_fd_prepare_lower_copyup(fd, up_p, sizeof(up_p), gpath, sizeof(gpath), &has_gp);
    if (cr < 0) return cr;
    if (cr == 2) return 0;
    if (cr == 1) return svc_no_eintr4(__NR_utimensat, AT_FDCWD, (long)up_p, ts_ptr, 0);
    return svc_no_eintr4(__NR_utimensat, fd, 0, ts_ptr, flags);
}

static __attribute__((noinline)) int vk_ops_fs_mutate(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5, long *ret_out
) {
    (void)a5;
    long ret = -ENOSYS;
    char p1[MAX_PATH], p2[MAX_PATH];
    p1[0] = '\0';
    p2[0] = '\0';
    switch (nr) {
    case __NR_mkdirat: {
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), 0);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_internal_sidecar(gpath)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            char up[MAX_PATH], lo[MAX_PATH];
            ovl_join(g_upper, g_upper_len, gpath, up, sizeof(up));
            ovl_join(g_rootfs, g_rootfs_len, gpath, lo, sizeof(lo));
            if (ovl_lstat_exists(up, NULL)) { ret = -EEXIST; break; }
            int hidden = ovl_is_hidden_lower(gpath);
            struct stat lst;
            int lo_ex = ovl_lstat_exists(lo, &lst);
            if (!hidden && lo_ex) { ret = -EEXIST; break; }
            if (!ovl_parent_exists(gpath)) { ret = -ENOENT; break; }
            ovl_mkdir_parents(up);
            ret = svc_no_eintr3(__NR_mkdirat, AT_FDCWD, (long)up, a2 | 0700);
            if (ret == 0) {
                ovl_clear_whiteout(gpath);
                if (lo_ex && S_ISDIR(lst.st_mode)) ovl_mark_opaque(gpath);
                else ovl_bump_gen();
            }
            break;
        }
        ret = svc_no_eintr3(__NR_mkdirat, AT_FDCWD, (long)p1, a2 | 0700);
        if (ret == 0) ovl_bump_gen();
        break;
    }
    case __NR_unlinkat: {
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), 0);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_internal_sidecar(gpath)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        // Also clean up any remapped AF_UNIX backing socket if present
        char usock[108];
        remap_unix_path(gpath, usock, sizeof(usock));
        svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)usock, 0);
        vunix_remove_map(usock);
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            char up[MAX_PATH], lo[MAX_PATH];
            ovl_join(g_upper, g_upper_len, gpath, up, sizeof(up));
            ovl_join(g_rootfs, g_rootfs_len, gpath, lo, sizeof(lo));
            struct stat ust, lst;
            int up_ex = ovl_lstat_exists(up, &ust);
            int hidden = ovl_is_hidden_lower(gpath);
            int lo_ex = (!hidden) ? ovl_lstat_exists(lo, &lst) : 0;
            if (!up_ex && !lo_ex) { ret = -ENOENT; break; }
            if (a2 & AT_REMOVEDIR) {
                int is_dir = up_ex ? S_ISDIR(ust.st_mode) : S_ISDIR(lst.st_mode);
                if (!is_dir) { ret = -ENOTDIR; break; }
                if (!ovl_dir_is_empty(gpath)) { ret = -ENOTEMPTY; break; }
                if (up_ex) {
                    ovl_rm_whiteouts_in_dir(up);
                    long r2 = svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)up, AT_REMOVEDIR);
                    if (r2 < 0) { ret = r2; break; }
                }
                if (lo_ex || ovl_lstat_exists(lo, NULL)) ovl_create_whiteout(gpath);
                else ovl_bump_gen();
                vmeta_delete(gpath);
                ret = 0;
            } else {
                int is_dir = up_ex ? S_ISDIR(ust.st_mode) : S_ISDIR(lst.st_mode);
                if (is_dir) { ret = -EISDIR; break; }
                if (up_ex && vmeta_is_writable_ready()) {
                    uint64_t sm = vmeta_hl_lock_enter();
                    long r2 = svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)up, 0);
                    if (r2 < 0) {
                        vmeta_hl_lock_exit(sm);
                        ret = r2;
                        break;
                    }
                    uint64_t drop_ino = vmeta_hl_unlink_locked(gpath);
                    if (drop_ino != 0) vk_unlink_vhl_blob(drop_ino);
                    if (lo_ex || ovl_lstat_exists(lo, NULL)) ovl_create_whiteout(gpath);
                    else ovl_bump_gen();
                    vmeta_hl_lock_exit(sm);
                    ret = 0;
                    break;
                }
                if (up_ex) {
                    long r2 = svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)up, 0);
                    if (r2 < 0) { ret = r2; break; }
                }
                if (lo_ex || ovl_lstat_exists(lo, NULL)) ovl_create_whiteout(gpath);
                else ovl_bump_gen();
                vmeta_delete(gpath);
                ret = 0;
            }
            break;
        }
        ret = svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)p1, a2);
        if (ret == 0) {
            vmeta_delete(gpath);
            ovl_bump_gen();
        }
        break;
    }
    case __NR_mknodat: {
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), 0);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_internal_sidecar(gpath)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        int mknod_ovl = (g_upper_len > 0 && is_overlay_path(gpath));
        if (mknod_ovl) {
            char up[MAX_PATH], lo[MAX_PATH];
            ovl_join(g_upper, g_upper_len, gpath, up, sizeof(up));
            ovl_join(g_rootfs, g_rootfs_len, gpath, lo, sizeof(lo));
            if (ovl_lstat_exists(up, NULL) || (!ovl_is_hidden_lower(gpath) && ovl_lstat_exists(lo, NULL))) {
                ret = -EEXIST;
                break;
            }
            if (!ovl_parent_exists(gpath)) { ret = -ENOENT; break; }
            ovl_mkdir_parents(up);
            k_strlcpy(p1, up, sizeof(p1));
        }
        long host_mode = (a2 & ~0777L) | ((a2 & 0777L) | 0600L);
        ret = svc4(__NR_mknodat, AT_FDCWD, (long)p1, host_mode, a3);
        if (ret == 0) {
            if (mknod_ovl) ovl_clear_whiteout(gpath);
            vmeta_set_mode(gpath, (uint32_t)(a2 & 07777));
            ovl_bump_gen();
        }
        break;
    }
    case __NR_inotify_add_watch: {
        int rc = resolve_path(AT_FDCWD, (const char *)a1, p1, sizeof(p1), NULL, 0, 1);
        if (rc < 0) { ret = rc; break; }
        ret = svc3(__NR_inotify_add_watch, a0, (long)p1, a2);
        break;
    }
    case __NR_getxattr:
    case __NR_lgetxattr: {
        int follow = (nr == __NR_getxattr);
        int rc = resolve_path(AT_FDCWD, (const char *)a0, p1, sizeof(p1), NULL, 0, follow);
        if (rc < 0) { ret = rc; break; }
        // Verify container target exists (so missing container paths return -ENOENT/-ENOTDIR, never host fallback!)
        struct stat xst;
        long st_rc = svc4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&xst, follow ? 0 : AT_SYMLINK_NOFOLLOW);
        if (st_rc < 0) {
            ret = st_rc;
            break;
        }
        const char *xname = (const char *)a1;
        // Suppress Android host SELinux labels (e.g. security.selinux) so Debian ls -l / cp -a stay clean!
        if (!xname || k_strncmp(xname, "security.", 9) == 0 || (g_vstate && g_vstate->sandbox)) {
            ret = -ENODATA;
            break;
        }
        ret = svc4(nr, (long)p1, a1, a2, a3);
        break;
    }
    case __NR_listxattr:
    case __NR_llistxattr: {
        int follow = (nr == __NR_listxattr);
        int rc = resolve_path(AT_FDCWD, (const char *)a0, p1, sizeof(p1), NULL, 0, follow);
        if (rc < 0) { ret = rc; break; }
        struct stat xst;
        long st_rc = svc4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&xst, follow ? 0 : AT_SYMLINK_NOFOLLOW);
        if (st_rc < 0) {
            ret = st_rc;
            break;
        }
        // Return empty attribute list (0 bytes) so Android host SELinux xattrs never leak into cp -a / tar / ls!
        ret = 0;
        break;
    }
    case __NR_setxattr:
    case __NR_lsetxattr:
    case __NR_removexattr:
    case __NR_lremovexattr: {
        int follow = (nr == __NR_setxattr || nr == __NR_removexattr);
        char gpath[MAX_PATH];
        int rc = resolve_path(AT_FDCWD, (const char *)a0, p1, sizeof(p1), gpath, sizeof(gpath), follow);
        if (rc < 0) { ret = rc; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        struct stat xst;
        long st_rc = svc4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&xst, follow ? 0 : AT_SYMLINK_NOFOLLOW);
        if (st_rc < 0) {
            ret = st_rc;
            break;
        }
        const char *xname = (const char *)a1;
        if (!xname || k_strncmp(xname, "security.", 9) == 0 || (g_vstate && g_vstate->sandbox)) {
            ret = -EOPNOTSUPP;
            break;
        }
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            uint64_t hl_ino = vmeta_has_hl() ? vmeta_hl_lookup_path(gpath) : 0;
            if (hl_ino != 0) {
                ovl_hl_backing_path(hl_ino, p1, sizeof(p1));
            } else {
                int cu = ovl_copy_up(gpath, 0);
                if (cu < 0) { ret = cu; break; }
                ovl_join(g_upper, g_upper_len, gpath, p1, sizeof(p1));
            }
        }
        if (nr == __NR_setxattr || nr == __NR_lsetxattr) {
            ret = svc5(nr, (long)p1, a1, a2, a3, a4);
        } else {
            ret = svc2(nr, (long)p1, a1);
        }
        break;
    }
    case __NR_fgetxattr: {
        long fl = svc3(__NR_fcntl, a0, F_GETFD, 0);
        if (fl < 0) { ret = fl; break; }
        const char *xname = (const char *)a1;
        if (!xname || k_strncmp(xname, "security.", 9) == 0 || (g_vstate && g_vstate->sandbox)) {
            ret = -ENODATA;
            break;
        }
        ret = svc4(__NR_fgetxattr, a0, a1, a2, a3);
        break;
    }
    case __NR_flistxattr: {
        long fl = svc3(__NR_fcntl, a0, F_GETFD, 0);
        if (fl < 0) { ret = fl; break; }
        // Mask host Android SELinux labels on open FDs (consistent with listxattr/llistxattr!)
        ret = 0;
        break;
    }
    case __NR_fsetxattr:
    case __NR_fremovexattr: {
        long fl = svc3(__NR_fcntl, a0, F_GETFD, 0);
        if (fl < 0) { ret = fl; break; }
        if (g_vstate && g_vstate->read_only) { ret = -EROFS; break; }
        if (g_dedup_dir_len > 0 && vk_fd_host_under_prefix((int)a0, g_dedup_dir, g_dedup_dir_len)) {
            ret = -EROFS;
            break;
        }
        const char *xname = (const char *)a1;
        if (!xname || k_strncmp(xname, "security.", 9) == 0 || (g_vstate && g_vstate->sandbox)) {
            ret = -EOPNOTSUPP;
            break;
        }
        if (nr == __NR_fsetxattr) ret = svc5(__NR_fsetxattr, a0, a1, a2, a3, a4);
        else ret = svc2(__NR_fremovexattr, a0, a1);
        break;
    }
    case __NR_symlinkat: {
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a1, (const char *)a2, p1, sizeof(p1), gpath, sizeof(gpath), 0);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_internal_sidecar(gpath)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            char up[MAX_PATH], lo[MAX_PATH];
            ovl_join(g_upper, g_upper_len, gpath, up, sizeof(up));
            ovl_join(g_rootfs, g_rootfs_len, gpath, lo, sizeof(lo));
            if (ovl_lstat_exists(up, NULL) || (!ovl_is_hidden_lower(gpath) && ovl_lstat_exists(lo, NULL))) {
                ret = -EEXIST;
                break;
            }
            if (!ovl_parent_exists(gpath)) { ret = -ENOENT; break; }
            ovl_mkdir_parents(up);
            ret = svc_no_eintr3(__NR_symlinkat, a0, AT_FDCWD, (long)up);
            if (ret == 0) {
                ovl_clear_whiteout(gpath);
                ovl_bump_gen();
            }
            break;
        }
        ret = svc_no_eintr3(__NR_symlinkat, a0, AT_FDCWD, (long)p1);
        if (ret == 0) ovl_bump_gen();
        break;
    }
    case __NR_linkat: {
        int follow = (a4 & AT_SYMLINK_FOLLOW) != 0;
        char g1[MAX_PATH], g2[MAX_PATH];
        g1[0] = '\0';
        int rc1 = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), g1, sizeof(g1), follow);
        int rc2 = resolve_path((int)a2, (const char *)a3, p2, sizeof(p2), g2, sizeof(g2), 0);
        if (rc1 < 0) { ret = rc1; break; }
        if (rc2 < 0) { ret = rc2; break; }
        if (is_vroot_internal_sidecar(g1) || is_vroot_internal_sidecar(g2)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(g1) || vk_is_ro_guest(g2)) { ret = -EROFS; break; }
        int self_fd = -1;
        int is_self_fd_link = (follow && vk_parse_self_fd_path(g1, &self_fd));
        if (!is_self_fd_link && vk_guest_mount_id(g1) != vk_guest_mount_id(g2)) {
            ret = -EXDEV;
            break;
        }
        if (is_self_fd_link) {
            ret = vk_linkat_self_fd(self_fd, p1, p2, sizeof(p2), g2, a4);
            break;
        }
        // C-02: Copy up lower overlay source before hardlinking so linkat() NEVER shares an inode
        // with the read-only OCI base image!
        int link_src_ovl = (g_upper_len > 0 && is_overlay_path(g1));
        int link_dst_ovl = (g_upper_len > 0 && is_overlay_path(g2));
        uint64_t existing_src_hl = (link_src_ovl && vmeta_has_hl()) ? vmeta_hl_lookup_path(g1) : 0;
        if (link_src_ovl && existing_src_hl == 0) {
            int crc = ovl_copy_up(g1, 0);
            if (crc < 0) { ret = crc; break; }
            ovl_join(g_upper, g_upper_len, g1, p1, sizeof(p1));
        }
        if (link_dst_ovl) {
            char up2[MAX_PATH], lo2[MAX_PATH];
            ovl_join(g_upper, g_upper_len, g2, up2, sizeof(up2));
            ovl_join(g_rootfs, g_rootfs_len, g2, lo2, sizeof(lo2));
            if (ovl_lstat_exists(up2, NULL) || (!ovl_is_hidden_lower(g2) && ovl_lstat_exists(lo2, NULL))) {
                ret = -EEXIST;
                break;
            }
            if (!ovl_parent_exists(g2)) { ret = -ENOENT; break; }
            ovl_mkdir_parents(up2);
            k_strlcpy(p2, up2, sizeof(p2));
        }
        if (link_src_ovl && link_dst_ovl) {
            int force_vhl = (g_vstate && g_vstate->force_vhl);
            ret = -EACCES;
            if (existing_src_hl == 0 && !force_vhl) {
                ret = svc_no_eintr5(__NR_linkat, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, a4 & ~AT_SYMLINK_FOLLOW);
            }
            if (existing_src_hl != 0 || force_vhl || ret == -EACCES || ret == -EPERM) {
                ret = vk_linkat_virtual(g1, g2, p1, p2, follow);
                break;
            }
        } else {
            // Strip AT_SYMLINK_FOLLOW since resolve_path() already dereferenced container symlinks!
            ret = svc_no_eintr5(__NR_linkat, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, a4 & ~AT_SYMLINK_FOLLOW);
            // Android SELinux blocks hardlinks (EACCES/EPERM) -> fallback to copy (or symlink clone)!
            if ((ret == -EACCES || ret == -EPERM) &&
                !ovl_is_host_vhl_path(p1) && !ovl_is_host_vhl_path(p2)) {
                ret = vk_linkat_copy_fallback(p1, p2, follow);
            }
        }
        if (ret == 0) {
            if (link_dst_ovl) ovl_clear_whiteout(g2);
            uint32_t vu = 0, vg = 0, vm = 0, vfl = 0;
            if (g1[0] && vmeta_lookup(g1, &vu, &vg, &vm, &vfl)) {
                if ((vfl & (VMETA_HAS_UID | VMETA_HAS_GID)) == (VMETA_HAS_UID | VMETA_HAS_GID)) {
                    vmeta_set_owner(g2, (uid_t)vu, (gid_t)vg);
                } else if (vfl & VMETA_HAS_UID) {
                    vmeta_set_owner(g2, (uid_t)vu, __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED));
                } else if (vfl & VMETA_HAS_GID) {
                    vmeta_set_owner(g2, __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED), (gid_t)vg);
                }
                if (vfl & VMETA_HAS_MODE) vmeta_set_mode(g2, vm);
            }
            if (g_upper_len > 0 && is_overlay_path(g2)) ovl_bump_gen();
            else if (g_upper_len == 0) ovl_bump_gen();
        }
        break;
    }
    case __NR_renameat:
    case __NR_renameat2: {
        char g1[MAX_PATH], g2[MAX_PATH];
        int rc1 = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), g1, sizeof(g1), 0);
        int rc2 = resolve_path((int)a2, (const char *)a3, p2, sizeof(p2), g2, sizeof(g2), 0);
        if (rc1 < 0) { ret = rc1; break; }
        if (rc2 < 0) { ret = rc2; break; }
        if (is_vroot_internal_sidecar(g1) || is_vroot_internal_sidecar(g2)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(g1) || vk_is_ro_guest(g2)) { ret = -EROFS; break; }
        if (vk_guest_mount_id(g1) != vk_guest_mount_id(g2)) { ret = -EXDEV; break; }
        int is_exchange = (nr == __NR_renameat2 && (a4 & 2U /* RENAME_EXCHANGE */) != 0);
        int is_noreplace = (nr == __NR_renameat2 && (a4 & 1U /* RENAME_NOREPLACE */) != 0);
        if (g_upper_len > 0 && (is_overlay_path(g1) || is_overlay_path(g2))) {
            int src_ovl = is_overlay_path(g1);
            int dst_ovl = is_overlay_path(g2);
            int src_lo_ex = 0;
            struct stat st1;
            if (vmeta_has_hl() && (src_ovl != dst_ovl)) {
                if ((src_ovl && vmeta_hl_has_subtree(g1)) ||
                    (dst_ovl && vmeta_hl_has_subtree(g2))) {
                    ret = -EXDEV;
                    break;
                }
            }
            if (dst_ovl && is_noreplace) {
                char up2_chk[MAX_PATH], lo2_chk[MAX_PATH];
                ovl_join(g_upper, g_upper_len, g2, up2_chk, sizeof(up2_chk));
                ovl_join(g_rootfs, g_rootfs_len, g2, lo2_chk, sizeof(lo2_chk));
                if (ovl_lstat_exists(up2_chk, NULL) ||
                    (!ovl_is_hidden_lower(g2) && ovl_lstat_exists(lo2_chk, NULL))) {
                    ret = -EEXIST;
                    break;
                }
            }
            if (src_ovl) {
                char up1[MAX_PATH], lo1[MAX_PATH];
                ovl_join(g_upper, g_upper_len, g1, up1, sizeof(up1));
                ovl_join(g_rootfs, g_rootfs_len, g1, lo1, sizeof(lo1));
                src_lo_ex = ovl_lstat_exists(lo1, NULL);
                if (!ovl_lstat_exists(up1, &st1)) {
                    if (ovl_is_hidden_lower(g1) || !ovl_lstat_exists(lo1, &st1)) {
                        ret = -ENOENT;
                        break;
                    }
                }
                if (S_ISDIR(st1.st_mode)) {
                    int cu = ovl_copy_up_tree(g1, 0);
                    if (cu < 0) { ret = cu; break; }
                } else {
                    int cu = ovl_copy_up(g1, 0);
                    if (cu < 0) { ret = cu; break; }
                }
                k_strlcpy(p1, up1, sizeof(p1));
            }
            int dst_lo_dir = 0;
            if (dst_ovl) {
                char up2[MAX_PATH], lo2[MAX_PATH];
                ovl_join(g_upper, g_upper_len, g2, up2, sizeof(up2));
                ovl_join(g_rootfs, g_rootfs_len, g2, lo2, sizeof(lo2));
                if (is_exchange) {
                    struct stat st2;
                    if (!ovl_lstat_exists(up2, &st2)) {
                        if (ovl_is_hidden_lower(g2) || !ovl_lstat_exists(lo2, &st2)) {
                            ret = -ENOENT;
                            break;
                        }
                        if (S_ISDIR(st2.st_mode)) {
                            int cu = ovl_copy_up_tree(g2, 0);
                            if (cu < 0) { ret = cu; break; }
                        } else {
                            int cu = ovl_copy_up(g2, 0);
                            if (cu < 0) { ret = cu; break; }
                        }
                    }
                } else {
                    if (!ovl_parent_exists(g2)) { ret = -ENOENT; break; }
                    ovl_mkdir_parents(up2);
                    struct stat lst2;
                    if (ovl_lstat_exists(lo2, &lst2) && S_ISDIR(lst2.st_mode)) dst_lo_dir = 1;
                }
                k_strlcpy(p2, up2, sizeof(p2));
            }
            if (vmeta_is_writable_ready()) {
                uint64_t sm = vmeta_hl_lock_enter();
                if (!is_exchange) {
                    uint64_t hl1 = src_ovl ? vmeta_hl_lookup_path_locked(g1) : 0;
                    uint64_t hl2 = dst_ovl ? vmeta_hl_lookup_path_locked(g2) : 0;
                    if (hl1 != 0 && hl1 == hl2) {
                        vmeta_hl_lock_exit(sm);
                        ret = 0;
                        break;
                    }
                }
                int cr = vmeta_hl_can_rename_locked(g1, g2, is_exchange);
                if (cr < 0) {
                    vmeta_hl_lock_exit(sm);
                    ret = cr;
                    break;
                }
                ret = svc_no_eintr5(nr, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, a4);
                if (ret == 0) {
                    if (is_exchange) {
                        vmeta_swap_locked(g1, g2);
                    } else {
                        if (dst_ovl) ovl_clear_whiteout(g2);
                        if (src_ovl && src_lo_ex) ovl_create_whiteout(g1);
                        if (dst_ovl && dst_lo_dir && S_ISDIR(st1.st_mode)) ovl_mark_opaque(g2);
                        uint64_t drop_ino = vmeta_rename_hl_locked(g1, g2);
                        if (drop_ino != 0) vk_unlink_vhl_blob(drop_ino);
                    }
                    vunix_rename_or_swap(g1, g2, is_exchange);
                    ovl_bump_gen();
                }
                vmeta_hl_lock_exit(sm);
                break;
            }
            ret = svc_no_eintr5(nr, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, a4);
            if (ret == 0) {
                if (is_exchange) {
                    vmeta_swap(g1, g2);
                } else {
                    if (dst_ovl) ovl_clear_whiteout(g2);
                    if (src_ovl && src_lo_ex) ovl_create_whiteout(g1);
                    if (dst_ovl && dst_lo_dir && S_ISDIR(st1.st_mode)) ovl_mark_opaque(g2);
                    vmeta_rename(g1, g2);
                }
                vunix_rename_or_swap(g1, g2, is_exchange);
                ovl_bump_gen();
            }
            break;
        }
        ret = svc_no_eintr5(nr, AT_FDCWD, (long)p1, AT_FDCWD, (long)p2, a4);
        if (ret == 0) {
            if (is_exchange) vmeta_swap(g1, g2);
            else vmeta_rename(g1, g2);
            vunix_rename_or_swap(g1, g2, is_exchange);
            ovl_bump_gen();
        }
        break;
    }
    case __NR_fchmodat:
    case __NR_fchmodat2: {
        int nofollow = 0;
        if (nr == __NR_fchmodat2) {
            if (a3 & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) { ret = -EINVAL; break; }
            if ((a3 & AT_EMPTY_PATH) && (!a1 || ((const char *)a1)[0] == '\0')) {
                if ((int)a0 < 0) { ret = -EBADF; break; }
                ret = vk_fd_fchmod((int)a0, a2);
                break;
            }
            nofollow = (a3 & AT_SYMLINK_NOFOLLOW) != 0;
        } else {
            // Raw __NR_fchmodat takes 3 args in Linux, but glibc/apps sometimes pass AT_SYMLINK_NOFOLLOW in a3:
            // match exact AT_SYMLINK_NOFOLLOW (0x100) so uninitialized garbage in x3 never misfires.
            nofollow = (a3 == AT_SYMLINK_NOFOLLOW);
        }
        char gpath[MAX_PATH];
        int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), !nofollow);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
        if (nofollow) {
            struct stat cst;
            long sr = svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&cst, AT_SYMLINK_NOFOLLOW);
            if (sr < 0) { ret = sr; break; }
            if (S_ISLNK(cst.st_mode)) { ret = -EOPNOTSUPP; break; }
        }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        long mode = (a2 & 0777) | 0600;
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            ret = vk_ovl_fchmodat_locked(gpath, p1, sizeof(p1), mode, (uint32_t)(a2 & 07777));
        } else {
            ret = svc_no_eintr4(__NR_fchmodat, AT_FDCWD, (long)p1, mode, 0);
            if (ret == -EPERM) ret = 0;
            if (ret == 0) vmeta_set_mode(gpath, (uint32_t)(a2 & 07777));
        }
        break;
    }
    case __NR_fchmod: {
        ret = vk_fd_fchmod((int)a0, a1);
        break;
    }
    case __NR_fchownat: {
        char gpath[MAX_PATH];
        int follow = !((a4 & AT_SYMLINK_NOFOLLOW) != 0);
        if ((a4 & AT_EMPTY_PATH) && (!a1 || ((const char *)a1)[0] == '\0')) {
            if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0 &&
                vopath_sym_get_stat((int)a0, NULL)) {
                ret = -EBADF;
                break;
            }
            {
                long fl = svc2(__NR_fcntl, a0, F_GETFL);
                if (fl >= 0 && (fl & O_PATH)) { ret = -EBADF; break; }
            }
            if (get_dirfd_guest_path((int)a0, gpath, sizeof(gpath))) {
                if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
                struct stat cst;
                int is_dir = (svc2(__NR_fstat, a0, (long)&cst) == 0 && S_ISDIR(cst.st_mode));
                vmeta_set_owner_ex(gpath, (uid_t)a2, (gid_t)a3, is_dir);
            }
            ret = 0;
            break;
        }
        int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), follow);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            ret = vk_ovl_fchownat_locked(gpath, p1, sizeof(p1), follow, (uid_t)a2, (gid_t)a3);
        } else {
            struct stat cst;
            if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&cst, follow ? 0 : AT_SYMLINK_NOFOLLOW) != 0) {
                ret = -ENOENT;
                break;
            }
            vmeta_set_owner_ex(gpath, (uid_t)a2, (gid_t)a3, S_ISDIR(cst.st_mode));
            ret = 0;
        }
        break;
    }
    case __NR_fchown: {
        if (__atomic_load_n(&g_vopath_active, __ATOMIC_ACQUIRE) > 0 &&
            vopath_sym_get_stat((int)a0, NULL)) {
            ret = -EBADF;
            break;
        }
        {
            long fl = svc2(__NR_fcntl, a0, F_GETFL);
            if (fl >= 0 && (fl & O_PATH)) { ret = -EBADF; break; }
        }
        char gpath[MAX_PATH];
        if (get_dirfd_guest_path((int)a0, gpath, sizeof(gpath))) {
            if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
            struct stat cst;
            int is_dir = (svc2(__NR_fstat, a0, (long)&cst) == 0 && S_ISDIR(cst.st_mode));
            vmeta_set_owner_ex(gpath, (uid_t)a1, (gid_t)a2, is_dir);
        }
        ret = 0;
        break;
    }
    case __NR_utimensat: {
        if (!a1) {
            ret = vk_fd_utimensat((int)a0, a2, a3);
        } else {
            int follow = !((a3 & AT_SYMLINK_NOFOLLOW) != 0);
            char gpath[MAX_PATH];
            int rc = resolve_path((int)a0, (const char *)a1, p1, sizeof(p1), gpath, sizeof(gpath), follow);
            if (rc < 0) { ret = rc; break; }
            if (is_vroot_hl_path(gpath)) { ret = -EACCES; break; }
            if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
            if (g_upper_len > 0 && is_overlay_path(gpath)) {
                ret = vk_ovl_utimensat_locked(gpath, p1, sizeof(p1), a2, a3);
            } else {
                ret = svc_no_eintr4(__NR_utimensat, AT_FDCWD, (long)p1, a2, a3);
            }
        }
        break;
    }
    case __NR_truncate: {
        char gpath[MAX_PATH];
        int rc = resolve_path(AT_FDCWD, (const char *)a0, p1, sizeof(p1), gpath, sizeof(gpath), 1);
        if (rc < 0) { ret = rc; break; }
        if (is_vroot_internal_sidecar(gpath)) { ret = -EACCES; break; }
        if (vk_is_ro_guest(gpath)) { ret = -EROFS; break; }
        if (g_upper_len > 0 && is_overlay_path(gpath)) {
            ret = vk_ovl_truncate_locked(gpath, p1, sizeof(p1), a1);
        } else {
            ret = svc2(__NR_truncate, (long)p1, a1);
        }
        break;
    }
    default:
        return 0;
    }
    if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, p1, ret);
    *ret_out = ret;
    return 1;
}

static __attribute__((noinline)) int vk_ops_net(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5, long *ret_out
) {
    long ret = -ENOSYS;
    char p1[MAX_PATH], p2[MAX_PATH];
    p1[0] = '\0';
    p2[0] = '\0';
    switch (nr) {
    case __NR_bind:
    case __NR_connect: {
        if (a1 && a2 >= (long)sizeof(sa_family_t) && (uint64_t)a2 <= sizeof(struct sockaddr_storage)) {
            sa_family_t fam = ((const struct sockaddr *)a1)->sa_family;
            if (fam == AF_INET && a2 >= (long)sizeof(struct sockaddr_in)) {
                struct sockaddr_in sin;
                k_memcpy(&sin, (const void *)a1, sizeof(sin));
                uint16_t port = ntohs(sin.sin_port);
                uint16_t mapped = map_guest_to_host_port(port);
                int changed = 0;
                int bound_vnet = 0;
                // Per-container virtual IP isolation (0.0.0.0 -> 127.10.x.y) for unmapped listening ports (port != 0!),
                // and safe loopback-by-default binding (127.0.0.1 unless -p 0.0.0.0:HOST:GUEST was explicit) for published ports!
                if (nr == __NR_bind && port != 0 && g_vstate &&
                    sin.sin_addr.s_addr == htonl(INADDR_ANY)) {
                    int pub_idx = -1;
                    for (int k = 0; k < g_vstate->port_map_count; k++) {
                        if (g_vstate->port_maps[k].guest_port == port) {
                            pub_idx = k;
                            break;
                        }
                    }
                    if (pub_idx >= 0) {
                        uint32_t bip = g_vstate->port_maps[pub_idx].bind_ip;
                        if (bip != htonl(INADDR_ANY)) {
                            sin.sin_addr.s_addr = bip;
                            changed = 1;
                        }
                    } else if (g_vstate->vnet_ip != 0) {
                        sin.sin_addr.s_addr = g_vstate->vnet_ip;
                        changed = 1;
                        bound_vnet = 1;
                    }
                }
                // Remap port < 1024 on bind, OR on connect to ANY 127.x.x.x loopback/VNET container IP!
                int is_loopback_net = ((ntohl(sin.sin_addr.s_addr) >> 24) == 127);
                if (mapped != port && (nr == __NR_bind || (is_loopback_net && vk_should_remap_loopback_port(port, sin.sin_addr.s_addr, 0)))) {
                    // For inter-container connect to ANOTHER container's 127.10.x.y:80, use +10000 offset
                    // instead of our own container's -p host mapping!
                    if (nr == __NR_connect && port < 1024 && g_vstate &&
                        sin.sin_addr.s_addr != htonl(INADDR_LOOPBACK) &&
                        sin.sin_addr.s_addr != g_vstate->vnet_ip) {
                        sin.sin_port = htons((uint16_t)(port + DEFAULT_PORT_OFFSET));
                    } else {
                        sin.sin_port = htons(mapped);
                    }
                    changed = 1;
                }
                // Inside a VNET container, transparently route/fallback connect(127.0.0.1:port) to the
                // container's VNET IP (127.10.x.y or dual-stack 127.11.x.y), for BOTH blocking and
                // O_NONBLOCK sockets (Go/Node/Tokio) and for BOTH <1024 and >=1024 ports!
                if (nr == __NR_connect && sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
                    g_vstate && g_vstate->vnet_ip != 0) {
                    uint32_t bound_ip = vnet_lookup_bound_ip(ntohs(sin.sin_port));
                    if (bound_ip != 0) {
                        ret = vnet_connect_with_fallback(a0, &sin, bound_ip, htonl(INADDR_LOOPBACK));
                    } else {
                        ret = vnet_connect_with_fallback(a0, &sin, htonl(INADDR_LOOPBACK), g_vstate->vnet_ip);
                    }
                    break;
                }
                if (changed) {
                    ret = svc3(nr, a0, (long)&sin, (long)sizeof(sin));
                    if (nr == __NR_bind && ret == 0 && bound_vnet) {
                        vnet_record_bound(ntohs(sin.sin_port), sin.sin_addr.s_addr, 1);
                    }
                    break;
                }
            } else if (fam == AF_INET6 && a2 >= (long)sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 sin6;
                k_memcpy(&sin6, (const void *)a1, sizeof(sin6));
                uint16_t port = ntohs(sin6.sin6_port);
                uint16_t mapped = map_guest_to_host_port(port);
                int changed = 0;
                uint32_t bound_vnet6_ip = 0;
                // Check if sin6_addr is :: (in6addr_any)
                int is_any6 = 1;
                for (int k = 0; k < 16; k++) {
                    if (sin6.sin6_addr.s6_addr[k] != 0) { is_any6 = 0; break; }
                }
                // Per-container dual-stack IPv6 isolation:
                // - Unmapped [::]:PORT -> respect IPV6_V6ONLY=1 (bind ::1), else dual-stack ::ffff:127.11.x.y
                // - Published [::]:PORT -> loopback (::1 if IPV6_V6ONLY, else ::ffff:<bind_ip>) unless 0.0.0.0 explicit!
                if (nr == __NR_bind && port != 0 && is_any6 && g_vstate) {
                    int pub_idx = -1;
                    for (int k = 0; k < g_vstate->port_map_count; k++) {
                        if (g_vstate->port_maps[k].guest_port == port) {
                            pub_idx = k;
                            break;
                        }
                    }
                    if (pub_idx >= 0) {
                        uint32_t bip = g_vstate->port_maps[pub_idx].bind_ip;
                        if (bip != htonl(INADDR_ANY)) {
                            int v6only = 0;
                            socklen_t v6len = sizeof(v6only);
                            (void)svc5(__NR_getsockopt, a0, IPPROTO_IPV6, IPV6_V6ONLY, (long)&v6only, (long)&v6len);
                            k_memset(&sin6.sin6_addr, 0, 16);
                            if (v6only) {
                                sin6.sin6_addr.s6_addr[15] = 1; // ::1
                            } else {
                                sin6.sin6_addr.s6_addr[10] = 0xff;
                                sin6.sin6_addr.s6_addr[11] = 0xff;
                                k_memcpy(&sin6.sin6_addr.s6_addr[12], &bip, 4);
                            }
                            changed = 1;
                        }
                    } else if (g_vstate->vnet_ip != 0) {
                        int v6only = 0;
                        socklen_t v6len = sizeof(v6only);
                        (void)svc5(__NR_getsockopt, a0, IPPROTO_IPV6, IPV6_V6ONLY, (long)&v6only, (long)&v6len);
                        k_memset(&sin6.sin6_addr, 0, 16);
                        if (v6only) {
                            // Preserve explicit IPV6_V6ONLY=1 instead of clobbering it to 0!
                            sin6.sin6_addr.s6_addr[15] = 1; // ::1
                        } else {
                            // Build ::ffff:127.11.x.y (distinct from IPv4 127.10.x.y so dual-socket apps never self-collide!)
                            uint32_t ip4 = ntohl(g_vstate->vnet_ip);
                            ip4 = (ip4 & 0xff00ffffU) | 0x000b0000U; // 127.10.x.y -> 127.11.x.y
                            uint32_t ip4_net = htonl(ip4);
                            sin6.sin6_addr.s6_addr[10] = 0xff;
                            sin6.sin6_addr.s6_addr[11] = 0xff;
                            k_memcpy(&sin6.sin6_addr.s6_addr[12], &ip4_net, 4);
                            bound_vnet6_ip = ip4_net;
                        }
                        changed = 1;
                    }
                }
                // Only remap port < 1024 on bind, OR connect to ::1 / ::ffff:127.x.x.x (NEVER external DNS :53 / HTTPS :443!)
                int is_v6_loopback = 0;
                if (sin6.sin6_addr.s6_addr[15] == 1) {
                    is_v6_loopback = 1;
                    for (int k = 0; k < 15; k++) if (sin6.sin6_addr.s6_addr[k] != 0) { is_v6_loopback = 0; break; }
                }
                int is_v4mapped_loopback = (sin6.sin6_addr.s6_addr[10] == 0xff &&
                                            sin6.sin6_addr.s6_addr[11] == 0xff &&
                                            sin6.sin6_addr.s6_addr[12] == 127);
                for (int k = 0; k < 10; k++) if (sin6.sin6_addr.s6_addr[k] != 0) is_v4mapped_loopback = 0;

                if (mapped != port && (nr == __NR_bind || ((is_v6_loopback || is_v4mapped_loopback) && vk_should_remap_loopback_port(port, 0, 1)))) {
                    if (nr == __NR_connect && port < 1024 && is_v4mapped_loopback) {
                        sin6.sin6_port = htons((uint16_t)(port + DEFAULT_PORT_OFFSET));
                    } else {
                        sin6.sin6_port = htons(mapped);
                    }
                    changed = 1;
                }
                if (changed) {
                    ret = svc3(nr, a0, (long)&sin6, (long)sizeof(sin6));
                    if (nr == __NR_bind && ret == 0 && bound_vnet6_ip != 0) {
                        vnet_record_bound(ntohs(sin6.sin6_port), bound_vnet6_ip, 0);
                    }
                    break;
                }
            } else if (fam == AF_UNIX && a2 > (long)offsetof(struct sockaddr_un, sun_path)) {
                const struct sockaddr_un *su = (const struct sockaddr_un *)a1;
                if (su->sun_path[0] != '\0') { // non-abstract socket
                    struct sockaddr_un nsu;
                    socklen_t nlen = 0;
                    int trc = vunix_translate_addr(su, (socklen_t)a2, nr == __NR_bind,
                                                   &nsu, &nlen, p2, sizeof(p2), p1, sizeof(p1));
                    if (trc < 0) { ret = trc; break; }
                    if (trc == 1) {
                        // Direct connect to real host-mounted Unix socket (e.g. /var/run/docker.sock / /run/vgpu.sock)
                        ret = svc3(nr, a0, (long)&nsu, nlen);
                        break;
                    }
                    if (nr == __NR_bind) {
                        if (is_vroot_internal_sidecar(p2)) { ret = -EACCES; break; }
                        if (vk_is_ro_guest(p2)) { ret = -EROFS; break; }
                        // C-10: Never truncate/clobber an existing file or socket at guest bind path!
                        struct stat pst;
                        int p_exists = (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)p1, (long)&pst, AT_SYMLINK_NOFOLLOW) == 0);
                        if (p_exists && !(g_upper_len > 0 && is_overlay_path(p2) && ovl_is_hidden_lower(p2))) {
                            ret = -EADDRINUSE;
                            break;
                        }
                        svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)nsu.sun_path, 0);
                    }
                    int peer_slot = -1;
                    pid_t peer_hp = 0;
                    if (nr == __NR_connect && g_vstate && g_vstate->sandbox) {
                        peer_slot = vunix_record_peer_connect(nsu.sun_path, &peer_hp);
                    }
                    ret = svc3(nr, a0, (long)&nsu, nlen);
                    if (peer_slot >= 0 && ret < 0 && ret != -EINPROGRESS) {
                        vunix_clear_peer_connect(peer_slot, peer_hp);
                    }
                    if (nr == __NR_bind && ret == 0) {
                        // Create 0-byte placeholder at guest path with O_EXCL so stat (S_ISSOCK)/chmod/rename/unlink succeed!
                        if (g_upper_len > 0 && is_overlay_path(p2)) {
                            ovl_join(g_upper, g_upper_len, p2, p1, sizeof(p1));
                            ovl_mkdir_parents(p1);
                            ovl_clear_whiteout(p2);
                        }
                        int pfd = (int)svc4(__NR_openat, AT_FDCWD, (long)p1, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0666);
                        if (pfd < 0) {
                            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)nsu.sun_path, 0);
                            ret = (pfd == -EEXIST) ? -EADDRINUSE : pfd;
                            break;
                        }
                        svc1(__NR_close, pfd);
                        vunix_mark_bound(nsu.sun_path);
                        ovl_bump_gen();
                    }
                    break;
                }
            }
        }
        ret = svc3(nr, a0, a1, a2);
        break;
    }
    case __NR_getsockname:
    case __NR_getpeername: {
        socklen_t orig_cap = a2 ? *(socklen_t *)a2 : 0;
        ret = svc3(nr, a0, a1, a2);
        if (ret == 0 && a1 && a2) {
            sa_family_t fam = ((struct sockaddr *)a1)->sa_family;
            if (fam == AF_INET && *(socklen_t *)a2 >= sizeof(struct sockaddr_in)) {
                struct sockaddr_in *sin = (struct sockaddr_in *)a1;
                if (nr == __NR_getsockname || (ntohl(sin->sin_addr.s_addr) >> 24) == 127) {
                    sin->sin_port = htons(map_host_to_guest_port(ntohs(sin->sin_port)));
                }
            } else if (fam == AF_INET6 && *(socklen_t *)a2 >= sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)a1;
                if (nr == __NR_getsockname || vk_is_v6_loopback_addr(&sin6->sin6_addr)) {
                    sin6->sin6_port = htons(map_host_to_guest_port(ntohs(sin6->sin6_port)));
                }
            } else if (fam == AF_UNIX) {
                vunix_reverse_sockaddr((struct sockaddr *)a1, (socklen_t *)a2, orig_cap);
            }
        }
        break;
    }
    case __NR_getsockopt: {
        ret = svc5(__NR_getsockopt, a0, a1, a2, a3, a4);
#ifndef SO_PEERCRED
#define SO_PEERCRED 17
#endif
        if (ret == 0 && a1 == SOL_SOCKET && a2 == SO_PEERCRED && a3 != 0 && a4 != 0) {
            struct vk_ucred { pid_t pid; uid_t uid; gid_t gid; };
            socklen_t len = *(socklen_t *)(uintptr_t)a4;
            if (len >= (socklen_t)sizeof(struct vk_ucred)) {
                struct vk_ucred *ucr = (struct vk_ucred *)(uintptr_t)a3;
                uid_t vuid = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
                gid_t vgid = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
                if (g_vstate && g_vstate->sandbox && g_vstate->sandbox_sup_pid > 0 &&
                    ucr->pid == g_vstate->sandbox_sup_pid) {
                    struct sockaddr_un su;
                    socklen_t slen = sizeof(su);
                    k_memset(&su, 0, sizeof(su));
                    pid_t peer_hp = 0;
                    int resolved = 0;
                    if (svc3(__NR_getsockname, a0, (long)&su, (long)&slen) == 0 &&
                        su.sun_family == AF_UNIX && slen > (socklen_t)offsetof(struct sockaddr_un, sun_path) &&
                        su.sun_path[0] != '\0') {
                        resolved = vunix_lookup_peer_connect(su.sun_path, &peer_hp, &vuid, &vgid);
                    }
                    if (!resolved) {
                        slen = sizeof(su);
                        k_memset(&su, 0, sizeof(su));
                        if (svc3(__NR_getpeername, a0, (long)&su, (long)&slen) == 0 &&
                            su.sun_family == AF_UNIX && slen > (socklen_t)offsetof(struct sockaddr_un, sun_path) &&
                            su.sun_path[0] != '\0' &&
                            vunix_lookup_bound_pid(su.sun_path, &peer_hp)) {
                            (void)vproc_lookup_creds(peer_hp, &vuid, &vgid);
                            resolved = 1;
                        }
                    }
                    if (resolved && peer_hp > 0) {
                        ucr->pid = peer_hp;
                        if (ucr->uid == g_host_uid) ucr->uid = vuid;
                        if (ucr->gid == g_host_gid) ucr->gid = vgid;
                    }
                } else {
                    (void)vproc_lookup_creds(ucr->pid, &vuid, &vgid);
                    if (ucr->uid == g_host_uid) ucr->uid = vuid;
                    if (ucr->gid == g_host_gid) ucr->gid = vgid;
                }
                if (ucr->pid > 0 && g_vstate && g_vstate->init_pid > 0) {
                    pid_t vp = vpid_from_host(ucr->pid);
                    if (vp > 0) ucr->pid = vp;
                }
            }
        }
        break;
    }
    case __NR_pidfd_open: {
        long target = a0;
        if (g_vstate && g_vstate->init_pid > 0 && target > 0) {
            pid_t hp = vpid_to_host((pid_t)target);
            if (hp <= 0) { ret = -ESRCH; break; }
            target = (long)hp;
        }
        ret = svc2(__NR_pidfd_open, target, a1);
        break;
    }

    case __NR_sendto: {
        // Transparently redirect UDP DNS queries (127.0.0.1:53 / ::1:53 / ::ffff:127.0.0.1:53) -> :10053 (vroot-dns!)
        // and translate unconnected AF_UNIX SOCK_DGRAM destination sun_path!
        if (a4 && a5 >= (long)sizeof(sa_family_t) && (uint64_t)a5 <= sizeof(struct sockaddr_storage)) {
            sa_family_t fam = ((const struct sockaddr *)a4)->sa_family;
            if (fam == AF_INET && a5 >= (long)sizeof(struct sockaddr_in)) {
                struct sockaddr_in sin;
                k_memcpy(&sin, (const void *)a4, sizeof(sin));
                uint16_t port = ntohs(sin.sin_port);
                uint16_t mapped = map_guest_to_host_port(port);
                if (mapped != port && ((ntohl(sin.sin_addr.s_addr) >> 24) == 127) &&
                    vk_should_remap_loopback_port(port, sin.sin_addr.s_addr, 0)) {
                    sin.sin_port = htons(mapped);
                    ret = svc6(__NR_sendto, a0, a1, a2, a3, (long)&sin, (long)sizeof(sin));
                    break;
                }
            } else if (fam == AF_INET6 && a5 >= (long)sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 sin6;
                k_memcpy(&sin6, (const void *)a4, sizeof(sin6));
                uint16_t port = ntohs(sin6.sin6_port);
                uint16_t mapped = map_guest_to_host_port(port);
                if (mapped != port && vk_is_v6_loopback_addr(&sin6.sin6_addr) &&
                    vk_should_remap_loopback_port(port, 0, 1)) {
                    sin6.sin6_port = htons(mapped);
                    ret = svc6(__NR_sendto, a0, a1, a2, a3, (long)&sin6, (long)sizeof(sin6));
                    break;
                }
            } else if (fam == AF_UNIX && a5 > (long)offsetof(struct sockaddr_un, sun_path)) {
                const struct sockaddr_un *su = (const struct sockaddr_un *)a4;
                if (su->sun_path[0] != '\0') {
                    struct sockaddr_un nsu;
                    socklen_t nlen = 0;
                    int trc = vunix_translate_addr(su, (socklen_t)a5, 0,
                                                   &nsu, &nlen, p2, sizeof(p2), p1, sizeof(p1));
                    if (trc < 0) { ret = trc; break; }
                    ret = svc6(__NR_sendto, a0, a1, a2, a3, (long)&nsu, (long)nlen);
                    break;
                }
            }
        }
        ret = svc6(__NR_sendto, a0, a1, a2, a3, a4, a5);
        break;
    }
    case __NR_recvfrom: {
        // Reverse-map reply source port (e.g. vroot-dns :10053 -> :53) and AF_UNIX peer sun_path!
        socklen_t orig_cap = a5 ? *(socklen_t *)a5 : 0;
        ret = svc6(__NR_recvfrom, a0, a1, a2, a3, a4, a5);
        if (ret >= 0 && a4 && a5) {
            socklen_t alen = *(socklen_t *)a5;
            if (alen >= sizeof(sa_family_t)) {
                sa_family_t fam = ((struct sockaddr *)a4)->sa_family;
                if (fam == AF_INET && alen >= sizeof(struct sockaddr_in)) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)a4;
                    if ((ntohl(sin->sin_addr.s_addr) >> 24) == 127) {
                        sin->sin_port = htons(map_host_to_guest_port(ntohs(sin->sin_port)));
                    }
                } else if (fam == AF_INET6 && alen >= sizeof(struct sockaddr_in6)) {
                    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)a4;
                    if (vk_is_v6_loopback_addr(&sin6->sin6_addr)) {
                        sin6->sin6_port = htons(map_host_to_guest_port(ntohs(sin6->sin6_port)));
                    }
                } else if (fam == AF_UNIX) {
                    vunix_reverse_sockaddr((struct sockaddr *)a4, (socklen_t *)a5, orig_cap);
                }
            }
        }
        break;
    }
    case __NR_recvmsg: {
        // Reverse-map reply source port & AF_UNIX peer sun_path on msg_name!
        socklen_t orig_cap = (a1 && ((struct msghdr *)a1)->msg_name) ? ((struct msghdr *)a1)->msg_namelen : 0;
        ret = svc3(__NR_recvmsg, a0, a1, a2);
        if (ret >= 0 && a1) {
            struct msghdr *msg = (struct msghdr *)a1;
            if (msg->msg_name && msg->msg_namelen >= sizeof(sa_family_t)) {
                sa_family_t fam = ((struct sockaddr *)msg->msg_name)->sa_family;
                if (fam == AF_INET && msg->msg_namelen >= sizeof(struct sockaddr_in)) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)msg->msg_name;
                    if ((ntohl(sin->sin_addr.s_addr) >> 24) == 127) {
                        sin->sin_port = htons(map_host_to_guest_port(ntohs(sin->sin_port)));
                    }
                } else if (fam == AF_INET6 && msg->msg_namelen >= sizeof(struct sockaddr_in6)) {
                    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)msg->msg_name;
                    if (vk_is_v6_loopback_addr(&sin6->sin6_addr)) {
                        sin6->sin6_port = htons(map_host_to_guest_port(ntohs(sin6->sin6_port)));
                    }
                } else if (fam == AF_UNIX) {
                    vunix_reverse_sockaddr((struct sockaddr *)msg->msg_name, &msg->msg_namelen, orig_cap);
                }
            }
            vk_unmap_recv_scm_creds(msg);
        }
        break;
    }
    case __NR_sendmsg: {
        if (a1) {
            struct msghdr *msg = (struct msghdr *)a1;
            struct msghdr m2 = *msg;
            int mod = 0;
            struct sockaddr_in sin;
            struct sockaddr_in6 sin6;
            struct sockaddr_un nsu;
            if (msg->msg_name && msg->msg_namelen >= sizeof(sa_family_t)) {
                sa_family_t fam = ((const struct sockaddr *)msg->msg_name)->sa_family;
                if (fam == AF_INET && msg->msg_namelen >= sizeof(struct sockaddr_in)) {
                    k_memcpy(&sin, msg->msg_name, sizeof(sin));
                    uint16_t port = ntohs(sin.sin_port);
                    uint16_t mapped = map_guest_to_host_port(port);
                    if (mapped != port && ((ntohl(sin.sin_addr.s_addr) >> 24) == 127) &&
                        vk_should_remap_loopback_port(port, sin.sin_addr.s_addr, 0)) {
                        sin.sin_port = htons(mapped);
                        m2.msg_name = &sin;
                        m2.msg_namelen = sizeof(sin);
                        mod = 1;
                    }
                } else if (fam == AF_INET6 && msg->msg_namelen >= sizeof(struct sockaddr_in6)) {
                    k_memcpy(&sin6, msg->msg_name, sizeof(sin6));
                    uint16_t port = ntohs(sin6.sin6_port);
                    uint16_t mapped = map_guest_to_host_port(port);
                    if (mapped != port && vk_is_v6_loopback_addr(&sin6.sin6_addr) &&
                        vk_should_remap_loopback_port(port, 0, 1)) {
                        sin6.sin6_port = htons(mapped);
                        m2.msg_name = &sin6;
                        m2.msg_namelen = sizeof(sin6);
                        mod = 1;
                    }
                } else if (fam == AF_UNIX && msg->msg_namelen > offsetof(struct sockaddr_un, sun_path)) {
                    const struct sockaddr_un *su = (const struct sockaddr_un *)msg->msg_name;
                    if (su->sun_path[0] != '\0') {
                        socklen_t nlen = 0;
                        int trc = vunix_translate_addr(su, msg->msg_namelen, 0,
                                                       &nsu, &nlen, p2, sizeof(p2), p1, sizeof(p1));
                        if (trc < 0) { ret = trc; break; }
                        m2.msg_name = &nsu;
                        m2.msg_namelen = nlen;
                        mod = 1;
                    }
                }
            }
            int scm_chg = 0;
            int scm_slot = -1;
            pid_t scm_hp = 0;
            if (msg->msg_control && msg->msg_controllen > 0) {
                uint8_t ctrl_buf[4096];
                int src = vk_rewrite_send_scm_creds(msg, ctrl_buf, sizeof(ctrl_buf),
                                                    &scm_chg, &scm_slot, &scm_hp);
                if (src < 0) { ret = src; break; }
                if (scm_chg) {
                    m2.msg_control = ctrl_buf;
                    mod = 1;
                }
            }
            if (!scm_chg && g_vstate && g_vstate->sandbox && vk_fd_is_unix_sock((int)a0)) {
                scm_hp = (pid_t)svc1(__NR_getpid, 0);
                scm_slot = vunix_record_scm_cred(
                    scm_hp,
                    __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED),
                    __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED));
            }
            if (mod) {
                ret = svc3(__NR_sendmsg, a0, (long)&m2, a2);
                if (ret < 0) vunix_clear_scm_cred(scm_slot, scm_hp);
                break;
            }
            ret = svc3(__NR_sendmsg, a0, a1, a2);
            if (ret < 0) vunix_clear_scm_cred(scm_slot, scm_hp);
            break;
        }
        ret = svc3(__NR_sendmsg, a0, a1, a2);
        break;
    }
    case __NR_sendmmsg: {
        ret = vk_handle_sendmmsg(a0, a1, a2, a3);
        break;
    }
    case __NR_recvmmsg: {
        ret = svc5(__NR_recvmmsg, a0, a1, a2, a3, a4);
        if (ret > 0 && a1) {
            struct mmsghdr *vec = (struct mmsghdr *)a1;
            for (long k = 0; k < ret; k++) {
                struct msghdr *m = &vec[k].msg_hdr;
                if (m->msg_name && m->msg_namelen >= sizeof(sa_family_t)) {
                    sa_family_t fam = ((struct sockaddr *)m->msg_name)->sa_family;
                    if (fam == AF_INET && m->msg_namelen >= sizeof(struct sockaddr_in)) {
                        struct sockaddr_in *sin = (struct sockaddr_in *)m->msg_name;
                        if ((ntohl(sin->sin_addr.s_addr) >> 24) == 127) {
                            sin->sin_port = htons(map_host_to_guest_port(ntohs(sin->sin_port)));
                        }
                    } else if (fam == AF_INET6 && m->msg_namelen >= sizeof(struct sockaddr_in6)) {
                        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)m->msg_name;
                        if (vk_is_v6_loopback_addr(&sin6->sin6_addr)) {
                            sin6->sin6_port = htons(map_host_to_guest_port(ntohs(sin6->sin6_port)));
                        }
                    }
                }
                vk_unmap_recv_scm_creds(m);
            }
        }
        break;
    }

    case __NR_socketpair: {
        ret = svc4(__NR_socketpair, a0, a1, a2, a3);
        if (ret == 0 && a0 == AF_UNIX && a3 != 0 && g_vstate) {
            int *sv = (int *)a3;
            struct stat st0, st1;
            if (svc2(__NR_fstat, sv[0], (long)&st0) == 0 &&
                svc2(__NR_fstat, sv[1], (long)&st1) == 0) {
                vspair_record((uint64_t)st0.st_ino, (uint64_t)st1.st_ino, (int)(a1 & 0xf), (int)a2);
            }
        }
        break;
    }

    // --- Virtual SysV Shared Memory (vshm) for PostgreSQL & IPC (atomic spinlock-protected!) ---
    default:
        return 0;
    }
    if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, p1, ret);
    *ret_out = ret;
    return 1;
}

static __attribute__((noinline)) int vk_ops_ipc_shm(
    long nr, long a0, long a1, long a2, long a3, long a4, long a5, long *ret_out
) {
    (void)a3; (void)a4; (void)a5;
    long ret = -ENOSYS;
    switch (nr) {
    case __NR_shmget: {
        // shmget(key, size, shmflg)
        int key = (int)a0;
        size_t size = (size_t)a1;
        int shmflg = (int)a2;
        if (!g_vstate) { ret = -ENOSYS; break; }
        uint64_t _sm_2470; k_lock_shared_shield(&g_vstate->shm_lock, &_sm_2470);
        // Auto-GC orphaned IPC_RMID segments whose attachers/creator/last-attacher exited!
        for (int k = 0; k < MAX_VSHM; k++) {
            struct vshm_entry *gc = &g_vstate->shms[k];
            if (gc->in_use) {
                vk_vshm_prune_dead(gc);
                if (gc->rmid && gc->nattch == 0) {
                    int c_dead = (gc->cpid <= 0) || (svc_no_eintr2(__NR_kill, gc->cpid, 0) == -ESRCH);
                    int l_dead = (gc->lpid <= 0) || (svc_no_eintr2(__NR_kill, gc->lpid, 0) == -ESRCH);
                    if (c_dead && l_dead) {
                        svc3(__NR_unlinkat, AT_FDCWD, (long)gc->backing_path, 0);
                        gc->in_use = 0;
                    }
                }
            }
        }
        int found = -1;
        if (key != 0) { // IPC_PRIVATE == 0
            for (int k = 0; k < MAX_VSHM; k++) {
                if (g_vstate->shms[k].in_use && g_vstate->shms[k].key == key) {
                    found = k;
                    break;
                }
            }
        }
        if (found >= 0) {
            if ((shmflg & 01000) && (shmflg & 02000)) { // IPC_CREAT | IPC_EXCL
                k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470);
                ret = -EEXIST;
                break;
            }
            ret = g_vstate->shms[found].id;
            k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470);
            break;
        }
        if (key != 0 && !(shmflg & 01000)) { // !IPC_CREAT
            k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470);
            ret = -ENOENT;
            break;
        }
        int slot = -1;
        for (int k = 0; k < MAX_VSHM; k++) {
            if (!g_vstate->shms[k].in_use) { slot = k; break; }
        }
        if (slot < 0) { k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470); ret = -ENOSPC; break; }

        size_t aligned_sz = (size_t)k_page_up(size);
        if (aligned_sz == 0) aligned_sz = g_page_size;
        int shmid = ++g_vstate->next_shmid;
        struct vshm_entry *e = &g_vstate->shms[slot];
        k_memset(e, 0, sizeof(*e));
        e->in_use = 1;
        e->id = shmid;
        e->key = key;
        e->size = aligned_sz;
        e->cpid = (pid_t)svc1(__NR_getpid, 0);
        e->lpid = e->cpid;

        // C-02: Create backing file inside container's isolated g_sock_dir (vr-shm-<id>),
        // never mutating lower OCI base rootfs or violating --read-only!
        char bpath[256], nb[32];
        k_utoa((unsigned long)shmid, nb);
        k_strlcpy(bpath, g_sock_dir, sizeof(bpath));
        k_strlcpy(bpath + k_strlen(bpath), "/vr-shm-", sizeof(bpath) - k_strlen(bpath));
        k_strlcpy(bpath + k_strlen(bpath), nb, sizeof(bpath) - k_strlen(bpath));
        k_strlcpy(e->backing_path, bpath, sizeof(e->backing_path));

        int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)bpath, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            e->in_use = 0;
            k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470);
            ret = fd;
            break;
        }
        long tr = svc2(__NR_ftruncate, fd, (long)aligned_sz);
        svc1(__NR_close, fd);
        if (tr < 0) {
            svc3(__NR_unlinkat, AT_FDCWD, (long)bpath, 0);
            e->in_use = 0;
            k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470);
            ret = tr;
            break;
        }
        k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2470);
        ret = shmid;
        break;
    }
    case __NR_shmat: {
        // shmat(shmid, shmaddr, shmflg)
        int shmid = (int)a0;
        void *shmaddr = (void *)a1;
        int shmflg = (int)a2;
        if (!g_vstate) { ret = -ENOSYS; break; }
        uint64_t _sm_2559; k_lock_shared_shield(&g_vstate->shm_lock, &_sm_2559);
        struct vshm_entry *e = NULL;
        for (int k = 0; k < MAX_VSHM; k++) {
            if (g_vstate->shms[k].in_use && g_vstate->shms[k].id == shmid) {
                e = &g_vstate->shms[k];
                break;
            }
        }
        if (!e) { k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2559); ret = -EINVAL; break; }
        int rdonly = (shmflg & 010000) != 0; // SHM_RDONLY
        int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)e->backing_path, rdonly ? O_RDONLY : O_RDWR, 0);
        if (fd < 0) { k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2559); ret = fd; break; }
        int prot = rdonly ? PROT_READ : (PROT_READ | PROT_WRITE);
        int flags = MAP_SHARED | (shmaddr ? MAP_FIXED : 0);
        size_t seg_sz = e->size;
        // H-08: Reject fixed shmat() addresses overlapping vroot internal VMAs!
        if (shmaddr) {
            uintptr_t s_lo = (uintptr_t)shmaddr;
            if (s_lo + seg_sz < s_lo || vroot_vma_overlaps_protected(s_lo, s_lo + seg_sz)) {
                svc1(__NR_close, fd);
                k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2559);
                ret = -EINVAL;
                break;
            }
        }
        long addr = svc6(__NR_mmap, (long)shmaddr, (long)seg_sz, prot, flags, fd, 0);
        svc1(__NR_close, fd);
        if (addr < 0 && addr > -4096) { k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2559); ret = addr; break; }
        pid_t att_pid = (pid_t)svc1(__NR_getpid, 0);
        vk_vshm_add_attacher(e, att_pid);
        e->lpid = att_pid;
        k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2559);
        uint64_t _sm_2580; k_lock_shield(&g_shm_att_lock, &_sm_2580);
        for (int k = 0; k < MAX_VSHM_ATTACH; k++) {
            if (g_shm_attaches[k].addr == NULL) {
                g_shm_attaches[k].addr = (void *)addr;
                g_shm_attaches[k].size = seg_sz;
                g_shm_attaches[k].shmid = shmid;
                break;
            }
        }
        k_unlock_shield(&g_shm_att_lock, _sm_2580);
        ret = addr;
        break;
    }
    case __NR_shmdt: {
        // shmdt(shmaddr)
        void *shmaddr = (void *)a0;
        uint64_t _sm_2596; k_lock_shield(&g_shm_att_lock, &_sm_2596);
        int idx = -1;
        for (int k = 0; k < MAX_VSHM_ATTACH; k++) {
            if (g_shm_attaches[k].addr == shmaddr) { idx = k; break; }
        }
        if (idx < 0) { k_unlock_shield(&g_shm_att_lock, _sm_2596); ret = -EINVAL; break; }
        size_t sz = g_shm_attaches[idx].size;
        int shmid = g_shm_attaches[idx].shmid;
        g_shm_attaches[idx].addr = NULL;
        k_unlock_shield(&g_shm_att_lock, _sm_2596);
        svc2(__NR_munmap, (long)shmaddr, (long)sz);
        if (g_vstate) {
            pid_t my_pid = (pid_t)svc1(__NR_getpid, 0);
            uint64_t _sm_2608; k_lock_shared_shield(&g_vstate->shm_lock, &_sm_2608);
            for (int k = 0; k < MAX_VSHM; k++) {
                if (g_vstate->shms[k].in_use && g_vstate->shms[k].id == shmid) {
                    vk_vshm_remove_attacher(&g_vstate->shms[k], my_pid);
                    if (g_vstate->shms[k].rmid && g_vstate->shms[k].nattch == 0) {
                        svc3(__NR_unlinkat, AT_FDCWD, (long)g_vstate->shms[k].backing_path, 0);
                        g_vstate->shms[k].in_use = 0;
                    }
                    break;
                }
            }
            k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2608);
        }
        ret = 0;
        break;
    }
    case __NR_shmctl: {
        // shmctl(shmid, cmd, buf)
        int shmid = (int)a0;
        int cmd = (int)a1 & ~0x100; // mask IPC_64
        void *buf = (void *)a2;
        if (!g_vstate) { ret = -ENOSYS; break; }
        uint64_t _sm_2630; k_lock_shared_shield(&g_vstate->shm_lock, &_sm_2630);
        struct vshm_entry *e = NULL;
        for (int k = 0; k < MAX_VSHM; k++) {
            if (g_vstate->shms[k].in_use && g_vstate->shms[k].id == shmid) {
                e = &g_vstate->shms[k];
                break;
            }
        }
        if (!e) { k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2630); ret = -EINVAL; break; }
        if (cmd == 0) { // IPC_RMID
            vk_vshm_prune_dead(e);
            e->rmid = 1;
            if (e->nattch == 0) {
                svc3(__NR_unlinkat, AT_FDCWD, (long)e->backing_path, 0);
                e->in_use = 0;
            }
            ret = 0;
        } else if (cmd == 2 && buf) { // IPC_STAT
            vk_vshm_prune_dead(e);
            // Linux AArch64 shmid64_ds layout
            struct v_ipc64_perm {
                int key; uint32_t uid; uint32_t gid; uint32_t cuid; uint32_t cgid;
                uint32_t mode; uint16_t seq; uint16_t pad2;
                unsigned long unused1; unsigned long unused2;
            };
            struct v_shmid64_ds {
                struct v_ipc64_perm shm_perm;
                size_t shm_segsz;
                long shm_atime; long shm_dtime; long shm_ctime;
                int shm_cpid; int shm_lpid;
                unsigned long shm_nattch;
                unsigned long unused4; unsigned long unused5;
            };
            struct v_shmid64_ds ds;
            k_memset(&ds, 0, sizeof(ds));
            ds.shm_perm.key = e->key;
            ds.shm_perm.mode = 0600;
            ds.shm_segsz = e->size;
            ds.shm_cpid = e->cpid;
            ds.shm_lpid = e->lpid;
            ds.shm_nattch = (unsigned long)e->nattch;
            // C-14: Release cross-process shm_lock BEFORE dereferencing guest buf (which may SIGSEGV)!
            k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2630);
            k_memcpy(buf, &ds, sizeof(ds));
            ret = 0;
            break;
        } else {
            ret = 0;
        }
        k_unlock_shared_shield(&g_vstate->shm_lock, _sm_2630);
        break;
    }

    // --- Android Seccomp Polyfills ---
    default:
        return 0;
    }
    if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, NULL, ret);
    *ret_out = ret;
    return 1;
}

// Exp #15: Anon ELF Loader helper for dynamic shared library mmap(..., PROT_EXEC, fd >= 0).
// Note: preserves MAP_SHARED/MAP_SHARED_VALIDATE semantics unmodified. Loaders that map fd PROT_READ
// first and only later upgrade via mprotect(PROT_EXEC) without a PROT_EXEC mmap stay file-backed.
long __attribute__((noinline)) vk_do_mmap(long addr, long len, long prot, long flags, long fd, long offset) {
#ifndef MAP_TYPE
#define MAP_TYPE 0x0f
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MREMAP_MAYMOVE
#define MREMAP_MAYMOVE 1
#endif
#ifndef MREMAP_FIXED
#define MREMAP_FIXED 2
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif
    if (!g_vstate || !g_vstate->anon_exec || !(prot & PROT_EXEC) ||
        (flags & MAP_ANONYMOUS) || (flags & MAP_TYPE) != MAP_PRIVATE || fd < 0) {
        return svc6(__NR_mmap, addr, len, prot, flags, fd, offset);
    }
    if ((prot & ~(long)(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0) {
        return -EINVAL;
    }
    if (len <= 0 || offset < 0 || ((uint64_t)offset & (uint64_t)(g_page_size - 1)) != 0) {
        return -EINVAL;
    }
    if ((flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) &&
        ((uintptr_t)addr & (uintptr_t)(g_page_size - 1)) != 0) {
        return -EINVAL;
    }
    uintptr_t ulen = (uintptr_t)len;
    size_t map_len = (size_t)k_page_up(ulen);
    if (map_len < (size_t)ulen || map_len > (size_t)0x80000000UL) {
        return -ENOMEM;
    }
    if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) {
        uintptr_t uaddr = (uintptr_t)addr;
        if (uaddr + map_len < uaddr || vroot_vma_overlaps_protected(uaddr, uaddr + map_len) ||
            (g_pt_scratch_lo && g_pt_scratch_hi && uaddr < g_pt_scratch_hi && uaddr + map_len > g_pt_scratch_lo)) {
            return -EACCES;
        }
    }
    // Validate fd type and read permissions BEFORE MAP_FIXED so invalid fds never unmap guest VMAs!
    struct stat st;
    if (svc2(__NR_fstat, fd, (long)&st) != 0 || !S_ISREG(st.st_mode)) {
        return svc6(__NR_mmap, addr, len, prot, flags, fd, offset);
    }
    long fl = svc2(__NR_fcntl, fd, F_GETFL);
    if (fl < 0) return -EBADF;
    if ((fl & O_PATH) || (fl & O_ACCMODE) == O_WRONLY) return -EACCES;

    int is_atomic_fixed = ((flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) == MAP_FIXED);
    long anon_flags = MAP_PRIVATE | MAP_ANONYMOUS | (is_atomic_fixed ? 0 : (flags & MAP_FIXED_NOREPLACE));
    long stage = svc6(__NR_mmap, is_atomic_fixed ? 0 : addr, (long)map_len, PROT_READ | PROT_WRITE, anon_flags, -1, 0);
    if (stage < 0 && stage > -4096) {
        return stage;
    }
    size_t bytes_read = 0;
    if (st.st_size > 0 && (uint64_t)offset < (uint64_t)st.st_size) {
        uint64_t avail = (uint64_t)st.st_size - (uint64_t)offset;
        size_t to_read = (avail < (uint64_t)map_len) ? (size_t)avail : map_len;
        while (bytes_read < to_read) {
            long r = svc4(__NR_pread64, fd, (long)((uintptr_t)stage + bytes_read),
                          (long)(to_read - bytes_read), (long)((uint64_t)offset + bytes_read));
            if (r < 0) {
                if (r == -EINTR) continue;
                svc2(__NR_munmap, stage, (long)map_len);
                return r;
            }
            if (r == 0) break;
            bytes_read += (size_t)r;
        }
    }
    // Flush ARM64 D/I cache ONLY across touched file pages so untouched EOF tail pages stay lazy!
    if (bytes_read > 0) {
        size_t flush_len = (size_t)k_page_up((uintptr_t)bytes_read);
        if (flush_len > map_len) flush_len = map_len;
        __builtin___clear_cache((char *)stage, (char *)(stage + flush_len));
    }
    long mr = svc3(__NR_mprotect, stage, (long)map_len, prot);
    if (mr < 0) {
        svc2(__NR_munmap, stage, (long)map_len);
        return mr;
    }
    if (is_atomic_fixed) {
        long moved = svc5(__NR_mremap, stage, (long)map_len, (long)map_len,
                          MREMAP_MAYMOVE | MREMAP_FIXED, addr);
        if (moved < 0 && moved > -4096) {
            svc2(__NR_munmap, stage, (long)map_len);
            return moved;
        }
        if (!(g_vstate && g_vstate->no_rewrite)) {
            vroot_rw_register_anon_elf((uintptr_t)moved, (uintptr_t)moved + map_len,
                                       (size_t)offset, 0, 0, (int)fd, (size_t)st.st_size);
        }
        return moved;
    }
    if (!(g_vstate && g_vstate->no_rewrite)) {
        vroot_rw_register_anon_elf((uintptr_t)stage, (uintptr_t)stage + map_len,
                                   (size_t)offset, 0, 0, (int)fd, (size_t)st.st_size);
    }
    return stage;
}

long __attribute__((noinline)) vk_handle_mmap(long a0, long a1, long a2, long a3, long a4, long a5) {
    if ((a3 & MAP_TYPE) == MAP_SHARED && (a3 & MAP_ANONYMOUS)) {
        long r = vk_mmap_shmanon(a0, a1, a2, a3, a4, a5);
        if (!(r < 0 && r > -4096) && a1 > 0 && g_vstate && g_vstate->anon_exec) {
            vroot_rw_invalidate_anon_range((uintptr_t)r, (uintptr_t)r + (size_t)k_page_up((uintptr_t)a1));
        }
        return r;
    }
    if (g_vstate && g_vstate->anon_exec) {
        return vk_do_mmap(a0, a1, a2, a3, a4, a5);
    }
    return svc6(__NR_mmap, a0, a1, a2, a3, a4, a5);
}

// --- Virtual Kernel Syscall Core Router (shared by Zero-SIGSYS Rewriter & SIGSYS Fallback) ---
long vroot_dispatch_core(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                         int is_fast_path, int *need_fallback, ucontext_t *uc) {
    // Reject non-zero upper 32 bits in x8 before seccomp/dispatch/real_svc_start fallback.
    if (((uint64_t)nr >> 32) != 0) {
        if (need_fallback) *need_fallback = 0;
        return -ENOSYS;
    }
    if (!is_fast_path && __builtin_expect(vseccomp_active(), 0)) {
        long sc_ret = 0;
        if (vseccomp_check((uint64_t)nr, a0, a1, a2, a3, a4, a5, uc ? uc->uc_mcontext.pc : 0, uc, &sc_ret)) {
            if (need_fallback) *need_fallback = 0;
            return sc_ret;
        }
    }

    long ret = -ENOSYS;
    if (vk_ops_fs_read_fd(nr, a0, a1, a2, a3, a4, a5, is_fast_path, need_fallback, &ret)) return ret;
    if (vk_ops_proc_sig(nr, a0, a1, a2, a3, a4, a5, is_fast_path, need_fallback, uc, &ret)) return ret;
    if (vk_ops_fs_mutate(nr, a0, a1, a2, a3, a4, a5, &ret)) return ret;
    if (vk_ops_net(nr, a0, a1, a2, a3, a4, a5, &ret)) return ret;
    if (vk_ops_ipc_shm(nr, a0, a1, a2, a3, a4, a5, &ret)) return ret;

    if (vseccomp_active()) {
        ret = svc6(nr, a0, a1, a2, a3, a4, a5);
    } else {
        if (g_vstate && g_vstate->debug) {
            char nb[32];
            k_utoa((unsigned long)nr, nb);
            k_write_str(2, "[vroot:unhandled_nr=");
            k_write_str(2, nb);
            k_write_str(2, "]\n");
        }
        ret = -ENOSYS;
    }
    if (g_vstate && g_vstate->trace) vk_trace_emit_host(nr, NULL, ret);
    return ret;
}

void vroot_sigsys_handler_c(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    uint64_t orig_pc = uc->uc_mcontext.pc;
    long ret = vroot_dispatch_core((long)uc->uc_mcontext.regs[8],
                                   (long)uc->uc_mcontext.regs[0],
                                   (long)uc->uc_mcontext.regs[1],
                                   (long)uc->uc_mcontext.regs[2],
                                   (long)uc->uc_mcontext.regs[3],
                                   (long)uc->uc_mcontext.regs[4],
                                   (long)uc->uc_mcontext.regs[5],
                                   0, NULL, uc);
    // Do not clobber x0 if execve/execveat redirected PC to in_process_execve_trampoline!
    if (uc->uc_mcontext.pc == orig_pc) {
        uc->uc_mcontext.regs[0] = (uint64_t)ret;
    }
}

// H-08: Detach all SysV SHM attachments on execve() so nattch & rmid GC stay accurate!
void vkernel_detach_shm_on_exec(void) {
    uint64_t _sm_det; k_lock_shield(&g_shm_att_lock, &_sm_det);
    int ids[MAX_VSHM_ATTACH];
    int cnt = 0;
    for (int k = 0; k < MAX_VSHM_ATTACH; k++) {
        if (g_shm_attaches[k].addr != NULL) {
            ids[cnt++] = g_shm_attaches[k].shmid;
            g_shm_attaches[k].addr = NULL;
            g_shm_attaches[k].size = 0;
            g_shm_attaches[k].shmid = 0;
        }
    }
    k_unlock_shield(&g_shm_att_lock, _sm_det);
    if (cnt > 0 && g_vstate) {
        pid_t my_pid = (pid_t)svc1(__NR_getpid, 0);
        uint64_t _sm_shm; k_lock_shared_shield(&g_vstate->shm_lock, &_sm_shm);
        for (int i = 0; i < cnt; i++) {
            for (int s = 0; s < MAX_VSHM; s++) {
                if (g_vstate->shms[s].in_use && g_vstate->shms[s].id == ids[i]) {
                    vk_vshm_remove_attacher(&g_vstate->shms[s], my_pid);
                    if (g_vstate->shms[s].rmid && g_vstate->shms[s].nattch == 0) {
                        svc3(__NR_unlinkat, AT_FDCWD, (long)g_vstate->shms[s].backing_path, 0);
                        g_vstate->shms[s].in_use = 0;
                    }
                    break;
                }
            }
        }
        k_unlock_shared_shield(&g_vstate->shm_lock, _sm_shm);
    }
}

int install_vroot_seccomp(void) {
    uint64_t ip_lo_addr = (uint64_t)(uintptr_t)real_svc_start;
    uint64_t ip_hi_addr = (uint64_t)(uintptr_t)real_svc_end;
    uint32_t hi32 = (uint32_t)(ip_lo_addr >> 32);
    uint32_t lo32_start = (uint32_t)(ip_lo_addr & 0xffffffffULL);
    uint32_t lo32_end = (uint32_t)(ip_hi_addr & 0xffffffffULL);

    static const uint32_t trapped_syscalls[] = {
        __NR_getpid, __NR_getppid, __NR_getpgid, __NR_setpgid, __NR_getsid, __NR_kill, __NR_tgkill,
        __NR_gettid, __NR_set_tid_address, __NR_tkill, __NR_rt_tgsigqueueinfo,
        __NR_sched_getaffinity, __NR_sched_setaffinity,
        __NR_sched_getparam, __NR_sched_setparam,
        __NR_sched_getscheduler, __NR_sched_setscheduler,
        __NR_getpriority, __NR_setpriority,
        __NR_wait4, __NR_waitid, __NR_socketpair,
        __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
        __NR_getresuid, __NR_getresgid,
        __NR_setuid, __NR_setgid, __NR_setreuid, __NR_setregid,
        __NR_setresuid, __NR_setresgid, __NR_setfsuid, __NR_setfsgid,
        __NR_getgroups, __NR_setgroups, __NR_capget, __NR_capset,
        __NR_uname, __NR_sethostname,
        __NR_mount, __NR_umount2, __NR_chroot,
        __NR_brk,
        __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_sigaltstack,
        __NR_clone, __NR_clone3, __NR_execve, __NR_execveat,
        __NR_openat, __NR_faccessat, __NR_faccessat2,
        __NR_newfstatat, __NR_fstat, __NR_statx, __NR_readlinkat,
        __NR_mkdirat, __NR_unlinkat, __NR_symlinkat, __NR_linkat, __NR_mknodat,
        __NR_renameat, __NR_renameat2, __NR_fchmodat, __NR_fchmodat2, __NR_fchmod,
        __NR_fchownat, __NR_fchown,
        __NR_utimensat, __NR_truncate, __NR_statfs, __NR_fstatfs, __NR_chdir, __NR_getcwd,
        __NR_inotify_add_watch,
        __NR_setxattr, __NR_lsetxattr, __NR_fsetxattr, __NR_getxattr, __NR_lgetxattr, __NR_fgetxattr,
        __NR_listxattr, __NR_llistxattr, __NR_flistxattr, __NR_removexattr, __NR_lremovexattr, __NR_fremovexattr,
        __NR_bind, __NR_connect, __NR_getsockname, __NR_getpeername, __NR_getsockopt,
        __NR_sendto, __NR_recvfrom, __NR_sendmsg, __NR_recvmsg, __NR_sendmmsg, __NR_recvmmsg,
        __NR_shmget, __NR_shmat, __NR_shmdt, __NR_shmctl,
        __NR_prlimit64, __NR_prctl, __NR_seccomp,
        __NR_rseq, __NR_io_uring_setup, __NR_close_range, __NR_openat2, __NR_pidfd_open,
    };
    const size_t n_trapped = sizeof(trapped_syscalls) / sizeof(trapped_syscalls[0]);

    struct sock_filter f[512];
    size_t idx = 0;

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xc00000b7U
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
    // Enforce AArch64 ABI before matching ARM64 syscall numbers (blocks 32-bit compat ABI bypass).
    // Prefer SECCOMP_RET_KILL_PROCESS (kills entire multithreaded process) with fallback to SECCOMP_RET_KILL on kernels < 4.14.
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    size_t arch_kill_idx = idx;
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigreturn, 0, 1);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi32, 0, 4);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer));
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo32_start, 0, 2);
    f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, lo32_end, 1, 0);
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Trap ALL clone() calls (including CLONE_THREAD for Lab Exp #1 Virtual TID Table!)
    // so both processes and worker threads run through vkernel.c cleanly.
    for (size_t i = 0; i < n_trapped; i++) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, trapped_syscalls[i], 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }
    int need_dir_traps = 1;
    if (need_dir_traps) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getdents64, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_dup, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_dup3, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
        // Only trap fcntl for F_DUPFD / F_DUPFD_CLOEXEC so F_GETFL/F_SETFL/F_SETLK stay native!
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fcntl, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_DUPFD, 1, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_DUPFD_CLOEXEC, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }
    if (g_upper_len > 0) {
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_lseek, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }
    if (g_vstate && g_vstate->init_pid > 0) {
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x540FU, 1, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x5410U, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }
    if (!g_vstate || !g_vstate->no_rewrite) {
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 1, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mremap, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }
    if (g_vstate && g_vstate->anon_exec) {
        // Trap only (flags & MAP_TYPE) == MAP_PRIVATE file-backed PROT_EXEC mmap() so
        // MAP_SHARED_VALIDATE (0x03) and anonymous mappings stay native with zero trap overhead.
#ifndef MAP_TYPE
#define MAP_TYPE 0x0f
#endif
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 7);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 5);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MAP_ANONYMOUS, 3, 0);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, MAP_TYPE);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MAP_PRIVATE, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }
    if (g_vstate) {
        // Trap mmap ONLY when BOTH MAP_SHARED (0x01) AND MAP_ANONYMOUS (0x20) are set
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 4);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MAP_SHARED, 0, 2);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MAP_ANONYMOUS, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    }

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)idx, .filter = f };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        // Fallback for kernels < 4.14 that do not support SECCOMP_RET_KILL_PROCESS
        f[arch_kill_idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -1;
    }
    return 0;
}

