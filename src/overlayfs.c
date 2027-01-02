// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"

// --- Cross-Process Coherent OverlayFS State + Resolved Path Cache ---
#define OVL_PCACHE_SZ 512
#define OVL_PCACHE_PATH_MAX 512
struct ovl_pcache_entry {
    uint64_t gen;
    uint64_t hash;
    uint8_t  follow;
    char     in_path[OVL_PCACHE_PATH_MAX];
    char     host_path[OVL_PCACHE_PATH_MAX];
    char     guest_path[OVL_PCACHE_PATH_MAX];
};
static struct ovl_pcache_entry g_pcache[OVL_PCACHE_SZ];
static volatile int g_pcache_lock = 0;

// Cross-process coherent in-memory index of active top-level entries & whiteouts in upper/.
// Synchronized via g_ovl_shm->gen (MAP_SHARED) so lookups of untouched image trees (/usr, /lib, /bin)
// skip probing upper/ completely even after /tmp or /var logs have been written!
// Trust boundary note: g_ovl_shm is strictly guest-side performance state; the out-of-process
// --sandbox supervisor never reads g_ovl_shm and tracks its own private pol->ro_cache_gen.
#define OVL_UPPER_TOP_MAX 64
struct ovl_upper_top_idx {
    uint64_t gen;
    int      count;
    int      overflow;
    int      has_root_opq;
    uint64_t hashes[OVL_UPPER_TOP_MAX];
};
static struct ovl_upper_top_idx g_upper_top;
static volatile int g_upper_top_lock = 0;

void ovl_pcache_reset(void) {
    g_pcache_lock = 0;
    g_upper_top_lock = 0;
    g_upper_top.gen = 0;
    for (int i = 0; i < OVL_PCACHE_SZ; i++) g_pcache[i].gen = 0;
}

void ovl_bump_gen(void) {
    if (g_ovl_shm) {
        __atomic_add_fetch(&g_ovl_shm->gen, 1, __ATOMIC_RELEASE);
    }
}

void ovl_mark_has_whiteouts(void) {
    if (g_ovl_shm) {
        __atomic_store_n(&g_ovl_shm->has_whiteouts, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_ovl_shm->gen, 1, __ATOMIC_RELEASE);
    }
}

static int ovl_scan_for_whiteouts(const char *dir_path, int depth) {
    if (depth > 64) return 0;
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    char buf[2048];
    int found = 0;
    for (;;) {
        long n = svc3(__NR_getdents64, fd, (long)buf, sizeof(buf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
            if (k_strcmp(d->d_name, ".") != 0 && k_strcmp(d->d_name, "..") != 0 &&
                k_strcmp(d->d_name, ".wh..wh..shm") != 0 &&
                k_strncmp(d->d_name, ".vroot_", 7) != 0) {
                if (k_strncmp(d->d_name, ".wh.", 4) == 0) {
                    found = 1;
                    break;
                }
                char sub[MAX_PATH];
                k_strlcpy(sub, dir_path, sizeof(sub));
                size_t l = k_strlen(sub);
                if (l + 1 < sizeof(sub)) { sub[l++] = '/'; sub[l] = '\0'; }
                k_strlcpy(sub + l, d->d_name, sizeof(sub) - l);
                struct stat st;
                if (ovl_lstat_exists(sub, &st) && S_ISDIR(st.st_mode)) {
                    if (ovl_scan_for_whiteouts(sub, depth + 1)) {
                        found = 1;
                        break;
                    }
                }
            }
            pos += d->d_reclen;
        }
        if (found) break;
    }
    svc1(__NR_close, fd);
    return found;
}

void ovl_init_shm(void) {
    if (g_upper_len == 0) return;
    size_t mlen = 0;
    const char *mbase = vroot_meta_base(&mlen);
    if (mlen == 0) return;
    char shm_path[MAX_PATH];
    k_strlcpy(shm_path, mbase, sizeof(shm_path));
    size_t l = k_strlen(shm_path);
    k_strlcpy(shm_path + l, "/.wh..wh..shm", sizeof(shm_path) - l);
    int fd = open(shm_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(fd);
        return;
    }
    if ((size_t)st.st_size < g_page_size) {
        if (ftruncate(fd, (off_t)g_page_size) != 0) { close(fd); return; }
    }
    void *m = mmap(NULL, g_page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return;
    g_ovl_shm = (struct ovl_shm_state *)m;
    if (g_ovl_shm->magic != OVL_SHM_MAGIC) {
        g_ovl_shm->has_whiteouts = (uint32_t)ovl_scan_for_whiteouts(g_upper, 0);
        g_ovl_shm->gen = 1;
        __atomic_store_n(&g_ovl_shm->magic, OVL_SHM_MAGIC, __ATOMIC_RELEASE);
    } else if (!g_ovl_shm->has_whiteouts) {
        // Re-verify once on fresh vroot startup in case whiteouts were copied in via snapshot/clone!
        if (ovl_scan_for_whiteouts(g_upper, 0)) {
            __atomic_store_n(&g_ovl_shm->has_whiteouts, 1, __ATOMIC_RELEASE);
        }
    }
}

// --- Path Virtualization ---
int is_host_passthrough(const char *guest_path) {
    if (k_strcmp(guest_path, "/dev") == 0 || k_strncmp(guest_path, "/dev/", 5) == 0) {
        if (k_strncmp(guest_path, "/dev/shm", 8) == 0 && (guest_path[8] == '\0' || guest_path[8] == '/')) return 0;
        if (k_strcmp(guest_path, "/dev/stdin") == 0) return 0;
        if (k_strcmp(guest_path, "/dev/stdout") == 0) return 0;
        if (k_strcmp(guest_path, "/dev/stderr") == 0) return 0;
        if (k_strncmp(guest_path, "/dev/fd/", 8) == 0) return 0;
        return 1;
    }
    if (k_strcmp(guest_path, "/proc") == 0 || k_strncmp(guest_path, "/proc/", 6) == 0) {
        return 1;
    }
    if (k_strcmp(guest_path, "/sys") == 0 || k_strncmp(guest_path, "/sys/", 5) == 0) {
        return 1;
    }
    return 0;
}

int host_to_guest(const char *host, char *guest, size_t gsz) {
    // Prioritize internal virtual-hardlink backing store reverse-mapping before bind mounts
    // so binding a parent directory of upper/ never shadows /.vroot_hl/<ino> -> vmeta lookup.
    if (ovl_is_host_vhl_path(host)) {
        k_strlcpy(guest, host + g_upper_len, gsz);
        return 1;
    }
    if (g_dedup_dir_len > 0 && k_strncmp(host, g_dedup_dir, g_dedup_dir_len) == 0 &&
        host[g_dedup_dir_len] == '/') {
        const char *rel = host + g_dedup_dir_len + 1;
        if (k_strlen(rel) == 72) {
            char cand[96], chk[80];
            k_memcpy(cand, "/.vroot_dedup/", 14);
            k_memcpy(cand + 14, rel, 73);
            if (ovl_parse_dedup_target(cand, 86, chk, sizeof(chk))) {
                k_strlcpy(guest, cand, gsz);
                return 1;
            }
        }
    }
    // Reverse-map bind mounts next
    if (g_vstate && g_vstate->bind_count > 0) {
        for (int i = 0; i < g_vstate->bind_count; i++) {
            size_t hl = k_strlen(g_vstate->binds[i].host_prefix);
            if (hl > 0 && k_strncmp(host, g_vstate->binds[i].host_prefix, hl) == 0 &&
                (host[hl] == '\0' || host[hl] == '/')) {
                k_strlcpy(guest, g_vstate->binds[i].guest_prefix, gsz);
                size_t gl = k_strlen(guest);
                k_strlcpy(guest + gl, host + hl, gsz - gl);
                return 1;
            }
        }
    }
    // Reverse-map OverlayFS upperdir
    if (g_upper_len > 0 && k_strncmp(host, g_upper, g_upper_len) == 0 &&
        (host[g_upper_len] == '\0' || host[g_upper_len] == '/')) {
        if (host[g_upper_len] == '\0') k_strlcpy(guest, "/", gsz);
        else k_strlcpy(guest, host + g_upper_len, gsz);
        return 1;
    }
    // Reverse-map /proc/<host_pid>[/...] -> /proc/<vpid>[/...] when --pid1 is active
    if (g_vstate && g_vstate->init_pid > 0 &&
        k_strncmp(host, "/proc/", 6) == 0 && host[6] >= '0' && host[6] <= '9') {
        const char *p = host + 6;
        uint64_t val = 0;
        while (*p >= '0' && *p <= '9') {
            if (val < 100000000ULL) val = val * 10ULL + (uint64_t)(*p - '0');
            p++;
        }
        if (val > 0 && (*p == '\0' || *p == '/')) {
            pid_t hp = (pid_t)val;
            if (hp == g_vstate->init_pid || vpid_is_tracked_host(hp)) {
                pid_t vp = vpid_from_host(hp);
                if (vp > 0) {
                    char vb[24];
                    k_utoa((unsigned long)vp, vb);
                    size_t pl = 6;
                    size_t vl = k_strlen(vb);
                    if (pl + vl + 1 < gsz) {
                        k_memcpy(guest, "/proc/", pl);
                        k_memcpy(guest + pl, vb, vl);
                        k_strlcpy(guest + pl + vl, p, gsz - (pl + vl));
                        return 1;
                    }
                }
            }
        }
    }
    if (k_strncmp(host, g_rootfs, g_rootfs_len) == 0 &&
        (host[g_rootfs_len] == '\0' || host[g_rootfs_len] == '/')) {
        if (host[g_rootfs_len] == '\0') k_strlcpy(guest, "/", gsz);
        else k_strlcpy(guest, host + g_rootfs_len, gsz);
        return 1;
    }
    k_strlcpy(guest, host, gsz);
    return 0;
}

// --- True Userspace OverlayFS Helpers (Copy-on-Write + Whiteouts + Opaque Dirs) ---
static uint64_t k_fnv1a(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; s[i]; i++) h = (h ^ (uint8_t)s[i]) * 1099511628211ULL;
    return h;
}

static void ovl_upper_top_refresh_locked(uint64_t cur_gen) {
    g_upper_top.count = 0;
    g_upper_top.overflow = 0;
    g_upper_top.has_root_opq = 0;
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)g_upper, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) {
        g_upper_top.overflow = 1;
        g_upper_top.gen = cur_gen;
        return;
    }
    char buf[2048];
    for (;;) {
        long n = svc3(__NR_getdents64, fd, (long)buf, sizeof(buf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
            const char *nm = d->d_name;
            if (k_strcmp(nm, ".") != 0 && k_strcmp(nm, "..") != 0 &&
                k_strcmp(nm, ".wh..wh..shm") != 0 &&
                k_strncmp(nm, ".vroot_", 7) != 0) {
                if (k_strcmp(nm, ".wh..wh..opq") == 0) {
                    g_upper_top.has_root_opq = 1;
                } else if (g_upper_top.count < OVL_UPPER_TOP_MAX) {
                    g_upper_top.hashes[g_upper_top.count++] = k_fnv1a(nm);
                } else {
                    g_upper_top.overflow = 1;
                }
            }
            pos += d->d_reclen;
        }
        if (g_upper_top.overflow) break;
    }
    svc1(__NR_close, fd);
    g_upper_top.gen = cur_gen;
}

// Returns 1 if upper/ may contain an entry or whiteout affecting `guest`,
// or 0 if `guest`'s top-level component is definitely absent from upper/ (0 syscalls!).
static int ovl_upper_may_contain(const char *guest) {
    if (!g_ovl_shm || g_upper_len == 0 || !guest || guest[0] != '/') return 1;
    uint64_t cur_gen = __atomic_load_n(&g_ovl_shm->gen, __ATOMIC_ACQUIRE);
    if (cur_gen == 0) return 1;

    // Extract top-level component: "/usr/lib/foo" -> "usr"
    const char *p = guest + 1;
    while (*p == '/') p++;
    if (*p == '\0') return 1;
    char top[256];
    size_t tl = 0;
    while (p[tl] && p[tl] != '/' && tl + 1 < sizeof(top)) {
        top[tl] = p[tl];
        tl++;
    }
    top[tl] = '\0';
    if (p[tl] != '\0' && p[tl] != '/') return 1; // unusually long component -> safe fallback
    if (tl > 251) return 1; // 252..255B components use hashed ".wh.~<16hex>" whiteouts -> probe upper!

    char wh_top[264];
    k_memcpy(wh_top, ".wh.", 4);
    k_strlcpy(wh_top + 4, top, sizeof(wh_top) - 4);
    uint64_t h_top = k_fnv1a(top);
    uint64_t h_wh = k_fnv1a(wh_top);

    uint64_t _sm_utop; k_lock_shield(&g_upper_top_lock, &_sm_utop);
    if (g_upper_top.gen != cur_gen) {
        ovl_upper_top_refresh_locked(cur_gen);
    }
    int res = 0;
    if (g_upper_top.overflow || g_upper_top.has_root_opq) {
        res = 1;
    } else {
        for (int i = 0; i < g_upper_top.count; i++) {
            if (g_upper_top.hashes[i] == h_top || g_upper_top.hashes[i] == h_wh) {
                res = 1;
                break;
            }
        }
    }
    k_unlock_shield(&g_upper_top_lock, _sm_utop);
    return res;
}

static int is_bind_mounted(const char *guest) {
    if (!g_vstate || g_vstate->bind_count <= 0) return 0;
    for (int i = 0; i < g_vstate->bind_count; i++) {
        size_t bl = g_vstate->binds[i].guest_len;
        if (bl > 0 && k_strncmp(guest, g_vstate->binds[i].guest_prefix, bl) == 0 &&
            (guest[bl] == '\0' || guest[bl] == '/')) {
            return 1;
        }
    }
    return 0;
}

int is_rootfs_guest_path(const char *guest) {
    if (!guest || guest[0] != '/') return 0;
    if (is_host_passthrough(guest)) return 0;
    if (k_strcmp(guest, "/dev/stdin") == 0 || k_strcmp(guest, "/dev/stdout") == 0 ||
        k_strcmp(guest, "/dev/stderr") == 0 || k_strncmp(guest, "/dev/fd/", 8) == 0) return 0;
    if (is_bind_mounted(guest)) return 0;
    return 1;
}

int is_overlay_path(const char *guest) {
    if (g_upper_len == 0) return 0;
    if (guest && k_strncmp(guest, "/dev/shm", 8) == 0 && (guest[8] == '\0' || guest[8] == '/')) return 0;
    return is_rootfs_guest_path(guest);
}

int is_vroot_hl_path(const char *gpath) {
    if (!gpath) return 0;
    return (k_strcmp(gpath, "/.vroot_hl") == 0 || k_strncmp(gpath, "/.vroot_hl/", 11) == 0);
}

int ovl_is_dedup_gpath(const char *gpath) {
    if (!gpath) return 0;
    return (k_strcmp(gpath, "/.vroot_dedup") == 0 || k_strncmp(gpath, "/.vroot_dedup/", 14) == 0);
}

int ovl_is_host_vhl_path(const char *hpath) {
    if (!hpath || g_upper_len == 0) return 0;
    if (k_strncmp(hpath, g_upper, g_upper_len) != 0) return 0;
    const char *tail = hpath + g_upper_len;
    return (k_strcmp(tail, "/.vroot_hl") == 0 || k_strncmp(tail, "/.vroot_hl/", 11) == 0);
}

int is_vroot_internal_sidecar(const char *gpath) {
    if (!gpath) return 0;
    if (k_strcmp(gpath, "/.vroot_meta") == 0 || k_strcmp(gpath, "/.wh..wh..shm") == 0 ||
        is_vroot_hl_path(gpath) || ovl_is_dedup_gpath(gpath)) return 1;
    const char *base = gpath;
    for (const char *p = gpath; *p; p++) {
        if (*p == '/') base = p + 1;
    }
    return (k_strncmp(base, ".wh.", 4) == 0);
}

void ovl_hl_backing_path(uint64_t hl_ino, char *out, size_t osz) {
    static const char hex[] = "0123456789abcdef";
    char tail[32];
    k_memcpy(tail, "/.vroot_hl/", 11);
    for (int i = 15; i >= 0; i--) {
        tail[11 + (15 - i)] = hex[(hl_ino >> (i * 4)) & 0xf];
    }
    tail[27] = '\0';
    size_t bl = g_upper_len;
    if (bl >= osz) bl = osz - 1;
    k_memcpy(out, g_upper, bl);
    k_strlcpy(out + bl, tail, osz - bl);
}

void ovl_join(const char *base, size_t blen, const char *guest, char *out, size_t osz) {
    if (blen >= osz) blen = osz - 1;
    k_memcpy(out, base, blen);
    if (k_strcmp(guest, "/") == 0) {
        out[blen] = '\0';
    } else {
        k_strlcpy(out + blen, guest, osz - blen);
    }
}

int ovl_lstat_exists(const char *hpath, struct stat *st_out) {
    struct stat st;
    if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)hpath, (long)&st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (st_out) *st_out = st;
        return 1;
    }
    return 0;
}

static void ovl_whiteout_path(const char *guest, char *wh_out, size_t osz) {
    // /a/b/c -> <g_upper>/a/b/.wh.c
    // H2.4: For 252..255-byte filenames where ".wh.<name>" exceeds NAME_MAX (255),
    // use a deterministic 21-byte hashed whiteout ".wh.~<16hex(fnv1a(name))>"!
    size_t gl = k_strlen(guest);
    while (gl > 1 && guest[gl - 1] == '/') gl--;
    size_t slash = gl;
    while (slash > 0 && guest[slash - 1] != '/') slash--;
    size_t bl = g_upper_len;
    if (bl >= osz) bl = osz - 1;
    k_memcpy(wh_out, g_upper, bl);
    size_t pos = bl;
    if (slash > 1) {
        size_t plen = slash - 1; // up to before last '/'
        if (pos + plen >= osz) plen = osz - 1 - pos;
        k_memcpy(wh_out + pos, guest, plen);
        pos += plen;
    }
    size_t nlen = gl - slash;
    if (nlen > 251) {
        uint64_t h = 1469598103934665603ULL;
        for (size_t i = 0; i < nlen; i++) {
            h = (h ^ (uint8_t)guest[slash + i]) * 1099511628211ULL;
        }
        static const char hex[] = "0123456789abcdef";
        char full[24];
        full[0] = '/'; full[1] = '.'; full[2] = 'w'; full[3] = 'h'; full[4] = '.'; full[5] = '~';
        for (int i = 15; i >= 0; i--) { full[6 + i] = hex[h & 0xf]; h >>= 4; }
        full[22] = '\0';
        k_strlcpy(wh_out + pos, full, osz - pos);
        return;
    }
    k_strlcpy(wh_out + pos, "/.wh.", osz - pos);
    pos = k_strlen(wh_out);
    if (pos + nlen >= osz) nlen = osz - 1 - pos;
    k_memcpy(wh_out + pos, guest + slash, nlen);
    wh_out[pos + nlen] = '\0';
}

int ovl_is_opaque_dir(const char *guest_dir) {
    if (g_ovl_shm && !__atomic_load_n(&g_ovl_shm->has_whiteouts, __ATOMIC_ACQUIRE)) return 0;
    char opq[MAX_PATH];
    ovl_join(g_upper, g_upper_len, guest_dir, opq, sizeof(opq));
    size_t l = k_strlen(opq);
    k_strlcpy(opq + l, "/.wh..wh..opq", sizeof(opq) - l);
    return ovl_lstat_exists(opq, NULL);
}

int ovl_is_hidden_lower(const char *guest) {
    // Fast-path: zero whiteouts/opaque dirs exist in upper/ -> lower is NEVER hidden (0 syscalls!)
    if (g_ovl_shm && !__atomic_load_n(&g_ovl_shm->has_whiteouts, __ATOMIC_ACQUIRE)) return 0;
    // Returns 1 if `guest` or any ancestor is whited-out (or lives under an opaque upper dir while absent in upper)
    if (k_strcmp(guest, "/") == 0) return 0;
    char prefix[MAX_PATH], wh[MAX_PATH], up[MAX_PATH];
    size_t gl = k_strlen(guest);
    size_t pos = 1;
    while (pos <= gl) {
        if (pos == gl || guest[pos] == '/') {
            size_t plen = pos;
            if (plen >= sizeof(prefix)) plen = sizeof(prefix) - 1;
            k_memcpy(prefix, guest, plen);
            prefix[plen] = '\0';
            ovl_whiteout_path(prefix, wh, sizeof(wh));
            if (ovl_lstat_exists(wh, NULL)) return 1;
            if (pos < gl && ovl_is_opaque_dir(prefix)) {
                // Ancestor dir is opaque: only entries physically in upper exist!
                ovl_join(g_upper, g_upper_len, guest, up, sizeof(up));
                if (!ovl_lstat_exists(up, NULL)) return 1;
            }
        }
        pos++;
    }
    return 0;
}

void ovl_mkdir_parents(const char *upper_path) {
    char tmp[MAX_PATH];
    k_strlcpy(tmp, upper_path, sizeof(tmp));
    size_t len = k_strlen(tmp);
    for (size_t i = g_upper_len + 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            svc_no_eintr3(__NR_mkdirat, AT_FDCWD, (long)tmp, 0755);
            tmp[i] = '/';
        }
    }
}

void ovl_clear_whiteout(const char *guest) {
    if (k_strcmp(guest, "/") == 0) return;
    if (g_ovl_shm && !__atomic_load_n(&g_ovl_shm->has_whiteouts, __ATOMIC_ACQUIRE)) return;
    char wh[MAX_PATH];
    ovl_whiteout_path(guest, wh, sizeof(wh));
    if (svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)wh, 0) == 0) ovl_bump_gen();
}

void ovl_create_whiteout(const char *guest) {
    if (k_strcmp(guest, "/") == 0) return;
    char wh[MAX_PATH];
    ovl_whiteout_path(guest, wh, sizeof(wh));
    ovl_mkdir_parents(wh);
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)wh,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -ELOOP) {
        (void)svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)wh, 0);
        fd = (int)svc4(__NR_openat, AT_FDCWD, (long)wh,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    if (fd >= 0) svc1(__NR_close, fd);
    if (fd >= 0 || fd == -EEXIST) ovl_mark_has_whiteouts();
}

static int ovl_copy_fd_seq(int sfd, int dfd, char *buf, size_t bsz) {
    for (;;) {
        long nr_b = svc3(__NR_read, sfd, (long)buf, (long)bsz);
        if (nr_b < 0) {
            if (nr_b == -EINTR) continue;
            return (int)nr_b;
        }
        if (nr_b == 0) return 0;
        long off = 0;
        while (off < nr_b) {
            long nw = svc3(__NR_write, dfd, (long)(buf + off), nr_b - off);
            if (nw < 0) {
                if (nw == -EINTR) continue;
                return (int)nw;
            }
            if (nw == 0) return -EIO;
            off += nw;
        }
    }
}

__attribute__((noinline)) int ovl_copy_fd_data(int sfd, int dfd) {
    // Exp #13: Fast in-kernel copy_file_range (raw syscall #285, zero Bionic API-34 symbol)
    // with 5 multi-device guards: S_ISREG, partial/-EINTR/>2GiB loop, fatal ENOSPC propagate,
    // short-zero/legacy-errno fallback synced at exact offset loff_t, and atomic tmp caller.
    struct stat fst;
    uint64_t copied = 0;
    int use_cfr = (svc2(__NR_fstat, sfd, (long)&fst) == 0 && S_ISREG(fst.st_mode) && fst.st_size > 0);
    if (use_cfr) {
        while (copied < (uint64_t)fst.st_size) {
            uint64_t rem = (uint64_t)fst.st_size - copied;
            size_t chunk = (rem > (64ULL * 1024ULL * 1024ULL)) ? (64U * 1024U * 1024U) : (size_t)rem;
            int64_t off_in = (int64_t)copied;
            int64_t off_out = (int64_t)copied;
            long nc = svc6(__NR_copy_file_range, sfd, (long)&off_in, dfd, (long)&off_out, (long)chunk, 0);
            if (nc == -EINTR) continue;
            if (nc > 0) {
                copied += (uint64_t)nc;
                continue;
            }
            if (nc == 0) break; // Guard silent 0-byte EOF mid-file -> resume via pread64/pwrite64
            if (nc == -ENOSPC || nc == -EDQUOT || nc == -EFBIG || nc == -EIO || nc == -ENOMEM) {
                return (int)nc;
            }
            break; // Fallback for -ENOSYS/-EXDEV/-EINVAL/-EOPNOTSUPP/-EPERM etc.
        }
        if (copied >= (uint64_t)fst.st_size) return 0;
    }

    char buf[8192];
    for (;;) {
        long nr_b = svc4(__NR_pread64, sfd, (long)buf, (long)sizeof(buf), (long)copied);
        if (nr_b < 0) {
            if (nr_b == -EINTR) continue;
            if (nr_b == -ESPIPE && copied == 0) return ovl_copy_fd_seq(sfd, dfd, buf, sizeof(buf));
            return (int)nr_b;
        }
        if (nr_b == 0) return 0;
        long off = 0;
        while (off < nr_b) {
            long nw = svc4(__NR_pwrite64, dfd, (long)(buf + off), nr_b - off, (long)(copied + (uint64_t)off));
            if (nw < 0) {
                if (nw == -EINTR) continue;
                return (int)nw;
            }
            if (nw == 0) return -EIO;
            off += nw;
        }
        copied += (uint64_t)nr_b;
    }
}

static int ovl_copy_up_file_data(const char *lower, const char *upper, mode_t mode) {
    // H-10: Check read/copy errors AND write via temp file + atomic renameat() so partial copies never corrupt upper!
    int sfd = (int)svc4(__NR_openat, AT_FDCWD, (long)lower, O_RDONLY | O_CLOEXEC, 0);
    if (sfd < 0) return sfd;
    char tmp_up[MAX_PATH];
    k_strlcpy(tmp_up, upper, sizeof(tmp_up));
    size_t ul = k_strlen(tmp_up);
    char pids[32];
    k_utoa((unsigned long)svc1(__NR_gettid, 0), pids);
    int use_tmp = (ul + 6 + k_strlen(pids) < sizeof(tmp_up));
    if (use_tmp) {
        k_strlcpy(tmp_up + ul, ".vcu.", sizeof(tmp_up) - ul);
        k_strlcpy(tmp_up + ul + 5, pids, sizeof(tmp_up) - ul - 5);
    }
    const char *dst = use_tmp ? tmp_up : upper;
    int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, (mode & 0777) | 0600);
    if (dfd < 0) { svc1(__NR_close, sfd); return dfd; }
    int err = ovl_copy_fd_data(sfd, dfd);
    svc1(__NR_close, dfd);
    svc1(__NR_close, sfd);
    if (err < 0) {
        svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)dst, 0);
        return err;
    }
    if (use_tmp) {
        long rr = svc_no_eintr5(__NR_renameat, AT_FDCWD, (long)tmp_up, AT_FDCWD, (long)upper, 0);
        if (rr < 0) {
            svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)tmp_up, 0);
            return (int)rr;
        }
    }
    return 0;
}

static int ovl_is_lhex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

int ovl_parse_dedup_target(const char *tgt, size_t tlen, char *rel_out, size_t rsz) {
    // Format: "/.vroot_dedup/<2hex>/<64hex>_<4oct>" -> len = 14 + 2 + 1 + 64 + 1 + 4 = 86
    if (!tgt || tlen != 86 || rsz < 73) return 0;
    if (k_strncmp(tgt, "/.vroot_dedup/", 14) != 0) return 0;
    const char *p = tgt + 14;
    if (!ovl_is_lhex(p[0]) || !ovl_is_lhex(p[1]) || p[2] != '/') return 0;
    for (int i = 3; i < 67; i++) {
        if (!ovl_is_lhex(p[i])) return 0;
    }
    if (p[3] != p[0] || p[4] != p[1] || p[67] != '_') return 0;
    for (int i = 68; i < 72; i++) {
        if (p[i] < '0' || p[i] > '7') return 0;
    }
    k_memcpy(rel_out, p, 72);
    rel_out[72] = '\0';
    return 1;
}

int ovl_dedup_backing_path(const char *gpath, char *out, size_t osz) {
    if (g_dedup_dir_len == 0 || !gpath || !out || osz == 0) return 0;
    char rel[80];
    if (!ovl_parse_dedup_target(gpath, k_strlen(gpath), rel, sizeof(rel))) return 0;
    if (g_dedup_dir_len + 1 + 72 >= osz) return 0;
    k_memcpy(out, g_dedup_dir, g_dedup_dir_len);
    out[g_dedup_dir_len] = '/';
    k_memcpy(out + g_dedup_dir_len + 1, rel, 73);
    return 1;
}

int ovl_resolve_dedup_lower(const char *lo_path, char *out, size_t osz) {
    if (g_dedup_dir_len == 0 || !lo_path || !out || osz == 0) return 0;
    char lbuf[128];
    long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)lo_path, (long)lbuf, (long)(sizeof(lbuf) - 1));
    if (n != 86) return 0;
    char rel[80];
    if (!ovl_parse_dedup_target(lbuf, (size_t)n, rel, sizeof(rel))) return 0;
    if (g_dedup_dir_len + 1 + 72 >= osz) return 0;
    k_memcpy(out, g_dedup_dir, g_dedup_dir_len);
    out[g_dedup_dir_len] = '/';
    k_memcpy(out + g_dedup_dir_len + 1, rel, 73);
    return 1;
}

int ovl_is_dedup_pointer_at(int dirfd, const char *name) {
    if (g_dedup_dir_len == 0 || !name || !name[0]) return 0;
    char lbuf[128];
    long n = svc_no_eintr4(__NR_readlinkat, dirfd, (long)name, (long)lbuf, (long)(sizeof(lbuf) - 1));
    if (n != 86) return 0;
    char rel[80];
    return ovl_parse_dedup_target(lbuf, (size_t)n, rel, sizeof(rel));
}

int ovl_copy_up(const char *guest, int skip_file_contents) {
    if (!is_overlay_path(guest)) return 0;
    char up[MAX_PATH], lo[MAX_PATH];
    ovl_join(g_upper, g_upper_len, guest, up, sizeof(up));
    if (ovl_lstat_exists(up, NULL)) return 0;
    if (ovl_is_hidden_lower(guest)) return -ENOENT;
    ovl_join(g_rootfs, g_rootfs_len, guest, lo, sizeof(lo));
    struct stat st;
    if (!ovl_lstat_exists(lo, &st)) return -ENOENT;
    if (g_dedup_dir_len > 0 && S_ISLNK(st.st_mode) && ovl_resolve_dedup_lower(lo, lo, sizeof(lo))) {
        if (!ovl_lstat_exists(lo, &st)) return -ENOENT;
    }

    ovl_mkdir_parents(up);
    ovl_clear_whiteout(guest);
    int r_cu = 0;
    if (S_ISDIR(st.st_mode)) {
        long r = svc_no_eintr3(__NR_mkdirat, AT_FDCWD, (long)up, (st.st_mode & 0777) | 0700);
        r_cu = (r < 0 && r != -EEXIST) ? (int)r : 0;
    } else if (S_ISLNK(st.st_mode)) {
        char tgt[MAX_PATH];
        long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)lo, (long)tgt, sizeof(tgt) - 1);
        if (n < 0) return (int)n;
        tgt[n] = '\0';
        long r = svc_no_eintr3(__NR_symlinkat, (long)tgt, AT_FDCWD, (long)up);
        r_cu = (r < 0 && r != -EEXIST) ? (int)r : 0;
    } else if (S_ISREG(st.st_mode)) {
        if (skip_file_contents) {
            int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)up,
                               O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                               (st.st_mode & 0777) | 0600);
            if (fd == -EEXIST) {
                r_cu = 0;
            } else if (fd < 0) {
                return fd;
            } else {
                svc1(__NR_close, fd);
                r_cu = 0;
            }
        } else {
            r_cu = ovl_copy_up_file_data(lo, up, st.st_mode);
        }
    }
    if (r_cu == 0) ovl_bump_gen();
    return r_cu;
}

static inline void ovl_dir_set_ext_snap(struct ovl_dir_slot *s, void *ptr, int cap) {
    if (ptr && cap > 0) {
        uintptr_t lo = (uintptr_t)ptr;
        uintptr_t hi = lo + (uintptr_t)k_page_up((uintptr_t)cap * sizeof(uint64_t));
        __atomic_store_n(&s->seen_ext_lo, lo, __ATOMIC_RELEASE);
        __atomic_store_n(&s->seen_ext_hi, hi, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&s->seen_ext_hi, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&s->seen_ext_lo, 0, __ATOMIC_RELEASE);
    }
}

static void ovl_dir_close_slot_locked(int fd) {
    if (g_ovl_dir_active <= 0) return;
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        if (g_ovl_dirs[i].in_use && g_ovl_dirs[i].fd == fd) {
            if (g_ovl_dirs[i].lower_fd >= 0) svc1(__NR_close, g_ovl_dirs[i].lower_fd);
            ovl_dir_set_ext_snap(&g_ovl_dirs[i], NULL, 0);
            if (g_ovl_dirs[i].seen_ext && g_ovl_dirs[i].seen_cap > 0) {
                size_t msz = (size_t)k_page_up((uintptr_t)g_ovl_dirs[i].seen_cap * sizeof(uint64_t));
                svc2(__NR_munmap, (long)g_ovl_dirs[i].seen_ext, (long)msz);
            }
            g_ovl_dirs[i].seen_ext = NULL;
            g_ovl_dirs[i].seen_cap = 0;
            g_ovl_dirs[i].in_use = 0;
            g_ovl_dirs[i].fd = -1;
            g_ovl_dirs[i].lower_fd = -1;
            __atomic_sub_fetch(&g_ovl_dir_active, 1, __ATOMIC_RELEASE);
            break;
        }
    }
}

void ovl_dir_close_slot(int fd) {
    if (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) <= 0) return;
    uint64_t sm = k_async_sig_shield_enter();
    k_lock(&g_ovl_lock);
    ovl_dir_close_slot_locked(fd);
    k_unlock(&g_ovl_lock);
    k_async_sig_shield_exit(sm);
}

void ovl_dir_dup_slot(int oldfd, int newfd) {
    if (oldfd == newfd || newfd < 0) return;
    if (__atomic_load_n(&g_ovl_dir_active, __ATOMIC_ACQUIRE) <= 0) return;
    uint64_t sm = k_async_sig_shield_enter();
    k_lock(&g_ovl_lock);
    ovl_dir_close_slot_locked(newfd);
    struct ovl_dir_slot *src = NULL;
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        if (g_ovl_dirs[i].in_use && g_ovl_dirs[i].fd == oldfd) {
            src = &g_ovl_dirs[i];
            break;
        }
    }
    if (src) {
        for (int i = 0; i < MAX_OVL_DIRS; i++) {
            if (!g_ovl_dirs[i].in_use) {
                struct ovl_dir_slot *dst = &g_ovl_dirs[i];
                dst->in_use = 1;
                dst->fd = newfd;
                dst->lower_fd = (src->lower_fd >= 0) ? (int)svc3(__NR_fcntl, src->lower_fd, F_DUPFD_CLOEXEC, 0) : -1;
                dst->phase = src->phase;
                dst->is_opaque = src->is_opaque;
                dst->open_lower = src->open_lower;
                dst->bind_idx = src->bind_idx;
                k_strlcpy(dst->guest_path, src->guest_path, sizeof(dst->guest_path));
                dst->seen_count = src->seen_count;
                dst->seen_cap = 0;
                dst->seen_ext = NULL;
                ovl_dir_set_ext_snap(dst, NULL, 0);
                if (src->seen_ext && src->seen_cap > 0) {
                    size_t msz = (size_t)k_page_up((uintptr_t)src->seen_cap * sizeof(uint64_t));
                    long m = svc6(__NR_mmap, 0, (long)msz, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                    if (m > 0 || m <= -4096) {
                        k_memcpy((void *)m, src->seen_ext, (size_t)src->seen_cap * sizeof(uint64_t));
                        dst->seen_ext = (uint64_t *)m;
                        dst->seen_cap = src->seen_cap;
                        ovl_dir_set_ext_snap(dst, dst->seen_ext, dst->seen_cap);
                    } else {
                        dst->seen_count = 0;
                    }
                } else if (src->seen_count > 0) {
                    int n = src->seen_count <= MAX_OVL_SEEN ? src->seen_count : MAX_OVL_SEEN;
                    k_memcpy(dst->seen_hashes, src->seen_hashes, (size_t)n * sizeof(uint64_t));
                }
                __atomic_add_fetch(&g_ovl_dir_active, 1, __ATOMIC_RELEASE);
                break;
            }
        }
    }
    k_unlock(&g_ovl_lock);
    k_async_sig_shield_exit(sm);
}

int ovl_has_child_bind(const char *guest_dir) {
    if (!g_vstate || g_vstate->bind_count <= 0 || !guest_dir || guest_dir[0] != '/') return 0;
    size_t dlen = k_strlen(guest_dir);
    while (dlen > 1 && guest_dir[dlen - 1] == '/') dlen--;
    for (int i = 0; i < g_vstate->bind_count; i++) {
        const char *gp = g_vstate->binds[i].guest_prefix;
        if (!gp || gp[0] != '/') continue;
        const char *child = NULL;
        if (dlen == 1) {
            child = gp + 1;
        } else if (k_strncmp(gp, guest_dir, dlen) == 0 && gp[dlen] == '/') {
            child = gp + dlen + 1;
        }
        if (child && child[0] != '\0') {
            int has_slash = 0;
            for (const char *p = child; *p; p++) {
                if (*p == '/') { has_slash = 1; break; }
            }
            if (!has_slash) return 1;
        }
    }
    return 0;
}

void ovl_dir_track(int fd, const char *guest, int open_lower) {
    int opaque = open_lower ? ovl_is_opaque_dir(guest) : 0;
    uint64_t sm = k_async_sig_shield_enter();
    k_lock(&g_ovl_lock);
    ovl_dir_close_slot_locked(fd);
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        if (!g_ovl_dirs[i].in_use) {
            g_ovl_dirs[i].in_use = 1;
            g_ovl_dirs[i].fd = fd;
            g_ovl_dirs[i].lower_fd = -1;
            g_ovl_dirs[i].phase = 0;
            g_ovl_dirs[i].is_opaque = opaque;
            g_ovl_dirs[i].open_lower = open_lower;
            g_ovl_dirs[i].bind_idx = 0;
            k_strlcpy(g_ovl_dirs[i].guest_path, guest, sizeof(g_ovl_dirs[i].guest_path));
            g_ovl_dirs[i].seen_count = 0;
            g_ovl_dirs[i].seen_cap = 0;
            g_ovl_dirs[i].seen_ext = NULL;
            ovl_dir_set_ext_snap(&g_ovl_dirs[i], NULL, 0);
            __atomic_add_fetch(&g_ovl_dir_active, 1, __ATOMIC_RELEASE);
            break;
        }
    }
    k_unlock(&g_ovl_lock);
    k_async_sig_shield_exit(sm);
}

static int ovl_seen_grow_ext(struct ovl_dir_slot *s, int new_cap) {
    if (new_cap > OVL_SEEN_HT_MAX) return -1;
    size_t new_sz = (size_t)k_page_up((uintptr_t)new_cap * sizeof(uint64_t));
    long m = svc6(__NR_mmap, 0, (long)new_sz, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m < 0 && m > -4096) return -1;
    uint64_t *nt = (uint64_t *)m;
    uint32_t mask = (uint32_t)(new_cap - 1);
    if (s->seen_ext && s->seen_cap > 0) {
        for (int i = 0; i < s->seen_cap; i++) {
            uint64_t h = s->seen_ext[i];
            if (!h) continue;
            uint32_t idx = (uint32_t)h & mask;
            while (nt[idx]) idx = (idx + 1U) & mask;
            nt[idx] = h;
        }
        ovl_dir_set_ext_snap(s, NULL, 0);
        size_t old_sz = (size_t)k_page_up((uintptr_t)s->seen_cap * sizeof(uint64_t));
        svc2(__NR_munmap, (long)s->seen_ext, (long)old_sz);
    } else {
        for (int i = 0; i < s->seen_count; i++) {
            uint64_t h = s->seen_hashes[i];
            if (!h) h = 1ULL;
            uint32_t idx = (uint32_t)h & mask;
            while (nt[idx]) idx = (idx + 1U) & mask;
            nt[idx] = h;
        }
    }
    s->seen_ext = nt;
    s->seen_cap = new_cap;
    ovl_dir_set_ext_snap(s, nt, new_cap);
    return 0;
}

int ovl_seen_has(struct ovl_dir_slot *s, const char *name) {
    uint64_t h = k_fnv1a(name);
    if (h == 0) h = 1ULL;
    if (s->seen_ext && s->seen_cap > 0) {
        uint32_t mask = (uint32_t)(s->seen_cap - 1);
        uint32_t idx = (uint32_t)h & mask;
        for (int p = 0; p < s->seen_cap; p++) {
            uint64_t v = s->seen_ext[idx];
            if (v == 0) return 0;
            if (v == h) return 1;
            idx = (idx + 1U) & mask;
        }
        return 0;
    }
    for (int i = 0; i < s->seen_count; i++) {
        if (s->seen_hashes[i] == h) return 1;
    }
    return 0;
}

void ovl_seen_add_hash(struct ovl_dir_slot *s, uint64_t h) {
    if (h == 0) h = 1ULL;
    if (!s->seen_ext) {
        for (int i = 0; i < s->seen_count; i++) {
            if (s->seen_hashes[i] == h) return;
        }
        if (s->seen_count < MAX_OVL_SEEN) {
            s->seen_hashes[s->seen_count++] = h;
            return;
        }
        // Automatically spill from inline array to O(1) open-addressed mmap hash table!
        if (ovl_seen_grow_ext(s, 8192) != 0) return;
    }
    if (s->seen_count * 10 >= s->seen_cap * 7) {
        (void)ovl_seen_grow_ext(s, s->seen_cap * 2);
    }
    if (!s->seen_ext || s->seen_cap <= 0 || s->seen_count >= s->seen_cap - 1) return;
    uint32_t mask = (uint32_t)(s->seen_cap - 1);
    uint32_t idx = (uint32_t)h & mask;
    for (int p = 0; p < s->seen_cap; p++) {
        uint64_t v = s->seen_ext[idx];
        if (v == h) return;
        if (v == 0) {
            s->seen_ext[idx] = h;
            s->seen_count++;
            return;
        }
        idx = (idx + 1U) & mask;
    }
}

void ovl_seen_add(struct ovl_dir_slot *s, const char *name) {
    ovl_seen_add_hash(s, k_fnv1a(name));
}

void ovl_mark_opaque(const char *guest_dir) {
    char opq[MAX_PATH];
    ovl_join(g_upper, g_upper_len, guest_dir, opq, sizeof(opq));
    size_t l = k_strlen(opq);
    if (l + sizeof("/.wh..wh..opq") >= sizeof(opq)) return;
    k_strlcpy(opq + l, "/.wh..wh..opq", sizeof(opq) - l);
    ovl_mkdir_parents(opq);
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)opq,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -ELOOP) {
        (void)svc_no_eintr3(__NR_unlinkat, AT_FDCWD, (long)opq, 0);
        fd = (int)svc4(__NR_openat, AT_FDCWD, (long)opq,
                       O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    if (fd >= 0) svc1(__NR_close, fd);
    if (fd >= 0 || fd == -EEXIST) ovl_mark_has_whiteouts();
}

int ovl_parent_exists(const char *guest) {
    if (!guest || guest[0] != '/') return 0;
    size_t gl = k_strlen(guest);
    while (gl > 1 && guest[gl - 1] == '/') gl--;
    size_t slash = gl;
    while (slash > 0 && guest[slash - 1] != '/') slash--;
    if (slash <= 1) return 1; // parent is "/"
    char par[MAX_PATH], up[MAX_PATH], lo[MAX_PATH];
    size_t plen = slash - 1;
    if (plen >= sizeof(par)) plen = sizeof(par) - 1;
    k_memcpy(par, guest, plen);
    par[plen] = '\0';
    struct stat st;
    ovl_join(g_upper, g_upper_len, par, up, sizeof(up));
    if (ovl_lstat_exists(up, &st)) return S_ISDIR(st.st_mode);
    if (ovl_is_hidden_lower(par)) return 0;
    ovl_join(g_rootfs, g_rootfs_len, par, lo, sizeof(lo));
    if (ovl_lstat_exists(lo, &st)) return S_ISDIR(st.st_mode);
    return 0;
}

int ovl_dir_is_empty(const char *guest_dir) {
    char up[MAX_PATH], lo[MAX_PATH], buf[2048];
    ovl_join(g_upper, g_upper_len, guest_dir, up, sizeof(up));
    int ufd = (int)svc4(__NR_openat, AT_FDCWD, (long)up, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (ufd >= 0) {
        for (;;) {
            long n = svc3(__NR_getdents64, ufd, (long)buf, sizeof(buf));
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
                if (k_strcmp(d->d_name, ".") != 0 && k_strcmp(d->d_name, "..") != 0 &&
                    k_strncmp(d->d_name, ".wh.", 4) != 0 &&
                    k_strncmp(d->d_name, ".vroot_", 7) != 0) {
                    svc1(__NR_close, ufd);
                    return 0;
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, ufd);
    }
    if (ovl_is_opaque_dir(guest_dir)) return 1;
    ovl_join(g_rootfs, g_rootfs_len, guest_dir, lo, sizeof(lo));
    int lfd = (int)svc4(__NR_openat, AT_FDCWD, (long)lo, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (lfd >= 0) {
        for (;;) {
            long n = svc3(__NR_getdents64, lfd, (long)buf, sizeof(buf));
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
                if (k_strcmp(d->d_name, ".") != 0 && k_strcmp(d->d_name, "..") != 0) {
                    char child_g[MAX_PATH], wh[MAX_PATH];
                    k_strlcpy(child_g, guest_dir, sizeof(child_g));
                    size_t cl = k_strlen(child_g);
                    if (cl > 1 && cl + 1 < sizeof(child_g)) { child_g[cl++] = '/'; child_g[cl] = '\0'; }
                    k_strlcpy(child_g + cl, d->d_name, sizeof(child_g) - cl);
                    ovl_whiteout_path(child_g, wh, sizeof(wh));
                    if (!ovl_lstat_exists(wh, NULL)) {
                        svc1(__NR_close, lfd);
                        return 0;
                    }
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, lfd);
    }
    return 1;
}

void ovl_rm_whiteouts_in_dir(const char *up_dir) {
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)up_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0) return;
    char buf[2048];
    for (;;) {
        long n = svc3(__NR_getdents64, fd, (long)buf, sizeof(buf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
            if (k_strncmp(d->d_name, ".wh.", 4) == 0) {
                svc3(__NR_unlinkat, fd, (long)d->d_name, 0);
            }
            pos += d->d_reclen;
        }
    }
    svc1(__NR_close, fd);
}

struct ovl_walk_item {
    int  depth;
    char path[MAX_PATH];
};

int ovl_copy_up_tree(const char *guest, int depth) {
    // H-10: Dynamically growing work-stack (up to 4096 dirs, depth 64) + propagate errors so
    // renameat() NEVER places a whiteout over an incompletely copied-up lower directory!
    if (depth > 64 || !guest || !is_overlay_path(guest)) return (depth > 64) ? -ELOOP : 0;
    size_t cap = 256;
    size_t map_sz = cap * sizeof(struct ovl_walk_item);
    long raw = svc6(__NR_mmap, 0, (long)map_sz, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw < 0 && raw >= -4095) return (int)raw;
    struct ovl_walk_item *stk = (struct ovl_walk_item *)(uintptr_t)raw;
    size_t top = 0;
    stk[top].depth = depth;
    k_strlcpy(stk[top].path, guest, MAX_PATH);
    top++;

    char lo[MAX_PATH], child_g[MAX_PATH], child_lo[MAX_PATH];
    char buf[2048];
    int err = 0;
    while (top > 0 && err == 0) {
        top--;
        int cur_depth = stk[top].depth;
        k_strlcpy(lo, stk[top].path, sizeof(lo));
        k_strlcpy(child_g, lo, sizeof(child_g));
        int cu_dir = ovl_copy_up(child_g, 0);
        if (cu_dir < 0) { err = cu_dir; break; }
        if (ovl_is_opaque_dir(child_g)) continue;
        if (cur_depth >= 64) { err = -ELOOP; break; }

        ovl_join(g_rootfs, g_rootfs_len, child_g, lo, sizeof(lo));
        int lfd = (int)svc4(__NR_openat, AT_FDCWD, (long)lo, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (lfd < 0) continue;

        k_strlcpy(lo, child_g, sizeof(lo));
        size_t base_len = k_strlen(lo);
        for (; err == 0;) {
            long n = svc3(__NR_getdents64, lfd, (long)buf, sizeof(buf));
            if (n < 0) { if (n == -EINTR) continue; err = (int)n; break; }
            if (n == 0) break;
            long pos = 0;
            while (pos < n && err == 0) {
                struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
                if (k_strcmp(d->d_name, ".") != 0 && k_strcmp(d->d_name, "..") != 0) {
                    size_t cl = base_len;
                    size_t dlen = k_strlen(d->d_name);
                    if (cl + (cl > 1 ? 1 : 0) + dlen >= sizeof(child_g)) { err = -ENAMETOOLONG; break; }
                    k_strlcpy(child_g, lo, sizeof(child_g));
                    if (cl > 1) { child_g[cl++] = '/'; child_g[cl] = '\0'; }
                    k_memcpy(child_g + cl, d->d_name, dlen + 1);
                    if (!ovl_is_hidden_lower(child_g)) {
                        struct stat cst;
                        ovl_join(g_rootfs, g_rootfs_len, child_g, child_lo, sizeof(child_lo));
                        if (ovl_lstat_exists(child_lo, &cst)) {
                            if (S_ISDIR(cst.st_mode)) {
                                if (top >= cap) {
                                    if (cap >= 4096) { err = -ENOMEM; break; }
                                    size_t new_cap = cap * 2;
                                    size_t new_sz = new_cap * sizeof(struct ovl_walk_item);
                                    long nrw = svc6(__NR_mmap, 0, (long)new_sz, PROT_READ | PROT_WRITE,
                                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                                    if (nrw < 0 && nrw >= -4095) { err = -ENOMEM; break; }
                                    k_memcpy((void *)(uintptr_t)nrw, stk, top * sizeof(struct ovl_walk_item));
                                    svc2(__NR_munmap, (long)(uintptr_t)stk, (long)map_sz);
                                    stk = (struct ovl_walk_item *)(uintptr_t)nrw;
                                    cap = new_cap;
                                    map_sz = new_sz;
                                }
                                stk[top].depth = cur_depth + 1;
                                k_strlcpy(stk[top].path, child_g, MAX_PATH);
                                top++;
                            } else {
                                int cu = ovl_copy_up(child_g, 0);
                                if (cu < 0) { err = cu; break; }
                            }
                        }
                    }
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, lfd);
    }
    svc2(__NR_munmap, (long)(uintptr_t)stk, (long)map_sz);
    return err;
}

void ovl_atfork_reset_child(void) {
    g_ovl_lock = 0;
    g_pcache_lock = 0;
    g_upper_top_lock = 0;
}

static int guest_to_host_checked_depth(const char *guest, char *host, size_t hsz, int depth) {
    if (hsz == 0) return -ENAMETOOLONG;
    if (k_strcmp(guest, "/proc/self/exe") == 0 || k_strcmp(guest, "/proc/thread-self/exe") == 0) {
        // C-12: Bounded depth prevents deterministic infinite loop/stack overflow if g_current_exe is /proc/self/exe!
        if (depth >= 1 || !g_current_exe[0] ||
            k_strcmp(g_current_exe, "/proc/self/exe") == 0 ||
            k_strcmp(g_current_exe, "/proc/thread-self/exe") == 0) {
            return -ELOOP;
        }
        return guest_to_host_checked_depth(g_current_exe, host, hsz, depth + 1);
    }
    if (k_strcmp(guest, "/dev/stdin") == 0)  { if (15 >= hsz) return -ENAMETOOLONG; k_strlcpy(host, "/proc/self/fd/0", hsz); return 0; }
    if (k_strcmp(guest, "/dev/stdout") == 0) { if (15 >= hsz) return -ENAMETOOLONG; k_strlcpy(host, "/proc/self/fd/1", hsz); return 0; }
    if (k_strcmp(guest, "/dev/stderr") == 0) { if (15 >= hsz) return -ENAMETOOLONG; k_strlcpy(host, "/proc/self/fd/2", hsz); return 0; }
    if (k_strncmp(guest, "/dev/fd/", 8) == 0) {
        if (14 + k_strlen(guest + 8) >= hsz) return -ENAMETOOLONG;
        k_strlcpy(host, "/proc/self/fd/", hsz);
        k_strlcpy(host + 14, guest + 8, hsz - 14);
        return 0;
    }
    // Translate /proc/{self,thread-self,<my_vpid>|<my_host_pid>}/task/<vtid>[/...] -> /proc/self/task/<host_tid>[/...],
    // and remap /proc/<vpid>[/...] -> /proc/<host_pid>[/...] when Virtual PID namespace is active!
    if (k_strncmp(guest, "/proc/", 6) == 0) {
        const char *p = guest + 6;
        const char *sl = NULL;
        for (size_t i = 0; p[i]; i++) {
            if (p[i] == '/') { sl = p + i; break; }
        }
        int is_self_proc = 0;
        if (sl) {
            size_t plen = (size_t)(sl - p);
            if ((plen == 4 && k_strncmp(p, "self", 4) == 0) ||
                (plen == 11 && k_strncmp(p, "thread-self", 11) == 0)) {
                is_self_proc = 1;
            } else if (plen > 0) {
                int alld = 1;
                for (size_t i = 0; i < plen; i++) {
                    if (p[i] < '0' || p[i] > '9') { alld = 0; break; }
                }
                if (alld) {
                    int32_t qpid = (int32_t)k_atou(p);
                    if (qpid == vtid_main_vtid() || qpid == vtid_main_host_tid()) {
                        is_self_proc = 1;
                    }
                }
            }
        }
        if (is_self_proc && sl && k_strncmp(sl, "/task/", 6) == 0) {
            const char *tp = sl + 6;
            if (tp[0] >= '0' && tp[0] <= '9') {
                const char *tend = tp;
                while (*tend >= '0' && *tend <= '9') tend++;
                if (*tend == '\0' || *tend == '/') {
                    int32_t qtid = (int32_t)k_atou(tp);
                    int32_t htid = vtid_to_host(qtid);
                    char tbuf[32];
                    k_utoa((unsigned long)(unsigned int)htid, tbuf);
                    const char *prefix = "/proc/self/task/";
                    size_t need = k_strlen(prefix) + k_strlen(tbuf) + k_strlen(tend);
                    if (need >= hsz) return -ENAMETOOLONG;
                    k_strlcpy(host, prefix, hsz);
                    size_t pos = k_strlen(host);
                    k_strlcpy(host + pos, tbuf, hsz - pos);
                    pos = k_strlen(host);
                    k_strlcpy(host + pos, tend, hsz - pos);
                    return 0;
                }
            }
        }
        if (g_vstate && g_vstate->init_pid > 0 && guest[6] >= '0' && guest[6] <= '9') {
            size_t i = 6;
            unsigned long qpid = 0;
            while (guest[i] >= '0' && guest[i] <= '9') {
                qpid = qpid * 10UL + (unsigned long)(guest[i] - '0');
                if (qpid > 0x7FFFFFFFUL) break;
                i++;
            }
            if ((guest[i] == '\0' || guest[i] == '/') && qpid > 0 && qpid <= 0x7FFFFFFFUL) {
                pid_t hp = vpid_to_host((pid_t)qpid);
                if (hp > 0) {
                    char pidbuf[32];
                    k_utoa((unsigned long)(unsigned int)hp, pidbuf);
                    size_t need = 6 + k_strlen(pidbuf) + k_strlen(guest + i);
                    if (need >= hsz) return -ENAMETOOLONG;
                    k_strlcpy(host, "/proc/", hsz);
                    size_t pos = k_strlen(host);
                    k_strlcpy(host + pos, pidbuf, hsz - pos);
                    pos = k_strlen(host);
                    k_strlcpy(host + pos, guest + i, hsz - pos);
                    return 0;
                }
            }
        }
    }
    if (is_host_passthrough(guest)) {
        if (k_strlen(guest) >= hsz) return -ENAMETOOLONG;
        k_strlcpy(host, guest, hsz);
        return 0;
    }
    if (k_strncmp(guest, "/dev/shm", 8) == 0 && (guest[8] == '\0' || guest[8] == '/')) {
        // Alias POSIX shared memory /dev/shm -> guest /tmp so it obeys --upper CoW,
        // --bind /tmp, and --sandbox without ever mutating a read-only lower rootfs!
        size_t slen = k_strlen(guest + 8);
        if (4 + slen >= MAX_PATH) return -ENAMETOOLONG;
        char aliased[MAX_PATH];
        k_strlcpy(aliased, "/tmp", sizeof(aliased));
        k_strlcpy(aliased + 4, guest + 8, sizeof(aliased) - 4);
        return guest_to_host_checked_depth(aliased, host, hsz, depth + 1);
    }
    if (k_strcmp(guest, "/") == 0) {
        const char *base = (g_upper_len > 0) ? g_upper : g_rootfs;
        if (k_strlen(base) >= hsz) return -ENAMETOOLONG;
        k_strlcpy(host, base, hsz);
        return 0;
    }
    // Check virtual bind mounts (longest-prefix match!)
    if (g_vstate && g_vstate->bind_count > 0) {
        int best = -1;
        size_t best_len = 0;
        for (int i = 0; i < g_vstate->bind_count; i++) {
            size_t bl = g_vstate->binds[i].guest_len;
            if (bl > best_len &&
                k_strncmp(guest, g_vstate->binds[i].guest_prefix, bl) == 0 &&
                (guest[bl] == '\0' || guest[bl] == '/')) {
                best = i;
                best_len = bl;
            }
        }
        if (best >= 0) {
            size_t hl = k_strlen(g_vstate->binds[best].host_prefix);
            size_t tlen = k_strlen(guest + best_len);
            if (hl + tlen >= hsz) return -ENAMETOOLONG;
            k_memcpy(host, g_vstate->binds[best].host_prefix, hl);
            k_memcpy(host + hl, guest + best_len, tlen + 1);
            return 0;
        }
    }
    size_t glen = k_strlen(guest);
    // Ensure path fits in BOTH upperdir (with headroom for /.wh..wh..opq) and rootfs.
    if (g_upper_len > 0 && g_upper_len + glen + 24 >= hsz) return -ENAMETOOLONG;
    // True Userspace OverlayFS lookup: upperdir beats lowerdir; whiteouts hide lowerdir!
    if (g_upper_len > 0 && ovl_upper_may_contain(guest)) {
        char up[MAX_PATH];
        ovl_join(g_upper, g_upper_len, guest, up, sizeof(up));
        if (ovl_lstat_exists(up, NULL)) {
            if (vmeta_has_hl()) {
                uint64_t hl_ino = vmeta_hl_lookup_path(guest);
                if (hl_ino != 0) {
                    ovl_hl_backing_path(hl_ino, host, hsz);
                    return 0;
                }
            }
            k_strlcpy(host, up, hsz);
            return 0;
        }
        if (ovl_is_hidden_lower(guest)) {
            k_strlcpy(host, up, hsz);
            return 0;
        }
    }
    if (g_rootfs_len + glen >= hsz) return -ENAMETOOLONG;
    k_memcpy(host, g_rootfs, g_rootfs_len);
    k_memcpy(host + g_rootfs_len, guest, glen + 1);
    if (g_dedup_dir_len > 0) (void)ovl_resolve_dedup_lower(host, host, hsz);
    return 0;
}

static int guest_to_host_checked(const char *guest, char *host, size_t hsz) {
    return guest_to_host_checked_depth(guest, host, hsz, 0);
}

void guest_to_host(const char *guest, char *host, size_t hsz) {
    if (guest_to_host_checked(guest, host, hsz) != 0 && hsz > 0) {
        host[0] = '\0';
    }
}

int get_dirfd_guest_path(int dirfd, char *guest_dir, size_t gsz) {
    char host_dir[MAX_PATH];
    if (dirfd == AT_FDCWD) {
        long r = svc2(__NR_getcwd, (long)host_dir, sizeof(host_dir));
        if (r <= 0) { k_strlcpy(guest_dir, "/", gsz); return 0; }
        host_to_guest(host_dir, guest_dir, gsz);
        return 1;
    }
    char fdpath[64];
    k_strlcpy(fdpath, "/proc/self/fd/", sizeof(fdpath));
    k_utoa((unsigned long)dirfd, fdpath + k_strlen(fdpath));
    long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)fdpath, (long)host_dir, sizeof(host_dir) - 1);
    if (n <= 0) return 0;
    host_dir[n] = '\0';
    if (host_to_guest(host_dir, guest_dir, gsz)) return 1;
    // Host passthrough dirs (/proc, /sys, /dev) are valid guest paths too (needed for fstatat(proc_fd, "self/task/")!)
    if (is_host_passthrough(host_dir)) {
        k_strlcpy(guest_dir, host_dir, gsz);
        return 1;
    }
    return 0;
}

static __attribute__((noinline)) int resolve_path_slow(
    int dirfd, const char *in_path, char *host_out, size_t host_sz,
    char *guest_out, size_t guest_sz, int follow_last, int trailing_slash,
    int cache_eligible, uint64_t cache_gen, uint64_t cache_hash) {
    char cur[MAX_PATH];
    char rem[MAX_PATH];
    char linkbuf[MAX_PATH];

    if (in_path[0] == '/') {
        cur[0] = '/'; cur[1] = '\0';
        size_t rlen = k_strlen(in_path + 1);
        if (rlen >= sizeof(rem)) return -ENAMETOOLONG;
        k_memcpy(rem, in_path + 1, rlen + 1);
    } else {
        if (!get_dirfd_guest_path(dirfd, cur, sizeof(cur))) {
            // H-12: Invalid dirfd must fail with -EBADF, never silently run against AT_FDCWD!
            if (dirfd != AT_FDCWD) return -EBADF;
            return -ENOENT;
        }
        size_t rlen = k_strlen(in_path);
        if (rlen >= sizeof(rem)) return -ENAMETOOLONG;
        k_memcpy(rem, in_path, rlen + 1);
    }

    int symlinks = 0;
    int have_last_host = 0;
    size_t rem_pos = 0;
    while (rem[rem_pos] != '\0') {
        size_t s = rem_pos;
        while (rem[s] == '/') s++;
        if (rem[s] == '\0') break;

        size_t e = s;
        while (rem[e] && rem[e] != '/') e++;
        size_t clen = e - s;
        // POSIX NAME_MAX = 255: never silently truncate long filename components!
        if (clen >= 256) return -ENAMETOOLONG;
        char comp[256];
        k_memcpy(comp, rem + s, clen);
        comp[clen] = '\0';

        size_t next_pos = e;
        while (rem[next_pos] == '/') next_pos++;
        int has_more = (rem[next_pos] != '\0');

        if (clen == 1 && comp[0] == '.') {
            rem_pos = next_pos;
            continue;
        }
        if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
            size_t cl = k_strlen(cur);
            if (cl > 1) {
                while (cl > 1 && cur[cl - 1] != '/') cl--;
                if (cl > 1) cl--;
                cur[cl] = '\0';
            }
            have_last_host = 0;
            rem_pos = next_pos;
            continue;
        }

        size_t old_cl = k_strlen(cur);
        size_t sep = (old_cl > 1) ? 1 : 0;
        if (old_cl + sep + clen >= sizeof(cur)) return -ENAMETOOLONG;
        if (sep) cur[old_cl] = '/';
        k_memcpy(cur + old_cl + sep, comp, clen + 1);

        int should_follow = has_more || follow_last || trailing_slash;
        have_last_host = 0;
        if (should_follow && !is_host_passthrough(cur) &&
            k_strcmp(cur, "/dev/stdin") != 0 &&
            k_strcmp(cur, "/dev/stdout") != 0 &&
            k_strcmp(cur, "/dev/stderr") != 0 &&
            k_strncmp(cur, "/dev/fd/", 8) != 0) {
            int gh = guest_to_host_checked(cur, host_out, host_sz);
            if (gh < 0) return gh;
            struct stat cst;
            if (ovl_lstat_exists(host_out, &cst) && S_ISLNK(cst.st_mode)) {
                long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)host_out, (long)linkbuf, sizeof(linkbuf) - 1);
                if (n > 0) {
                    linkbuf[n] = '\0';
                    symlinks++;
                    if (symlinks > 40) return -ELOOP;

                    const char *lsrc;
                    size_t llen;
                    if (linkbuf[0] == '/') {
                        cur[0] = '/'; cur[1] = '\0';
                        lsrc = linkbuf + 1;
                        llen = (size_t)(n - 1);
                    } else {
                        cur[old_cl] = '\0';
                        lsrc = linkbuf;
                        llen = (size_t)n;
                    }
                    size_t nrem_len = has_more ? k_strlen(rem + next_pos) : 0;
                    size_t total = llen + (has_more ? (1 + nrem_len) : 0);
                    if (total >= sizeof(rem)) return -ENAMETOOLONG;
                    if (has_more) {
                        size_t dst_off = llen + 1;
                        if (dst_off > next_pos) {
                            for (size_t k = nrem_len; k > 0; k--) {
                                rem[dst_off + k - 1] = rem[next_pos + k - 1];
                            }
                        } else if (dst_off < next_pos) {
                            for (size_t k = 0; k < nrem_len; k++) {
                                rem[dst_off + k] = rem[next_pos + k];
                            }
                        }
                        rem[llen] = '/';
                    }
                    k_memcpy(rem, lsrc, llen);
                    rem[total] = '\0';
                    rem_pos = 0;
                    continue;
                }
            }
            if (!has_more) {
                have_last_host = 1;
            }
        }

        rem_pos = next_pos;
    }

    if (k_strncmp(cur, "/dev/shm", 8) == 0 && (cur[8] == '\0' || cur[8] == '/')) {
        size_t slen = k_strlen(cur + 8);
        if (4 + slen >= sizeof(cur)) return -ENAMETOOLONG;
        k_memcpy(linkbuf, "/tmp", 4);
        k_memcpy(linkbuf + 4, cur + 8, slen + 1);
        k_memcpy(cur, linkbuf, 4 + slen + 1);
        have_last_host = 0;
    }

    if (!have_last_host) {
        int gh = guest_to_host_checked(cur, host_out, host_sz);
        if (gh < 0) return gh;
    }
    size_t cur_len = k_strlen(cur);
    if (guest_out) {
        if (cur_len >= guest_sz) return -ENAMETOOLONG;
        k_memcpy(guest_out, cur, cur_len + 1);
    }

    // POSIX trailing-slash rule: if final path had trailing '/', any existing non-directory target -> -ENOTDIR!
    if (trailing_slash && !(cur_len == 1 && cur[0] == '/')) {
        struct stat tst;
        if (ovl_lstat_exists(host_out, &tst) && !S_ISDIR(tst.st_mode)) {
            return -ENOTDIR;
        }
    }

    // M-06: Never cache bind-mounted or cross-bind-symlink paths in g_pcache (host changes externally!)
    if (cache_eligible && cache_gen > 0 && !is_bind_mounted(in_path) && !is_bind_mounted(cur) &&
        (g_upper_len > 0 ? is_overlay_path(cur)
                         : (!is_host_passthrough(cur) && k_strncmp(cur, "/dev/", 5) != 0))) {
        size_t in_len = k_strlen(in_path);
        size_t host_len = k_strlen(host_out);
        if (in_len < OVL_PCACHE_PATH_MAX && host_len < OVL_PCACHE_PATH_MAX && cur_len < OVL_PCACHE_PATH_MAX) {
            // Verify generation didn't change mid-resolution before caching!
            if (__atomic_load_n(&g_ovl_shm->gen, __ATOMIC_ACQUIRE) == cache_gen) {
                struct ovl_pcache_entry *e = &g_pcache[cache_hash & (OVL_PCACHE_SZ - 1)];
                if (k_trylock(&g_pcache_lock)) {
                    e->gen = cache_gen;
                    e->hash = cache_hash;
                    e->follow = (uint8_t)((follow_last ? 1 : 0) | (trailing_slash ? 2 : 0));
                    k_memcpy(e->in_path, in_path, in_len + 1);
                    k_memcpy(e->host_path, host_out, host_len + 1);
                    k_memcpy(e->guest_path, cur, cur_len + 1);
                    k_unlock(&g_pcache_lock);
                }
            }
        }
    }
    return 0;
}

int resolve_path(int dirfd, const char *in_path, char *host_out, size_t host_sz,
                 char *guest_out, size_t guest_sz, int follow_last) {
    if (!in_path) return -EFAULT;
    if (in_path[0] == '\0') return -ENOENT;
    size_t in_len = k_strlen(in_path);
    if (in_len >= MAX_PATH) return -ENAMETOOLONG;
    int trailing_slash = (in_len > 1 && in_path[in_len - 1] == '/');

    // Strip leaked host rootfs/upper prefixes back into guest-relative paths so they ALWAYS
    // go through full symlink/whiteout/bind normalization (closes C-07 / MAN-9 prefix bypasses).
    if (k_strncmp(in_path, g_rootfs, g_rootfs_len) == 0 &&
        (in_path[g_rootfs_len] == '/' || in_path[g_rootfs_len] == '\0')) {
        in_path = (in_path[g_rootfs_len] == '\0') ? "/" : (in_path + g_rootfs_len);
        in_len = k_strlen(in_path);
        trailing_slash = (in_len > 1 && in_path[in_len - 1] == '/');
    } else if (g_upper_len > 0 && k_strncmp(in_path, g_upper, g_upper_len) == 0 &&
               (in_path[g_upper_len] == '/' || in_path[g_upper_len] == '\0')) {
        in_path = (in_path[g_upper_len] == '\0') ? "/" : (in_path + g_upper_len);
        in_len = k_strlen(in_path);
        trailing_slash = (in_len > 1 && in_path[in_len - 1] == '/');
    }

    // Fast-path host passthrough ONLY for already-normalized paths (zero "..", "/.", or "//")!
    // Unnormalized forms like /dev/../etc/passwd, /dev/./kgsl-3d0, or /proc/./1/status MUST go
    // through resolve_path_slow() so normalization, --gpu gates, and vproc isolation hold (C-07).
    if (in_path[0] == '/' && is_host_passthrough(in_path)) {
        int clean_pt = 1;
        for (const char *p = in_path; *p; p++) {
            if (p[0] == '/') {
                if (p[1] == '/') { clean_pt = 0; break; }
                if (p[1] == '.' && (p[2] == '\0' || p[2] == '/' ||
                                    (p[2] == '.' && (p[3] == '\0' || p[3] == '/')))) {
                    clean_pt = 0;
                    break;
                }
            }
        }
        if (clean_pt) {
            int gh = guest_to_host_checked(in_path, host_out, host_sz);
            if (gh < 0) return gh;
            if (guest_out) {
                if (in_len >= guest_sz) return -ENAMETOOLONG;
                k_memcpy(guest_out, in_path, in_len + 1);
            }
            if (trailing_slash) {
                struct stat tst;
                if (ovl_lstat_exists(host_out, &tst) && !S_ISDIR(tst.st_mode)) return -ENOTDIR;
            }
            return 0;
        }
    }

    // Rewrite clean /dev/shm[/...] -> /tmp[/...] early so OverlayFS CoW, bind mounts,
    // --sandbox confinement, and path cache all apply seamlessly without mutating lower rootfs!
    char shm_alias[MAX_PATH];
    if (k_strncmp(in_path, "/dev/shm", 8) == 0 && (in_path[8] == '\0' || in_path[8] == '/')) {
        int has_dotdot = 0;
        for (const char *p = in_path + 8; *p; p++) {
            if (p[0] == '.' && p[1] == '.' && (p[-1] == '/') && (p[2] == '\0' || p[2] == '/')) {
                has_dotdot = 1;
                break;
            }
        }
        if (!has_dotdot) {
            size_t slen = k_strlen(in_path + 8);
            if (4 + slen >= sizeof(shm_alias)) return -ENAMETOOLONG;
            k_memcpy(shm_alias, "/tmp", 4);
            k_memcpy(shm_alias + 4, in_path + 8, slen + 1);
            in_path = shm_alias;
            in_len = 4 + slen;
        }
    }

    // Fast-path: cross-process coherent OverlayFS & Direct-mode resolved-path cache (~40 ns, 0 host syscalls!)
    int cache_eligible = (in_path[0] == '/' && in_len < OVL_PCACHE_PATH_MAX &&
                          g_ovl_shm != NULL && k_strncmp(in_path, "/dev/", 5) != 0);
    uint8_t cache_key = (uint8_t)((follow_last ? 1 : 0) | (trailing_slash ? 2 : 0));
    uint64_t cache_gen = 0;
    uint64_t cache_hash = 0;
    if (cache_eligible) {
        cache_gen = __atomic_load_n(&g_ovl_shm->gen, __ATOMIC_ACQUIRE);
        if (cache_gen > 0) {
            cache_hash = k_fnv1a(in_path);
            struct ovl_pcache_entry *e = &g_pcache[cache_hash & (OVL_PCACHE_SZ - 1)];
            if (k_trylock(&g_pcache_lock)) {
                if (e->gen == cache_gen && e->hash == cache_hash &&
                    e->follow == cache_key &&
                    k_strcmp(e->in_path, in_path) == 0) {
                    size_t hl = k_strlen(e->host_path);
                    size_t gl = k_strlen(e->guest_path);
                    if (hl < host_sz && (!guest_out || gl < guest_sz)) {
                        k_memcpy(host_out, e->host_path, hl + 1);
                        if (guest_out) k_memcpy(guest_out, e->guest_path, gl + 1);
                        k_unlock(&g_pcache_lock);
                        return 0;
                    }
                }
                k_unlock(&g_pcache_lock);
            }
        }
    }

    return resolve_path_slow(dirfd, in_path, host_out, host_sz, guest_out, guest_sz,
                             follow_last, trailing_slash, cache_eligible, cache_gen, cache_hash);
}

int ovl_is_internal_lower_fd(int fd) {
    if (fd < 0) return 0;
    for (int k = 0; k < MAX_OVL_DIRS; k++) {
        if (__atomic_load_n(&g_ovl_dirs[k].in_use, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&g_ovl_dirs[k].lower_fd, __ATOMIC_RELAXED) == fd) {
            return 1;
        }
    }
    return 0;
}

static int ovl_guest_mount_id(const char *gpath) {
    if (!gpath) return 0;
    if (k_strcmp(gpath, "/proc") == 0 || k_strncmp(gpath, "/proc/", 6) == 0) return 1;
    if (k_strcmp(gpath, "/dev") == 0 || k_strncmp(gpath, "/dev/", 5) == 0) return 2;
    if (k_strcmp(gpath, "/sys") == 0 || k_strncmp(gpath, "/sys/", 5) == 0) return 3;
    if (g_vstate) {
        int best = -1;
        size_t best_len = 0;
        for (int i = 0; i < g_vstate->bind_count; i++) {
            size_t bl = g_vstate->binds[i].guest_len;
            if (bl > best_len && k_strncmp(gpath, g_vstate->binds[i].guest_prefix, bl) == 0 &&
                (gpath[bl] == '\0' || gpath[bl] == '/')) {
                best = i;
                best_len = bl;
            }
        }
        if (best >= 0) return 100 + best;
    }
    return 0;
}

static int ovl_is_magiclink_guest(const char *gpath) {
    if (!gpath) return 0;
    if (k_strcmp(gpath, "/dev/stdin") == 0 || k_strcmp(gpath, "/dev/stdout") == 0 ||
        k_strcmp(gpath, "/dev/stderr") == 0 || k_strncmp(gpath, "/dev/fd/", 8) == 0) {
        return 1;
    }
    if (k_strncmp(gpath, "/proc/", 6) != 0) return 0;
    const char *p = gpath + 6;
    while (*p && *p != '/') p++;
    if (*p != '/') return 0;
    p++;
    if (k_strncmp(p, "task/", 5) == 0) {
        p += 5;
        while (*p && *p != '/') p++;
        if (*p != '/') return 0;
        p++;
    }
    if (k_strcmp(p, "root") == 0 || k_strcmp(p, "cwd") == 0 || k_strcmp(p, "exe") == 0) return 1;
    if (k_strncmp(p, "fd/", 3) == 0 || k_strncmp(p, "fdinfo/", 7) == 0 ||
        k_strncmp(p, "ns/", 3) == 0 || k_strncmp(p, "map_files/", 10) == 0) {
        return 1;
    }
    return 0;
}

int __attribute__((noinline)) resolve_path_openat2(
    int dirfd, const char *in_path, uint64_t resolve_flags,
    char *host_out, size_t host_sz, char *guest_out, size_t guest_sz, int follow_last
) {
    if (resolve_flags == 0ULL) {
        return resolve_path(dirfd, in_path, host_out, host_sz, guest_out, guest_sz, follow_last);
    }
    if (!in_path) return -EFAULT;
    if (in_path[0] == '\0') return -ENOENT;
    size_t in_len = k_strlen(in_path);
    if (in_len >= MAX_PATH) return -ENAMETOOLONG;

    int is_beneath = (resolve_flags & VROOT_RESOLVE_BENEATH) != 0ULL;
    int is_in_root = (resolve_flags & VROOT_RESOLVE_IN_ROOT) != 0ULL;
    int trailing_slash = (in_len > 1 && in_path[in_len - 1] == '/');

    if (!is_beneath && !is_in_root) {
        if (k_strncmp(in_path, g_rootfs, g_rootfs_len) == 0 &&
            (in_path[g_rootfs_len] == '/' || in_path[g_rootfs_len] == '\0')) {
            in_path = (in_path[g_rootfs_len] == '\0') ? "/" : (in_path + g_rootfs_len);
            in_len = k_strlen(in_path);
            trailing_slash = (in_len > 1 && in_path[in_len - 1] == '/');
        } else if (g_upper_len > 0 && k_strncmp(in_path, g_upper, g_upper_len) == 0 &&
                   (in_path[g_upper_len] == '/' || in_path[g_upper_len] == '\0')) {
            in_path = (in_path[g_upper_len] == '\0') ? "/" : (in_path + g_upper_len);
            in_len = k_strlen(in_path);
            trailing_slash = (in_len > 1 && in_path[in_len - 1] == '/');
        }
    }

    char base_dir[MAX_PATH];
    char cur[MAX_PATH];
    char rem[MAX_PATH];
    char linkbuf[MAX_PATH];
    uint64_t base_dev = 0;
    int have_base_dev = 0;
    int base_mnt = 0;

    if (is_beneath && in_path[0] == '/') return -EXDEV;

    if (in_path[0] != '/' || is_beneath || is_in_root) {
        if (!get_dirfd_guest_path(dirfd, base_dir, sizeof(base_dir))) {
            if (dirfd != AT_FDCWD) return -EBADF;
            return -ENOENT;
        }
        if (dirfd != AT_FDCWD) {
            struct stat dst;
            if (svc2(__NR_fstat, dirfd, (long)&dst) != 0) return -EBADF;
            if (!S_ISDIR(dst.st_mode)) return -ENOTDIR;
            base_dev = (uint64_t)dst.st_dev;
            have_base_dev = 1;
        }
    } else {
        base_dir[0] = '/';
        base_dir[1] = '\0';
    }

    if (is_in_root) {
        k_strlcpy(cur, base_dir, sizeof(cur));
        const char *p = in_path;
        while (*p == '/') p++;
        size_t rlen = k_strlen(p);
        if (rlen >= sizeof(rem)) return -ENAMETOOLONG;
        k_memcpy(rem, p, rlen + 1);
    } else if (in_path[0] == '/') {
        cur[0] = '/'; cur[1] = '\0';
        size_t rlen = k_strlen(in_path + 1);
        if (rlen >= sizeof(rem)) return -ENAMETOOLONG;
        k_memcpy(rem, in_path + 1, rlen + 1);
    } else {
        k_strlcpy(cur, base_dir, sizeof(cur));
        size_t rlen = k_strlen(in_path);
        if (rlen >= sizeof(rem)) return -ENAMETOOLONG;
        k_memcpy(rem, in_path, rlen + 1);
    }

    base_mnt = ovl_guest_mount_id(cur);
    if ((resolve_flags & VROOT_RESOLVE_NO_XDEV) && !have_base_dev) {
        if (guest_to_host_checked(cur, host_out, host_sz) == 0) {
            struct stat bst;
            if (ovl_lstat_exists(host_out, &bst)) {
                base_dev = (uint64_t)bst.st_dev;
                have_base_dev = 1;
            }
        }
    }

    int depth = 0;
    int symlinks = 0;
    int have_last_host = 0;
    size_t rem_pos = 0;

    while (rem[rem_pos] != '\0') {
        size_t s = rem_pos;
        while (rem[s] == '/') s++;
        if (rem[s] == '\0') break;

        size_t e = s;
        while (rem[e] && rem[e] != '/') e++;
        size_t clen = e - s;
        if (clen >= 256) return -ENAMETOOLONG;
        char comp[256];
        k_memcpy(comp, rem + s, clen);
        comp[clen] = '\0';

        size_t next_pos = e;
        while (rem[next_pos] == '/') next_pos++;
        int has_more = (rem[next_pos] != '\0');

        if (clen == 1 && comp[0] == '.') {
            rem_pos = next_pos;
            continue;
        }
        if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
            if (depth == 0) {
                if (is_beneath) return -EXDEV;
                if (is_in_root) {
                    rem_pos = next_pos;
                    continue;
                }
            }
            if (depth > 0) depth--;
            size_t cl = k_strlen(cur);
            if (cl > 1) {
                while (cl > 1 && cur[cl - 1] != '/') cl--;
                if (cl > 1) cl--;
                cur[cl] = '\0';
            }
            have_last_host = 0;
            rem_pos = next_pos;
            continue;
        }

        size_t old_cl = k_strlen(cur);
        size_t sep = (old_cl > 1) ? 1 : 0;
        if (old_cl + sep + clen >= sizeof(cur)) return -ENAMETOOLONG;
        if (sep) cur[old_cl] = '/';
        k_memcpy(cur + old_cl + sep, comp, clen + 1);
        depth++;

        if ((resolve_flags & VROOT_RESOLVE_NO_XDEV) && ovl_guest_mount_id(cur) != base_mnt) {
            return -EXDEV;
        }

        int should_follow = has_more || follow_last || trailing_slash;
        if (should_follow &&
            (resolve_flags & (VROOT_RESOLVE_NO_SYMLINKS | VROOT_RESOLVE_NO_MAGICLINKS)) &&
            ovl_is_magiclink_guest(cur)) {
            return -ELOOP;
        }
        if (should_follow && (is_beneath || is_in_root) && ovl_is_magiclink_guest(cur)) {
            return -EXDEV;
        }

        have_last_host = 0;
        int is_pt = is_host_passthrough(cur) ||
                    k_strcmp(cur, "/dev/stdin") == 0 ||
                    k_strcmp(cur, "/dev/stdout") == 0 ||
                    k_strcmp(cur, "/dev/stderr") == 0 ||
                    k_strncmp(cur, "/dev/fd/", 8) == 0;
        if (should_follow && (!is_pt || (resolve_flags & (VROOT_RESOLVE_NO_SYMLINKS | VROOT_RESOLVE_NO_XDEV)))) {
            int gh = guest_to_host_checked(cur, host_out, host_sz);
            if (gh < 0) return gh;
            struct stat cst;
            if (ovl_lstat_exists(host_out, &cst)) {
                if ((resolve_flags & VROOT_RESOLVE_NO_XDEV) && have_base_dev && base_mnt != 0 &&
                    (uint64_t)cst.st_dev != base_dev) {
                    return -EXDEV;
                }
                if (S_ISLNK(cst.st_mode)) {
                    if (resolve_flags & VROOT_RESOLVE_NO_SYMLINKS) return -ELOOP;
                    if (!is_pt) {
                        long n = svc_no_eintr4(__NR_readlinkat, AT_FDCWD, (long)host_out,
                                               (long)linkbuf, sizeof(linkbuf) - 1);
                        if (n > 0) {
                            linkbuf[n] = '\0';
                            symlinks++;
                            if (symlinks > 40) return -ELOOP;

                            const char *lsrc;
                            size_t llen;
                            if (linkbuf[0] == '/') {
                                if (is_beneath) return -EXDEV;
                                if (is_in_root) k_strlcpy(cur, base_dir, sizeof(cur));
                                else { cur[0] = '/'; cur[1] = '\0'; }
                                depth = 0;
                                lsrc = linkbuf + 1;
                                llen = (size_t)(n - 1);
                            } else {
                                cur[old_cl] = '\0';
                                if (depth > 0) depth--;
                                lsrc = linkbuf;
                                llen = (size_t)n;
                            }
                            size_t nrem_len = has_more ? k_strlen(rem + next_pos) : 0;
                            size_t total = llen + (has_more ? (1 + nrem_len) : 0);
                            if (total >= sizeof(rem)) return -ENAMETOOLONG;
                            if (has_more) {
                                size_t dst_off = llen + 1;
                                if (dst_off > next_pos) {
                                    for (size_t k = nrem_len; k > 0; k--) {
                                        rem[dst_off + k - 1] = rem[next_pos + k - 1];
                                    }
                                } else if (dst_off < next_pos) {
                                    for (size_t k = 0; k < nrem_len; k++) {
                                        rem[dst_off + k] = rem[next_pos + k];
                                    }
                                }
                                rem[llen] = '/';
                            }
                            k_memcpy(rem, lsrc, llen);
                            rem[total] = '\0';
                            rem_pos = 0;
                            continue;
                        }
                    }
                }
                if (!has_more && !is_pt) have_last_host = 1;
            }
        }

        rem_pos = next_pos;
    }

    if (k_strncmp(cur, "/dev/shm", 8) == 0 && (cur[8] == '\0' || cur[8] == '/')) {
        if ((resolve_flags & VROOT_RESOLVE_NO_XDEV) && base_mnt != 0) return -EXDEV;
        size_t slen = k_strlen(cur + 8);
        if (4 + slen >= sizeof(cur)) return -ENAMETOOLONG;
        k_memcpy(linkbuf, "/tmp", 4);
        k_memcpy(linkbuf + 4, cur + 8, slen + 1);
        k_memcpy(cur, linkbuf, 4 + slen + 1);
        have_last_host = 0;
    }

    if ((resolve_flags & VROOT_RESOLVE_NO_XDEV) && ovl_guest_mount_id(cur) != base_mnt) {
        return -EXDEV;
    }

    if (!have_last_host) {
        int gh = guest_to_host_checked(cur, host_out, host_sz);
        if (gh < 0) return gh;
    }
    size_t cur_len = k_strlen(cur);
    if (guest_out) {
        if (cur_len >= guest_sz) return -ENAMETOOLONG;
        k_memcpy(guest_out, cur, cur_len + 1);
    }

    if (trailing_slash && !(cur_len == 1 && cur[0] == '/')) {
        struct stat tst;
        if (ovl_lstat_exists(host_out, &tst) && !S_ISDIR(tst.st_mode)) {
            return -ENOTDIR;
        }
    }
    return 0;
}

// --- Short-path AF_UNIX socket hash (beats Linux 108-byte sun_path limit!) ---
void remap_unix_path(const char *guest_path, char *out, size_t outsz) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; g_rootfs[i]; i++) h = (h ^ (uint8_t)g_rootfs[i]) * 1099511628211ULL;
    h = (h ^ ':') * 1099511628211ULL;
    for (size_t i = 0; guest_path[i]; i++) h = (h ^ (uint8_t)guest_path[i]) * 1099511628211ULL;

    static const char hex[] = "0123456789abcdef";
    char hbuf[17];
    for (int i = 15; i >= 0; i--) { hbuf[i] = hex[h & 0xf]; h >>= 4; }
    hbuf[16] = '\0';

    k_strlcpy(out, g_sock_dir, outsz);
    size_t pos = k_strlen(out);
    k_strlcpy(out + pos, "/vr-", outsz - pos);
    pos = k_strlen(out);
    k_strlcpy(out + pos, hbuf, outsz - pos);
    pos = k_strlen(out);
    k_strlcpy(out + pos, ".sock", outsz - pos);
}

