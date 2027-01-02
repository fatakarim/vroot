// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"

// --- Virtual /proc PID Namespace Emulation (vproc) ---
// Isolates /proc listings & direct /proc/<pid> access to processes belonging to this container,
// maps container init_pid -> PID 1, and synthesizes /proc/<pid>/stat, /proc/<pid>/status,
// and /proc/sys/kernel/hostname via memfd_create() (zero read() syscall overhead!).

#define MAX_VPROC_FDS 64
struct vproc_dir_slot {
    int fd;
    int kind;       // VPROC_DIR_ROOT (1) or VPROC_DIR_TASK (2)
    int task_pos;   // cursor into synthetic /proc/self/task listing (0=".", 1="..", 2+=vtids)
    int task_cnt;   // -1 = not snapshotted yet, >=0 = count in task_vtids[]
    int32_t task_vtids[MAX_VTIDS];
};
static struct vproc_dir_slot g_vproc_slots[MAX_VPROC_FDS];
static volatile int g_vproc_active = 0;
static volatile int g_vproc_lock = 0;

void vproc_dir_reset(void) {
    g_vproc_lock = 0;
    __atomic_store_n(&g_vproc_active, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        g_vproc_slots[i].fd = -1;
        g_vproc_slots[i].kind = 0;
        g_vproc_slots[i].task_pos = 0;
        g_vproc_slots[i].task_cnt = -1;
    }
}

void vproc_dir_track_kind(int fd, int kind) {
    if (fd < 0) return;
    uint64_t _sm_28; k_lock_shield(&g_vproc_lock, &_sm_28);
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd == fd) {
            g_vproc_slots[i].kind = kind;
            g_vproc_slots[i].task_pos = 0;
            g_vproc_slots[i].task_cnt = -1;
            k_unlock_shield(&g_vproc_lock, _sm_28);
            return;
        }
    }
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd < 0) {
            g_vproc_slots[i].fd = fd;
            g_vproc_slots[i].kind = kind;
            g_vproc_slots[i].task_pos = 0;
            g_vproc_slots[i].task_cnt = -1;
            __atomic_add_fetch(&g_vproc_active, 1, __ATOMIC_RELEASE);
            break;
        }
    }
    k_unlock_shield(&g_vproc_lock, _sm_28);
}

void vproc_dir_track(int fd) {
    vproc_dir_track_kind(fd, VPROC_DIR_ROOT);
}

void vproc_dir_dup_slot(int oldfd, int newfd) {
    if (oldfd < 0 || newfd < 0 || oldfd == newfd) return;
    if (__atomic_load_n(&g_vproc_active, __ATOMIC_ACQUIRE) <= 0) return;
    uint64_t _sm_d; k_lock_shield(&g_vproc_lock, &_sm_d);
    int tracked_kind = 0;
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd == oldfd) { tracked_kind = g_vproc_slots[i].kind; break; }
    }
    if (tracked_kind) {
        int already = 0;
        for (int i = 0; i < MAX_VPROC_FDS; i++) {
            if (g_vproc_slots[i].fd == newfd) {
                g_vproc_slots[i].kind = tracked_kind;
                g_vproc_slots[i].task_pos = 0;
                g_vproc_slots[i].task_cnt = -1;
                already = 1;
                break;
            }
        }
        if (!already) {
            for (int i = 0; i < MAX_VPROC_FDS; i++) {
                if (g_vproc_slots[i].fd < 0) {
                    g_vproc_slots[i].fd = newfd;
                    g_vproc_slots[i].kind = tracked_kind;
                    g_vproc_slots[i].task_pos = 0;
                    g_vproc_slots[i].task_cnt = -1;
                    __atomic_add_fetch(&g_vproc_active, 1, __ATOMIC_RELEASE);
                    break;
                }
            }
        }
    } else {
        for (int i = 0; i < MAX_VPROC_FDS; i++) {
            if (g_vproc_slots[i].fd == newfd) {
                g_vproc_slots[i].fd = -1;
                g_vproc_slots[i].kind = 0;
                __atomic_sub_fetch(&g_vproc_active, 1, __ATOMIC_RELEASE);
                break;
            }
        }
    }
    k_unlock_shield(&g_vproc_lock, _sm_d);
}

void vproc_dir_close(int fd) {
    if (__atomic_load_n(&g_vproc_active, __ATOMIC_ACQUIRE) <= 0) return;
    uint64_t _sm_44; k_lock_shield(&g_vproc_lock, &_sm_44);
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd == fd) {
            g_vproc_slots[i].fd = -1;
            g_vproc_slots[i].kind = 0;
            if (__atomic_load_n(&g_vproc_active, __ATOMIC_RELAXED) > 0) {
                __atomic_sub_fetch(&g_vproc_active, 1, __ATOMIC_RELEASE);
            }
            break;
        }
    }
    k_unlock_shield(&g_vproc_lock, _sm_44);
}

int vproc_dir_is_tracked(int fd) {
    if (__atomic_load_n(&g_vproc_active, __ATOMIC_ACQUIRE) <= 0) return 0;
    int found = 0;
    uint64_t _sm_58; k_lock_shield(&g_vproc_lock, &_sm_58);
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd == fd) { found = 1; break; }
    }
    k_unlock_shield(&g_vproc_lock, _sm_58);
    return found;
}

static int is_all_digits(const char *s) {
    if (!s || !s[0]) return 0;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}

static long parse_signed_long(const char **pp) {
    const char *p = *pp;
    while (*p == ' ') p++;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    long v = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
    *pp = p;
    return neg ? -v : v;
}

static int vproc_read_stat_lineage(long pid, long *ppid_out, long *pgrp_out, long *sess_out) {
    char path[64], nb[32], buf[512];
    k_strlcpy(path, "/proc/", sizeof(path));
    k_utoa((unsigned long)pid, nb);
    size_t pos = k_strlen(path);
    k_strlcpy(path + pos, nb, sizeof(path) - pos);
    pos = k_strlen(path);
    k_strlcpy(path + pos, "/stat", sizeof(path) - pos);

    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    long n = svc3(__NR_read, fd, (long)buf, sizeof(buf) - 1);
    svc1(__NR_close, fd);
    if (n <= 0) return 0;
    buf[n] = '\0';

    // Find last ')' in "<pid> (<comm>) <state> <ppid> <pgrp> <session> ..."
    long rp = -1;
    for (long i = n - 1; i >= 0; i--) {
        if (buf[i] == ')') { rp = i; break; }
    }
    if (rp < 0 || rp + 3 >= n) return 0;
    const char *p = buf + rp + 2;
    // Skip state char
    if (*p) p++;
    *ppid_out = parse_signed_long(&p);
    *pgrp_out = parse_signed_long(&p);
    *sess_out = parse_signed_long(&p);
    return 1;
}

int vproc_pid_in_container(long pid) {
    if (!g_vstate || g_vstate->init_pid <= 0) return 1;
    long init_pid = (long)g_vstate->init_pid;
    long my_pid = svc1(__NR_getpid, 0);
    if (pid == init_pid || pid == my_pid) return 1;
    if (pid <= 1) return 0;
    if (vpid_is_tracked_host((pid_t)pid)) return 1;

    long cur = pid;
    for (int hop = 0; hop < 64; hop++) {
        long ppid = 0, pgrp = 0, sess = 0;
        if (!vproc_read_stat_lineage(cur, &ppid, &pgrp, &sess)) return 0;
        if (ppid == init_pid || pgrp == init_pid || sess == init_pid ||
            ppid == my_pid || pgrp == my_pid) {
            return 1;
        }
        if (ppid <= 1 || ppid == cur) return 0;
        cur = ppid;
    }
    return 0;
}

int vproc_check_guest_path(const char *guest_path) {
    if (!g_vstate || g_vstate->init_pid <= 0 || !guest_path) return 0;
    if (k_strncmp(guest_path, "/proc/", 6) != 0) return 0;
    const char *p = guest_path + 6;
    if (p[0] < '0' || p[0] > '9') return 0;
    long pid = 0;
    size_t i = 0;
    while (p[i] && p[i] != '/') {
        if (p[i] < '0' || p[i] > '9') return 0;
        pid = pid * 10 + (p[i] - '0');
        i++;
    }
    if (pid == 1) return 0; // Virtual PID 1 -> init_pid
    if (vpid_to_host((pid_t)pid) > 0) return 0;
    if (!vproc_pid_in_container(pid)) return -ENOENT;
    return 0;
}

static __attribute__((noinline)) long vproc_getdents64_task(int fd, void *user_buf, size_t user_sz) {
    int32_t snap[MAX_VTIDS];
    int need_snap = 0;
    uint64_t _sm_t; k_lock_shield(&g_vproc_lock, &_sm_t);
    int idx = -1;
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd == fd && g_vproc_slots[i].kind == VPROC_DIR_TASK) {
            idx = i;
            need_snap = (g_vproc_slots[i].task_cnt < 0);
            break;
        }
    }
    k_unlock_shield(&g_vproc_lock, _sm_t);
    if (idx < 0) return svc3(__NR_getdents64, fd, (long)user_buf, (long)user_sz);

    int scnt = 0;
    if (need_snap) {
        scnt = vtid_snapshot_live_vtids(snap, MAX_VTIDS);
        if (scnt < 0) return svc3(__NR_getdents64, fd, (long)user_buf, (long)user_sz);
    }

    size_t out_pos = 0;
    k_lock_shield(&g_vproc_lock, &_sm_t);
    if (g_vproc_slots[idx].fd == fd && g_vproc_slots[idx].kind == VPROC_DIR_TASK) {
        if (need_snap && g_vproc_slots[idx].task_cnt < 0) {
            for (int k = 0; k < scnt; k++) g_vproc_slots[idx].task_vtids[k] = snap[k];
            g_vproc_slots[idx].task_cnt = scnt;
            g_vproc_slots[idx].task_pos = 0;
        }
        int total = 2 + g_vproc_slots[idx].task_cnt;
        while (g_vproc_slots[idx].task_pos < total) {
            char name[32];
            int pos = g_vproc_slots[idx].task_pos;
            if (pos == 0) { name[0] = '.'; name[1] = '\0'; }
            else if (pos == 1) { name[0] = '.'; name[1] = '.'; name[2] = '\0'; }
            else { k_utoa((unsigned long)(unsigned int)g_vproc_slots[idx].task_vtids[pos - 2], name); }
            size_t nlen = k_strlen(name);
            size_t reclen = (19U + nlen + 1U + 7U) & ~7U;
            if (out_pos + reclen > user_sz) break;
            struct v_dirent64 *dst = (struct v_dirent64 *)((uint8_t *)user_buf + out_pos);
            k_memset(dst, 0, reclen);
            dst->d_ino = (pos < 2) ? (uint64_t)(pos + 1) : (uint64_t)(unsigned int)g_vproc_slots[idx].task_vtids[pos - 2];
            dst->d_off = (int64_t)(pos + 1);
            dst->d_reclen = (uint16_t)reclen;
            dst->d_type = 4; // DT_DIR
            k_memcpy(dst->d_name, name, nlen + 1);
            out_pos += reclen;
            g_vproc_slots[idx].task_pos++;
        }
    }
    k_unlock_shield(&g_vproc_lock, _sm_t);
    return (long)out_pos;
}

long vproc_getdents64(int fd, void *user_buf, size_t user_sz) {
    int kind = 0;
    uint64_t _sm_k; k_lock_shield(&g_vproc_lock, &_sm_k);
    for (int i = 0; i < MAX_VPROC_FDS; i++) {
        if (g_vproc_slots[i].fd == fd) { kind = g_vproc_slots[i].kind; break; }
    }
    k_unlock_shield(&g_vproc_lock, _sm_k);
    if (kind == VPROC_DIR_TASK) {
        return vproc_getdents64_task(fd, user_buf, user_sz);
    }
    if (!g_vstate || g_vstate->init_pid <= 0) {
        return svc3(__NR_getdents64, fd, (long)user_buf, (long)user_sz);
    }
    long init_pid = (long)g_vstate->init_pid;
    char tmp[4096];
    size_t chunk = (user_sz < sizeof(tmp)) ? user_sz : sizeof(tmp);
    size_t out_pos = 0;

    while (out_pos == 0) {
        long n = svc3(__NR_getdents64, fd, (long)tmp, (long)chunk);
        if (n <= 0) return n;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(tmp + pos);
            int emit = 1;
            pid_t rewrite_vpid = 0;
            if (is_all_digits(d->d_name)) {
                long pid = (long)k_atou(d->d_name);
                if (pid == 1) {
                    emit = 0; // Hide Android host init!
                } else if (pid == init_pid) {
                    rewrite_vpid = 1;
                } else if (!vproc_pid_in_container(pid)) {
                    emit = 0; // Hide foreign host process!
                } else {
                    pid_t vp = vpid_from_host((pid_t)pid);
                    if (vp > 0 && vp != (pid_t)pid) rewrite_vpid = vp;
                }
            }
            if (emit && out_pos + d->d_reclen <= user_sz) {
                struct v_dirent64 *dst = (struct v_dirent64 *)((uint8_t *)user_buf + out_pos);
                k_memcpy(dst, d, d->d_reclen);
                if (rewrite_vpid > 0) {
                    char vbuf[24];
                    k_utoa((unsigned long)(unsigned int)rewrite_vpid, vbuf);
                    size_t vlen = k_strlen(vbuf);
                    if (offsetof(struct v_dirent64, d_name) + vlen + 1 <= d->d_reclen) {
                        k_memcpy(dst->d_name, vbuf, vlen + 1);
                    }
                }
                out_pos += d->d_reclen;
            }
            pos += d->d_reclen;
        }
    }
    return (long)out_pos;
}

static unsigned int g_vproc_tmp_seq = 0;

static int vproc_create_backing_fd(long open_flags) {
    unsigned int mflags = (open_flags & O_CLOEXEC) ? 1U /* MFD_CLOEXEC */ : 0U;
    int mfd = (int)svc2(__NR_memfd_create, (long)"vproc", (long)mflags);
    if (mfd < 0) {
        // Fallback for older Android 8/9 OEM kernels (4.4/4.9) where untrusted_app seccomp
        // or SELinux blocks memfd_create with EPERM/ENOSYS: create an immediately-unlinked
        // private temp file under g_sock_dir (vr-vproc-*, allowed by --sandbox) or g_upper.
        const char *dir = (g_sock_dir[0] != '\0') ? g_sock_dir : (g_upper_len > 0 ? g_upper : NULL);
        if (!dir) return -1;
        unsigned int seq = __atomic_add_fetch(&g_vproc_tmp_seq, 1, __ATOMIC_RELAXED);
        long pid = svc1(__NR_getpid, 0);
        char tpath[MAX_PATH];
        size_t pos = 0;
        const char *p = dir;
        while (*p && pos + 48 < sizeof(tpath)) tpath[pos++] = *p++;
        const char *pfx = (dir == g_sock_dir) ? "/vr-vproc-" : "/.vroot_vproc_";
        while (*pfx && pos + 32 < sizeof(tpath)) tpath[pos++] = *pfx++;
        char nb[32];
        k_itoa(pid, nb);
        for (size_t i = 0; nb[i] && pos + 16 < sizeof(tpath); i++) tpath[pos++] = nb[i];
        tpath[pos++] = '_';
        k_itoa((long)seq, nb);
        for (size_t i = 0; nb[i] && pos + 2 < sizeof(tpath); i++) tpath[pos++] = nb[i];
        tpath[pos] = '\0';
        int of = O_RDWR | O_CREAT | O_EXCL | ((open_flags & O_CLOEXEC) ? O_CLOEXEC : 0);
        mfd = (int)svc4(__NR_openat, AT_FDCWD, (long)tpath, of, 0600);
        if (mfd < 0) return -1;
        svc3(__NR_unlinkat, AT_FDCWD, (long)tpath, 0);
    }
    return mfd;
}

static int vproc_make_memfd(const char *data, size_t len, long open_flags) {
    int mfd = vproc_create_backing_fd(open_flags);
    if (mfd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        long w = svc3(__NR_write, mfd, (long)(data + off), (long)(len - off));
        if (w <= 0) { svc1(__NR_close, mfd); return -1; }
        off += (size_t)w;
    }
    svc3(__NR_lseek, mfd, 0, SEEK_SET);
    return mfd;
}

static void buf_append_str(char *dst, size_t dsz, size_t *pos, const char *s) {
    while (*s && *pos + 1 < dsz) dst[(*pos)++] = *s++;
    dst[*pos] = '\0';
}

static void buf_append_long(char *dst, size_t dsz, size_t *pos, long v) {
    char nb[32];
    k_itoa(v, nb);
    buf_append_str(dst, dsz, pos, nb);
}

static void buf_append_u64(char *dst, size_t dsz, size_t *pos, uint64_t v) {
    char nb[32];
    k_utoa((unsigned long)v, nb);
    buf_append_str(dst, dsz, pos, nb);
}

struct v_timespec {
    long tv_sec;
    long tv_nsec;
};

static uint64_t vproc_read_u64_file(const char *path, int *ok_out) {
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        if (ok_out) *ok_out = 0;
        return 0;
    }
    char buf[64];
    long n = svc3(__NR_read, fd, (long)buf, sizeof(buf) - 1);
    svc1(__NR_close, fd);
    if (n <= 0) {
        if (ok_out) *ok_out = 0;
        return 0;
    }
    buf[n] = '\0';
    uint64_t v = 0;
    int any = 0;
    for (long i = 0; i < n; i++) {
        char c = buf[i];
        if (c >= '0' && c <= '9') {
            v = v * 10ULL + (uint64_t)(c - '0');
            any = 1;
        } else if (any) {
            break;
        }
    }
    if (ok_out) *ok_out = any;
    return v;
}

static __attribute__((noinline)) int vproc_synth_proc_stat(long open_flags) {
    // Prefer real kernel /proc/stat when readable (native Linux / CI / rooted devices).
    int real_of = O_RDONLY | ((open_flags & O_CLOEXEC) ? O_CLOEXEC : 0);
    int real_fd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/stat", real_of, 0);
    if (real_fd >= 0) return real_fd;

    // On non-root Android (SELinux blocks /proc/stat with -EACCES), synthesize per-core
    // USER_HZ=100 jiffies from /sys/devices/system/cpu/cpu*/cpuidle/state*/time + CLOCK_MONOTONIC.
    struct v_timespec mono = {0, 0}, real = {0, 0};
    svc2(__NR_clock_gettime, 1 /* CLOCK_MONOTONIC */, (long)&mono);
    svc2(__NR_clock_gettime, 0 /* CLOCK_REALTIME */, (long)&real);
    uint64_t up_us = (mono.tv_sec > 0 ? (uint64_t)mono.tv_sec * 1000000ULL : 0ULL) +
                     (mono.tv_nsec > 0 ? (uint64_t)(mono.tv_nsec / 1000L) : 0ULL);
    uint64_t up_j = up_us / 10000ULL;
    uint64_t btime = (real.tv_sec > mono.tv_sec) ? (uint64_t)(real.tv_sec - mono.tv_sec) : 0ULL;

    uint64_t core_user[64];
    uint64_t core_idle[64];
    uint64_t tot_user = 0, tot_idle = 0;
    int ncpu = 0;

    for (int c = 0; c < 64; c++) {
        char cpath[96];
        size_t cp = 0;
        cpath[0] = '\0';
        buf_append_str(cpath, sizeof(cpath), &cp, "/sys/devices/system/cpu/cpu");
        buf_append_long(cpath, sizeof(cpath), &cp, (long)c);
        int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)cpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd < 0) break;
        svc1(__NR_close, dfd);

        uint64_t idle_us = 0;
        int found_idle = 0;
        for (int s = 0; s < 8; s++) {
            char spath[128];
            size_t sp = 0;
            spath[0] = '\0';
            buf_append_str(spath, sizeof(spath), &sp, cpath);
            buf_append_str(spath, sizeof(spath), &sp, "/cpuidle/state");
            buf_append_long(spath, sizeof(spath), &sp, (long)s);
            buf_append_str(spath, sizeof(spath), &sp, "/time");
            int ok = 0;
            uint64_t t_us = vproc_read_u64_file(spath, &ok);
            if (!ok) break;
            idle_us += t_us;
            found_idle = 1;
        }

        uint64_t idle_j = found_idle ? (idle_us / 10000ULL) : up_j;
        if (idle_j > up_j) idle_j = up_j;
        uint64_t busy_j = up_j - idle_j;
        core_user[ncpu] = busy_j;
        core_idle[ncpu] = idle_j;
        tot_user += busy_j;
        tot_idle += idle_j;
        ncpu++;
    }

    if (ncpu == 0) {
        ncpu = 1;
        core_user[0] = 0;
        core_idle[0] = up_j;
        tot_user = 0;
        tot_idle = up_j;
    }

    char out[4096];
    size_t opos = 0;
    out[0] = '\0';
    buf_append_str(out, sizeof(out), &opos, "cpu  ");
    buf_append_u64(out, sizeof(out), &opos, tot_user);
    buf_append_str(out, sizeof(out), &opos, " 0 0 ");
    buf_append_u64(out, sizeof(out), &opos, tot_idle);
    buf_append_str(out, sizeof(out), &opos, " 0 0 0 0 0 0\n");

    for (int c = 0; c < ncpu; c++) {
        buf_append_str(out, sizeof(out), &opos, "cpu");
        buf_append_long(out, sizeof(out), &opos, (long)c);
        buf_append_str(out, sizeof(out), &opos, " ");
        buf_append_u64(out, sizeof(out), &opos, core_user[c]);
        buf_append_str(out, sizeof(out), &opos, " 0 0 ");
        buf_append_u64(out, sizeof(out), &opos, core_idle[c]);
        buf_append_str(out, sizeof(out), &opos, " 0 0 0 0 0 0\n");
    }

    buf_append_str(out, sizeof(out), &opos, "intr 0\nctxt 0\nbtime ");
    buf_append_u64(out, sizeof(out), &opos, btime);
    buf_append_str(out, sizeof(out), &opos,
                   "\nprocesses 1\nprocs_running 1\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n");

    return vproc_make_memfd(out, opos, open_flags);
}

static int vproc_synth_stat(const char *host_path, long open_flags) {
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)host_path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    char raw[1024];
    long n = svc3(__NR_read, fd, (long)raw, sizeof(raw) - 1);
    svc1(__NR_close, fd);
    if (n <= 0) return -1;
    raw[n] = '\0';

    long init_pid = (g_vstate && g_vstate->init_pid > 0) ? (long)g_vstate->init_pid : -1;
    const char *p = raw;
    long pid = parse_signed_long(&p);
    long rp = -1;
    for (long i = n - 1; i >= 0; i--) {
        if (raw[i] == ')') { rp = i; break; }
    }
    if (rp < 0 || rp + 3 >= n) return -1;
    char state_ch = raw[rp + 2];
    const char *rest = raw + rp + 3;
    long ppid = parse_signed_long(&rest);
    long pgrp = parse_signed_long(&rest);
    long sess = parse_signed_long(&rest);

    int is_task = 0;
    for (const char *q = host_path; q && *q; q++) {
        if (k_strncmp(q, "/task/", 6) == 0) { is_task = 1; break; }
    }
    long vpid  = is_task ? (long)vtid_from_host((int32_t)pid) : (long)vpid_from_host((pid_t)pid);
    long vppid = (pid == init_pid) ? 0 : (vproc_pid_in_container(ppid) ? (long)vpid_from_host((pid_t)ppid) : 0);
    long vpgrp = vproc_pid_in_container(pgrp) ? (long)vpid_from_host((pid_t)pgrp) : pgrp;
    long vsess = vproc_pid_in_container(sess) ? (long)vpid_from_host((pid_t)sess) : sess;

    char out[1200];
    size_t opos = 0;
    out[0] = '\0';
    buf_append_long(out, sizeof(out), &opos, vpid);
    // Copy " (<comm>) " from after raw pid up to ')'
    size_t comm_start = (size_t)(p - raw);
    for (size_t i = comm_start; i <= (size_t)rp && opos + 1 < sizeof(out); i++) {
        out[opos++] = raw[i];
    }
    if (opos + 3 < sizeof(out)) {
        out[opos++] = ' ';
        out[opos++] = state_ch;
        out[opos++] = ' ';
        out[opos] = '\0';
    }
    buf_append_long(out, sizeof(out), &opos, vppid);
    buf_append_str(out, sizeof(out), &opos, " ");
    buf_append_long(out, sizeof(out), &opos, vpgrp);
    buf_append_str(out, sizeof(out), &opos, " ");
    buf_append_long(out, sizeof(out), &opos, vsess);
    buf_append_str(out, sizeof(out), &opos, rest);
    return vproc_make_memfd(out, opos, open_flags);
}

static int vproc_synth_status(const char *host_path, long open_flags) {
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)host_path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    char raw[4096];
    long n = svc3(__NR_read, fd, (long)raw, sizeof(raw) - 1);
    svc1(__NR_close, fd);
    if (n <= 0) return -1;
    raw[n] = '\0';

    long init_pid = (g_vstate && g_vstate->init_pid > 0) ? (long)g_vstate->init_pid : -1;
    int is_task = 0;
    for (const char *q = host_path; q && *q; q++) {
        if (k_strncmp(q, "/task/", 6) == 0) { is_task = 1; break; }
    }
    long real_pid = 0;
    // First pass: find real Pid
    const char *scan = raw;
    while (*scan) {
        if (k_strncmp(scan, "Pid:\t", 5) == 0) {
            const char *vp = scan + 5;
            real_pid = parse_signed_long(&vp);
            break;
        }
        while (*scan && *scan != '\n') scan++;
        if (*scan == '\n') scan++;
    }

    char out[4352];
    size_t opos = 0;
    out[0] = '\0';
    const char *line = raw;
    while (*line) {
        const char *eol = line;
        while (*eol && *eol != '\n') eol++;
        size_t llen = (size_t)(eol - line);
        if (k_strncmp(line, "Pid:\t", 5) == 0 || k_strncmp(line, "Tgid:\t", 6) == 0) {
            size_t kl = (line[0] == 'P') ? 5 : 6;
            const char *vp = line + kl;
            long val = parse_signed_long(&vp);
            long nval = (line[0] == 'P' && is_task)
                             ? (long)vtid_from_host((int32_t)val)
                             : (long)vpid_from_host((pid_t)val);
            for (size_t k = 0; k < kl && opos + 1 < sizeof(out); k++) out[opos++] = line[k];
            out[opos] = '\0';
            buf_append_long(out, sizeof(out), &opos, nval);
            buf_append_str(out, sizeof(out), &opos, "\n");
        } else if (k_strncmp(line, "PPid:\t", 6) == 0) {
            const char *vp = line + 6;
            long val = parse_signed_long(&vp);
            long nval = (real_pid == init_pid) ? 0 : (vproc_pid_in_container(val) ? (long)vpid_from_host((pid_t)val) : 0);
            buf_append_str(out, sizeof(out), &opos, "PPid:\t");
            buf_append_long(out, sizeof(out), &opos, nval);
            buf_append_str(out, sizeof(out), &opos, "\n");
        } else {
            for (size_t k = 0; k < llen && opos + 1 < sizeof(out); k++) out[opos++] = line[k];
            if (*eol == '\n' && opos + 1 < sizeof(out)) out[opos++] = '\n';
            out[opos] = '\0';
        }
        line = (*eol == '\n') ? (eol + 1) : eol;
    }
    return vproc_make_memfd(out, opos, open_flags);
}

static void vproc_publish_cmdline_slot(void) {
    if (!g_vstate || (g_current_cmdline_len == 0 && !g_current_exe[0])) return;
    pid_t my_pid = (pid_t)svc1(__NR_getpid, 0);
    if (my_pid <= 0) return;
    size_t clen = g_current_cmdline_len;
    if (clen > sizeof(g_vstate->vproc_cmds[0].data)) clen = sizeof(g_vstate->vproc_cmds[0].data);
    uint64_t _sm_496; k_lock_shared_shield(&g_vstate->cmd_lock, &_sm_496);
    int slot = -1;
    int free_slot = -1;
    int dead_slot = -1;
    for (int i = 0; i < MAX_VPROC_CMDS; i++) {
        pid_t hp = g_vstate->vproc_cmds[i].host_pid;
        if (hp == my_pid) { slot = i; break; }
        if (hp == 0 && free_slot < 0) free_slot = i;
        else if (hp > 0 && dead_slot < 0 && svc2(__NR_kill, hp, 0) == -ESRCH) dead_slot = i;
    }
    if (slot < 0) {
        if (free_slot >= 0) {
            slot = free_slot;
        } else if (dead_slot >= 0) {
            slot = dead_slot;
        } else {
            pid_t init_pid = g_vstate->init_pid;
            slot = 1 + (int)((unsigned int)my_pid % (unsigned int)(MAX_VPROC_CMDS - 1));
            if (init_pid > 0 && g_vstate->vpids[0].host_pid == init_pid &&
                g_vstate->vproc_cmds[slot].host_pid == init_pid) {
                slot = (slot + 1) % MAX_VPROC_CMDS;
            }
            if (g_vstate->vproc_cmds[slot].host_pid == init_pid && init_pid > 0) {
                slot = (slot + 1) % MAX_VPROC_CMDS;
            }
        }
    }
    struct vproc_cmd_entry *e = &g_vstate->vproc_cmds[slot];
    e->host_pid = my_pid;
    e->len = (uint16_t)clen;
    if (clen > 0) {
        k_memcpy(e->data, g_current_cmdline, clen);
        e->data[clen - 1] = '\0';
    }
    e->virt_euid = (uint32_t)__atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    e->virt_egid = (uint32_t)__atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    e->has_exe_stat = (uint8_t)(g_current_exe_has_stat ? 1 : 0);
    e->exe_dev = g_current_exe_dev;
    e->exe_ino = g_current_exe_ino;
    k_strlcpy(e->exe_guest, g_current_exe, sizeof(e->exe_guest));
    k_strlcpy(e->exe_host, g_current_exe_host, sizeof(e->exe_host));
    k_unlock_shared_shield(&g_vstate->cmd_lock, _sm_496);
}

void vproc_record_exe(const char *guest_exe, const char *host_exe) {
    if (guest_exe && guest_exe[0]) {
        k_strlcpy(g_current_exe, guest_exe, sizeof(g_current_exe));
    }
    if (host_exe && host_exe[0]) {
        k_strlcpy(g_current_exe_host, host_exe, sizeof(g_current_exe_host));
        struct stat est;
        if (svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)g_current_exe_host, (long)&est, 0) == 0) {
            g_current_exe_dev = (uint64_t)est.st_dev;
            g_current_exe_ino = (uint64_t)est.st_ino;
            g_current_exe_has_stat = 1;
        } else {
            g_current_exe_dev = 0;
            g_current_exe_ino = 0;
            g_current_exe_has_stat = 0;
        }
    } else {
        g_current_exe_host[0] = '\0';
        g_current_exe_dev = 0;
        g_current_exe_ino = 0;
        g_current_exe_has_stat = 0;
    }
    vproc_publish_cmdline_slot();
}

void vproc_publish_creds(void) {
    vproc_publish_cmdline_slot();
}

int vproc_lookup_exe(long target_host_pid, char *out_guest, size_t gsz,
                     char *out_host, size_t hsz,
                     uint64_t *dev_out, uint64_t *ino_out, int *has_stat_out) {
    long my_pid = svc1(__NR_getpid, 0);
    if (target_host_pid == 0 || target_host_pid == my_pid) {
        if (!g_current_exe[0]) return 0;
        if (out_guest && gsz > 0) k_strlcpy(out_guest, g_current_exe, gsz);
        if (out_host && hsz > 0) k_strlcpy(out_host, g_current_exe_host, hsz);
        if (dev_out) *dev_out = g_current_exe_dev;
        if (ino_out) *ino_out = g_current_exe_ino;
        if (has_stat_out) *has_stat_out = g_current_exe_has_stat;
        return 1;
    }
    if (!g_vstate) return 0;
    int found = 0;
    uint64_t _sm_exe; k_lock_shared_shield(&g_vstate->cmd_lock, &_sm_exe);
    for (int i = 0; i < MAX_VPROC_CMDS; i++) {
        const struct vproc_cmd_entry *e = &g_vstate->vproc_cmds[i];
        if ((long)e->host_pid == target_host_pid && e->exe_guest[0]) {
            if (out_guest && gsz > 0) k_strlcpy(out_guest, e->exe_guest, gsz);
            if (out_host && hsz > 0) k_strlcpy(out_host, e->exe_host, hsz);
            if (dev_out) *dev_out = e->exe_dev;
            if (ino_out) *ino_out = e->exe_ino;
            if (has_stat_out) *has_stat_out = (int)e->has_exe_stat;
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->cmd_lock, _sm_exe);
    return found;
}

int vproc_lookup_creds(pid_t host_pid, uid_t *uid_out, gid_t *gid_out) {
    pid_t my_pid = (pid_t)svc1(__NR_getpid, 0);
    if (host_pid == 0 || host_pid == my_pid) {
        if (uid_out) *uid_out = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
        if (gid_out) *gid_out = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
        return 1;
    }
    if (!g_vstate || host_pid <= 0) return 0;
    int found = 0;
    uint64_t _sm_cr; k_lock_shared_shield(&g_vstate->cmd_lock, &_sm_cr);
    for (int i = 0; i < MAX_VPROC_CMDS; i++) {
        const struct vproc_cmd_entry *e = &g_vstate->vproc_cmds[i];
        if (e->host_pid == host_pid) {
            if (uid_out) *uid_out = (uid_t)e->virt_euid;
            if (gid_out) *gid_out = (gid_t)e->virt_egid;
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->cmd_lock, _sm_cr);
    return found;
}

void vproc_record_cmdline(char *const argv[], int argc) {
    if (!argv || argc <= 0) {
        vproc_publish_cmdline_slot();
        return;
    }
    size_t pos = 0;
    for (int i = 0; i < argc && pos < sizeof(g_current_cmdline); i++) {
        const char *s = argv[i] ? argv[i] : "";
        while (*s && pos + 1 < sizeof(g_current_cmdline)) {
            g_current_cmdline[pos++] = *s++;
        }
        g_current_cmdline[pos++] = '\0';
    }
    g_current_cmdline_len = pos;
    vproc_publish_cmdline_slot();
}

static int vproc_synth_cmdline(long target_host_pid, long open_flags) {
    long my_pid = svc1(__NR_getpid, 0);
    if (target_host_pid == 0 || target_host_pid == my_pid) {
        if (g_current_cmdline_len == 0) return -1;
        return vproc_make_memfd(g_current_cmdline, g_current_cmdline_len, open_flags);
    }
    if (!g_vstate) return -1;
    char buf[512];
    size_t len = 0;
    int found = 0;
    uint64_t _sm_541; k_lock_shared_shield(&g_vstate->cmd_lock, &_sm_541);
    for (int i = 0; i < MAX_VPROC_CMDS; i++) {
        if ((long)g_vstate->vproc_cmds[i].host_pid == target_host_pid &&
            g_vstate->vproc_cmds[i].len > 0) {
            len = g_vstate->vproc_cmds[i].len;
            if (len > sizeof(buf)) len = sizeof(buf);
            k_memcpy(buf, g_vstate->vproc_cmds[i].data, len);
            found = 1;
            break;
        }
    }
    k_unlock_shared_shield(&g_vstate->cmd_lock, _sm_541);
    if (!found) return -1;
    return vproc_make_memfd(buf, len, open_flags);
}

static int vproc_is_pid_or_self_segment(const char *p, size_t seg_len) {
    if (seg_len == 4 && k_strncmp(p, "self", 4) == 0) return 1;
    if (seg_len == 11 && k_strncmp(p, "thread-self", 11) == 0) return 1;
    if (seg_len == 0) return 0;
    for (size_t i = 0; i < seg_len; i++) {
        if (p[i] < '0' || p[i] > '9') return 0;
    }
    return 1;
}

static int vproc_synth_mounts(long open_flags) {
    char mb[512];
    size_t pos = 0;
    mb[0] = '\0';
    int ro = (g_vstate && g_vstate->read_only) ? 1 : 0;
    buf_append_str(mb, sizeof(mb), &pos,
                   ro ? "overlay / overlay ro,relatime 0 0\n"
                      : "overlay / overlay rw,relatime 0 0\n");
    buf_append_str(mb, sizeof(mb), &pos, "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n");
    buf_append_str(mb, sizeof(mb), &pos, "tmpfs /dev tmpfs rw,nosuid,mode=755 0 0\n");
    buf_append_str(mb, sizeof(mb), &pos, "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n");
    return vproc_make_memfd(mb, pos, open_flags);
}

static void vproc_append_dev_mm(char *buf, size_t bsz, size_t *pos, const char *path,
                                unsigned int fb_maj, unsigned int fb_min) {
    struct stat st;
    unsigned int maj = fb_maj, min_ = fb_min;
    if (path && path[0] && svc_no_eintr4(__NR_newfstatat, AT_FDCWD, (long)path, (long)&st, 0) == 0) {
        uint64_t d = (uint64_t)st.st_dev;
        maj = (unsigned int)(((d >> 8) & 0xfffU) | ((d >> 32) & ~0xfffU));
        min_ = (unsigned int)((d & 0xffU) | ((d >> 12) & ~0xffU));
    }
    char nb[24];
    k_utoa((unsigned long)maj, nb);
    buf_append_str(buf, bsz, pos, nb);
    buf_append_str(buf, bsz, pos, ":");
    k_utoa((unsigned long)min_, nb);
    buf_append_str(buf, bsz, pos, nb);
}

static int vproc_synth_mountinfo(long open_flags) {
    char mb[512];
    size_t pos = 0;
    mb[0] = '\0';
    int ro = (g_vstate && g_vstate->read_only) ? 1 : 0;
    const char *root_host = (g_upper_len > 0) ? g_upper : g_rootfs;
    buf_append_str(mb, sizeof(mb), &pos, "20 1 ");
    vproc_append_dev_mm(mb, sizeof(mb), &pos, root_host, 0, 20);
    buf_append_str(mb, sizeof(mb), &pos,
                   ro ? " / / ro,relatime - overlay overlay ro\n"
                      : " / / rw,relatime - overlay overlay rw\n");
    buf_append_str(mb, sizeof(mb), &pos, "21 20 ");
    vproc_append_dev_mm(mb, sizeof(mb), &pos, "/proc", 0, 21);
    buf_append_str(mb, sizeof(mb), &pos, " / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n");
    buf_append_str(mb, sizeof(mb), &pos, "22 20 ");
    vproc_append_dev_mm(mb, sizeof(mb), &pos, "/dev", 0, 22);
    buf_append_str(mb, sizeof(mb), &pos, " / /dev rw,nosuid - tmpfs tmpfs rw,mode=755\n");
    buf_append_str(mb, sizeof(mb), &pos, "23 20 ");
    vproc_append_dev_mm(mb, sizeof(mb), &pos, (g_upper_len > 0) ? g_upper : "/tmp", 0, 23);
    buf_append_str(mb, sizeof(mb), &pos, " / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n");
    return vproc_make_memfd(mb, pos, open_flags);
}

static int vproc_synth_mountstats(long open_flags) {
    static const char ms[] =
        "device overlay mounted on / with fstype overlay\n"
        "device proc mounted on /proc with fstype proc\n"
        "device tmpfs mounted on /dev with fstype tmpfs\n"
        "device tmpfs mounted on /tmp with fstype tmpfs\n";
    return vproc_make_memfd(ms, sizeof(ms) - 1, open_flags);
}

static int vproc_parse_hex_u64(const char **pp, uint64_t *out) {
    const char *p = *pp;
    uint64_t v = 0;
    int any = 0;
    while (*p) {
        char c = *p;
        uint64_t d;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        any = 1;
        p++;
    }
    if (!any) return 0;
    *pp = p;
    *out = v;
    return 1;
}

static int vproc_maps_path_is_host_internal(const char *mpath) {
    if (!mpath || !mpath[0]) return 0;
    if (k_strncmp(mpath, "/system/", 8) == 0 ||
        k_strncmp(mpath, "/apex/", 6) == 0 ||
        k_strncmp(mpath, "/vendor/", 8) == 0 ||
        k_strncmp(mpath, "/odm/", 5) == 0 ||
        k_strncmp(mpath, "/product/", 9) == 0 ||
        k_strncmp(mpath, "/dev/__properties__", 19) == 0 ||
        k_strncmp(mpath, "[anon:bionic_", 13) == 0 ||
        k_strncmp(mpath, "[anon:linker_alloc", 18) == 0 ||
        k_strncmp(mpath, "[anon:System property", 21) == 0 ||
        k_strncmp(mpath, "[anon:stack_and_tls", 19) == 0) {
        return 1;
    }
    // Check sidecar names anywhere in path
    for (const char *q = mpath; *q; q++) {
        if (*q == '/') {
            if (k_strncmp(q, "/.vroot_meta", 12) == 0 ||
                k_strncmp(q, "/.wh..wh..shm", 13) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

// Anti-recon sanitizer for /proc/{self,thread-self,<pid>}/maps under --sandbox:
// drops host/vroot internal VMAs and rewrites container file paths to clean guest paths.
// Returns formatted line length (>0) or 0 if line should be omitted.
static size_t vproc_sanitize_maps_line(const char *line, char *out, size_t out_sz) {
    if (!line || !out || out_sz < 16) return 0;
    const char *p = line;
    uint64_t lo = 0, hi = 0;
    if (!vproc_parse_hex_u64(&p, &lo) || *p != '-') return 0;
    p++;
    if (!vproc_parse_hex_u64(&p, &hi) || *p != ' ' || hi <= lo) return 0;
    if (vroot_vma_overlaps_protected((uintptr_t)lo, (uintptr_t)hi)) return 0;

    // Locate end of 5th column (inode) so we can inspect/rewrite the optional pathname cleanly.
    const char *col = p;
    for (int f = 0; f < 4; f++) {
        while (*col == ' ' || *col == '\t') col++;
        if (!*col) return 0;
        while (*col && *col != ' ' && *col != '\t') col++;
    }
    const char *prefix_end = col;
    while (*col == ' ' || *col == '\t') col++;
    const char *mpath = col;

    if (vproc_maps_path_is_host_internal(mpath)) return 0;

    size_t pos = 0;
    size_t plen = (size_t)(prefix_end - line);
    if (plen + 4 >= out_sz) return 0;
    k_memcpy(out, line, plen);
    pos = plen;

    if (*mpath == '/') {
        char gpath[512];
        gpath[0] = '\0';
        int mapped = host_to_guest(mpath, gpath, sizeof(gpath));
        if (mapped && gpath[0] == '/') {
            // Mapped inside container rootfs/upper/bind: emit clean guest path!
            out[pos++] = ' ';
            buf_append_str(out, out_sz - 1, &pos, gpath);
        } else if (k_strncmp(mpath, "/memfd:", 7) == 0 ||
                   k_strncmp(mpath, "/dev/zero", 9) == 0 ||
                   k_strncmp(mpath, "/dev/null", 9) == 0) {
            out[pos++] = ' ';
            buf_append_str(out, out_sz - 1, &pos, mpath);
        }
        // Otherwise: unmapped host path -> omit pathname (looks like clean anonymous mapping; zero host path leak!)
    } else if (*mpath == '[') {
        if (k_strcmp(mpath, "[vdso]") == 0 ||
            k_strcmp(mpath, "[vvar]") == 0 ||
            k_strcmp(mpath, "[stack]") == 0 ||
            k_strcmp(mpath, "[heap]") == 0) {
            out[pos++] = ' ';
            buf_append_str(out, out_sz - 1, &pos, mpath);
        }
    }
    if (pos + 1 < out_sz) out[pos++] = '\n';
    out[pos] = '\0';
    return pos;
}

static __attribute__((noinline)) int vproc_synth_maps(const char *host_path, long open_flags) {
    int ifd = (int)svc_maps_open(host_path, O_RDONLY | O_CLOEXEC);
    if (ifd < 0) return -1;
    int ofd = vproc_create_backing_fd(open_flags);
    if (ofd < 0) {
        svc1(__NR_close, ifd);
        return -1;
    }
    char rbuf[1024];
    char line[1024];
    char out[1024];
    size_t lpos = 0;
    int eof = 0;
    while (!eof) {
        long nr = svc3(__NR_read, ifd, (long)rbuf, (long)sizeof(rbuf));
        if (nr <= 0) {
            eof = 1;
            nr = 0;
        }
        for (long i = 0; i <= nr; i++) {
            int flush = (i == nr) ? (eof && lpos > 0) : (rbuf[i] == '\n');
            if (!flush) {
                if (i < nr && lpos + 1 < sizeof(line)) line[lpos++] = rbuf[i];
                continue;
            }
            line[lpos] = '\0';
            lpos = 0;
            size_t olen = vproc_sanitize_maps_line(line, out, sizeof(out));
            if (olen > 0) {
                size_t woff = 0;
                while (woff < olen) {
                    long nw = svc3(__NR_write, ofd, (long)(out + woff), (long)(olen - woff));
                    if (nw <= 0) {
                        svc1(__NR_close, ifd);
                        svc1(__NR_close, ofd);
                        return -1;
                    }
                    woff += (size_t)nw;
                }
            }
        }
    }
    svc1(__NR_close, ifd);
    svc3(__NR_lseek, ofd, 0, SEEK_SET);
    return ofd;
}

int vproc_is_maps_path(const char *path) {
    if (!path || k_strncmp(path, "/proc/", 6) != 0) return 0;
    size_t len = k_strlen(path);
    return (len >= 11 && k_strcmp(path + len - 5, "/maps") == 0);
}

static const char *vproc_strip_task_prefix(const char *slash) {
    if (k_strncmp(slash, "/task/", 6) == 0) {
        const char *tp = slash + 6;
        const char *tsl = NULL;
        for (size_t i = 0; tp[i]; i++) {
            if (tp[i] == '/') { tsl = tp + i; break; }
        }
        if (tsl && tsl > tp && vproc_is_pid_or_self_segment(tp, (size_t)(tsl - tp))) {
            return tsl;
        }
    }
    return slash;
}

int vproc_try_open_virtual(const char *guest_path, const char *host_path, long open_flags) {
    if (!guest_path) return -1;
    if ((open_flags & (O_WRONLY | O_RDWR)) != 0) return -1;

    if (k_strcmp(guest_path, "/proc/stat") == 0) {
        return vproc_synth_proc_stat(open_flags);
    }

    // Virtualize /proc/mounts and /proc/{self,thread-self,<pid>}[/task/<tid>]/{mounts,mountinfo,mountstats,cgroup,maps,cmdline}
    // so Android host partitions, binderfs/adb mounts, host cmdline paths, and host app UID/PID cgroups never leak!
    if (k_strcmp(guest_path, "/proc/mounts") == 0) {
        return vproc_synth_mounts(open_flags);
    }

    if (k_strncmp(guest_path, "/proc/", 6) == 0) {
        const char *p = guest_path + 6;
        const char *slash = NULL;
        for (size_t i = 0; p[i]; i++) {
            if (p[i] == '/') { slash = p + i; break; }
        }
        if (slash && vproc_is_pid_or_self_segment(p, (size_t)(slash - p))) {
            const char *sub = vproc_strip_task_prefix(slash);
            if (k_strcmp(sub, "/mounts") == 0) return vproc_synth_mounts(open_flags);
            if (k_strcmp(sub, "/mountinfo") == 0) return vproc_synth_mountinfo(open_flags);
            if (k_strcmp(sub, "/mountstats") == 0) return vproc_synth_mountstats(open_flags);
            if (k_strcmp(sub, "/cgroup") == 0) return vproc_make_memfd("0::/\n", 5, open_flags);
            if (g_vstate && g_vstate->sandbox && host_path && k_strcmp(sub, "/maps") == 0) {
                return vproc_synth_maps(host_path, open_flags);
            }
            if (k_strcmp(sub, "/cmdline") == 0) {
                size_t seg_len = (size_t)(slash - p);
                if ((seg_len == 4 && k_strncmp(p, "self", 4) == 0) ||
                    (seg_len == 11 && k_strncmp(p, "thread-self", 11) == 0)) {
                    return vproc_synth_cmdline(0, open_flags);
                }
                if (seg_len > 10) return -1;
                long qpid = 0;
                for (size_t i = 0; i < seg_len; i++) qpid = qpid * 10 + (p[i] - '0');
                if (g_vstate && g_vstate->init_pid > 0) {
                    pid_t hp = vpid_to_host((pid_t)qpid);
                    if (hp > 0) qpid = (long)hp;
                }
                int cfd = vproc_synth_cmdline(qpid, open_flags);
                if (cfd >= 0) return cfd;
            }
        }
    }

    // Virtualize /proc/{self,thread-self,<pid>}/task/<vtid>/(stat|status) even when --pid1 is off!
    if (k_strncmp(guest_path, "/proc/", 6) == 0 && host_path) {
        const char *p = guest_path + 6;
        const char *slash = NULL;
        for (size_t i = 0; p[i]; i++) {
            if (p[i] == '/') { slash = p + i; break; }
        }
        if (slash && vproc_is_pid_or_self_segment(p, (size_t)(slash - p)) &&
            k_strncmp(slash, "/task/", 6) == 0) {
            const char *tp = slash + 6;
            const char *tsl = NULL;
            for (size_t i = 0; tp[i]; i++) {
                if (tp[i] == '/') { tsl = tp + i; break; }
            }
            if (tsl && tsl > tp) {
                int ok_tid = 1;
                for (const char *q = tp; q < tsl; q++) {
                    if (*q < '0' || *q > '9') { ok_tid = 0; break; }
                }
                if (ok_tid) {
                    if (k_strcmp(tsl, "/stat") == 0) return vproc_synth_stat(host_path, open_flags);
                    if (k_strcmp(tsl, "/status") == 0) return vproc_synth_status(host_path, open_flags);
                }
            }
        }
    }

    if (!g_vstate || g_vstate->init_pid <= 0) return -1;

    if (k_strcmp(guest_path, "/proc/sys/kernel/hostname") == 0) {
        char hb[80];
        size_t pos = 0;
        hb[0] = '\0';
        buf_append_str(hb, sizeof(hb), &pos, g_vstate->hostname);
        buf_append_str(hb, sizeof(hb), &pos, "\n");
        return vproc_make_memfd(hb, pos, open_flags);
    }

    if (k_strncmp(guest_path, "/proc/", 6) != 0) return -1;
    const char *p = guest_path + 6;
    // Match /proc/<digits|self|thread-self>[/task/<tid>]/(stat|status|mounts|mountinfo|cgroup)
    const char *slash = NULL;
    for (size_t i = 0; p[i]; i++) {
        if (p[i] == '/') { slash = p + i; break; }
    }
    if (!slash) return -1;
    size_t seg_len = (size_t)(slash - p);
    int valid_pid_seg = 0;
    if ((seg_len == 4 && k_strncmp(p, "self", 4) == 0) ||
        (seg_len == 11 && k_strncmp(p, "thread-self", 11) == 0)) {
        valid_pid_seg = 1;
    } else if (seg_len > 0) {
        valid_pid_seg = 1;
        for (size_t i = 0; i < seg_len; i++) {
            if (p[i] < '0' || p[i] > '9') { valid_pid_seg = 0; break; }
        }
    }
    if (!valid_pid_seg) return -1;

    const char *leaf = slash;
    if (k_strncmp(slash, "/task/", 6) == 0) {
        const char *tp = slash + 6;
        const char *tsl = NULL;
        for (size_t i = 0; tp[i]; i++) {
            if (tp[i] == '/') { tsl = tp + i; break; }
        }
        if (tsl && tsl > tp) {
            int ok_tid = 1;
            for (const char *q = tp; q < tsl; q++) {
                if (*q < '0' || *q > '9') { ok_tid = 0; break; }
            }
            if (ok_tid) leaf = tsl;
        }
    }

    if (k_strcmp(leaf, "/stat") == 0) {
        return vproc_synth_stat(host_path, open_flags);
    }
    if (k_strcmp(leaf, "/status") == 0) {
        return vproc_synth_status(host_path, open_flags);
    }
    if (k_strcmp(leaf, "/mounts") == 0) {
        return vproc_synth_mounts(open_flags);
    }
    if (k_strcmp(leaf, "/mountinfo") == 0) {
        return vproc_synth_mountinfo(open_flags);
    }
    if (k_strcmp(leaf, "/mountstats") == 0) {
        return vproc_synth_mountstats(open_flags);
    }
    if (k_strcmp(leaf, "/cgroup") == 0) {
        return vproc_make_memfd("0::/\n", 5, open_flags);
    }
    return -1;
}
