// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <poll.h>

// --- Out-of-Process SECCOMP_RET_USER_NOTIF Security Supervisor (--sandbox) ---
// Runs in a SEPARATE OS process (memory untouchable by guest) with ZERO IP-range bypass!
// Even if a malicious guest discovers `real_svc_start` or tampers with in-process vroot globals,
// the Linux kernel forces every sensitive syscall through this supervisor, which canonicalizes
// paths and executes openat (via SECCOMP_IOCTL_NOTIF_ADDFD), unlinkat, mkdirat, renameat, etc.
// itself — closing both the in-process seccomp bypass AND path-buffer TOCTOU races!

#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND (1UL << 1)
#endif

struct sandbox_policy {
    char rootfs[MAX_PATH];
    size_t rootfs_len;
    char upper[MAX_PATH];
    size_t upper_len;
    char sock_dir[128];
    size_t sock_dir_len;
    struct bind_mount binds[MAX_BIND_MOUNTS];
    int bind_count;
    pid_t root_child_pid;
    int debug;
    int gpu;
};

static int send_fd_scm(int sock, int fd) {
    char b = 'S';
    struct iovec iov = { &b, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) >= 0 ? 0 : -1;
}

static int recv_fd_scm(int sock) {
    char b = 0;
    struct iovec iov = { &b, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

static int read_guest_str(int nfd, uint64_t id, pid_t pid, uint64_t addr, char *out, size_t maxsz) {
    if (!addr || maxsz < 2) return -EFAULT;
    out[0] = '\0';
    size_t done = 0;
    while (done + 1 < maxsz) {
        // Read up to page boundary so we never fault past an unmapped adjacent page!
        size_t page_rem = 4096 - ((addr + done) & 4095);
        size_t want = maxsz - 1 - done;
        if (want > page_rem) want = page_rem;
        if (want > 256) want = 256;
        struct iovec loc = { out + done, want };
        struct iovec rem = { (void *)(uintptr_t)(addr + done), want };
        ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
        if (n <= 0) {
            if (done > 0) break;
            return -EFAULT;
        }
        for (ssize_t i = 0; i < n; i++) {
            if (out[done + (size_t)i] == '\0') {
                // Verify notification ID is still valid (prevents PID reuse race)
                if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) != 0) return -ENOENT;
                return 0;
            }
        }
        done += (size_t)n;
    }
    out[maxsz - 1] = '\0';
    if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) != 0) return -ENOENT;
    return 0;
}

static int is_under_prefix(const char *path, const char *pfx, size_t plen) {
    if (!pfx || plen == 0) return 0;
    return strncmp(path, pfx, plen) == 0 && (path[plen] == '\0' || path[plen] == '/');
}

static int sup_pid_in_sandbox(const struct sandbox_policy *pol, pid_t pid) {
    if (pid <= 1) return 0;
    if (pid == pol->root_child_pid) return 1;
    pid_t cur = pid;
    for (int hop = 0; hop < 12; hop++) {
        char sp[64], buf[512];
        snprintf(sp, sizeof(sp), "/proc/%d/stat", (int)cur);
        int fd = open(sp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 0;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) return 0;
        buf[n] = '\0';
        char *rp = strrchr(buf, ')');
        if (!rp || rp[1] == '\0' || rp[2] == '\0') return 0;
        long ppid = 0, pgrp = 0, sess = 0;
        if (sscanf(rp + 4, "%ld %ld %ld", &ppid, &pgrp, &sess) < 1) return 0;
        if (ppid == pol->root_child_pid || pgrp == pol->root_child_pid || sess == pol->root_child_pid) return 1;
        if (ppid <= 1 || ppid == cur) return 0;
        cur = (pid_t)ppid;
    }
    return 0;
}

// Canonicalize a host path (resolving ALL existing ancestor symlinks via realpath() so symlink escapes fail!)
static int canonicalize_host_path(pid_t pid, int dirfd, const char *raw, int follow_last,
                                  char *canon_out, size_t csz) {
    char abs_p[MAX_PATH * 2];
    if (raw[0] == '/') {
        snprintf(abs_p, sizeof(abs_p), "%s", raw);
    } else {
        char base[MAX_PATH];
        char linkp[64];
        if (dirfd == AT_FDCWD) snprintf(linkp, sizeof(linkp), "/proc/%d/cwd", (int)pid);
        else snprintf(linkp, sizeof(linkp), "/proc/%d/fd/%d", (int)pid, dirfd);
        ssize_t n = readlink(linkp, base, sizeof(base) - 1);
        if (n <= 0) return -ENOENT;
        base[n] = '\0';
        snprintf(abs_p, sizeof(abs_p), "%s/%s", base, raw);
    }

    // Special handling for /proc/... (keep lexical normalized path so /proc/self stays intact)
    if (strncmp(abs_p, "/proc/", 6) == 0 || strcmp(abs_p, "/proc") == 0) {
        // Normalize '.' and '..' lexically to prevent /proc/../sdcard traversal!
        char *parts[128];
        int np = 0;
        char copy[MAX_PATH * 2];
        snprintf(copy, sizeof(copy), "%s", abs_p);
        char *save = NULL;
        for (char *tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
            if (strcmp(tok, ".") == 0) continue;
            if (strcmp(tok, "..") == 0) { if (np > 0) np--; continue; }
            if (np < 128) parts[np++] = tok;
        }
        size_t pos = 0;
        if (np == 0) { snprintf(canon_out, csz, "/"); return 0; }
        canon_out[0] = '\0';
        for (int i = 0; i < np; i++) {
            int w = snprintf(canon_out + pos, csz - pos, "/%s", parts[i]);
            if (w < 0 || (size_t)w >= csz - pos) break;
            pos += (size_t)w;
        }
        return 0;
    }

    // If follow_last and target exists, realpath() resolves the entire symlink chain in one shot!
    if (follow_last) {
        char rp[MAX_PATH];
        if (realpath(abs_p, rp)) {
            snprintf(canon_out, csz, "%s", rp);
            return 0;
        }
    }

    // Walk upwards until we find the deepest existing ancestor, realpath() it, then re-attach tail!
    char work[MAX_PATH * 2];
    snprintf(work, sizeof(work), "%s", abs_p);
    // Strip trailing slashes (except "/")
    size_t wl = strlen(work);
    while (wl > 1 && work[wl - 1] == '/') work[--wl] = '\0';

    // First lexically resolve '.' and '..' on the unverified tail? No: resolve existing parent realpath!
    char *slash = strrchr(work, '/');
    while (slash) {
        char par[MAX_PATH * 2];
        if (slash == work) {
            snprintf(par, sizeof(par), "/");
        } else {
            size_t pl = (size_t)(slash - work);
            if (pl >= sizeof(par)) pl = sizeof(par) - 1;
            memcpy(par, work, pl);
            par[pl] = '\0';
        }
        char rp[MAX_PATH];
        if (realpath(par, rp)) {
            const char *tail = slash + 1;
            // Reject any ".." in remaining non-existent tail!
            if (strstr(tail, "..") != NULL) return -EACCES;
            if (strcmp(rp, "/") == 0) snprintf(canon_out, csz, "/%s", tail);
            else snprintf(canon_out, csz, "%s/%s", rp, tail);
            return 0;
        }
        if (slash == work) break;
        *slash = '\0';
        slash = strrchr(work, '/');
    }
    return -ENOENT;
}

// Check whether canonical host path is permitted under the immutable sandbox policy!
// Returns: 1 = allow, 2 = allow via CONTINUE (per-process /proc/self), 0 = DENY!
static int sandbox_path_allowed(const struct sandbox_policy *pol, pid_t req_pid,
                                const char *canon, int want_write) {
    if (!canon || canon[0] != '/') return 0;

    // 1. Container upperdir (RW allowed)
    if (pol->upper_len > 0 && is_under_prefix(canon, pol->upper, pol->upper_len)) {
        return 1;
    }
    // 2. Container bind mounts (RW allowed)
    for (int i = 0; i < pol->bind_count; i++) {
        size_t hl = strlen(pol->binds[i].host_prefix);
        if (is_under_prefix(canon, pol->binds[i].host_prefix, hl)) {
            return 1;
        }
    }
    // 3. Base image rootfs: READ-ONLY when upperdir is active (blocks base image tampering!), RW if no upper
    if (is_under_prefix(canon, pol->rootfs, pol->rootfs_len)) {
        if (want_write && pol->upper_len > 0) return 0;
        return 1;
    }
    // 4. AF_UNIX short-path sockets ONLY matching <sock_dir>/vr-*.sock
    if (pol->sock_dir_len > 0 && strncmp(canon, pol->sock_dir, pol->sock_dir_len) == 0 &&
        strncmp(canon + pol->sock_dir_len, "/vr-", 4) == 0) {
        return 1;
    }
    // 5. Safe pseudo-devices (+ /dev/kgsl-3d0 ONLY when --gpu is explicitly enabled!)
    if (strcmp(canon, "/dev/null") == 0 || strcmp(canon, "/dev/zero") == 0 ||
        strcmp(canon, "/dev/random") == 0 || strcmp(canon, "/dev/urandom") == 0 ||
        strcmp(canon, "/dev/tty") == 0 || strcmp(canon, "/dev/ptmx") == 0 ||
        strncmp(canon, "/dev/pts/", 9) == 0) {
        return 1;
    }
    if (pol->gpu && strcmp(canon, "/dev/kgsl-3d0") == 0) {
        return 1;
    }
    // 6. Safe read-only /proc & /sys
    if (!want_write) {
        if (strcmp(canon, "/proc") == 0 ||
            strcmp(canon, "/proc/self") == 0 || strncmp(canon, "/proc/self/", 11) == 0 ||
            strcmp(canon, "/proc/thread-self") == 0 || strncmp(canon, "/proc/thread-self/", 18) == 0) {
            return 2; // Must CONTINUE in target process context for /proc/self!
        }
        if (strcmp(canon, "/proc/meminfo") == 0 || strcmp(canon, "/proc/cpuinfo") == 0 ||
            strcmp(canon, "/proc/stat") == 0 || strcmp(canon, "/proc/uptime") == 0 ||
            strcmp(canon, "/proc/loadavg") == 0 || strcmp(canon, "/proc/filesystems") == 0 ||
            strcmp(canon, "/proc/mounts") == 0 || strncmp(canon, "/proc/net/", 10) == 0 ||
            strncmp(canon, "/proc/sys/", 10) == 0 || strncmp(canon, "/sys/devices/system/cpu", 23) == 0) {
            return 1;
        }
        // /proc/<pid>/... allowed ONLY if <pid> belongs to this sandbox!
        if (strncmp(canon, "/proc/", 6) == 0 && canon[6] >= '0' && canon[6] <= '9') {
            pid_t tpid = (pid_t)atoi(canon + 6);
            if (tpid == req_pid || sup_pid_in_sandbox(pol, tpid)) return 2;
            return 0;
        }
    }
    return 0;
}

static void supervisor_log_block(const struct sandbox_policy *pol, pid_t pid, const char *op, const char *arg) {
    // Keep /proc/<pid>/stat lineage scans quiet unless --debug is set; always log real escape attempts!
    if (!pol->debug && arg && strncmp(arg, "/proc/", 6) == 0 && arg[6] >= '0' && arg[6] <= '9') {
        const char *sl = strchr(arg + 6, '/');
        if (sl && strcmp(sl, "/stat") == 0) return;
    }
    fprintf(stderr, "[vroot-sandbox BLOCKED] pid=%d %s(\"%s\") -> -EACCES\n", (int)pid, op, arg ? arg : "");
}

static int supervisor_loop(int nfd, const struct sandbox_policy *pol, int *reaped_status) {
    struct seccomp_notif req;
    struct seccomp_notif_resp resp;
    struct pollfd pfd;
    pfd.fd = nfd;
    pfd.events = POLLIN;
    int reaped = 0;

    for (;;) {
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            int wst = 0;
            if (waitpid(pol->root_child_pid, &wst, WNOHANG) == pol->root_child_pid) {
                if (reaped_status) *reaped_status = wst;
                reaped = 1;
                break;
            }
            continue;
        }
        if (!(pfd.revents & POLLIN)) {
            if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) break;
            continue;
        }

        memset(&req, 0, sizeof(req));
        if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) {
            if (errno == EINTR || errno == ENOENT) continue;
            break;
        }

        memset(&resp, 0, sizeof(resp));
        resp.id = req.id;
        long nr = req.data.nr;
        __u64 *a = req.data.args;
        pid_t rpid = (pid_t)req.pid;
        int already_sent = 0;

        switch (nr) {
        case __NR_openat: {
            char raw[MAX_PATH], canon[MAX_PATH];
            int rrc = read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { resp.error = rrc; break; }
            int flags = (int)a[2];
            mode_t mode = (mode_t)a[3];
            int follow = !(flags & O_NOFOLLOW);
            int want_write = (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0;
            int crc = canonicalize_host_path(rpid, (int)a[0], raw, follow, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            int al = sandbox_path_allowed(pol, rpid, canon, want_write);
            if (al == 0) {
                supervisor_log_block(pol, rpid, "openat", canon);
                resp.error = -EACCES;
                break;
            }
            if (al == 2 || (flags & O_NOCTTY) || strcmp(canon, "/dev/tty") == 0 || strcmp(canon, "/dev/ptmx") == 0) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                break;
            }
            // TOCTOU-FREE: Supervisor opens canonical path itself & injects FD atomically via ADDFD!
            int sfd = open(canon, flags | O_CLOEXEC, mode);
            if (sfd < 0) {
                resp.error = -errno;
                break;
            }
            struct seccomp_notif_addfd af;
            memset(&af, 0, sizeof(af));
            af.id = req.id;
            af.flags = SECCOMP_ADDFD_FLAG_SEND;
            af.srcfd = (uint32_t)sfd;
            af.newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
            int added = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &af);
            if (added >= 0) {
                close(sfd);
                already_sent = 1;
                break;
            }
            if (errno == EINVAL) {
                // Fallback for kernels without SECCOMP_ADDFD_FLAG_SEND
                af.flags = 0;
                added = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &af);
                close(sfd);
                if (added >= 0) {
                    resp.val = added;
                    resp.error = 0;
                } else {
                    resp.error = -errno;
                }
            } else {
                int e = errno;
                close(sfd);
                resp.error = -e;
            }
            break;
        }
        case __NR_unlinkat: {
            char raw[MAX_PATH], canon[MAX_PATH];
            int rrc = read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { resp.error = rrc; break; }
            int crc = canonicalize_host_path(rpid, (int)a[0], raw, 0, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, "unlinkat", canon);
                resp.error = -EACCES;
                break;
            }
            if (unlinkat(AT_FDCWD, canon, (int)a[2]) != 0) resp.error = -errno;
            break;
        }
        case __NR_mkdirat: {
            char raw[MAX_PATH], canon[MAX_PATH];
            int rrc = read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw));
            if (rrc < 0) { resp.error = rrc; break; }
            int crc = canonicalize_host_path(rpid, (int)a[0], raw, 0, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, "mkdirat", canon);
                resp.error = -EACCES;
                break;
            }
            if (mkdirat(AT_FDCWD, canon, (mode_t)a[2]) != 0) resp.error = -errno;
            break;
        }
        case __NR_symlinkat: {
            char target[MAX_PATH], raw[MAX_PATH], canon[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[0], target, sizeof(target)) < 0 ||
                read_guest_str(nfd, req.id, rpid, a[2], raw, sizeof(raw)) < 0) {
                resp.error = -EFAULT;
                break;
            }
            int crc = canonicalize_host_path(rpid, (int)a[1], raw, 0, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, "symlinkat", canon);
                resp.error = -EACCES;
                break;
            }
            if (symlinkat(target, AT_FDCWD, canon) != 0) resp.error = -errno;
            break;
        }
        case __NR_renameat:
        case __NR_renameat2: {
            char raw1[MAX_PATH], raw2[MAX_PATH], c1[MAX_PATH], c2[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[1], raw1, sizeof(raw1)) < 0 ||
                read_guest_str(nfd, req.id, rpid, a[3], raw2, sizeof(raw2)) < 0) {
                resp.error = -EFAULT;
                break;
            }
            int rc1 = canonicalize_host_path(rpid, (int)a[0], raw1, 0, c1, sizeof(c1));
            int rc2 = canonicalize_host_path(rpid, (int)a[2], raw2, 0, c2, sizeof(c2));
            if (rc1 < 0) { resp.error = rc1; break; }
            if (rc2 < 0) { resp.error = rc2; break; }
            if (sandbox_path_allowed(pol, rpid, c1, 1) != 1 ||
                sandbox_path_allowed(pol, rpid, c2, 1) != 1) {
                supervisor_log_block(pol, rpid, "renameat", c1);
                resp.error = -EACCES;
                break;
            }
            long r = syscall(nr, AT_FDCWD, c1, AT_FDCWD, c2, (unsigned int)a[4]);
            if (r != 0) resp.error = -errno;
            break;
        }
        case __NR_truncate: {
            char raw[MAX_PATH], canon[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[0], raw, sizeof(raw)) < 0) { resp.error = -EFAULT; break; }
            int crc = canonicalize_host_path(rpid, AT_FDCWD, raw, 1, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, "truncate", canon);
                resp.error = -EACCES;
                break;
            }
            if (truncate(canon, (off_t)a[1]) != 0) resp.error = -errno;
            break;
        }
        case __NR_fchmodat: {
            char raw[MAX_PATH], canon[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw)) < 0) { resp.error = -EFAULT; break; }
            int crc = canonicalize_host_path(rpid, (int)a[0], raw, 1, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, "fchmodat", canon);
                resp.error = -EACCES;
                break;
            }
            if (fchmodat(AT_FDCWD, canon, (mode_t)a[2], (int)a[3]) != 0) resp.error = -errno;
            break;
        }
        case __NR_newfstatat:
        case __NR_faccessat:
        case __NR_faccessat2: {
            char raw[MAX_PATH], canon[MAX_PATH];
            if ((nr == __NR_newfstatat || nr == __NR_faccessat2) && (a[3] & AT_EMPTY_PATH) && a[1] == 0) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                break;
            }
            if (read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw)) < 0) { resp.error = -EFAULT; break; }
            if ((nr == __NR_newfstatat || nr == __NR_faccessat2) && (a[3] & AT_EMPTY_PATH) && raw[0] == '\0') {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                break;
            }
            int follow = (nr == __NR_faccessat) ? 1 : !((a[3] & AT_SYMLINK_NOFOLLOW) != 0);
            int crc = canonicalize_host_path(rpid, (int)a[0], raw, follow, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                supervisor_log_block(pol, rpid,
                                     nr == __NR_newfstatat ? "newfstatat" :
                                     (nr == __NR_faccessat2 ? "faccessat2" : "faccessat"), canon);
                resp.error = -EACCES;
                break;
            }
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            break;
        }
        case __NR_linkat: {
            char raw1[MAX_PATH], raw2[MAX_PATH], c1[MAX_PATH], c2[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[1], raw1, sizeof(raw1)) < 0 ||
                read_guest_str(nfd, req.id, rpid, a[3], raw2, sizeof(raw2)) < 0) {
                resp.error = -EFAULT;
                break;
            }
            int follow = ((int)a[4] & AT_SYMLINK_FOLLOW) != 0;
            int rc1 = canonicalize_host_path(rpid, (int)a[0], raw1, follow, c1, sizeof(c1));
            int rc2 = canonicalize_host_path(rpid, (int)a[2], raw2, 0, c2, sizeof(c2));
            if (rc1 < 0) { resp.error = rc1; break; }
            if (rc2 < 0) { resp.error = rc2; break; }
            if (sandbox_path_allowed(pol, rpid, c1, 0) == 0 ||
                sandbox_path_allowed(pol, rpid, c2, 1) != 1) {
                supervisor_log_block(pol, rpid, "linkat", c1);
                resp.error = -EACCES;
                break;
            }
            if (linkat(AT_FDCWD, c1, AT_FDCWD, c2, (int)a[4]) != 0) resp.error = -errno;
            break;
        }
        case __NR_utimensat: {
            if (a[1] == 0) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                break;
            }
            char raw[MAX_PATH], canon[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw)) < 0) { resp.error = -EFAULT; break; }
            int follow = !((a[3] & AT_SYMLINK_NOFOLLOW) != 0);
            int crc = canonicalize_host_path(rpid, (int)a[0], raw, follow, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                supervisor_log_block(pol, rpid, "utimensat", canon);
                resp.error = -EACCES;
                break;
            }
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            break;
        }
        case __NR_statx:
        case __NR_readlinkat:
        case __NR_chdir:
        case __NR_statfs:
        case __NR_execve:
        case __NR_execveat: {
            int dirfd = AT_FDCWD;
            uint64_t paddr = a[0];
            int follow = 1;
            if (nr == __NR_statx || nr == __NR_readlinkat || nr == __NR_execveat) {
                dirfd = (int)a[0];
                paddr = a[1];
            }
            if (nr == __NR_statx && (a[2] & AT_EMPTY_PATH) && paddr == 0) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                break;
            }
            if (nr == __NR_readlinkat) follow = 0;
            if (nr == __NR_statx) follow = !((a[2] & AT_SYMLINK_NOFOLLOW) != 0);
            char raw[MAX_PATH], canon[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, paddr, raw, sizeof(raw)) < 0) { resp.error = -EFAULT; break; }
            if (nr == __NR_statx && (a[2] & AT_EMPTY_PATH) && raw[0] == '\0') {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                break;
            }
            int crc = canonicalize_host_path(rpid, dirfd, raw, follow, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                const char *op = (nr == __NR_execve || nr == __NR_execveat) ? "execve" :
                                 (nr == __NR_chdir) ? "chdir" :
                                 (nr == __NR_statx) ? "statx" :
                                 (nr == __NR_readlinkat) ? "readlinkat" : "statfs";
                supervisor_log_block(pol, rpid, op, canon);
                resp.error = -EACCES;
                break;
            }
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            break;
        }
        case __NR_connect:
        case __NR_bind: {
            // AF_UNIX Socket Firewall: block connecting/binding host Unix sockets outside container binds/sock_dir!
            size_t alen = (size_t)a[2];
            if (a[1] && alen >= sizeof(sa_family_t)) {
                struct sockaddr_un su;
                memset(&su, 0, sizeof(su));
                size_t rlen = alen < sizeof(su) ? alen : sizeof(su);
                struct iovec loc = { &su, rlen };
                struct iovec rem = { (void *)(uintptr_t)a[1], rlen };
                if (process_vm_readv(rpid, &loc, 1, &rem, 1, 0) >= (ssize_t)sizeof(sa_family_t) &&
                    su.sun_family == AF_UNIX && rlen > offsetof(struct sockaddr_un, sun_path) &&
                    su.sun_path[0] != '\0') {
                    su.sun_path[sizeof(su.sun_path) - 1] = '\0';
                    char canon[MAX_PATH];
                    int crc = canonicalize_host_path(rpid, AT_FDCWD, su.sun_path, 0, canon, sizeof(canon));
                    if (crc < 0 || sandbox_path_allowed(pol, rpid, canon, 1) != 1) {
                        supervisor_log_block(pol, rpid, nr == __NR_connect ? "connect(AF_UNIX)" : "bind(AF_UNIX)",
                                             crc == 0 ? canon : su.sun_path);
                        resp.error = -EACCES;
                        break;
                    }
                }
            }
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            break;
        }
        case __NR_kill: {
            pid_t target = (pid_t)a[0];
            if (target <= 0 || target == rpid || sup_pid_in_sandbox(pol, target)) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            } else {
                char nb[32];
                snprintf(nb, sizeof(nb), "pid=%d sig=%d", (int)target, (int)a[1]);
                supervisor_log_block(pol, rpid, "kill", nb);
                resp.error = -EPERM;
            }
            break;
        }
        case __NR_tgkill: {
            pid_t tgid = (pid_t)a[0];
            if (tgid == rpid || sup_pid_in_sandbox(pol, tgid)) {
                resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            } else {
                char nb[32];
                snprintf(nb, sizeof(nb), "tgid=%d sig=%d", (int)tgid, (int)a[2]);
                supervisor_log_block(pol, rpid, "tgkill", nb);
                resp.error = -EPERM;
            }
            break;
        }
        case __NR_inotify_add_watch: {
            // inotify_add_watch(fd, pathname, mask): watch = read-level access to the host path!
            char raw[MAX_PATH], canon[MAX_PATH];
            if (read_guest_str(nfd, req.id, rpid, a[1], raw, sizeof(raw)) < 0) { resp.error = -EFAULT; break; }
            int crc = canonicalize_host_path(rpid, AT_FDCWD, raw, 1, canon, sizeof(canon));
            if (crc < 0) { resp.error = crc; break; }
            if (sandbox_path_allowed(pol, rpid, canon, 0) == 0) {
                supervisor_log_block(pol, rpid, "inotify_add_watch", canon);
                resp.error = -EACCES;
                break;
            }
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            break;
        }
        default:
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            break;
        }

        if (!already_sent) {
            (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
        }
    }
    return reaped;
}

static int install_sandbox_unotif_filter(int no_net) {
    // Hard-deny dangerous escape/host-inspection syscalls directly in kernel!
    static const uint32_t deny_syscalls[] = {
        __NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev,
        __NR_bpf, __NR_kexec_load, __NR_init_module, __NR_finit_module,
        __NR_delete_module, __NR_perf_event_open, __NR_open_by_handle_at,
        __NR_userfaultfd, __NR_openat2,
        // Mount/namespace/chroot escapes (emulated as fake-success at the vkernel layer
        // for rewritten sites; hard-deny the slipped-through sites here)!
        __NR_mount, __NR_umount2, __NR_pivot_root, __NR_chroot,
        __NR_setns, __NR_unshare,
        // io_uring submits work on kernel worker threads that bypass per-syscall
        // seccomp argument inspection on 5.15 — deny setup/enter/register!
        __NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register,
        // Newer mount-API + file-handle oracle syscalls!
        __NR_open_tree, __NR_move_mount, __NR_mount_setattr,
        __NR_fsopen, __NR_fsconfig, __NR_fsmount, __NR_fspick,
        __NR_name_to_handle_at,
        // Kernel keyring + cross-process object introspection!
        __NR_keyctl, __NR_add_key, __NR_request_key, __NR_kcmp,
        // Host-disruptive capability-gated syscalls (kernel would EPERM anyway)!
        __NR_reboot, __NR_swapon, __NR_swapoff,
        // pidfd-based fd-stealing / cross-process signaling / remote madvise
        // (same-UID processes pass kernel ptrace checks on Android)!
        __NR_pidfd_getfd, __NR_pidfd_send_signal, __NR_process_madvise,
    };
    // Enforce out-of-process supervisor policy (ZERO IP-range bypass!) on ALL path, exec, AF_UNIX & signal syscalls!
    static const uint32_t notif_syscalls[] = {
        __NR_openat, __NR_unlinkat, __NR_mkdirat, __NR_symlinkat, __NR_linkat,
        __NR_renameat, __NR_renameat2, __NR_truncate, __NR_fchmodat, __NR_utimensat,
        __NR_newfstatat, __NR_statx, __NR_faccessat, __NR_faccessat2, __NR_readlinkat, __NR_chdir, __NR_statfs,
        __NR_execve, __NR_execveat,
        __NR_connect, __NR_bind,
        __NR_kill, __NR_tgkill,
        __NR_inotify_add_watch,
    };

    struct sock_filter f[224];
    size_t idx = 0;

    f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    // Optional air-gap mode (--no-net): hard-block AF_INET (2) & AF_INET6 (10) socket creation in kernel!
    if (no_net) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 5);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0);
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    }
    for (size_t i = 0; i < sizeof(deny_syscalls) / sizeof(deny_syscalls[0]); i++) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, deny_syscalls[i], 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    }
    for (size_t i = 0; i < sizeof(notif_syscalls) / sizeof(notif_syscalls[0]); i++) {
        f[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, notif_syscalls[i], 0, 1);
        f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    }
    f[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)idx, .filter = f };
    return (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

// Called in main() right before install_vroot_seccomp() when --sandbox is enabled!
// Forks an out-of-process supervisor; parent NEVER returns (waits for child exit code),
// child returns 0 with the kernel-enforced SECCOMP_RET_USER_NOTIF filter armed!
int enter_sandbox_supervisor(int no_net) {
    struct sandbox_policy pol;
    memset(&pol, 0, sizeof(pol));
    snprintf(pol.rootfs, sizeof(pol.rootfs), "%s", g_rootfs);
    pol.rootfs_len = g_rootfs_len;
    snprintf(pol.upper, sizeof(pol.upper), "%s", g_upper);
    pol.upper_len = g_upper_len;
    snprintf(pol.sock_dir, sizeof(pol.sock_dir), "%s", g_sock_dir);
    pol.sock_dir_len = strlen(pol.sock_dir);
    if (g_vstate) {
        pol.bind_count = g_vstate->bind_count;
        for (int i = 0; i < pol.bind_count; i++) pol.binds[i] = g_vstate->binds[i];
        pol.debug = g_vstate->debug;
        pol.gpu = g_vstate->gpu;
    }

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp) != 0) {
        perror("sandbox socketpair");
        return -1;
    }

    pid_t cpid = fork();
    if (cpid < 0) {
        perror("sandbox fork");
        close(sp[0]); close(sp[1]);
        return -1;
    }
    if (cpid == 0) {
        // Child: update init_pid if --pid1 was enabled, install outer USER_NOTIF filter, send fd to supervisor!
        close(sp[0]);
        if (g_vstate && g_vstate->init_pid > 0) {
            g_vstate->init_pid = getpid();
            prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
        int nfd = install_sandbox_unotif_filter(no_net);
        if (nfd < 0) {
            perror("SECCOMP_FILTER_FLAG_NEW_LISTENER");
            _exit(125);
        }
        if (send_fd_scm(sp[1], nfd) != 0) {
            close(nfd);
            close(sp[1]);
            _exit(125);
        }
        close(nfd);
        // Wait for supervisor ready ack byte before continuing!
        char ack = 0;
        (void)read(sp[1], &ack, 1);
        close(sp[1]);
        return 0; // Child proceeds to install_vroot_seccomp() + in_process_execve_trampoline()!
    }

    // Parent = Out-of-Process Security Supervisor!
    close(sp[1]);
    pol.root_child_pid = cpid;
    int nfd = recv_fd_scm(sp[0]);
    if (nfd < 0) {
        close(sp[0]);
        int st = 0;
        waitpid(cpid, &st, 0);
        _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 125);
    }
    char ready = 'R';
    (void)write(sp[0], &ready, 1);
    close(sp[0]);

    // Supervise until all sandboxed tasks exit, then propagate exact exit code!
    int status = 0;
    int already_reaped = supervisor_loop(nfd, &pol, &status);
    close(nfd);
    if (!already_reaped) {
        while (waitpid(cpid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (WIFEXITED(status)) _exit(WEXITSTATUS(status));
    if (WIFSIGNALED(status)) _exit(128 + WTERMSIG(status));
    _exit(0);
}
