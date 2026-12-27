// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// vwake: Tiny native C Scale-to-Zero TCP/HTTP holding proxy (< 1 MB RSS).
// Holds the external listening socket while the container is asleep (0 B RAM / 0 B VRAM),
// wakes `vroot` directly via fork()+execv() on the first incoming connection (0 Python startup),
// proxies bidirectional traffic via non-blocking epoll, supports PAUSE/RESUME + VWH1 TCP Hold
// across live Mini-CRIU checkpoint/restore without disconnecting external clients, and scales
// back to 0 B RAM after idle.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONNS   128
#define BUF_SZ      16384
#define EX_TEMPFAIL 75
#define VROOT_CKPT_SIG 63
#define TREE_SCAN_MAX 256
#define VWAKE_REATTACH_MAGIC 0x31485756U /* "VWH1" */
#define VWAKE_REPLAY_MAX     65536U

enum freeze_state {
    FREEZE_IDLE = 0,
    FREEZE_WAIT_DONE = 1
};

struct tree_sample {
    int alive;
    int proc_count;
    uint64_t cpu_ticks;
    uint64_t io_bytes;
    int io_readable;
};

struct tree_proc_ent {
    pid_t pid;
    pid_t ppid;
    pid_t pgid;
    uint64_t ticks;
    int in_tree;
};

struct vwake_status_info {
    const char *state;
    unsigned int freezes;
    unsigned int wakes;
    int tree_procs;
    uint64_t cpu_delta;
    uint64_t io_delta;
};

#define TAG_SRV      UINT64_MAX
#define TAG_CTL      (UINT64_MAX - 1ULL)
#define TAG_REATTACH (UINT64_MAX - 2ULL)
#define TAG_RT_BASE  (2ULL << 32)

struct vwake_reattach_hdr {
    uint32_t magic;
    uint32_t flags;
    uint64_t conn_id;
    uint64_t hold_token;
    uint32_t replay_rx_len;
    uint32_t _reserved;
};

struct wake_conn {
    int active;
    int waiting_wake;
    int hold_paused;
    int waiting_reattach;
    int cli_fd;
    int be_fd;
    int cli_in_ep;
    int be_in_ep;
    int be_connecting;
    int cli_eof;
    int be_eof;
    uint64_t conn_id;
    uint64_t hold_token;
    uint16_t match_guest_local;
    uint16_t match_guest_peer;
    uint64_t created_ms;
    uint64_t last_io_ms;
    uint64_t hold_started_ms;
    uint64_t bytes_rx;
    uint8_t *pre_buf;
    size_t pre_off;
    size_t pre_len;
    uint8_t c2b[BUF_SZ];
    size_t c2b_off;
    size_t c2b_len;
    uint8_t b2c[BUF_SZ];
    size_t b2c_off;
    size_t b2c_len;
};

struct reattach_pending {
    int active;
    int fd;
    uint64_t created_ms;
    size_t got;
    size_t need_total;
    int hdr_parsed;
    struct vwake_reattach_hdr hdr;
    uint8_t *buf; // sized 32 + hdr.replay_rx_len once header arrives
    uint8_t hdr_raw[sizeof(struct vwake_reattach_hdr)];
};

static volatile sig_atomic_t g_stop = 0;
static struct wake_conn g_conns[MAX_CONNS];
static struct reattach_pending g_reattach[MAX_CONNS];
static int g_active_conns = 0;
static uint64_t g_next_conn_id = 1;
static int g_hold_paused = 0;

static void on_term_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t rand_u64(void) {
    uint64_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, &v, sizeof(v));
        close(fd);
        if (n == (ssize_t)sizeof(v) && v != 0) return v;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    v = ((uint64_t)ts.tv_sec * 1000000007ULL) ^ ((uint64_t)ts.tv_nsec << 13) ^ ((uint64_t)getpid() << 32);
    return v ? v : 0x9e3779b97f4a7c15ULL;
}

static int ct_eq64(uint64_t a, uint64_t b) {
    uint64_t d = a ^ b;
    d |= d >> 32;
    d |= d >> 16;
    d |= d >> 8;
    d |= d >> 4;
    d |= d >> 2;
    d |= d >> 1;
    return (int)((~d) & 1ULL);
}

static int set_nonblock_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return 0;
}

static void enable_client_keepalive(int fd) {
    if (fd < 0) return;
    int one = 1;
    int idle = 60, intvl = 15, cnt = 4;
    // Detect dead half-open peers / NAT drops even when --hold-timeout 0 disables hold eviction
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
}

static int probe_backend_tcp(uint16_t backend_port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(backend_port);
    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc == 0) {
        close(fd);
        return 1;
    }
    if (errno != EINPROGRESS) {
        close(fd);
        return 0;
    }
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    int ok = 0;
    if (pr > 0 && (pfd.revents & POLLOUT)) {
        int so_err = 0;
        socklen_t sl = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 && so_err == 0) {
            ok = 1;
        }
    }
    close(fd);
    return ok;
}

static int probe_backend_http(uint16_t backend_port, const char *health_path, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(backend_port);
    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return 0;
    }
    if (rc < 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pfd, 1, timeout_ms) <= 0 || !(pfd.revents & POLLOUT)) {
            close(fd);
            return 0;
        }
        int so_err = 0;
        socklen_t sl = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err != 0) {
            close(fd);
            return 0;
        }
    }
    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                        health_path);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
        close(fd);
        return 0;
    }
    size_t sent = 0;
    while (sent < (size_t)rlen) {
        ssize_t nw = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);
        if (nw > 0) {
            sent += (size_t)nw;
        } else if (nw < 0 && errno == EINTR) {
            continue;
        } else if (nw < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) { close(fd); return 0; }
        } else {
            close(fd);
            return 0;
        }
    }
    char resp[128];
    size_t got = 0;
    uint64_t dl = mono_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 100);
    while (got + 1 < sizeof(resp) && mono_ms() < dl) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int rem = (int)(dl - mono_ms());
        if (rem <= 0) break;
        int pr = poll(&pfd, 1, rem);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        ssize_t nr = recv(fd, resp + got, sizeof(resp) - 1 - got, 0);
        if (nr > 0) {
            got += (size_t)nr;
            resp[got] = '\0';
            if (strchr(resp, '\n') != NULL) break;
        } else if (nr < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(fd);
    resp[got] = '\0';
    // Accept any HTTP/1.x 2xx status code (rejects 503 Loading model, 500, 404, etc.)
    if (strncmp(resp, "HTTP/1.", 7) == 0) {
        const char *sp = strchr(resp, ' ');
        if (sp) {
            int code = atoi(sp + 1);
            if (code >= 200 && code < 300) return 1;
        }
    }
    return 0;
}

static void sleep_child(pid_t *child_pid, const char *cname, const char *reason) {
    if (*child_pid <= 0) return;
    pid_t pid = *child_pid;
    (void)kill(-pid, SIGTERM);
    (void)kill(pid, SIGTERM);
    uint64_t dl = mono_ms() + 1500ULL;
    int st = 0;
    while (mono_ms() < dl) {
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid || (w < 0 && errno == ECHILD)) {
            *child_pid = -1;
            break;
        }
        usleep(10000);
    }
    if (*child_pid > 0) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &st, 0);
        *child_pid = -1;
    }
    fprintf(stdout, "[vwake] SCALED TO ZERO '%s' (now 0 B RAM after %s)\n", cname, reason);
    fflush(stdout);
}

static void kill_frozen_child(pid_t *child_pid) {
    if (*child_pid <= 0) return;
    pid_t pid = *child_pid;
    // Immediately kill already-checkpointed process tree so it cannot mutate OverlayFS after snapshot
    (void)kill(-pid, SIGKILL);
    (void)kill(pid, SIGKILL);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    *child_pid = -1;
}

static int parse_proc_stat_line(pid_t pid, pid_t *ppid_out, pid_t *pgid_out, uint64_t *ticks_out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return -1;
    char state = '\0';
    int ppid = 0, pgrp = 0;
    unsigned long long utime = 0, stime = 0;
    long long cutime = 0, cstime = 0;
    int matched = sscanf(
        rp + 2,
        "%c %d %d %*d %*d %*d %*llu %*llu %*llu %*llu %*llu %llu %llu %lld %lld",
        &state, &ppid, &pgrp, &utime, &stime, &cutime, &cstime);
    if (matched < 5) return -1;
    (void)state;
    uint64_t total = utime + stime;
    if (matched >= 6 && cutime > 0) total += (uint64_t)cutime;
    if (matched >= 7 && cstime > 0) total += (uint64_t)cstime;
    *ppid_out = (pid_t)ppid;
    *pgid_out = (pid_t)pgrp;
    *ticks_out = total;
    return 0;
}

static int read_proc_io_bytes(pid_t pid, uint64_t *bytes_out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/io", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';

    uint64_t rc = 0, wc = 0;
    int got_r = 0, got_w = 0;
    char *p = buf;
    while (*p) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        if (strncmp(p, "rchar:", 6) == 0) {
            rc = strtoull(p + 6, NULL, 10);
            got_r = 1;
        } else if (strncmp(p, "wchar:", 6) == 0) {
            wc = strtoull(p + 6, NULL, 10);
            got_w = 1;
        }
        if (!eol) break;
        p = eol + 1;
    }
    if (!got_r && !got_w) return 0;
    *bytes_out = rc + wc;
    return 1;
}

// Honest non-root limits of /proc-based tree activity sampling:
//   1. A descendant that double-forks and calls setsid()/setpgid() so its parent becomes PID 1
//      and its pgid != root_pid cannot be attributed to root_pid without cgroups/root.
//   2. Under --sandbox / --sandbox-strict, PR_SET_DUMPABLE=0 may deny /proc/<pid>/io (EACCES) and
//      Android SELinux blocks /proc/net/tcp, so low-CPU outbound sockets fall back to CPU stat ticks.
static void sample_proc_tree(pid_t root_pid, struct tree_sample *out) {
    memset(out, 0, sizeof(*out));
    if (root_pid <= 0) return;

    pid_t root_ppid = 0, root_pgid = 0;
    uint64_t root_ticks = 0;
    int root_stat_ok = (parse_proc_stat_line(root_pid, &root_ppid, &root_pgid, &root_ticks) == 0);
    (void)root_ppid;
    if (!root_stat_ok) {
        if (kill(root_pid, 0) != 0) return;
        // Supervisor processes (--sandbox / --sandbox-strict) call PR_SET_DUMPABLE=0, which hides
        // /proc/<sup_pid>/stat under Android hidepid; guest children still show ppid/pgid == root_pid.
        root_pgid = root_pid;
    }

    static struct tree_proc_ent ents[TREE_SCAN_MAX];
    int nents = 0;
    DIR *dp = opendir("/proc");
    if (!dp) {
        if (!root_stat_ok) return;
        out->alive = 1;
        out->proc_count = 1;
        out->cpu_ticks = root_ticks;
        uint64_t iob = 0;
        if (read_proc_io_bytes(root_pid, &iob)) {
            out->io_readable = 1;
            out->io_bytes = iob;
        }
        return;
    }

    struct dirent *de;
    while ((de = readdir(dp)) != NULL && nents < TREE_SCAN_MAX) {
        const char *name = de->d_name;
        if (!isdigit((unsigned char)name[0])) continue;
        int ok = 1;
        for (const char *q = name; *q; q++) {
            if (!isdigit((unsigned char)*q)) { ok = 0; break; }
        }
        if (!ok) continue;
        long pv = strtol(name, NULL, 10);
        if (pv <= 0) continue;
        pid_t ppid = 0, pgid = 0;
        uint64_t ticks = 0;
        if (parse_proc_stat_line((pid_t)pv, &ppid, &pgid, &ticks) != 0) continue;
        ents[nents].pid = (pid_t)pv;
        ents[nents].ppid = ppid;
        ents[nents].pgid = pgid;
        ents[nents].ticks = ticks;
        ents[nents].in_tree = ((pid_t)pv == root_pid || ppid == root_pid ||
                               (root_pgid > 0 && pgid == root_pgid)) ? 1 : 0;
        nents++;
    }
    closedir(dp);

    for (int pass = 0; pass < 8; pass++) {
        int added = 0;
        for (int i = 0; i < nents; i++) {
            if (ents[i].in_tree) continue;
            for (int j = 0; j < nents; j++) {
                if (ents[j].in_tree && ents[i].ppid == ents[j].pid) {
                    ents[i].in_tree = 1;
                    added = 1;
                    break;
                }
            }
        }
        if (!added) break;
    }

    int seen_root = 0;
    for (int i = 0; i < nents; i++) {
        if (!ents[i].in_tree) continue;
        if (ents[i].pid == root_pid) seen_root = 1;
        out->proc_count++;
        out->cpu_ticks += ents[i].ticks;
        uint64_t iob = 0;
        if (read_proc_io_bytes(ents[i].pid, &iob)) {
            out->io_readable = 1;
            out->io_bytes += iob;
        }
    }
    if (!seen_root && root_stat_ok) {
        out->proc_count++;
        out->cpu_ticks += root_ticks;
        uint64_t iob = 0;
        if (read_proc_io_bytes(root_pid, &iob)) {
            out->io_readable = 1;
            out->io_bytes += iob;
        }
    }
    out->alive = (out->proc_count > 0) ? 1 : 0;
}

static pid_t spawn_child_once(char *const *cmd_argv, const char *log_path) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("[vwake] fork");
        return -1;
    }
    if (pid == 0) {
        (void)setsid();
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        int null_fd = open("/dev/null", O_RDONLY);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            if (null_fd > 2) close(null_fd);
        }
        int out_fd = -1;
        if (log_path && log_path[0]) {
            out_fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
        }
        if (out_fd < 0) out_fd = open("/dev/null", O_WRONLY);
        if (out_fd >= 0) {
            dup2(out_fd, STDOUT_FILENO);
            dup2(out_fd, STDERR_FILENO);
            if (out_fd > 2) close(out_fd);
        }
        execvp(cmd_argv[0], cmd_argv);
        _exit(127);
    }
    return pid;
}

static void send_502(int cli_fd, const char *msg) {
    char resp[512];
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     strlen(msg), msg);
    if (n > 0) {
        size_t send_len = ((size_t)n >= sizeof(resp)) ? (sizeof(resp) - 1) : (size_t)n;
        (void)send(cli_fd, resp, send_len, MSG_NOSIGNAL);
    }
}

static void conn_update_epoll(int epfd, int idx) {
    struct wake_conn *c = &g_conns[idx];
    if (c->cli_fd >= 0) {
        struct epoll_event ev;
        // Remove FD when events==0 because Linux epoll still delivers unmaskable EPOLLHUP,
        // which would otherwise spin at 100% CPU on half-closed full-buffer sockets.
        ev.events = 0;
        if (!c->cli_eof && c->c2b_len < BUF_SZ) {
            ev.events |= EPOLLIN | EPOLLRDHUP;
        }
        if (c->b2c_len > c->b2c_off) ev.events |= EPOLLOUT;
        ev.data.u64 = ((uint64_t)idx << 1) | 0ULL;
        if (ev.events == 0) {
            if (c->cli_in_ep) {
                (void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->cli_fd, NULL);
                c->cli_in_ep = 0;
            }
        } else if (c->cli_in_ep) {
            (void)epoll_ctl(epfd, EPOLL_CTL_MOD, c->cli_fd, &ev);
        } else {
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, c->cli_fd, &ev) == 0) c->cli_in_ep = 1;
        }
    }
    if (c->be_fd >= 0) {
        struct epoll_event ev;
        ev.events = 0;
        if (c->be_connecting) {
            ev.events |= EPOLLOUT | EPOLLRDHUP;
        } else {
            if (!c->be_eof && c->b2c_len < BUF_SZ) {
                ev.events |= EPOLLIN | EPOLLRDHUP;
            }
            if (!c->hold_paused &&
                ((c->pre_buf && c->pre_off < c->pre_len) || c->c2b_len > c->c2b_off)) {
                ev.events |= EPOLLOUT;
            }
        }
        ev.data.u64 = ((uint64_t)idx << 1) | 1ULL;
        if (ev.events == 0) {
            if (c->be_in_ep) {
                (void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->be_fd, NULL);
                c->be_in_ep = 0;
            }
        } else if (c->be_in_ep) {
            (void)epoll_ctl(epfd, EPOLL_CTL_MOD, c->be_fd, &ev);
        } else {
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, c->be_fd, &ev) == 0) c->be_in_ep = 1;
        }
    }
}

static void conn_close(int epfd, int idx) {
    struct wake_conn *c = &g_conns[idx];
    if (!c->active) return;
    if (c->cli_fd >= 0) {
        if (c->cli_in_ep) (void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->cli_fd, NULL);
        close(c->cli_fd);
        c->cli_fd = -1;
        c->cli_in_ep = 0;
    }
    if (c->be_fd >= 0) {
        if (c->be_in_ep) (void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->be_fd, NULL);
        close(c->be_fd);
        c->be_fd = -1;
        c->be_in_ep = 0;
    }
    if (c->pre_buf) {
        free(c->pre_buf);
        c->pre_buf = NULL;
    }
    c->pre_off = c->pre_len = 0;
    c->active = 0;
    if (g_active_conns > 0) g_active_conns--;
}

static void conn_detach_be_for_hold(int epfd, int idx) {
    struct wake_conn *c = &g_conns[idx];
    if (!c->active) return;
    if (c->be_fd >= 0) {
        if (c->be_in_ep) (void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->be_fd, NULL);
        close(c->be_fd);
        c->be_fd = -1;
        c->be_in_ep = 0;
    }
    c->be_connecting = 0;
    c->be_eof = 0;
    c->waiting_reattach = 1;
    c->hold_started_ms = mono_ms();
    enable_client_keepalive(c->cli_fd);
    conn_update_epoll(epfd, idx);
}

static int flush_buf(int dst_fd, uint8_t *buf, size_t *off, size_t *len, int *made_progress) {
    while (*off < *len) {
        ssize_t nw = send(dst_fd, buf + *off, *len - *off, MSG_NOSIGNAL);
        if (nw > 0) {
            *off += (size_t)nw;
            if (made_progress) *made_progress = 1;
        } else if (nw < 0 && errno == EINTR) {
            continue;
        } else if (nw < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            return -1;
        }
    }
    if (*off == *len) {
        *off = 0;
        *len = 0;
    }
    return 0;
}

static int flush_conn_to_backend(struct wake_conn *c, int *made_progress) {
    if (c->be_fd < 0 || c->be_connecting || c->hold_paused) return 0;
    if (c->pre_buf && c->pre_off < c->pre_len) {
        if (flush_buf(c->be_fd, c->pre_buf, &c->pre_off, &c->pre_len, made_progress) < 0) {
            return -1;
        }
        if (c->pre_off == c->pre_len) {
            free(c->pre_buf);
            c->pre_buf = NULL;
        } else {
            return 0; // Must drain pre_buf ("VWOK" + replay_rx) strictly before c2b!
        }
    }
    if (c->c2b_len > c->c2b_off) {
        if (flush_buf(c->be_fd, c->c2b, &c->c2b_off, &c->c2b_len, made_progress) < 0) {
            return -1;
        }
    }
    return 0;
}

static void record_outbound_be_ports(struct wake_conn *c, uint16_t backend_port) {
    if (!c || c->be_fd < 0) return;
    c->match_guest_local = backend_port;
    struct sockaddr_in lsin;
    socklen_t ll = sizeof(lsin);
    if (getsockname(c->be_fd, (struct sockaddr *)&lsin, &ll) == 0 && lsin.sin_family == AF_INET) {
        c->match_guest_peer = ntohs(lsin.sin_port);
    }
}

static int handle_conn_event(int epfd, int idx, int is_be, uint32_t events, uint16_t backend_port, int *io_happened) {
    if (io_happened) *io_happened = 0;
    struct wake_conn *c = &g_conns[idx];
    if (!c->active) return 0;

    int made_progress = 0;

    // M8: Check async connect completion BEFORE EPOLLERR so refused backends send clean HTTP 502!
    if (is_be && c->be_connecting && (events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
        int so_err = 0;
        socklen_t sl = sizeof(so_err);
        if (getsockopt(c->be_fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err != 0) {
            send_502(c->cli_fd, "vwake: backend connect failed\n");
            conn_close(epfd, idx);
            return 1;
        }
        c->be_connecting = 0;
        record_outbound_be_ports(c, backend_port);
        made_progress = 1;
    }

    if (events & EPOLLERR) {
        if (is_be && c->hold_paused) {
            conn_detach_be_for_hold(epfd, idx);
            return 1;
        }
        conn_close(epfd, idx);
        return 1;
    }

    if (!is_be) {
        // Client readable -> c2b
        if ((events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) && !c->cli_eof && c->c2b_len < BUF_SZ) {
            ssize_t nr;
            do {
                nr = recv(c->cli_fd, c->c2b + c->c2b_len, BUF_SZ - c->c2b_len, 0);
            } while (nr < 0 && errno == EINTR);
            if (nr > 0) {
                c->c2b_len += (size_t)nr;
                c->bytes_rx += (uint64_t)nr;
                made_progress = 1;
            } else if (nr == 0) {
                c->cli_eof = 1;
                made_progress = 1;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                conn_close(epfd, idx);
                return 1;
            }
        }
        if (c->waiting_wake || c->waiting_reattach || c->hold_paused) {
            // Flush any already-queued b2c -> client even while held/paused!
            if (c->b2c_len > c->b2c_off) {
                if (flush_buf(c->cli_fd, c->b2c, &c->b2c_off, &c->b2c_len, &made_progress) < 0) {
                    conn_close(epfd, idx);
                    return 1;
                }
            }
            if (made_progress) {
                c->last_io_ms = mono_ms();
                if (io_happened) *io_happened = 1;
            }
            if (c->waiting_wake && c->cli_eof && c->c2b_len == 0) {
                conn_close(epfd, idx);
                return 1;
            }
            if (c->waiting_reattach && c->cli_eof && c->c2b_len == c->c2b_off && c->b2c_len == c->b2c_off) {
                conn_close(epfd, idx);
                return 1;
            }
            conn_update_epoll(epfd, idx);
            return made_progress;
        }
        // Flush b2c -> client
        if (c->b2c_len > c->b2c_off) {
            if (flush_buf(c->cli_fd, c->b2c, &c->b2c_off, &c->b2c_len, &made_progress) < 0) {
                conn_close(epfd, idx);
                return 1;
            }
        }
        // Immediately try flushing pre_buf / c2b -> backend if connected
        if (flush_conn_to_backend(c, &made_progress) < 0) {
            conn_close(epfd, idx);
            return 1;
        }
    } else {
        // Backend readable -> b2c (kept active even during hold_paused so guest pre-freeze writes drain!)
        if ((events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) && !c->be_eof && c->b2c_len < BUF_SZ) {
            ssize_t nr;
            do {
                nr = recv(c->be_fd, c->b2c + c->b2c_len, BUF_SZ - c->b2c_len, 0);
            } while (nr < 0 && errno == EINTR);
            if (nr > 0) {
                c->b2c_len += (size_t)nr;
                made_progress = 1;
            } else if (nr == 0) {
                c->be_eof = 1;
                made_progress = 1;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                if (c->hold_paused) {
                    conn_detach_be_for_hold(epfd, idx);
                    return 1;
                }
                conn_close(epfd, idx);
                return 1;
            }
        }
        // Flush b2c -> client first so held buffers push out right away
        if (c->b2c_len > c->b2c_off) {
            if (flush_buf(c->cli_fd, c->b2c, &c->b2c_off, &c->b2c_len, &made_progress) < 0) {
                conn_close(epfd, idx);
                return 1;
            }
        }
        // If hold_paused is active and backend closed (container frozen + stopped), transition cleanly
        // to WAITING_REATTACH without shutting down or closing cli_fd!
        if (c->hold_paused && (c->be_eof || (events & EPOLLHUP))) {
            if (made_progress) {
                c->last_io_ms = mono_ms();
                if (io_happened) *io_happened = 1;
            }
            conn_detach_be_for_hold(epfd, idx);
            return 1;
        }
        // Flush pre_buf / c2b -> backend
        if (flush_conn_to_backend(c, &made_progress) < 0) {
            if (c->hold_paused) {
                conn_detach_be_for_hold(epfd, idx);
                return 1;
            }
            conn_close(epfd, idx);
            return 1;
        }
    }
    if (made_progress) {
        c->last_io_ms = mono_ms();
        if (io_happened) *io_happened = 1;
    }

    if (c->cli_eof && !c->hold_paused && !c->waiting_reattach &&
        !(c->pre_buf && c->pre_off < c->pre_len) &&
        c->c2b_len == c->c2b_off && c->be_fd >= 0 && !c->be_connecting) {
        (void)shutdown(c->be_fd, SHUT_WR);
    }
    if (!c->hold_paused && !c->waiting_reattach && c->be_eof && c->b2c_len == c->b2c_off) {
        (void)shutdown(c->cli_fd, SHUT_WR);
    }
    if (!c->hold_paused && !c->waiting_reattach &&
        ((c->cli_eof && c->be_eof && c->c2b_len == c->c2b_off && c->b2c_len == c->b2c_off &&
          !(c->pre_buf && c->pre_off < c->pre_len)) ||
         (c->be_eof && c->b2c_len == c->b2c_off && (events & EPOLLHUP)))) {
        conn_close(epfd, idx);
        return 1;
    }
    conn_update_epoll(epfd, idx);
    return made_progress;
}

static void reattach_close(int epfd, int ridx) {
    struct reattach_pending *rp = &g_reattach[ridx];
    if (!rp->active) return;
    if (rp->fd >= 0) {
        (void)epoll_ctl(epfd, EPOLL_CTL_DEL, rp->fd, NULL);
        close(rp->fd);
        rp->fd = -1;
    }
    if (rp->buf) {
        free(rp->buf);
        rp->buf = NULL;
    }
    rp->active = 0;
}

static void handle_reattach_accept(int epfd, int rt_srv_fd) {
    for (;;) {
        struct sockaddr_in peer;
        socklen_t pl = sizeof(peer);
        int fd = accept(rt_srv_fd, (struct sockaddr *)&peer, &pl);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (peer.sin_family != AF_INET || ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK) {
            close(fd);
            continue;
        }
        set_nonblock_cloexec(fd);
        int rslot = -1;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (!g_reattach[i].active) { rslot = i; break; }
        }
        if (rslot < 0) {
            (void)send(fd, "VWNO", 4, MSG_NOSIGNAL);
            close(fd);
            continue;
        }
        struct reattach_pending *rp = &g_reattach[rslot];
        memset(rp, 0, sizeof(*rp));
        rp->active = 1;
        rp->fd = fd;
        rp->created_ms = mono_ms();
        rp->need_total = sizeof(struct vwake_reattach_hdr);
        struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = TAG_RT_BASE | (uint64_t)(uint32_t)rslot;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
            reattach_close(epfd, rslot);
        }
    }
}

static void complete_reattach(int epfd, int ridx, uint16_t reattach_port) {
    struct reattach_pending *rp = &g_reattach[ridx];
    const struct vwake_reattach_hdr *h = &rp->hdr;
    int match_idx = -1;
    for (int i = 0; i < MAX_CONNS; i++) {
        struct wake_conn *c = &g_conns[i];
        if (!c->active || (!c->waiting_reattach && !c->hold_paused)) continue;
        if (c->conn_id == h->conn_id && ct_eq64(c->hold_token, h->hold_token)) {
            match_idx = i;
            break;
        }
    }
    if (match_idx < 0 || h->replay_rx_len > VWAKE_REPLAY_MAX) {
        (void)send(rp->fd, "VWNO", 4, MSG_NOSIGNAL);
        reattach_close(epfd, ridx);
        return;
    }

    size_t pre_total = 4U + (size_t)h->replay_rx_len;
    uint8_t *pre = malloc(pre_total);
    if (!pre) {
        (void)send(rp->fd, "VWNO", 4, MSG_NOSIGNAL);
        reattach_close(epfd, ridx);
        return;
    }
    memcpy(pre, "VWOK", 4);
    if (h->replay_rx_len > 0 && rp->buf) {
        memcpy(pre + 4, rp->buf + sizeof(*h), h->replay_rx_len);
    }

    struct wake_conn *c = &g_conns[match_idx];
    if (c->be_fd >= 0) {
        if (c->be_in_ep) (void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->be_fd, NULL);
        close(c->be_fd);
        c->be_fd = -1;
        c->be_in_ep = 0;
    }
    if (c->pre_buf) {
        free(c->pre_buf);
        c->pre_buf = NULL;
    }
    int new_be = rp->fd;
    rp->fd = -1;
    (void)epoll_ctl(epfd, EPOLL_CTL_DEL, new_be, NULL);
    reattach_close(epfd, ridx);

    c->be_fd = new_be;
    c->be_connecting = 0;
    c->be_eof = 0;
    c->waiting_reattach = 0;
    c->hold_paused = 0;
    c->waiting_wake = 0;
    c->pre_buf = pre;
    c->pre_off = 0;
    c->pre_len = pre_total;
    c->last_io_ms = mono_ms();

    struct sockaddr_in gsin;
    socklen_t gl = sizeof(gsin);
    c->match_guest_peer = reattach_port;
    if (getpeername(new_be, (struct sockaddr *)&gsin, &gl) == 0 && gsin.sin_family == AF_INET) {
        c->match_guest_local = ntohs(gsin.sin_port);
    }

    struct epoll_event bev;
    bev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
    bev.data.u64 = ((uint64_t)match_idx << 1) | 1ULL;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, new_be, &bev) != 0) {
        conn_close(epfd, match_idx);
        return;
    }
    c->be_in_ep = 1;
    int prog = 0;
    if (flush_conn_to_backend(c, &prog) < 0) {
        conn_close(epfd, match_idx);
        return;
    }
    if (c->cli_eof && !(c->pre_buf && c->pre_off < c->pre_len) && c->c2b_len == c->c2b_off) {
        (void)shutdown(c->be_fd, SHUT_WR);
    }
    conn_update_epoll(epfd, match_idx);
}

static void handle_reattach_io(int epfd, int ridx, uint16_t reattach_port, uint32_t events) {
    struct reattach_pending *rp = &g_reattach[ridx];
    if (!rp->active) return;
    if (events & EPOLLERR) {
        reattach_close(epfd, ridx);
        return;
    }
    while (rp->got < rp->need_total) {
        uint8_t *dst = rp->hdr_parsed
                           ? (rp->buf + rp->got)
                           : (rp->hdr_raw + rp->got);
        size_t want = rp->need_total - rp->got;
        ssize_t nr = recv(rp->fd, dst, want, 0);
        if (nr > 0) {
            rp->got += (size_t)nr;
            if (!rp->hdr_parsed && rp->got == sizeof(rp->hdr_raw)) {
                memcpy(&rp->hdr, rp->hdr_raw, sizeof(rp->hdr));
                if (rp->hdr.magic != VWAKE_REATTACH_MAGIC || rp->hdr.replay_rx_len > VWAKE_REPLAY_MAX) {
                    (void)send(rp->fd, "VWNO", 4, MSG_NOSIGNAL);
                    reattach_close(epfd, ridx);
                    return;
                }
                rp->hdr_parsed = 1;
                if (rp->hdr.replay_rx_len > 0) {
                    rp->need_total = sizeof(rp->hdr) + (size_t)rp->hdr.replay_rx_len;
                    rp->buf = malloc(rp->need_total);
                    if (!rp->buf) {
                        reattach_close(epfd, ridx);
                        return;
                    }
                    memcpy(rp->buf, &rp->hdr, sizeof(rp->hdr));
                } else {
                    break;
                }
            }
        } else if (nr < 0 && errno == EINTR) {
            continue;
        } else if (nr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        } else {
            reattach_close(epfd, ridx);
            return;
        }
    }
    if (rp->got == rp->need_total) {
        complete_reattach(epfd, ridx, reattach_port);
    }
}

static int pause_active_conns(int epfd, uint16_t backend_port, int *hold_indices, int max_holds) {
    g_hold_paused = 1;
    int hcnt = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        struct wake_conn *c = &g_conns[i];
        if (!c->active) continue;
        if (c->be_fd >= 0 && !c->be_connecting) {
            c->hold_paused = 1;
            if (c->match_guest_local == 0 && c->match_guest_peer == 0) {
                record_outbound_be_ports(c, backend_port);
            }
            // Drain any immediately queued guest -> client bytes before freezing
            while (c->b2c_len < BUF_SZ) {
                ssize_t nr = recv(c->be_fd, c->b2c + c->b2c_len, BUF_SZ - c->b2c_len, MSG_DONTWAIT);
                if (nr > 0) {
                    c->b2c_len += (size_t)nr;
                } else if (nr == 0) {
                    c->be_eof = 1;
                    break;
                } else {
                    break;
                }
            }
            if (c->b2c_len > c->b2c_off) {
                (void)flush_buf(c->cli_fd, c->b2c, &c->b2c_off, &c->b2c_len, NULL);
            }
            if (c->be_eof) {
                conn_detach_be_for_hold(epfd, i);
            } else {
                conn_update_epoll(epfd, i);
            }
            if (hold_indices && hcnt < max_holds) hold_indices[hcnt] = i;
            hcnt++;
        } else if (c->waiting_reattach) {
            if (hold_indices && hcnt < max_holds) hold_indices[hcnt] = i;
            hcnt++;
        }
    }
    return hcnt;
}

static void resume_paused_conns(int epfd) {
    g_hold_paused = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        struct wake_conn *c = &g_conns[i];
        if (!c->active || !c->hold_paused) continue;
        if (!c->waiting_reattach && c->be_fd >= 0) {
            c->hold_paused = 0;
            int prog = 0;
            if (flush_conn_to_backend(c, &prog) < 0) {
                conn_close(epfd, i);
                continue;
            }
            if (c->cli_eof && !(c->pre_buf && c->pre_off < c->pre_len) && c->c2b_len == c->c2b_off) {
                (void)shutdown(c->be_fd, SHUT_WR);
            }
            conn_update_epoll(epfd, i);
        }
    }
}

static int write_idle_ckpt_ctl(const char *ctl_path, const char *done_path,
                               const char *img_tmp_path, uint16_t reattach_port,
                               const int *hold_indices, int hcnt) {
    if (!ctl_path || !ctl_path[0] || !img_tmp_path || !img_tmp_path[0]) return -1;
    (void)unlink(done_path);
    struct stat st;
    if (lstat(ctl_path, &st) == 0 && (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode))) {
        return -1;
    }
    int fd = open(ctl_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    char buf[8192];
    int n = snprintf(buf, sizeof(buf), "%s\nSTAY_FROZEN\n", img_tmp_path);
    for (int k = 0; k < hcnt && n > 0 && (size_t)n < sizeof(buf); k++) {
        const struct wake_conn *c = &g_conns[hold_indices[k]];
        if (!c->active || (!c->hold_paused && !c->waiting_reattach)) continue;
        int w = snprintf(buf + n, sizeof(buf) - (size_t)n,
                         "VW_HOLD %u %u %u %016llx %016llx\n",
                         (unsigned)reattach_port,
                         (unsigned)c->match_guest_local,
                         (unsigned)c->match_guest_peer,
                         (unsigned long long)c->conn_id,
                         (unsigned long long)c->hold_token);
        if (w <= 0) { close(fd); return -1; }
        n += w;
    }
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        close(fd);
        return -1;
    }
    size_t sent = 0;
    while (sent < (size_t)n) {
        ssize_t nw = write(fd, buf + sent, (size_t)n - sent);
        if (nw > 0) sent += (size_t)nw;
        else if (nw < 0 && errno == EINTR) continue;
        else { close(fd); return -1; }
    }
    close(fd);
    return 0;
}

static void handle_ctl_accept(int epfd, int ctl_srv_fd, uint16_t backend_port,
                              uint16_t reattach_port, pid_t child_pid,
                              const struct vwake_status_info *st_info) {
    for (;;) {
        int cfd = accept(ctl_srv_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        char cmd[256];
        ssize_t n = recv(cfd, cmd, sizeof(cmd) - 1, 0);
        if (n <= 0) {
            close(cfd);
            continue;
        }
        cmd[n] = '\0';
        while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r' || cmd[n - 1] == ' ')) {
            cmd[--n] = '\0';
        }

        char resp[8192];
        int rlen = 0;
        if (strcmp(cmd, "PAUSE") == 0) {
            int hold_indices[MAX_CONNS];
            int hcnt = pause_active_conns(epfd, backend_port, hold_indices, MAX_CONNS);
            rlen = snprintf(resp, sizeof(resp), "OK %u %d\n", (unsigned)reattach_port, hcnt);
            for (int k = 0; k < hcnt && rlen > 0 && (size_t)rlen < sizeof(resp); k++) {
                const struct wake_conn *c = &g_conns[hold_indices[k]];
                int w = snprintf(resp + rlen, sizeof(resp) - (size_t)rlen,
                                 "HOLD %u %u %016llx %016llx\n",
                                 (unsigned)c->match_guest_local,
                                 (unsigned)c->match_guest_peer,
                                 (unsigned long long)c->conn_id,
                                 (unsigned long long)c->hold_token);
                if (w > 0) rlen += w;
            }
        } else if (strcmp(cmd, "RESUME") == 0) {
            resume_paused_conns(epfd);
            rlen = snprintf(resp, sizeof(resp), "OK\n");
        } else if (strcmp(cmd, "DROP_HOLDS") == 0) {
            g_hold_paused = 0;
            for (int i = 0; i < MAX_CONNS; i++) {
                if (g_conns[i].active && (g_conns[i].waiting_reattach || g_conns[i].hold_paused)) {
                    conn_close(epfd, i);
                }
            }
            rlen = snprintf(resp, sizeof(resp), "OK\n");
        } else if (strcmp(cmd, "STATUS") == 0) {
            int held = 0;
            for (int i = 0; i < MAX_CONNS; i++) {
                if (g_conns[i].active && (g_conns[i].waiting_reattach || g_conns[i].hold_paused)) held++;
            }
            rlen = snprintf(
                resp, sizeof(resp),
                "OK active=%d held=%d paused=%d reattach_port=%u child_pid=%d "
                "state=%s freezes=%u wakes=%u tree_procs=%d cpu_delta=%llu io_delta=%llu\n",
                g_active_conns, held, g_hold_paused, (unsigned)reattach_port, (int)child_pid,
                (st_info && st_info->state) ? st_info->state : "UNKNOWN",
                st_info ? st_info->freezes : 0U,
                st_info ? st_info->wakes : 0U,
                st_info ? st_info->tree_procs : 0,
                st_info ? (unsigned long long)st_info->cpu_delta : 0ULL,
                st_info ? (unsigned long long)st_info->io_delta : 0ULL);
        } else {
            rlen = snprintf(resp, sizeof(resp), "ERR unknown_cmd\n");
        }

        if (rlen > 0) {
            size_t slen = ((size_t)rlen >= sizeof(resp)) ? (sizeof(resp) - 1) : (size_t)rlen;
            size_t sent = 0;
            while (sent < slen) {
                ssize_t nw = send(cfd, resp + sent, slen - sent, MSG_NOSIGNAL);
                if (nw > 0) sent += (size_t)nw;
                else if (nw < 0 && errno == EINTR) continue;
                else break;
            }
        }
        close(cfd);
    }
}

static int create_ctl_sock(const char *ctl_sock_path) {
    if (!ctl_sock_path || !ctl_sock_path[0]) return -1;
    if (strlen(ctl_sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "vwake: --ctl-sock path too long\n");
        return -1;
    }
    struct stat st;
    if (lstat(ctl_sock_path, &st) == 0) {
        if (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode)) {
            fprintf(stderr, "vwake: refusing unsafe --ctl-sock path '%s'\n", ctl_sock_path);
            return -1;
        }
        (void)unlink(ctl_sock_path);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", ctl_sock_path);
    mode_t old_um = umask(0077);
    int brc = bind(fd, (struct sockaddr *)&su, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(su.sun_path) + 1));
    umask(old_um);
    if (brc != 0) {
        perror("vwake: bind(--ctl-sock)");
        close(fd);
        return -1;
    }
    (void)chmod(ctl_sock_path, 0600);
    if (listen(fd, 16) != 0) {
        perror("vwake: listen(--ctl-sock)");
        close(fd);
        (void)unlink(ctl_sock_path);
        return -1;
    }
    return fd;
}

static void print_usage(FILE *out) {
    fprintf(out,
            "Usage: vwake --port <PORT> --backend-port <PORT> [options] -- <vroot_cmd...> [--- <restore_cmd...>]\n"
            "Native C Scale-to-Zero TCP/HTTP holding proxy (< 1 MB RSS, 0 Python overhead).\n\n"
            "Options:\n"
            "  --host <ADDR>           Bind address (default: 127.0.0.1)\n"
            "  --port <PORT>           External listening port (required)\n"
            "  --backend-port <PORT>   Container backend port on 127.0.0.1 (required)\n"
            "  --idle <SECONDS>        Idle seconds before scaling to 0 B RAM (default: 30, 0=never)\n"
            "  --idle-freeze <SEC>     Dual-signal auto-freeze to Mini-CRIU v6 (0 procs / 0 B RAM, 0=off)\n"
            "  --idle-freeze-ctl <P>   Guest ckpt.ctl path for --idle-freeze auto-checkpoint\n"
            "  --idle-freeze-img <P>   Frozen snapshot image path (updated atomically via .tmp + rename)\n"
            "  --idle-freeze-cpu-ticks <N>   Max CPU jiffies/window considered idle (default: 1)\n"
            "  --idle-freeze-io-bytes <N>    Max /proc/io bytes/window considered idle (<0=ignore, def: 64)\n"
            "  --idle-freeze-sample-ms <MS>  Tree CPU/IO sampling period in ms (default: 250)\n"
            "  --ready-timeout <SEC>   Max seconds to wait for backend after wake (default: 15)\n"
            "  --health-path <PATH>    Wait for HTTP 2xx on GET <PATH> before forwarding (e.g. /health)\n"
            "  --ctl-sock <PATH>       Host-only 0600 Unix control socket for PAUSE/RESUME TCP hold\n"
            "  --reattach-port <PORT>  Loopback TCP reattach port (default: auto if --ctl-sock/--idle-freeze)\n"
            "  --hold-timeout <SEC>    Max seconds to hold paused/reattaching client sockets (def: 120, 0=forever)\n"
            "  --name <NAME>           Container label for logs (default: container)\n"
            "  --log <PATH>            Redirect container stdout/stderr to file\n"
            "  -h, --help              Show this help\n");
}

static int connect_conn_backend(int epfd, int slot, uint16_t backend_port) {
    struct wake_conn *c = &g_conns[slot];
    int be_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (be_fd < 0) {
        send_502(c->cli_fd, "vwake: backend socket error\n");
        conn_close(epfd, slot);
        return -1;
    }
    set_nonblock_cloexec(be_fd);
    struct sockaddr_in baddr;
    memset(&baddr, 0, sizeof(baddr));
    baddr.sin_family = AF_INET;
    baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    baddr.sin_port = htons(backend_port);
    int crc = connect(be_fd, (struct sockaddr *)&baddr, sizeof(baddr));
    int connecting = 0;
    if (crc < 0) {
        if (errno == EINPROGRESS) connecting = 1;
        else {
            send_502(c->cli_fd, "vwake: backend connect refused\n");
            close(be_fd);
            conn_close(epfd, slot);
            return -1;
        }
    }
    c->be_fd = be_fd;
    c->be_connecting = connecting;
    if (!connecting) record_outbound_be_ports(c, backend_port);
    c->hold_paused = g_hold_paused;
    c->last_io_ms = mono_ms();
    struct epoll_event bev;
    bev.events = (connecting ? EPOLLOUT : (EPOLLIN | (!c->hold_paused && c->c2b_len > c->c2b_off ? EPOLLOUT : 0))) | EPOLLRDHUP;
    bev.data.u64 = ((uint64_t)slot << 1) | 1ULL;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, be_fd, &bev) != 0) {
        conn_close(epfd, slot);
        return -1;
    }
    c->be_in_ep = 1;
    if (!connecting && !c->hold_paused && c->c2b_len > c->c2b_off) {
        int prog = 0;
        if (flush_buf(be_fd, c->c2b, &c->c2b_off, &c->c2b_len, &prog) < 0) {
            conn_close(epfd, slot);
            return -1;
        }
        if (c->cli_eof && c->c2b_len == c->c2b_off) (void)shutdown(be_fd, SHUT_WR);
    }
    conn_update_epoll(epfd, slot);
    return 0;
}

static void abort_freeze_and_flush_waiters(int epfd, pid_t child_pid, int backend_port,
                                           const char *idle_img_tmp, const char *ckpt_done_path,
                                           uint64_t idle_freeze_ms, uint64_t now,
                                           enum freeze_state *freeze_st,
                                           uint64_t *freeze_backoff_until_ms) {
    if (ckpt_done_path) (void)unlink(ckpt_done_path);
    if (idle_img_tmp) (void)unlink(idle_img_tmp);
    resume_paused_conns(epfd);
    *freeze_st = FREEZE_IDLE;
    *freeze_backoff_until_ms = now + (idle_freeze_ms > 5000ULL ? idle_freeze_ms : 5000ULL);
    for (int s = 0; s < MAX_CONNS; s++) {
        if (g_conns[s].active && g_conns[s].waiting_wake) {
            g_conns[s].waiting_wake = 0;
            if (child_pid > 0) (void)connect_conn_backend(epfd, s, (uint16_t)backend_port);
            else { send_502(g_conns[s].cli_fd, "vwake: freeze failed\n"); conn_close(epfd, s); }
        }
    }
}

int main(int argc, char **argv) {
    const char *host = "127.0.0.1";
    int listen_port = 0;
    int backend_port = 0;
    int req_reattach_port = -1;
    double idle_sec = 30.0;
    double idle_freeze_sec = 0.0;
    const char *idle_freeze_ctl = NULL;
    const char *idle_freeze_img = NULL;
    long idle_freeze_cpu_ticks = 1;
    long idle_freeze_io_bytes = 64;
    int idle_freeze_sample_ms = 250;
    double ready_timeout_sec = 15.0;
    double hold_timeout_sec = 120.0;
    const char *cname = "container";
    const char *log_path = NULL;
    const char *health_path = NULL;
    const char *ctl_sock_path = NULL;
    char **cmd_argv = NULL;
    char **restore_argv = NULL;
    int has_restore_sep = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            listen_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--backend-port") == 0 && i + 1 < argc) {
            backend_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--idle") == 0 && i + 1 < argc) {
            idle_sec = atof(argv[++i]);
        } else if (strcmp(argv[i], "--idle-freeze") == 0 && i + 1 < argc) {
            idle_freeze_sec = atof(argv[++i]);
        } else if (strcmp(argv[i], "--idle-freeze-ctl") == 0 && i + 1 < argc) {
            idle_freeze_ctl = argv[++i];
        } else if (strcmp(argv[i], "--idle-freeze-img") == 0 && i + 1 < argc) {
            idle_freeze_img = argv[++i];
        } else if (strcmp(argv[i], "--idle-freeze-cpu-ticks") == 0 && i + 1 < argc) {
            idle_freeze_cpu_ticks = atol(argv[++i]);
        } else if (strcmp(argv[i], "--idle-freeze-io-bytes") == 0 && i + 1 < argc) {
            idle_freeze_io_bytes = atol(argv[++i]);
        } else if (strcmp(argv[i], "--idle-freeze-sample-ms") == 0 && i + 1 < argc) {
            idle_freeze_sample_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ready-timeout") == 0 && i + 1 < argc) {
            ready_timeout_sec = atof(argv[++i]);
        } else if (strcmp(argv[i], "--hold-timeout") == 0 && i + 1 < argc) {
            hold_timeout_sec = atof(argv[++i]);
        } else if (strcmp(argv[i], "--health-path") == 0 && i + 1 < argc) {
            health_path = argv[++i];
        } else if (strcmp(argv[i], "--ctl-sock") == 0 && i + 1 < argc) {
            ctl_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--reattach-port") == 0 && i + 1 < argc) {
            req_reattach_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            cname = argv[++i];
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            log_path = argv[++i];
        } else if (strcmp(argv[i], "--") == 0) {
            if (i + 1 < argc) cmd_argv = &argv[i + 1];
            for (int k = i + 1; k < argc; k++) {
                if (strcmp(argv[k], "---") == 0) {
                    has_restore_sep = 1;
                    argv[k] = NULL;
                    if (k + 1 < argc) restore_argv = &argv[k + 1];
                    break;
                }
            }
            break;
        } else {
            fprintf(stderr, "vwake: unknown option '%s'\n", argv[i]);
            print_usage(stderr);
            return 2;
        }
    }

    if (listen_port <= 0 || listen_port > 65535 || backend_port <= 0 || backend_port > 65535 ||
        listen_port == backend_port || !cmd_argv || !cmd_argv[0]) {
        print_usage(stderr);
        return 2;
    }
    if (has_restore_sep && (!restore_argv || !restore_argv[0])) {
        fprintf(stderr, "vwake: '---' must be followed by a restore command\n");
        return 2;
    }
    if (!restore_argv) restore_argv = cmd_argv;
    if (idle_freeze_cpu_ticks < 0) idle_freeze_cpu_ticks = 0;
    if (idle_freeze_sample_ms < 50) idle_freeze_sample_ms = 50;
    if (idle_freeze_sample_ms > 2000) idle_freeze_sample_ms = 2000;
    if (idle_freeze_sec > 0.0 && (!idle_freeze_ctl || !idle_freeze_ctl[0] || !idle_freeze_img || !idle_freeze_img[0])) {
        fprintf(stderr, "vwake: --idle-freeze requires both --idle-freeze-ctl and --idle-freeze-img\n");
        return 2;
    }
    if (req_reattach_port > 65535 || req_reattach_port == listen_port || req_reattach_port == backend_port) {
        fprintf(stderr, "vwake: invalid --reattach-port %d\n", req_reattach_port);
        return 2;
    }
    // M8: Reject CRLF/whitespace/control chars in --health-path (prevents HTTP header injection!)
    if (health_path && health_path[0]) {
        if (health_path[0] != '/' || strlen(health_path) > 256) {
            fprintf(stderr, "vwake: invalid --health-path (must start with '/' and be <= 256 bytes)\n");
            return 2;
        }
        for (const char *p = health_path; *p; p++) {
            unsigned char ch = (unsigned char)*p;
            if (ch < 0x21U || ch >= 0x7fU) {
                fprintf(stderr, "vwake: invalid character in --health-path\n");
                return 2;
            }
        }
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int srv_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (srv_fd < 0) {
        perror("vwake: socket");
        return 1;
    }
    int one = 1;
    (void)setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_port = htons((uint16_t)listen_port);
    if (inet_pton(AF_INET, host, &laddr.sin_addr) != 1) {
        fprintf(stderr, "vwake: invalid bind host '%s'\n", host);
        close(srv_fd);
        return 1;
    }
    if (bind(srv_fd, (struct sockaddr *)&laddr, sizeof(laddr)) != 0) {
        perror("vwake: bind");
        close(srv_fd);
        return 1;
    }
    if (listen(srv_fd, 128) != 0) {
        perror("vwake: listen");
        close(srv_fd);
        return 1;
    }

    int ctl_fd = -1;
    if (ctl_sock_path && ctl_sock_path[0]) {
        ctl_fd = create_ctl_sock(ctl_sock_path);
        if (ctl_fd < 0) {
            close(srv_fd);
            return 1;
        }
    }

    int rt_srv_fd = -1;
    uint16_t reattach_port = 0;
    if (ctl_fd >= 0 || req_reattach_port >= 0 || idle_freeze_sec > 0.0) {
        int rport = (req_reattach_port >= 0) ? req_reattach_port : 0;
        rt_srv_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (rt_srv_fd < 0) {
            perror("vwake: reattach socket");
            if (ctl_fd >= 0) { close(ctl_fd); (void)unlink(ctl_sock_path); }
            close(srv_fd);
            return 1;
        }
        (void)setsockopt(rt_srv_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in raddr;
        memset(&raddr, 0, sizeof(raddr));
        raddr.sin_family = AF_INET;
        raddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        raddr.sin_port = htons((uint16_t)rport);
        if (bind(rt_srv_fd, (struct sockaddr *)&raddr, sizeof(raddr)) != 0 ||
            listen(rt_srv_fd, 64) != 0) {
            perror("vwake: bind/listen reattach");
            close(rt_srv_fd);
            if (ctl_fd >= 0) { close(ctl_fd); (void)unlink(ctl_sock_path); }
            close(srv_fd);
            return 1;
        }
        socklen_t ral = sizeof(raddr);
        if (getsockname(rt_srv_fd, (struct sockaddr *)&raddr, &ral) == 0) {
            reattach_port = ntohs(raddr.sin_port);
        }
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        perror("vwake: epoll_create1");
        if (rt_srv_fd >= 0) close(rt_srv_fd);
        if (ctl_fd >= 0) { close(ctl_fd); (void)unlink(ctl_sock_path); }
        close(srv_fd);
        return 1;
    }
    struct epoll_event sev;
    sev.events = EPOLLIN;
    sev.data.u64 = TAG_SRV;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, srv_fd, &sev) != 0) {
        perror("vwake: epoll_ctl(srv)");
        close(epfd);
        if (rt_srv_fd >= 0) close(rt_srv_fd);
        if (ctl_fd >= 0) { close(ctl_fd); (void)unlink(ctl_sock_path); }
        close(srv_fd);
        return 1;
    }
    if (ctl_fd >= 0) {
        struct epoll_event cev;
        cev.events = EPOLLIN;
        cev.data.u64 = TAG_CTL;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, ctl_fd, &cev) != 0) {
            perror("vwake: epoll_ctl(ctl)");
            close(epfd);
            if (rt_srv_fd >= 0) close(rt_srv_fd);
            close(ctl_fd);
            (void)unlink(ctl_sock_path);
            close(srv_fd);
            return 1;
        }
    }
    if (rt_srv_fd >= 0) {
        struct epoll_event rev;
        rev.events = EPOLLIN;
        rev.data.u64 = TAG_REATTACH;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, rt_srv_fd, &rev) != 0) {
            perror("vwake: epoll_ctl(reattach)");
            close(epfd);
            close(rt_srv_fd);
            if (ctl_fd >= 0) { close(ctl_fd); (void)unlink(ctl_sock_path); }
            close(srv_fd);
            return 1;
        }
    }

    uint64_t idle_ms = (idle_sec > 0.0) ? (uint64_t)(idle_sec * 1000.0) : 0ULL;
    uint64_t idle_freeze_ms = (idle_freeze_sec > 0.0) ? (uint64_t)(idle_freeze_sec * 1000.0) : 0ULL;
    uint64_t ready_ms = (ready_timeout_sec > 0.5) ? (uint64_t)(ready_timeout_sec * 1000.0) : 5000ULL;
    uint64_t hold_timeout_ms = (hold_timeout_sec <= 0.0)
                                   ? 0ULL
                                   : ((hold_timeout_sec > 1.0) ? (uint64_t)(hold_timeout_sec * 1000.0) : 1000ULL);
    pid_t child_pid = -1;
    int waking = 0;
    int wake_attempt = 0;
    int wake_had_reattach = 0;
    int was_frozen_wake = 0;
    int has_frozen_img = 0;
    enum freeze_state freeze_st = FREEZE_IDLE;
    int freeze_attempt = 0;
    uint64_t freeze_started_ms = 0;
    uint64_t freeze_attempt_deadline_ms = 0;
    uint64_t freeze_backoff_until_ms = 0;
    unsigned int auto_freezes = 0;
    uint64_t wake_started_ms = 0;
    uint64_t wake_deadline_ms = 0;
    uint64_t wake_next_probe_ms = 0;
    uint64_t last_activity_ms = mono_ms();
    uint64_t last_net_activity_ms = last_activity_ms;
    uint64_t last_cpu_activity_ms = last_activity_ms;
    uint64_t last_io_activity_ms = last_activity_ms;
    uint64_t next_tree_sample_ms = 0;
    struct tree_sample prev_tree;
    memset(&prev_tree, 0, sizeof(prev_tree));
    int tree_samples = 0;
    uint64_t last_cpu_delta = 0;
    uint64_t last_io_delta = 0;
    int last_tree_procs = 0;
    unsigned int wakes = 0;

    char idle_img_tmp[PATH_MAX];
    char ckpt_done_path[PATH_MAX];
    idle_img_tmp[0] = '\0';
    ckpt_done_path[0] = '\0';
    if (idle_freeze_ms > 0) {
        if (snprintf(idle_img_tmp, sizeof(idle_img_tmp), "%s.tmp.%d", idle_freeze_img, (int)getpid()) >= (int)sizeof(idle_img_tmp) ||
            snprintf(ckpt_done_path, sizeof(ckpt_done_path), "%s.done", idle_freeze_ctl) >= (int)sizeof(ckpt_done_path)) {
            fprintf(stderr, "vwake: --idle-freeze path too long\n");
            close(epfd);
            if (rt_srv_fd >= 0) close(rt_srv_fd);
            if (ctl_fd >= 0) { close(ctl_fd); (void)unlink(ctl_sock_path); }
            close(srv_fd);
            return 1;
        }
        (void)unlink(idle_img_tmp);
    }

    fprintf(stdout,
            "[vwake] Native C Scale-to-Zero proxy listening on %s:%d -> 127.0.0.1:%d "
            "(name='%s', idle=%.1fs, idle_freeze=%.1fs, reattach=%u, currently 0 B RAM)\n",
            host, listen_port, backend_port, cname, idle_sec, idle_freeze_sec, (unsigned)reattach_port);
    fflush(stdout);

    struct epoll_event evs[64];
    while (!g_stop) {
        int ep_wait_ms = waking ? 25 : (freeze_st == FREEZE_WAIT_DONE ? 10 : (idle_freeze_ms > 0 ? 100 : 200));
        int nfds = epoll_wait(epfd, evs, 64, ep_wait_ms);
        uint64_t now = mono_ms();
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nfds; i++) {
            uint64_t tag = evs[i].data.u64;
            if (tag == TAG_SRV) {
                for (;;) {
                    int cli_fd = accept(srv_fd, NULL, NULL);
                    if (cli_fd < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        break;
                    }
                    set_nonblock_cloexec(cli_fd);
                    enable_client_keepalive(cli_fd);
                    uint64_t t_acc = mono_ms();
                    last_activity_ms = t_acc;
                    last_net_activity_ms = t_acc;
                    int slot = -1;
                    for (int s = 0; s < MAX_CONNS; s++) {
                        if (!g_conns[s].active) { slot = s; break; }
                    }
                    if (slot < 0) {
                        send_502(cli_fd, "vwake: max connections reached\n");
                        close(cli_fd);
                        continue;
                    }

                    // Check if existing child died between connections
                    if (child_pid > 0 && !waking && freeze_st == FREEZE_IDLE) {
                        int st = 0;
                        pid_t w = waitpid(child_pid, &st, WNOHANG);
                        if (w == child_pid || kill(child_pid, 0) != 0) child_pid = -1;
                    }

                    struct wake_conn *c = &g_conns[slot];
                    memset(c, 0, sizeof(*c));
                    c->active = 1;
                    c->cli_fd = cli_fd;
                    c->be_fd = -1;
                    c->conn_id = g_next_conn_id++;
                    c->hold_token = rand_u64();
                    c->created_ms = t_acc;
                    c->last_io_ms = t_acc;
                    g_active_conns++;

                    if (child_pid <= 0 || waking || freeze_st != FREEZE_IDLE) {
                        // Non-blocking async cold/warm wake: buffer client without stalling epoll loop!
                        c->waiting_wake = 1;
                        struct epoll_event cev;
                        cev.events = EPOLLIN | EPOLLRDHUP;
                        cev.data.u64 = ((uint64_t)slot << 1) | 0ULL;
                        if (epoll_ctl(epfd, EPOLL_CTL_ADD, cli_fd, &cev) != 0) {
                            conn_close(epfd, slot);
                            continue;
                        }
                        c->cli_in_ep = 1;
                        if (!waking && freeze_st == FREEZE_IDLE) {
                            char **argv_to_run = (has_frozen_img && restore_argv) ? restore_argv : cmd_argv;
                            child_pid = spawn_child_once(argv_to_run, log_path);
                            if (child_pid < 0) {
                                send_502(cli_fd, "vwake: failed to spawn container backend\n");
                                conn_close(epfd, slot);
                                continue;
                            }
                            waking = 1;
                            wake_attempt = 0;
                            was_frozen_wake = has_frozen_img;
                            wake_had_reattach = 0;
                            for (int s2 = 0; s2 < MAX_CONNS; s2++) {
                                if (g_conns[s2].active && g_conns[s2].waiting_reattach) {
                                    wake_had_reattach = 1;
                                    break;
                                }
                            }
                            wake_started_ms = t_acc;
                            wake_deadline_ms = t_acc + ready_ms;
                            wake_next_probe_ms = t_acc;
                            tree_samples = 0;
                        }
                        continue;
                    }

                    (void)connect_conn_backend(epfd, slot, (uint16_t)backend_port);
                }
            } else if (tag == TAG_CTL) {
                const char *st_label = waking ? "WAKING"
                                       : (freeze_st == FREEZE_WAIT_DONE ? "FREEZING"
                                          : (child_pid > 0 ? "RUNNING" : (has_frozen_img ? "FROZEN" : "ASLEEP")));
                struct vwake_status_info sinfo = {
                    .state = st_label,
                    .freezes = auto_freezes,
                    .wakes = wakes,
                    .tree_procs = (child_pid > 0) ? last_tree_procs : 0,
                    .cpu_delta = last_cpu_delta,
                    .io_delta = last_io_delta,
                };
                handle_ctl_accept(epfd, ctl_fd, (uint16_t)backend_port, reattach_port, child_pid, &sinfo);
            } else if (tag == TAG_REATTACH) {
                handle_reattach_accept(epfd, rt_srv_fd);
            } else if ((tag & TAG_RT_BASE) == TAG_RT_BASE) {
                int ridx = (int)(tag & 0xFFFFFFFFULL);
                if (ridx >= 0 && ridx < MAX_CONNS) {
                    handle_reattach_io(epfd, ridx, reattach_port, evs[i].events);
                    last_net_activity_ms = mono_ms();
                }
            } else {
                int idx = (int)(tag >> 1);
                int is_be = (int)(tag & 1ULL);
                if (idx >= 0 && idx < MAX_CONNS) {
                    int io_happened = 0;
                    (void)handle_conn_event(epfd, idx, is_be, evs[i].events, (uint16_t)backend_port, &io_happened);
                    if (io_happened) {
                        uint64_t tio = mono_ms();
                        last_activity_ms = tio;
                        last_net_activity_ms = tio;
                    }
                    // If a held TCP connection receives new client payload while auto-frozen (0 procs), wake immediately!
                    struct wake_conn *hc = &g_conns[idx];
                    if (idle_freeze_ms > 0 && has_frozen_img &&
                        !is_be && hc->active && hc->waiting_reattach &&
                        child_pid <= 0 && !waking && freeze_st == FREEZE_IDLE &&
                        (hc->c2b_len > hc->c2b_off || hc->cli_eof)) {
                        char **argv_to_run = (has_frozen_img && restore_argv) ? restore_argv : cmd_argv;
                        child_pid = spawn_child_once(argv_to_run, log_path);
                        if (child_pid < 0) {
                            send_502(hc->cli_fd, "vwake: failed to wake frozen container\n");
                            conn_close(epfd, idx);
                        } else {
                            uint64_t tw = mono_ms();
                            waking = 1;
                            wake_attempt = 0;
                            was_frozen_wake = has_frozen_img;
                            wake_had_reattach = 1;
                            wake_started_ms = tw;
                            wake_deadline_ms = tw + ready_ms;
                            wake_next_probe_ms = tw;
                            tree_samples = 0;
                        }
                    }
                }
            }
        }

        // Non-blocking async cold/warm-wake progression tick
        now = mono_ms();
        if (waking) {
            int wake_failed = 0;
            int wake_ready = 0;
            int n_wait_wake = 0;
            int n_wait_reattach = 0;
            for (int s = 0; s < MAX_CONNS; s++) {
                if (!g_conns[s].active) continue;
                if (g_conns[s].waiting_wake) n_wait_wake++;
                if (g_conns[s].waiting_reattach) n_wait_reattach++;
            }

            if (child_pid > 0) {
                int wst = 0;
                pid_t w = waitpid(child_pid, &wst, WNOHANG);
                if (w == child_pid) {
                    child_pid = -1;
                    if (WIFEXITED(wst) && WEXITSTATUS(wst) == EX_TEMPFAIL && wake_attempt < 7) {
                        wake_attempt++;
                        char **argv_to_run = (has_frozen_img && restore_argv) ? restore_argv : cmd_argv;
                        child_pid = spawn_child_once(argv_to_run, log_path);
                        if (child_pid < 0) wake_failed = 1;
                        else {
                            wake_deadline_ms = now + ready_ms;
                            wake_next_probe_ms = now;
                        }
                    } else {
                        fprintf(stderr, "[vwake] child exited prematurely (status=%d)\n",
                                WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst));
                        wake_failed = 1;
                    }
                }
            } else {
                wake_failed = 1;
            }

            if (!wake_failed) {
                if (wake_had_reattach && n_wait_reattach == 0 && n_wait_wake == 0) {
                    // Held sockets already completed VWH1 reattach and no new connections await backend_port
                    wake_ready = 1;
                } else if (n_wait_reattach == 0 && now >= wake_next_probe_ms) {
                    wake_ready = (health_path && health_path[0])
                                     ? probe_backend_http((uint16_t)backend_port, health_path, 80)
                                     : probe_backend_tcp((uint16_t)backend_port, 15);
                    wake_next_probe_ms = mono_ms() + ((health_path && health_path[0]) ? 25ULL : 10ULL);
                }
            }

            if (wake_ready) {
                waking = 0;
                wakes++;
                uint64_t tw_done = mono_ms();
                last_activity_ms = tw_done;
                last_net_activity_ms = tw_done;
                last_cpu_activity_ms = tw_done;
                last_io_activity_ms = tw_done;
                tree_samples = 0;
                next_tree_sample_ms = tw_done + (uint64_t)idle_freeze_sample_ms;
                fprintf(stdout, "[vwake] %s WAKE '%s' from 0 B RAM in %.1f ms (pid=%d, wakes=%u)\n",
                        was_frozen_wake ? "WARM" : "COLD",
                        cname, (double)(tw_done - wake_started_ms), (int)child_pid, wakes);
                fflush(stdout);
                for (int s = 0; s < MAX_CONNS; s++) {
                    struct wake_conn *c = &g_conns[s];
                    if (!c->active || !c->waiting_wake) continue;
                    c->waiting_wake = 0;
                    (void)connect_conn_backend(epfd, s, (uint16_t)backend_port);
                }
            } else if (wake_failed || now >= wake_deadline_ms) {
                if (!wake_failed) {
                    sleep_child(&child_pid, cname, "wake-timeout");
                    fprintf(stderr, "[vwake] backend 127.0.0.1:%u did not accept within %llu ms\n",
                            (unsigned)backend_port, (unsigned long long)ready_ms);
                }
                if (was_frozen_wake) {
                    has_frozen_img = 0;
                    was_frozen_wake = 0;
                    if (idle_freeze_ms > 0 && idle_freeze_img) (void)unlink(idle_freeze_img);
                }
                waking = 0;
                for (int s = 0; s < MAX_CONNS; s++) {
                    if (g_conns[s].active && (g_conns[s].waiting_wake || g_conns[s].waiting_reattach)) {
                        if (g_conns[s].waiting_wake) {
                            send_502(g_conns[s].cli_fd, "vwake: failed to wake container backend\n");
                        }
                        conn_close(epfd, s);
                    }
                }
            }
        }

        // Reap any dead child proactively
        if (child_pid > 0 && !waking && freeze_st == FREEZE_IDLE) {
            int wst = 0;
            pid_t w = waitpid(child_pid, &wst, WNOHANG);
            if (w == child_pid) {
                child_pid = -1;
                last_tree_procs = 0;
            }
        }

        // Exp #12: Auto-Freeze checkpoint handshake polling (FREEZE_WAIT_DONE)
        now = mono_ms();
        if (freeze_st == FREEZE_WAIT_DONE) {
            int child_dead = 0;
            if (child_pid > 0) {
                int wst = 0;
                pid_t w = waitpid(child_pid, &wst, WNOHANG);
                if (w == child_pid) {
                    child_pid = -1;
                    child_dead = 1;
                }
            } else {
                child_dead = 1;
            }

            char done_line[256];
            done_line[0] = '\0';
            int have_done = 0;
            int dfd = open(ckpt_done_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd >= 0) {
                ssize_t dn = read(dfd, done_line, sizeof(done_line) - 1);
                close(dfd);
                if (dn > 0) {
                    done_line[dn] = '\0';
                    have_done = 1;
                    (void)unlink(ckpt_done_path);
                }
            }

            if (have_done && strncmp(done_line, "OK", 2) == 0) {
                struct stat ist;
                if (stat(idle_img_tmp, &ist) == 0 && ist.st_size > 0 &&
                    rename(idle_img_tmp, idle_freeze_img) == 0) {
                    kill_frozen_child(&child_pid);
                    int held_cnt = 0;
                    for (int s = 0; s < MAX_CONNS; s++) {
                        struct wake_conn *c = &g_conns[s];
                        if (!c->active) continue;
                        if (c->hold_paused) {
                            c->hold_paused = 0;
                            if (!c->waiting_wake) {
                                conn_detach_be_for_hold(epfd, s);
                                held_cnt++;
                            }
                        } else if (c->waiting_reattach) {
                            held_cnt++;
                        }
                    }
                    g_hold_paused = 0;
                    has_frozen_img = 1;
                    freeze_st = FREEZE_IDLE;
                    auto_freezes++;
                    tree_samples = 0;
                    last_tree_procs = 0;
                    last_cpu_delta = 0;
                    last_io_delta = 0;
                    fprintf(stdout,
                            "[vwake] AUTO-FROZEN '%s' -> 0 procs / 0 B RAM in %.1f ms (held=%d, freezes=%u)\n",
                            cname, (double)(now - freeze_started_ms), held_cnt, auto_freezes);
                    fflush(stdout);

                    // If new traffic or held payload arrived mid-checkpoint, immediately wake!
                    int need_immediate_wake = 0;
                    int has_held_reattach = 0;
                    for (int s = 0; s < MAX_CONNS; s++) {
                        struct wake_conn *c = &g_conns[s];
                        if (!c->active) continue;
                        if (c->waiting_reattach) has_held_reattach = 1;
                        if (c->waiting_wake || (c->waiting_reattach && (c->c2b_len > c->c2b_off || c->cli_eof))) {
                            need_immediate_wake = 1;
                        }
                    }
                    if (need_immediate_wake) {
                        char **argv_to_run = restore_argv ? restore_argv : cmd_argv;
                        child_pid = spawn_child_once(argv_to_run, log_path);
                        if (child_pid < 0) {
                            for (int s = 0; s < MAX_CONNS; s++) {
                                if (g_conns[s].active && (g_conns[s].waiting_wake || g_conns[s].waiting_reattach)) {
                                    if (g_conns[s].waiting_wake) send_502(g_conns[s].cli_fd, "vwake: wake spawn failed\n");
                                    conn_close(epfd, s);
                                }
                            }
                        } else {
                            waking = 1;
                            wake_attempt = 0;
                            was_frozen_wake = 1;
                            wake_had_reattach = has_held_reattach;
                            wake_started_ms = now;
                            wake_deadline_ms = now + ready_ms;
                            wake_next_probe_ms = now;
                        }
                    }
                } else {
                    abort_freeze_and_flush_waiters(epfd, child_pid, backend_port, idle_img_tmp, NULL,
                                                   idle_freeze_ms, now, &freeze_st, &freeze_backoff_until_ms);
                }
            } else if (have_done && strncmp(done_line, "RETRY", 5) == 0 && freeze_attempt < 24 && !child_dead) {
                freeze_attempt++;
                int hold_indices[MAX_CONNS];
                int hcnt = pause_active_conns(epfd, (uint16_t)backend_port, hold_indices, MAX_CONNS);
                if (write_idle_ckpt_ctl(idle_freeze_ctl, ckpt_done_path, idle_img_tmp, reattach_port, hold_indices, hcnt) == 0 &&
                    kill(child_pid, VROOT_CKPT_SIG) == 0) {
                    freeze_attempt_deadline_ms = now + 2500ULL;
                } else {
                    abort_freeze_and_flush_waiters(epfd, child_pid, backend_port, idle_img_tmp, ckpt_done_path,
                                                   idle_freeze_ms, now, &freeze_st, &freeze_backoff_until_ms);
                }
            } else if (have_done || child_dead || now >= freeze_attempt_deadline_ms) {
                fprintf(stderr, "[vwake] auto-freeze aborted (status='%s', child_dead=%d)\n",
                        have_done ? done_line : (child_dead ? "DEAD" : "TIMEOUT"), child_dead);
                abort_freeze_and_flush_waiters(epfd, child_pid, backend_port, idle_img_tmp, ckpt_done_path,
                                               idle_freeze_ms, now, &freeze_st, &freeze_backoff_until_ms);
            }
        }

        // Exp #12: Dual-signal /proc tree CPU + I/O sampling & auto-freeze trigger
        if (idle_freeze_ms > 0 && child_pid > 0 && !waking && freeze_st == FREEZE_IDLE) {
            if (now >= next_tree_sample_ms) {
                struct tree_sample cur;
                sample_proc_tree(child_pid, &cur);
                next_tree_sample_ms = now + (uint64_t)idle_freeze_sample_ms;
                if (cur.alive) {
                    last_tree_procs = cur.proc_count;
                    if (tree_samples == 0) {
                        prev_tree = cur;
                        tree_samples = 1;
                        last_cpu_delta = 0;
                        last_io_delta = 0;
                    } else {
                        uint64_t cpu_d = (cur.cpu_ticks > prev_tree.cpu_ticks)
                                             ? (cur.cpu_ticks - prev_tree.cpu_ticks)
                                             : 0ULL;
                        uint64_t io_d = (cur.io_readable && prev_tree.io_readable && cur.io_bytes > prev_tree.io_bytes)
                                            ? (cur.io_bytes - prev_tree.io_bytes)
                                            : 0ULL;
                        last_cpu_delta = cpu_d;
                        last_io_delta = io_d;
                        if (cpu_d > (uint64_t)idle_freeze_cpu_ticks || cur.proc_count != prev_tree.proc_count) {
                            last_cpu_activity_ms = now;
                        }
                        if (idle_freeze_io_bytes >= 0 && cur.io_readable && io_d > (uint64_t)idle_freeze_io_bytes) {
                            last_io_activity_ms = now;
                        }
                        prev_tree = cur;
                        tree_samples++;
                    }
                }
            }

            if (!g_hold_paused && tree_samples >= 2 && now >= freeze_backoff_until_ms &&
                now >= last_net_activity_ms && (now - last_net_activity_ms) >= idle_freeze_ms &&
                now >= last_cpu_activity_ms && (now - last_cpu_activity_ms) >= idle_freeze_ms &&
                now >= last_io_activity_ms && (now - last_io_activity_ms) >= idle_freeze_ms) {
                int busy_conn_state = 0;
                for (int s = 0; s < MAX_CONNS; s++) {
                    if (g_conns[s].active &&
                        (g_conns[s].be_connecting || g_conns[s].waiting_wake || g_conns[s].waiting_reattach)) {
                        busy_conn_state = 1;
                        break;
                    }
                }
                if (!busy_conn_state) {
                    int hold_indices[MAX_CONNS];
                    int hcnt = pause_active_conns(epfd, (uint16_t)backend_port, hold_indices, MAX_CONNS);
                    if (write_idle_ckpt_ctl(idle_freeze_ctl, ckpt_done_path, idle_img_tmp, reattach_port, hold_indices, hcnt) == 0 &&
                        kill(child_pid, VROOT_CKPT_SIG) == 0) {
                        freeze_st = FREEZE_WAIT_DONE;
                        freeze_attempt = 0;
                        freeze_started_ms = now;
                        freeze_attempt_deadline_ms = now + 2500ULL;
                    } else {
                        abort_freeze_and_flush_waiters(epfd, child_pid, backend_port, idle_img_tmp, NULL,
                                                       idle_freeze_ms, now, &freeze_st, &freeze_backoff_until_ms);
                    }
                }
            }
        }

        // Evict stale incomplete reattach handshakes (> 5s)
        for (int i = 0; i < MAX_CONNS; i++) {
            if (g_reattach[i].active && now >= g_reattach[i].created_ms &&
                (now - g_reattach[i].created_ms) >= 5000ULL) {
                reattach_close(epfd, i);
            }
        }

        // H4.2 + Anti-Scan: Evict silent zero-byte scanners after 5s, held sockets after hold_timeout_ms,
        // and stalled active sockets after conn_idle_ms!
        uint64_t conn_idle_ms = (idle_ms > 0) ? (idle_ms < 5000ULL ? 5000ULL : idle_ms) : 300000ULL;
        if (idle_freeze_ms > 0) {
            conn_idle_ms = (hold_timeout_ms > 0) ? (idle_freeze_ms + hold_timeout_ms) : 0ULL;
        }
        for (int s = 0; s < MAX_CONNS; s++) {
            struct wake_conn *c = &g_conns[s];
            if (!c->active || c->waiting_wake) continue;
            if (c->waiting_reattach || c->hold_paused) {
                uint64_t ref_ms = c->waiting_reattach ? c->hold_started_ms : c->last_io_ms;
                if (hold_timeout_ms > 0 && now >= ref_ms && (now - ref_ms) >= hold_timeout_ms) {
                    conn_close(epfd, s);
                }
                continue;
            }
            if ((c->bytes_rx == 0 && now >= c->created_ms && (now - c->created_ms) >= 5000ULL) ||
                (conn_idle_ms > 0 && now >= c->last_io_ms && (now - c->last_io_ms) >= conn_idle_ms)) {
                conn_close(epfd, s);
            }
        }

        // Idle scale-to-zero check (skip when --idle-freeze handles stateful freezes or active conns exist)
        if (idle_freeze_ms == 0 && child_pid > 0 && !waking && g_active_conns == 0 && idle_ms > 0 &&
            (now >= last_activity_ms) && (now - last_activity_ms >= idle_ms)) {
            char rbuf[48];
            snprintf(rbuf, sizeof(rbuf), "%.1fs idle", idle_sec);
            sleep_child(&child_pid, cname, rbuf);
        }
    }

    for (int i = 0; i < MAX_CONNS; i++) {
        if (g_reattach[i].active) reattach_close(epfd, i);
        if (g_conns[i].active) conn_close(epfd, i);
    }
    close(epfd);
    if (rt_srv_fd >= 0) close(rt_srv_fd);
    if (ctl_fd >= 0) {
        close(ctl_fd);
        (void)unlink(ctl_sock_path);
    }
    close(srv_fd);
    if (child_pid > 0) {
        sleep_child(&child_pid, cname, "shutdown");
    }
    return 0;
}
