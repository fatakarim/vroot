// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// vwake: Tiny native C Scale-to-Zero TCP/HTTP holding proxy (< 1 MB RSS).
// Holds the external listening socket while the container is asleep (0 B RAM / 0 B VRAM),
// wakes `vroot` directly via fork()+execv() on the first incoming connection (0 Python startup),
// proxies bidirectional traffic via non-blocking epoll, and scales back to 0 B RAM after idle.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONNS   128
#define BUF_SZ      16384
#define EX_TEMPFAIL 75

struct wake_conn {
    int active;
    int waiting_wake;
    int cli_fd;
    int be_fd;
    int cli_in_ep;
    int be_in_ep;
    int be_connecting;
    int cli_eof;
    int be_eof;
    uint64_t created_ms;
    uint64_t last_io_ms;
    uint64_t bytes_rx;
    uint8_t c2b[BUF_SZ];
    size_t c2b_off;
    size_t c2b_len;
    uint8_t b2c[BUF_SZ];
    size_t b2c_off;
    size_t b2c_len;
};

static volatile sig_atomic_t g_stop = 0;
static struct wake_conn g_conns[MAX_CONNS];
static int g_active_conns = 0;

static void on_term_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int set_nonblock_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return 0;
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
            if (c->c2b_len > c->c2b_off) ev.events |= EPOLLOUT;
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
    c->active = 0;
    if (g_active_conns > 0) g_active_conns--;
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

static int handle_conn_event(int epfd, int idx, int is_be, uint32_t events) {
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
        made_progress = 1;
    }

    if (events & EPOLLERR) {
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
        if (c->waiting_wake) {
            if (made_progress) c->last_io_ms = mono_ms();
            if (c->cli_eof && c->c2b_len == 0) {
                // Silent port-scanner disconnected before container finished waking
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
        // Also immediately try flushing c2b -> backend if connected
        if (c->be_fd >= 0 && !c->be_connecting && c->c2b_len > c->c2b_off) {
            if (flush_buf(c->be_fd, c->c2b, &c->c2b_off, &c->c2b_len, &made_progress) < 0) {
                conn_close(epfd, idx);
                return 1;
            }
        }
    } else {
        // Backend readable -> b2c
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
                conn_close(epfd, idx);
                return 1;
            }
        }
        // Flush c2b -> backend
        if (!c->be_connecting && c->c2b_len > c->c2b_off) {
            if (flush_buf(c->be_fd, c->c2b, &c->c2b_off, &c->c2b_len, &made_progress) < 0) {
                conn_close(epfd, idx);
                return 1;
            }
        }
        // Immediately try flushing b2c -> client
        if (c->b2c_len > c->b2c_off) {
            if (flush_buf(c->cli_fd, c->b2c, &c->b2c_off, &c->b2c_len, &made_progress) < 0) {
                conn_close(epfd, idx);
                return 1;
            }
        }
    }
    if (made_progress) c->last_io_ms = mono_ms();

    if (c->cli_eof && c->c2b_len == c->c2b_off && c->be_fd >= 0 && !c->be_connecting) {
        (void)shutdown(c->be_fd, SHUT_WR);
    }
    if (c->be_eof && c->b2c_len == c->b2c_off) {
        (void)shutdown(c->cli_fd, SHUT_WR);
    }
    if ((c->cli_eof && c->be_eof && c->c2b_len == c->c2b_off && c->b2c_len == c->b2c_off) ||
        (c->be_eof && c->b2c_len == c->b2c_off && (events & EPOLLHUP))) {
        conn_close(epfd, idx);
        return 1;
    }
    conn_update_epoll(epfd, idx);
    return made_progress;
}

static void print_usage(FILE *out) {
    fprintf(out,
            "Usage: vwake --port <PORT> --backend-port <PORT> [options] -- <vroot_cmd...>\n"
            "Native C Scale-to-Zero TCP/HTTP holding proxy (< 1 MB RSS, 0 Python overhead).\n\n"
            "Options:\n"
            "  --host <ADDR>           Bind address (default: 127.0.0.1)\n"
            "  --port <PORT>           External listening port (required)\n"
            "  --backend-port <PORT>   Container backend port on 127.0.0.1 (required)\n"
            "  --idle <SECONDS>        Idle seconds before scaling to 0 B RAM (default: 30, 0=never)\n"
            "  --ready-timeout <SEC>   Max seconds to wait for backend after wake (default: 15)\n"
            "  --health-path <PATH>    Wait for HTTP 2xx on GET <PATH> before forwarding (e.g. /health)\n"
            "  --name <NAME>           Container label for logs (default: container)\n"
            "  --log <PATH>            Redirect container stdout/stderr to file\n"
            "  -h, --help              Show this help\n");
}

int main(int argc, char **argv) {
    const char *host = "127.0.0.1";
    int listen_port = 0;
    int backend_port = 0;
    double idle_sec = 30.0;
    double ready_timeout_sec = 15.0;
    const char *cname = "container";
    const char *log_path = NULL;
    const char *health_path = NULL;
    char **cmd_argv = NULL;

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
        } else if (strcmp(argv[i], "--ready-timeout") == 0 && i + 1 < argc) {
            ready_timeout_sec = atof(argv[++i]);
        } else if (strcmp(argv[i], "--health-path") == 0 && i + 1 < argc) {
            health_path = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            cname = argv[++i];
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            log_path = argv[++i];
        } else if (strcmp(argv[i], "--") == 0) {
            if (i + 1 < argc) cmd_argv = &argv[i + 1];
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

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        perror("vwake: epoll_create1");
        close(srv_fd);
        return 1;
    }
    struct epoll_event sev;
    sev.events = EPOLLIN;
    sev.data.u64 = UINT64_MAX;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, srv_fd, &sev) != 0) {
        perror("vwake: epoll_ctl(srv)");
        close(epfd);
        close(srv_fd);
        return 1;
    }

    uint64_t idle_ms = (idle_sec > 0.0) ? (uint64_t)(idle_sec * 1000.0) : 0ULL;
    uint64_t ready_ms = (ready_timeout_sec > 0.5) ? (uint64_t)(ready_timeout_sec * 1000.0) : 5000ULL;
    pid_t child_pid = -1;
    int waking = 0;
    int wake_attempt = 0;
    uint64_t wake_started_ms = 0;
    uint64_t wake_deadline_ms = 0;
    uint64_t wake_next_probe_ms = 0;
    uint64_t last_activity_ms = mono_ms();
    unsigned int wakes = 0;

    fprintf(stdout,
            "[vwake] Native C Scale-to-Zero proxy listening on %s:%d -> 127.0.0.1:%d "
            "(name='%s', idle=%.1fs, currently 0 B RAM)\n",
            host, listen_port, backend_port, cname, idle_sec);
    fflush(stdout);

    struct epoll_event evs[64];
    while (!g_stop) {
        int nfds = epoll_wait(epfd, evs, 64, waking ? 25 : 200);
        uint64_t now = mono_ms();
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nfds; i++) {
            if (evs[i].data.u64 == UINT64_MAX) {
                for (;;) {
                    int cli_fd = accept(srv_fd, NULL, NULL);
                    if (cli_fd < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        break;
                    }
                    set_nonblock_cloexec(cli_fd);
                    last_activity_ms = mono_ms();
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
                    if (child_pid > 0 && !waking) {
                        int st = 0;
                        pid_t w = waitpid(child_pid, &st, WNOHANG);
                        if (w == child_pid || kill(child_pid, 0) != 0) child_pid = -1;
                    }

                    struct wake_conn *c = &g_conns[slot];
                    memset(c, 0, sizeof(*c));
                    c->active = 1;
                    c->cli_fd = cli_fd;
                    c->be_fd = -1;
                    c->created_ms = mono_ms();
                    c->last_io_ms = c->created_ms;
                    g_active_conns++;

                    if (child_pid <= 0 || waking) {
                        // Non-blocking async cold-wake: buffer client without stalling epoll loop!
                        c->waiting_wake = 1;
                        struct epoll_event cev;
                        cev.events = EPOLLIN | EPOLLRDHUP;
                        cev.data.u64 = ((uint64_t)slot << 1) | 0ULL;
                        if (epoll_ctl(epfd, EPOLL_CTL_ADD, cli_fd, &cev) != 0) {
                            conn_close(epfd, slot);
                            continue;
                        }
                        c->cli_in_ep = 1;
                        if (!waking) {
                            child_pid = spawn_child_once(cmd_argv, log_path);
                            if (child_pid < 0) {
                                send_502(cli_fd, "vwake: failed to spawn container backend\n");
                                conn_close(epfd, slot);
                                continue;
                            }
                            waking = 1;
                            wake_attempt = 0;
                            wake_started_ms = mono_ms();
                            wake_deadline_ms = wake_started_ms + ready_ms;
                            wake_next_probe_ms = wake_started_ms;
                        }
                        continue;
                    }

                    int be_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    if (be_fd < 0) {
                        send_502(cli_fd, "vwake: backend socket error\n");
                        conn_close(epfd, slot);
                        continue;
                    }
                    set_nonblock_cloexec(be_fd);
                    struct sockaddr_in baddr;
                    memset(&baddr, 0, sizeof(baddr));
                    baddr.sin_family = AF_INET;
                    baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    baddr.sin_port = htons((uint16_t)backend_port);
                    int crc = connect(be_fd, (struct sockaddr *)&baddr, sizeof(baddr));
                    int connecting = 0;
                    if (crc < 0) {
                        if (errno == EINPROGRESS) {
                            connecting = 1;
                        } else {
                            send_502(cli_fd, "vwake: backend connect refused\n");
                            close(be_fd);
                            conn_close(epfd, slot);
                            continue;
                        }
                    }
                    c->be_fd = be_fd;
                    c->be_connecting = connecting;

                    struct epoll_event cev, bev;
                    cev.events = EPOLLIN | EPOLLRDHUP;
                    cev.data.u64 = ((uint64_t)slot << 1) | 0ULL;
                    bev.events = (connecting ? EPOLLOUT : EPOLLIN) | EPOLLRDHUP;
                    bev.data.u64 = ((uint64_t)slot << 1) | 1ULL;
                    if (epoll_ctl(epfd, EPOLL_CTL_ADD, cli_fd, &cev) != 0 ||
                        epoll_ctl(epfd, EPOLL_CTL_ADD, be_fd, &bev) != 0) {
                        conn_close(epfd, slot);
                    } else {
                        c->cli_in_ep = 1;
                        c->be_in_ep = 1;
                    }
                }
            } else {
                int idx = (int)(evs[i].data.u64 >> 1);
                int is_be = (int)(evs[i].data.u64 & 1ULL);
                if (idx >= 0 && idx < MAX_CONNS) {
                    if (handle_conn_event(epfd, idx, is_be, evs[i].events)) {
                        last_activity_ms = mono_ms();
                    }
                }
            }
        }

        // Non-blocking async cold-wake progression tick
        now = mono_ms();
        if (waking) {
            int wake_failed = 0;
            int wake_ready = 0;
            if (child_pid > 0) {
                int wst = 0;
                pid_t w = waitpid(child_pid, &wst, WNOHANG);
                if (w == child_pid) {
                    child_pid = -1;
                    if (WIFEXITED(wst) && WEXITSTATUS(wst) == EX_TEMPFAIL && wake_attempt < 7) {
                        wake_attempt++;
                        child_pid = spawn_child_once(cmd_argv, log_path);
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

            if (!wake_failed && now >= wake_next_probe_ms) {
                wake_ready = (health_path && health_path[0])
                                 ? probe_backend_http((uint16_t)backend_port, health_path, 80)
                                 : probe_backend_tcp((uint16_t)backend_port, 15);
                wake_next_probe_ms = mono_ms() + ((health_path && health_path[0]) ? 25ULL : 10ULL);
            }

            if (wake_ready) {
                waking = 0;
                wakes++;
                last_activity_ms = mono_ms();
                fprintf(stdout, "[vwake] COLD WAKE '%s' from 0 B RAM in %.1f ms (pid=%d, wakes=%u)\n",
                        cname, (double)(last_activity_ms - wake_started_ms), (int)child_pid, wakes);
                fflush(stdout);
                for (int s = 0; s < MAX_CONNS; s++) {
                    struct wake_conn *c = &g_conns[s];
                    if (!c->active || !c->waiting_wake) continue;
                    c->waiting_wake = 0;
                    int be_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    if (be_fd < 0) {
                        send_502(c->cli_fd, "vwake: backend socket error\n");
                        conn_close(epfd, s);
                        continue;
                    }
                    set_nonblock_cloexec(be_fd);
                    struct sockaddr_in baddr;
                    memset(&baddr, 0, sizeof(baddr));
                    baddr.sin_family = AF_INET;
                    baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    baddr.sin_port = htons((uint16_t)backend_port);
                    int crc = connect(be_fd, (struct sockaddr *)&baddr, sizeof(baddr));
                    int connecting = 0;
                    if (crc < 0) {
                        if (errno == EINPROGRESS) connecting = 1;
                        else {
                            send_502(c->cli_fd, "vwake: backend connect refused\n");
                            close(be_fd);
                            conn_close(epfd, s);
                            continue;
                        }
                    }
                    c->be_fd = be_fd;
                    c->be_connecting = connecting;
                    c->last_io_ms = last_activity_ms;
                    struct epoll_event bev;
                    bev.events = (connecting ? EPOLLOUT : (EPOLLIN | (c->c2b_len > c->c2b_off ? EPOLLOUT : 0))) | EPOLLRDHUP;
                    bev.data.u64 = ((uint64_t)s << 1) | 1ULL;
                    if (epoll_ctl(epfd, EPOLL_CTL_ADD, be_fd, &bev) != 0) {
                        conn_close(epfd, s);
                        continue;
                    }
                    c->be_in_ep = 1;
                    if (!connecting && c->c2b_len > c->c2b_off) {
                        int prog = 0;
                        if (flush_buf(be_fd, c->c2b, &c->c2b_off, &c->c2b_len, &prog) < 0) {
                            conn_close(epfd, s);
                            continue;
                        }
                        if (c->cli_eof && c->c2b_len == c->c2b_off) (void)shutdown(be_fd, SHUT_WR);
                    }
                    conn_update_epoll(epfd, s);
                }
            } else if (wake_failed || now >= wake_deadline_ms) {
                if (!wake_failed) {
                    sleep_child(&child_pid, cname, "wake-timeout");
                    fprintf(stderr, "[vwake] backend 127.0.0.1:%u did not accept within %llu ms\n",
                            (unsigned)backend_port, (unsigned long long)ready_ms);
                }
                waking = 0;
                for (int s = 0; s < MAX_CONNS; s++) {
                    if (g_conns[s].active && g_conns[s].waiting_wake) {
                        send_502(g_conns[s].cli_fd, "vwake: failed to wake container backend\n");
                        conn_close(epfd, s);
                    }
                }
            }
        }

        // Reap any dead child proactively
        if (child_pid > 0 && !waking) {
            int wst = 0;
            pid_t w = waitpid(child_pid, &wst, WNOHANG);
            if (w == child_pid) child_pid = -1;
        }

        // H4.2 + Anti-Scan: Evict silent zero-byte scanners after 5s and stalled sockets after conn_idle_ms!
        uint64_t conn_idle_ms = (idle_ms > 0) ? (idle_ms < 5000ULL ? 5000ULL : idle_ms) : 300000ULL;
        for (int s = 0; s < MAX_CONNS; s++) {
            struct wake_conn *c = &g_conns[s];
            if (!c->active || c->waiting_wake) continue;
            if ((c->bytes_rx == 0 && now >= c->created_ms && (now - c->created_ms) >= 5000ULL) ||
                (now >= c->last_io_ms && (now - c->last_io_ms) >= conn_idle_ms)) {
                conn_close(epfd, s);
            }
        }

        // Idle scale-to-zero check
        if (child_pid > 0 && !waking && g_active_conns == 0 && idle_ms > 0 &&
            (now >= last_activity_ms) && (now - last_activity_ms >= idle_ms)) {
            char rbuf[48];
            snprintf(rbuf, sizeof(rbuf), "%.1fs idle", idle_sec);
            sleep_child(&child_pid, cname, rbuf);
        }
    }

    for (int s = 0; s < MAX_CONNS; s++) {
        if (g_conns[s].active) conn_close(epfd, s);
    }
    close(epfd);
    close(srv_fd);
    if (child_pid > 0) {
        sleep_child(&child_pid, cname, "shutdown");
    }
    return 0;
}
