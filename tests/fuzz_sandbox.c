// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// tests/fuzz_sandbox.c - Deterministic Adversarial Fuzz Harness for src/sandbox.c!
// Directly includes src/sandbox.c to fuzz:
//   1. Loopback sockaddr classifier (sup_is_loopback_sockaddr / sup_loopback_connect_allowed)
//      with truncated addrlen, IPv4 127/8, 0.0.0.0, ::1, ::, ::ffff:127.x.x.x, ::ffff:0.0.0.0
//   2. Path boundary & --read-only policy (sandbox_path_allowed / is_under_prefix)
//      with prefix tricks, ../../../../ chains, >PATH_MAX strings, control bytes, /proc/*/mem.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vroot.h"

// Minimal host stubs so src/sandbox.c compiles standalone as a fuzz target
char g_rootfs[MAX_PATH] = "/var/vroot/rootfs";
size_t g_rootfs_len = 17;
char g_upper[MAX_PATH] = "/var/vroot/upper";
size_t g_upper_len = 16;
char g_meta_dir[MAX_PATH] = "/var/vroot/meta";
size_t g_meta_dir_len = 15;
char g_sock_dir[128] = "/tmp";
int g_sock_dir_ephemeral = 0;
char g_ckpt_ctl_path[MAX_PATH] = "";
int g_restore_fd = -1;
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
uintptr_t g_self_lo = 0x5500000000ULL;
uintptr_t g_self_hi = 0x5500100000ULL;
long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_start[1];
char real_svc_end[1];
long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_maps_start[1];
char real_svc_maps_end[1];
long real_svc_ckpt6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_ckpt_start[1];
char real_svc_ckpt_end[1];

#include "../src/sandbox.c"

static uint64_t g_rng = 0x5342585f46555a5aULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static struct sockaddr_storage make_v4(uint32_t ip_h, uint16_t port) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
    s4->sin_family = AF_INET;
    s4->sin_addr.s_addr = htonl(ip_h);
    s4->sin_port = htons(port);
    return ss;
}

static struct sockaddr_storage make_v6(const uint8_t addr[16], uint16_t port) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
    s6->sin6_family = AF_INET6;
    memcpy(s6->sin6_addr.s6_addr, addr, 16);
    s6->sin6_port = htons(port);
    return ss;
}

int main(void) {
    struct sandbox_policy pol;
    memset(&pol, 0, sizeof(pol));
    snprintf(pol.rootfs, sizeof(pol.rootfs), "/var/vroot/rootfs");
    pol.rootfs_len = strlen(pol.rootfs);
    snprintf(pol.upper, sizeof(pol.upper), "/var/vroot/upper");
    pol.upper_len = strlen(pol.upper);
    snprintf(pol.sock_dir, sizeof(pol.sock_dir), "/tmp");
    pol.sock_dir_len = strlen(pol.sock_dir);
    snprintf(pol.binds[0].host_prefix, sizeof(pol.binds[0].host_prefix), "/var/vroot/rw_mnt");
    pol.bind_count = 1;
    pol.root_child_pid = getpid();
    sup_add_port_unique(pol.allow_ports, &pol.allow_port_count, 8080);
    {
        struct sup_bound_endpoint ep = { .port = 19000, .family = AF_INET, .socktype = SOCK_STREAM, .v4_ip = 0x7f000001U };
        sup_add_bound_endpoint(&pol, &ep);
        struct sup_bound_endpoint ep2 = { .port = 19001, .family = AF_INET, .socktype = SOCK_DGRAM, .v4_ip = 0x7f000002U };
        sup_add_bound_endpoint(&pol, &ep2);
    }

    char desc[64];

    // --- 1. Targeted Loopback Classifier Assertions ---
    {
        struct sockaddr_storage ss;
        // Must BLOCK: 127.0.0.1:9000, 127.10.2.3:9000, 0.0.0.0:9000
        ss = make_v4(0x7f000001U, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: 127.0.0.1:9000 allowed\n"); return 1;
        }
        ss = make_v4(0x7f0a0203U, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: 127.10.2.3:9000 allowed\n"); return 1;
        }
        ss = make_v4(0x00000000U, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: 0.0.0.0:9000 allowed\n"); return 1;
        }
        // Must BLOCK: [::1]:9000, [::]:9000, [::ffff:127.0.0.1]:9000, [::ffff:0.0.0.0]:9000
        uint8_t v6_lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        uint8_t v6_any[16] = {0};
        uint8_t v6_m1[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1};
        uint8_t v6_m0[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,0,0,0,0};
        ss = make_v6(v6_lo, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in6), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: [::1]:9000 allowed\n"); return 1;
        }
        ss = make_v6(v6_any, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in6), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: [::]:9000 allowed\n"); return 1;
        }
        ss = make_v6(v6_m1, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in6), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: [::ffff:127.0.0.1]:9000 allowed\n"); return 1;
        }
        ss = make_v6(v6_m0, 9000);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in6), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: [::ffff:0.0.0.0]:9000 allowed\n"); return 1;
        }
        // Must ALLOW: external 8.8.8.8:443, 127.0.0.53:53, allow_ports(8080), bound_ports(19000)
        ss = make_v4(0x08080808U, 443);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 1) {
            fprintf(stderr, "FAIL: 8.8.8.8:443 blocked\n"); return 1;
        }
        ss = make_v4(0x7f000035U, 53);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 1) {
            fprintf(stderr, "FAIL: 127.0.0.53:53 blocked\n"); return 1;
        }
        ss = make_v4(0x7f000001U, 8080);
        if (sup_loopback_connect_allowed(&pol, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 1) {
            fprintf(stderr, "FAIL: allowlisted port 8080 blocked\n"); return 1;
        }
        ss = make_v4(0x7f000001U, 19000);
        if (sup_loopback_connect_allowed_ex(&pol, SOCK_STREAM, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 1) {
            fprintf(stderr, "FAIL: self-bound TCP 127.0.0.1:19000 blocked\n"); return 1;
        }
        // C-03: UDP bind on 127.0.0.2:19001 MUST NOT unlock TCP or 127.0.0.1:19001!
        ss = make_v4(0x7f000001U, 19001);
        if (sup_loopback_connect_allowed_ex(&pol, SOCK_STREAM, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: C-03 UDP 127.0.0.2:19001 leaked TCP 127.0.0.1:19001\n"); return 1;
        }
        ss = make_v4(0x7f000002U, 19001);
        if (sup_loopback_connect_allowed_ex(&pol, SOCK_STREAM, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 0) {
            fprintf(stderr, "FAIL: C-03 UDP 127.0.0.2:19001 leaked TCP 127.0.0.2:19001\n"); return 1;
        }
        if (sup_loopback_connect_allowed_ex(&pol, SOCK_DGRAM, &ss, sizeof(struct sockaddr_in), desc, sizeof(desc)) != 1) {
            fprintf(stderr, "FAIL: exact UDP 127.0.0.2:19001 blocked\n"); return 1;
        }
    }

    // --- 2. 15,000 Random/Truncated Loopback Sockaddr Fuzz Cases ---
    int lb_blocked = 0, lb_allowed = 0;
    for (int it = 0; it < 15000; it++) {
        struct sockaddr_storage ss;
        uint8_t *raw = (uint8_t *)&ss;
        for (size_t i = 0; i < sizeof(ss); i++) raw[i] = (uint8_t)xrand64();
        int fam_pick = (int)(xrand64() % 4);
        if (fam_pick == 0) ss.ss_family = AF_INET;
        else if (fam_pick == 1) ss.ss_family = AF_INET6;
        else if (fam_pick == 2) ss.ss_family = AF_UNIX;
        // Test truncated addrlen (0..sizeof(ss)) to verify ZERO OOB reads under ASan/UBSan!
        size_t alen = (size_t)(xrand64() % (sizeof(ss) + 1));
        int ok = sup_loopback_connect_allowed(&pol, &ss, alen, desc, sizeof(desc));
        if (ok) lb_allowed++;
        else lb_blocked++;
    }

    // --- 3. Targeted Path Boundary & --read-only Assertions ---
    {
        pid_t me = getpid();
        // Prefix boundary attack: /var/vroot/rootfs_evil and /var/vroot/upper_evil MUST be DENIED!
        if (sandbox_path_allowed(&pol, me, "/var/vroot/rootfs_evil/etc/passwd", 0) != 0) {
            fprintf(stderr, "FAIL: rootfs prefix bypass\n"); return 1;
        }
        if (sandbox_path_allowed(&pol, me, "/var/vroot/upper_evil/x", 1) != 0) {
            fprintf(stderr, "FAIL: upper prefix bypass\n"); return 1;
        }
        // Base rootfs write denied when upper active; upper write allowed when !read_only
        if (sandbox_path_allowed(&pol, me, "/var/vroot/rootfs/etc/passwd", 1) != 0) {
            fprintf(stderr, "FAIL: lower rootfs write allowed\n"); return 1;
        }
        if (sandbox_path_allowed(&pol, me, "/var/vroot/upper/file", 1) != 1) {
            fprintf(stderr, "FAIL: upper RW denied\n"); return 1;
        }
        // /proc/<self>/mem, /map_files, /root MUST be DENIED
        char pm[64];
        snprintf(pm, sizeof(pm), "/proc/%d/mem", (int)me);
        if (sandbox_path_allowed(&pol, me, pm, 0) != 0) { fprintf(stderr, "FAIL: /proc/self/mem allowed\n"); return 1; }
        snprintf(pm, sizeof(pm), "/proc/%d/map_files", (int)me);
        if (sandbox_path_allowed(&pol, me, pm, 0) != 0) { fprintf(stderr, "FAIL: /proc/self/map_files allowed\n"); return 1; }
        snprintf(pm, sizeof(pm), "/proc/%d/root", (int)me);
        if (sandbox_path_allowed(&pol, me, pm, 0) != 0) { fprintf(stderr, "FAIL: /proc/self/root allowed\n"); return 1; }

        // --read-only enforcement: upper/ and rootfs/ writes MUST return -EROFS, bind & /dev/null stay RW!
        pol.read_only = 1;
        if (sandbox_path_allowed(&pol, me, "/var/vroot/upper/file", 1) != -EROFS) {
            fprintf(stderr, "FAIL: --read-only upper write did not return -EROFS\n"); return 1;
        }
        if (sandbox_path_allowed(&pol, me, "/var/vroot/rootfs/etc/passwd", 1) != -EROFS) {
            fprintf(stderr, "FAIL: --read-only rootfs write did not return -EROFS\n"); return 1;
        }
        if (sandbox_path_allowed(&pol, me, "/var/vroot/rw_mnt/ok", 1) != 1) {
            fprintf(stderr, "FAIL: --read-only explicit bind write denied\n"); return 1;
        }
        if (sandbox_path_allowed(&pol, me, "/dev/null", 1) != 1) {
            fprintf(stderr, "FAIL: --read-only /dev/null write denied\n"); return 1;
        }

        // --- 3b. Mini-CRIU v6 Supervisor-Mediated One-Shot Checkpoint Window Assertions ---
        snprintf(pol.ckpt_ctl_path, sizeof(pol.ckpt_ctl_path), "/var/vroot/c1/ckpt.ctl");
        snprintf(pol.ckpt_done_path, sizeof(pol.ckpt_done_path), "/var/vroot/c1/ckpt.ctl.done");
        snprintf(pol.ckpt_out_path, sizeof(pol.ckpt_out_path), "/var/vroot/ckpts/s1/ckpt.img");
        uint64_t ck_ip = (uint64_t)(uintptr_t)real_svc_ckpt_start;
        uint64_t ck_lr = (uint64_t)g_self_lo + 0x100ULL;
        pol.ckpt_active = 0;
        pol.ckpt_ctl_used = 0;
        pol.ckpt_out_used = 0;
        int ck = 0;
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl allowed while disarmed\n"); return 1;
        }
        pol.ckpt_active = 1;
        pol.ckpt_ctl_used = 0;
        pol.ckpt_out_used = 0;
        pol.ckpt_armed_ms = sup_now_ms();
        // Caller IP outside real_svc_ckpt_start..end, bad LR, lr==0 under ptrace, missing O_NOFOLLOW/O_CLOEXEC,
        // wrong flags on out, wrong PID, or arbitrary sibling file MUST be denied!
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip + 4096ULL, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl allowed from untrusted caller IP\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, 0x7000001000ULL,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl allowed from guest LR\n"); return 1;
        }
        pol.backend = SUP_BACKEND_PTRACE;
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, 0,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl allowed with lr==0 under ptrace\n"); return 1;
        }
        pol.backend = SUP_BACKEND_UNOTIF;
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDONLY | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl allowed without O_NOFOLLOW\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDWR | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl write allowed\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_out_path, ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.img read-only open allowed\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_out_path, ck_ip, ck_lr,
                                     O_RDWR | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.img missing O_CREAT|O_TRUNC allowed\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, 1, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl allowed for non-root-child PID\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, "/var/vroot/c1/state.json", ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: sibling state.json allowed during ckpt window\n"); return 1;
        }
        // Strict one-shot ctl (RO), strict one-shot out (RW|CREAT|TRUNC|NOFOLLOW|CLOEXEC), and done (WO|... -> disarm)
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 1 || ck != 1) {
            fprintf(stderr, "FAIL: armed ckpt.ctl denied\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.ctl second open was not rejected (one-shot failed)\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_out_path, ck_ip, ck_lr,
                                     O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, &ck) != 1 || ck != 2) {
            fprintf(stderr, "FAIL: armed ckpt.img denied\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_out_path, ck_ip, ck_lr,
                                     O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt.img second open was not rejected (one-shot failed)\n"); return 1;
        }
        if (sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_done_path, ck_ip, ck_lr,
                                     O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, &ck) != 1 || ck != 3) {
            fprintf(stderr, "FAIL: armed ckpt.ctl.done denied\n"); return 1;
        }
        // Must auto-disarm immediately after ckpt.ctl.done open!
        if (pol.ckpt_active != 0 ||
            sup_is_ckpt_allowed_open(&pol, me, pol.ckpt_ctl_path, ck_ip, ck_lr,
                                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC, &ck) != 0 ||
            sup_is_ckpt_allowed_open(&pol, me, "/var/vroot/ckpts/s1/ckpt.img", ck_ip, ck_lr,
                                     O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, &ck) != 0) {
            fprintf(stderr, "FAIL: ckpt window did not auto-disarm after .done open\n"); return 1;
        }
    }

    // --- 4. 15,000 Mutated Path Boundary Fuzz Cases (incl. >MAX_PATH, ../ chains, //, control bytes) ---
    static const char *prefixes[] = {
        "/var/vroot/rootfs", "/var/vroot/rootfs_evil", "/var/vroot/upper", "/var/vroot/upper2",
        "/var/vroot/rw_mnt", "/tmp/vr-", "/tmp/other", "/dev/null", "/dev/kgsl-3d0",
        "/proc/1/mem", "/proc/self/root", "/etc/shadow", "relative/path", "",
    };
    const size_t npfx = sizeof(prefixes) / sizeof(prefixes[0]);
    int p_allowed = 0, p_denied = 0, p_erofs = 0;
    pid_t me = getpid();
    for (int it = 0; it < 15000; it++) {
        char buf[MAX_PATH + 256];
        const char *pfx = prefixes[xrand64() % npfx];
        size_t pos = strlen(pfx);
        memcpy(buf, pfx, pos);
        size_t extra = (size_t)(xrand64() % (sizeof(buf) - pos - 1));
        for (size_t k = 0; k < extra; k++) {
            uint64_t r = xrand64() % 10;
            if (r == 0) buf[pos++] = '/';
            else if (r == 1) buf[pos++] = '.';
            else if (r == 2) buf[pos++] = (char)(1 + (xrand64() % 31)); // control bytes
            else buf[pos++] = (char)('a' + (xrand64() % 26));
        }
        buf[pos] = '\0';
        pol.read_only = (int)(xrand64() & 1);
        int ww = (int)(xrand64() & 1);
        int al = sandbox_path_allowed(&pol, me, buf, ww);
        if (al == 1) p_allowed++;
        else if (al == -EROFS) p_erofs++;
        else p_denied++;
        // Hard invariant: relative paths or /etc/shadow must NEVER be allowed!
        if ((buf[0] != '/' || strncmp(buf, "/etc/shadow", 11) == 0) && al == 1) {
            fprintf(stderr, "FAIL: forbidden path allowed: %s\n", buf);
            return 1;
        }
    }

    printf("FUZZ_SANDBOX_OK total=%d lb_blk=%d lb_ok=%d path_ok=%d path_blk=%d path_erofs=%d\n",
           15000 + 15000, lb_blocked, lb_allowed, p_allowed, p_denied, p_erofs);
    return 0;
}
