// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// tests/fuzz_vproc.c - Deterministic Adversarial Fuzz Harness for src/vproc.c!
// Directly includes src/vproc.c to fuzz /proc path classifiers, PID parsers,
// and the anti-recon /proc/*/maps sanitizer across 20,000 adversarial inputs (ASan/UBSan clean).
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vroot.h"

// Minimal host stubs so src/vproc.c compiles standalone as a fuzz target
char g_rootfs[MAX_PATH] = "/data/data/com.termux/files/home/rootfs";
size_t g_rootfs_len = 39;
char g_upper[MAX_PATH] = "/data/data/com.termux/files/home/upper";
size_t g_upper_len = 38;
char g_meta_dir[MAX_PATH] = "/data/data/com.termux/files/home/meta";
size_t g_meta_dir_len = 37;
char g_sock_dir[128] = "/tmp";
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
char g_current_cmdline[4096] = "/usr/bin/python3\0";
size_t g_current_cmdline_len = 17;
char g_current_exe[MAX_PATH] = "/usr/bin/python3";
char g_current_exe_host[MAX_PATH] = "";
uint64_t g_current_exe_dev = 0;
uint64_t g_current_exe_ino = 0;
int g_current_exe_has_stat = 0;
uid_t g_virt_euid = 0;
gid_t g_virt_egid = 0;

long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
char real_svc_maps_start[1];
char real_svc_maps_end[1];
int vroot_vma_overlaps_protected(uintptr_t start, uintptr_t end) {
    // Simulate protected vroot/host range [0x5500000000, 0x5500200000)
    return (start < 0x5500200000ULL && end > 0x5500000000ULL) ? 1 : 0;
}
int32_t vtid_from_host(int32_t host_tid) { return host_tid; }
int vtid_snapshot_live_vtids(int32_t *out_vtids, int max_out) {
    (void)out_vtids; (void)max_out; return 0;
}
pid_t vpid_from_host(pid_t hpid) { return hpid; }
pid_t vpid_to_host(pid_t vpid) { return vpid; }
int vpid_is_tracked_host(pid_t hpid) { (void)hpid; return 0; }
int host_to_guest(const char *host, char *out, size_t out_sz) {
    if (!host || !out || out_sz == 0) return 0;
    if (strncmp(host, g_rootfs, g_rootfs_len) == 0 && (host[g_rootfs_len] == '/' || host[g_rootfs_len] == '\0')) {
        snprintf(out, out_sz, "%s", host[g_rootfs_len] ? (host + g_rootfs_len) : "/");
        return 1;
    }
    if (strncmp(host, g_upper, g_upper_len) == 0 && (host[g_upper_len] == '/' || host[g_upper_len] == '\0')) {
        snprintf(out, out_sz, "%s", host[g_upper_len] ? (host + g_upper_len) : "/");
        return 1;
    }
    out[0] = '\0';
    return 0;
}

#include "../src/vproc.c"

static uint64_t g_rng = 0x5650524f435f465aULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

int main(void) {
    // 1. Targeted anti-recon invariants for /proc/*/maps sanitizer
    {
        char out[1024];
        size_t n;

        // Protected vroot VA range MUST be dropped completely
        n = vproc_sanitize_maps_line("5500001000-5500010000 r-xp 00000000 00:00 1 /data/data/com.termux/files/home/vroot", out, sizeof(out));
        if (n != 0) { fprintf(stderr, "FAIL: protected vroot VMA leaked: %s\n", out); return 1; }

        // Android system/apex/bionic/sidecar lines MUST be dropped completely
        const char *must_drop[] = {
            "7000000000-7000010000 r-xp 00000000 00:00 1 /system/lib64/libc.so",
            "7000010000-7000020000 r-xp 00000000 00:00 2 /apex/com.android.runtime/lib64/bionic/libc.so",
            "7000020000-7000030000 rw-p 00000000 00:00 0 [anon:bionic_alloc_small_objects]",
            "7000030000-7000040000 rw-s 00000000 00:00 3 /data/data/com.termux/files/home/upper/.vroot_meta",
            "7000040000-7000050000 rw-s 00000000 00:00 4 /data/data/com.termux/files/home/upper/.wh..wh..shm",
        };
        for (size_t i = 0; i < sizeof(must_drop) / sizeof(must_drop[0]); i++) {
            n = vproc_sanitize_maps_line(must_drop[i], out, sizeof(out));
            if (n != 0) { fprintf(stderr, "FAIL: host-internal line leaked: %s\n", out); return 1; }
        }

        // Container file-backed mapping MUST be rewritten to clean guest path (0 host prefix leak!)
        n = vproc_sanitize_maps_line("7cb65fa000-7cb6ba8000 r-xp 00000000 fe:4c 999 /data/data/com.termux/files/home/rootfs/lib/ld-musl.so.1", out, sizeof(out));
        if (n == 0 || strstr(out, "com.termux") != NULL || strstr(out, "/lib/ld-musl.so.1") == NULL) {
            fprintf(stderr, "FAIL: container path rewrite broken: %s\n", out);
            return 1;
        }

        // Unmapped host file path MUST have its pathname stripped (no host path leak)
        n = vproc_sanitize_maps_line("7cb6c00000-7cb6c10000 r--p 00000000 fe:4c 888 /data/data/com.termux/files/home/secret.dat", out, sizeof(out));
        if (n == 0 || strstr(out, "com.termux") != NULL || strstr(out, "secret.dat") != NULL) {
            fprintf(stderr, "FAIL: unmapped host path leaked: %s\n", out);
            return 1;
        }
    }

    // 2. 20,000 adversarial fuzz iterations
    static const char *sample_paths[] = {
        "", "[vdso]", "[vvar]", "[stack]", "[heap]",
        "[anon:bionic_alloc_small_objects]", "[anon:linker_alloc]",
        "/system/bin/linker64", "/apex/com.android.art/lib64/libart.so",
        "/vendor/lib64/libvulkan.so", "/dev/__properties__/properties_serial",
        "/data/data/com.termux/files/home/rootfs/usr/bin/python3",
        "/data/data/com.termux/files/home/upper/tmp/app.so",
        "/data/data/com.termux/files/home/upper/.vroot_meta",
        "/data/data/com.termux/files/home/host_secret_file",
        "/memfd:jit-cache", "/dev/zero",
    };
    const int N = 20000;
    int kept = 0, dropped = 0;
    for (int i = 0; i < N; i++) {
        char line[384], out[512];
        if ((i & 3) == 0) {
            size_t len = (size_t)(xrand64() % (sizeof(line) - 1));
            for (size_t k = 0; k < len; k++) {
                uint8_t b = (uint8_t)(xrand64() & 0xffU);
                line[k] = (b == 0) ? ' ' : (char)b;
            }
            line[len] = '\0';
        } else {
            uint64_t lo = (i % 9 == 0) ? 0x5500000000ULL : (xrand64() & 0x7ffffffff000ULL);
            uint64_t hi = lo + ((1ULL + (xrand64() % 16ULL)) * 4096ULL);
            const char *p = sample_paths[xrand64() % (sizeof(sample_paths) / sizeof(sample_paths[0]))];
            snprintf(line, sizeof(line), "%llx-%llx r-xp 00000000 00:00 123 %s",
                     (unsigned long long)lo, (unsigned long long)hi, p);
        }
        size_t olen = vproc_sanitize_maps_line(line, out, sizeof(out));
        if (olen > 0) {
            kept++;
            if (strstr(out, "com.termux") != NULL ||
                strstr(out, "/system/") != NULL ||
                strstr(out, "/apex/") != NULL ||
                strstr(out, ".vroot_meta") != NULL) {
                fprintf(stderr, "FAIL: anti-recon leak on iter %d: %s\n", i, out);
                return 1;
            }
        } else {
            dropped++;
        }

        // Also fuzz PID segment & signed long parsers
        const char *q = line;
        (void)parse_signed_long(&q);
        (void)is_all_digits(line);
        (void)vproc_is_pid_or_self_segment(line, strlen(line) > 16 ? 16 : strlen(line));
    }

    printf("FUZZ_VPROC_OK total=%d kept=%d dropped=%d\n", N, kept, dropped);
    return 0;
}
