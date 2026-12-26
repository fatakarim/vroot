// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// tests/fuzz_checkpoint.c - Deterministic Adversarial Fuzz Harness for src/checkpoint.c!
// Directly includes src/checkpoint.c to fuzz parse_hex_u64, parse_maps_line,
// emit_guest_vma_subtracted, is_host_or_internal_vma, and ckpt_crc32_update (20,000 iters).
#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vroot.h"

// Minimal host stubs so src/checkpoint.c compiles standalone as a fuzz target
char g_rootfs[MAX_PATH] = "/var/vroot/rootfs";
size_t g_rootfs_len = 17;
char g_upper[MAX_PATH] = "/var/vroot/upper";
size_t g_upper_len = 16;
char g_meta_dir[MAX_PATH] = "/var/vroot/meta";
size_t g_meta_dir_len = 15;
char g_sock_dir[128] = "/tmp";
size_t g_page_size = 4096;
struct vkernel_state *g_vstate = NULL;
struct ovl_dir_slot g_ovl_dirs[MAX_OVL_DIRS];
uint8_t *g_altstack_mem = NULL;
uint8_t *g_loader_stack_mem = NULL;
uintptr_t g_self_lo = 0x5500000000ULL;
uintptr_t g_self_hi = 0x5500100000ULL;
uintptr_t g_pt_scratch_lo = 0x5600000000ULL;
uintptr_t g_pt_scratch_hi = 0x5600010000ULL;
uintptr_t g_vk_stack_arena = 0;
size_t g_vk_stack_stride = RW_VK_STACK_USABLE + 4096U;
struct ovl_shm_state *g_ovl_shm = NULL;
void *g_exec_stage_buf = NULL;
size_t g_exec_stage_sz = 0;
char g_current_exe[MAX_PATH] = "/bin/sh";
uid_t g_virt_uid = 0, g_virt_euid = 0, g_virt_suid = 0;
gid_t g_virt_gid = 0, g_virt_egid = 0, g_virt_sgid = 0;

static int g_mock_isl_cnt = 0;
static uintptr_t g_mock_isl_base = 0;
static int g_mock_vseccomp = 0;

long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}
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
void vroot_ckpt_call_on_stack(ucontext_t *uc, uintptr_t sp_top, void (*fn)(ucontext_t *)) {
    (void)sp_top;
    fn(uc);
}
void vroot_rewriter_bridge(void) {}
int vroot_rw_island_count(void) { return g_mock_isl_cnt; }
uint32_t vroot_rw_island_size(void) { return 65536; }
uintptr_t vroot_rw_island_base(int idx) { return (idx == 0) ? g_mock_isl_base : 0; }
int vroot_rw_stub_guest_pc(uint64_t raw_pc, uint64_t *out_pc) { (void)raw_pc; (void)out_pc; return 0; }
void vroot_rw_register_restored_island(uintptr_t base) { (void)base; }
void vroot_rewriter_reset_on_exec(void) {}
int vmeta_is_internal_vma(uintptr_t start, uintptr_t end) { (void)start; (void)end; return 0; }
int vmeta_internal_fd(void) { return -1; }
int is_rootfs_guest_path(const char *guest) { return guest && guest[0] == '/'; }
int is_overlay_path(const char *guest) { return g_upper_len > 0 && is_rootfs_guest_path(guest); }
int is_vroot_internal_sidecar(const char *gpath) { (void)gpath; return 0; }
void ovl_join(const char *base, size_t blen, const char *guest, char *out, size_t osz) {
    (void)blen;
    snprintf(out, osz, "%s%s", base, guest);
}
int ovl_lstat_exists(const char *hpath, struct stat *st_out) {
    (void)hpath; (void)st_out;
    return 0;
}
int ovl_copy_up(const char *guest, int skip_file_contents) {
    (void)guest; (void)skip_file_contents;
    return -ENOENT;
}
int ovl_has_child_bind(const char *guest_dir) { (void)guest_dir; return 0; }
void ovl_dir_track(int fd, const char *guest, int open_lower) { (void)fd; (void)guest; (void)open_lower; }
void vproc_dir_track(int fd) { (void)fd; }
int vseccomp_active(void) { return g_mock_vseccomp; }
int vkernel_is_devfull_fd(int fd) { (void)fd; return 0; }
long vkernel_open_virtual_devfull(long flags) { (void)flags; return -ENOENT; }
void vkernel_mark_devfull_fd(int fd) { (void)fd; }
void vkernel_clear_devfull_fd(int fd) { (void)fd; }
int vtid_lookup_by_host_for_ckpt(int32_t host_tid, int32_t *vtid_out, uint64_t *ctid_out) {
    if (vtid_out) *vtid_out = host_tid;
    if (ctid_out) *ctid_out = 0;
    return 0;
}
void vtid_restore_begin(int32_t main_vtid, int32_t main_host_tid, uint64_t main_ctid, int32_t max_vtid) {
    (void)main_vtid; (void)main_host_tid; (void)main_ctid; (void)max_vtid;
}
void vtid_restore_worker(int32_t vtid, int32_t host_tid, uint64_t ctid) {
    (void)vtid; (void)host_tid; (void)ctid;
}
pid_t vpid_from_host(pid_t hpid) { return hpid; }
pid_t vpid_to_host(pid_t vpid) { return vpid; }
int vpid_snapshot_tree(struct vpid_entry *out, int max_n) { (void)out; (void)max_n; return 0; }
int vpid_host_is_zombie(pid_t hpid) { (void)hpid; return 0; }
void vpid_reset_for_restore(pid_t init_hpid, int32_t next_vpid) { (void)init_hpid; (void)next_vpid; }
int vpid_register_restored(pid_t hpid, pid_t vpid, pid_t parent_vpid, pid_t pgid_vpid, pid_t sid_vpid) {
    (void)hpid; (void)vpid; (void)parent_vpid; (void)pgid_vpid; (void)sid_vpid; return 0;
}
void vspair_record_with_id(uint64_t pair_id, uint64_t ino0, uint64_t ino1, int type, int proto) {
    (void)pair_id; (void)ino0; (void)ino1; (void)type; (void)proto;
}
int vspair_lookup_ino(uint64_t ino, uint64_t *pair_id_out, uint32_t *end_out, int *type_out, int *proto_out) {
    (void)ino; (void)pair_id_out; (void)end_out; (void)type_out; (void)proto_out; return 0;
}
int resolve_path(int dirfd, const char *path, char *host_out, size_t hsz,
                 char *guest_out, size_t gsz, int follow_last) {
    (void)dirfd; (void)path; (void)host_out; (void)hsz; (void)guest_out; (void)gsz; (void)follow_last;
    return -ENOENT;
}
int host_to_guest(const char *host, char *out, size_t out_sz) {
    (void)host;
    if (out && out_sz > 0) out[0] = '\0';
    return 0;
}

#define VROOT_FUZZ_CHECKPOINT 1
#include "../src/checkpoint.c"

static uint64_t g_rng = 0x434b50545f46555aULL;
static uint64_t xrand64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void fuzz_recompute_crc32(uint8_t *buf, size_t len) {
    uint32_t zero = 0;
    memcpy(buf + VROOT_CKPT_CRC_OFF, &zero, 4);
    uint32_t crc = ckpt_crc32_update(0xFFFFFFFFu, buf, len) ^ 0xFFFFFFFFu;
    memcpy(buf + VROOT_CKPT_CRC_OFF, &crc, 4);
}

static size_t build_valid_v6_image(uint8_t *buf, size_t cap, uint64_t isl_base, uint32_t isl_sz) {
    memset(buf, 0, cap);
    struct ckpt_header hdr;
    struct ckpt_v6_ext v6;
    struct ckpt_thread_desc td;
    struct ckpt_pipe_desc pd;
    struct ckpt_sock_desc sd;
    struct ckpt_epoll_desc ed;
    struct ckpt_fd_desc fds[7];
    struct ckpt_vma_desc vmas[2];
    struct ckpt_sigaction_desc sa;
    struct ckpt_timerfd_desc tm;
    struct ckpt_memfd_desc mf;

    memset(&hdr, 0, sizeof(hdr));
    memset(&v6, 0, sizeof(v6));
    memset(&td, 0, sizeof(td));
    memset(&pd, 0, sizeof(pd));
    memset(&sd, 0, sizeof(sd));
    memset(&ed, 0, sizeof(ed));
    memset(fds, 0, sizeof(fds));
    memset(vmas, 0, sizeof(vmas));
    memset(&sa, 0, sizeof(sa));
    memset(&tm, 0, sizeof(tm));
    memset(&mf, 0, sizeof(mf));

    hdr.magic = VROOT_CKPT_MAGIC;
    hdr.version = 6U;
    hdr.thread_count = 1;
    hdr.vma_count = 2;
    hdr.island_count = 1;
    hdr.fd_count = 7;
    hdr.pipe_count = 1;
    hdr.sock_count = 1;
    hdr.epoll_count = 1;
    snprintf(hdr.current_exe, sizeof(hdr.current_exe), "/bin/sh");
    snprintf(hdr.cwd_guest, sizeof(hdr.cwd_guest), "/");
    snprintf(hdr.hostname, sizeof(hdr.hostname), "vroot");

    v6.sigact_count = 1;
    v6.timerfd_count = 1;
    v6.memfd_count = 1;

    td.orig_tid = 100;
    td.is_main = 1;
    td.pc = 0x10000100ULL;
    td.sp = 0x10000f00ULL;

    pd.pipe_ino = 1001;
    pd.data_bytes = 5;

    sd.sock_ino = 2002;
    sd.domain = AF_INET;
    sd.type = SOCK_STREAM;
    sd.protocol = IPPROTO_TCP;
    sd.listening = 1;
    sd.addr_len = sizeof(struct sockaddr_in);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(18080);
    memcpy(sd.addr, &sin, sizeof(sin));
    ckpt_tag_sock_guest_port(&sd);

    ed.item_count = 1;
    ed.items[0].tfd = 7;
    ed.items[0].events = EPOLLIN;
    ed.items[0].data = 0x123456789abcdef0ULL;

    fds[0].fd = 3; fds[0].kind = CKPT_FD_FILE; fds[0].open_flags = O_RDONLY; fds[0].offset = 12;
    snprintf(fds[0].guest_path, sizeof(fds[0].guest_path), "/tmp/a");
    fds[1].fd = 4; fds[1].kind = CKPT_FD_PIPE_RD; fds[1].pipe_idx = 0;
    fds[2].fd = 5; fds[2].kind = CKPT_FD_SOCKET; fds[2].pipe_idx = 0;
    fds[3].fd = 6; fds[3].kind = CKPT_FD_EVENTFD; fds[3].offset = (int64_t)0x100000002aULL;
    fds[4].fd = 7; fds[4].kind = CKPT_FD_TIMERFD; fds[4].pipe_idx = 0;
    fds[5].fd = 8; fds[5].kind = CKPT_FD_MEMFD; fds[5].pipe_idx = 0; fds[5].offset = 3;
    fds[6].fd = 9; fds[6].kind = CKPT_FD_EPOLL; fds[6].pipe_idx = 0;

    vmas[0].start = 0x10000000ULL;
    vmas[0].end = 0x10001000ULL;
    vmas[0].prot = PROT_READ | PROT_WRITE;
    vmas[0].is_island = 0;
    vmas[0].data_bytes = 4096;

    vmas[1].start = isl_base;
    vmas[1].end = isl_base + isl_sz;
    vmas[1].prot = PROT_READ | PROT_EXEC;
    vmas[1].is_island = 1;
    vmas[1].data_bytes = isl_sz;

    sa.signum = SIGUSR1;
    sa.handler = 0x10000200ULL;

    tm.clockid = 1;
    tm.pending_ticks = 2;
    tm.val_sec = 1;
    tm.val_nsec = 500;
    tm.int_sec = 2;
    tm.int_nsec = 0;

    mf.dev = 1;
    mf.ino = 2;
    mf.size = 8;
    mf.data_bytes = 8;
    mf.is_memfd = 1;

    size_t off = 0;
    memcpy(buf + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
    memcpy(buf + off, &v6, sizeof(v6)); off += sizeof(v6);
    memcpy(buf + off, &td, sizeof(td)); off += sizeof(td);
    memcpy(buf + off, &pd, sizeof(pd)); off += sizeof(pd);
    memcpy(buf + off, &sd, sizeof(sd)); off += sizeof(sd);
    memcpy(buf + off, &ed, sizeof(ed)); off += sizeof(ed);
    memcpy(buf + off, fds, sizeof(fds)); off += sizeof(fds);
    memcpy(buf + off, vmas, sizeof(vmas)); off += sizeof(vmas);
    memcpy(buf + off, &sa, sizeof(sa)); off += sizeof(sa);
    memcpy(buf + off, &tm, sizeof(tm)); off += sizeof(tm);
    memcpy(buf + off, &mf, sizeof(mf)); off += sizeof(mf);
    memcpy(buf + off, "HELLO", 5); off += 5;
    memcpy(buf + off, "MEMFDATA", 8); off += 8;
    off += 4096 + isl_sz;
    if (off > cap) return 0;
    fuzz_recompute_crc32(buf, off);
    return off;
}

static int run_epoll_stream_test(const char *data, size_t len, struct ckpt_epoll_desc *ed) {
    int pfd[2];
    if (pipe(pfd) != 0) return -999;
    // Write asynchronously via memfd if >64 KiB, or direct write for <=32 KiB
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(pfd[1], data + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(pfd[1]);
    int rc = parse_epoll_fdinfo_fd(pfd[0], ed);
    close(pfd[0]);
    return rc;
}

int main(void) {
    // Seed realistic host VMAs
    g_host_vma_count = 0;
    g_host_vma_overflow = 0;
    record_host_vma(0x7000000000ULL, 0x7000010000ULL);
    record_host_vma(0x7000020000ULL, 0x7000030000ULL);
    record_host_vma(0x7f00000000ULL, 0x7f00100000ULL);

    // 1. Targeted invariants
    {
        uint64_t lo = 0, hi = 0;
        uint32_t pr = 0;
        const char *mpath = NULL;
        int ok = parse_maps_line("7cb65fa000-7cb6ba8000 r-xp 00000000 fe:4c 12345   /lib/ld-musl.so.1", &lo, &hi, &pr, &mpath);
        if (!ok || lo != 0x7cb65fa000ULL || hi != 0x7cb6ba8000ULL || pr != (PROT_READ | PROT_EXEC) || !mpath || strcmp(mpath, "/lib/ld-musl.so.1") != 0) {
            fprintf(stderr, "FAIL: targeted parse_maps_line mismatch\n");
            return 1;
        }
        // Truncated perms must return 0 without OOB read
        if (parse_maps_line("1000-2000 ", &lo, &hi, &pr, &mpath) != 0 ||
            parse_maps_line("1000-2000 r", &lo, &hi, &pr, &mpath) != 0 ||
            parse_maps_line("1000-2000 rw", &lo, &hi, &pr, &mpath) != 0) {
            fprintf(stderr, "FAIL: truncated parse_maps_line accepted!\n");
            return 1;
        }
        // Subtraction across overlapping host VMA must split into two clean guest slices
        struct ckpt_vma_desc vmas[16];
        uint32_t cnt = 0;
        int rc = emit_guest_vma_subtracted(0x6fffff0000ULL, 0x7000020000ULL, PROT_READ | PROT_WRITE, NULL, vmas, &cnt);
        if (rc != 0 || cnt != 2 ||
            vmas[0].start != 0x6fffff0000ULL || vmas[0].end != 0x7000000000ULL ||
            vmas[1].start != 0x7000010000ULL || vmas[1].end != 0x7000020000ULL) {
            fprintf(stderr, "FAIL: targeted emit_guest_vma_subtracted split mismatch (cnt=%u)\n", cnt);
            return 1;
        }
        // Protected ranges must always overlap
        if (!vroot_vma_overlaps_protected(0x5500001000ULL, 0x5500002000ULL) ||
            !vroot_vma_overlaps_protected(0x5600000000ULL, 0x5600001000ULL)) {
            fprintf(stderr, "FAIL: protected range check missed g_self or g_pt_scratch\n");
            return 1;
        }
        // Lock-free g_ovl_dirs[].seen_ext_lo/hi exclusion + overflow fail-closed
        __atomic_store_n(&g_ovl_dirs[0].seen_ext_lo, 0x4000000000ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ovl_dirs[0].seen_ext_hi, 0x4000020000ULL, __ATOMIC_RELEASE);
        if (!is_host_or_internal_vma(0x4000001000ULL, 0x4000002000ULL, NULL)) {
            fprintf(stderr, "FAIL: is_host_or_internal_vma missed seen_ext range\n");
            return 1;
        }
        __atomic_store_n(&g_ovl_dirs[0].seen_ext_hi, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ovl_dirs[0].seen_ext_lo, 0, __ATOMIC_RELEASE);
        g_host_vma_overflow = 1;
        if (!is_host_or_internal_vma(0x10000000ULL, 0x10001000ULL, NULL)) {
            fprintf(stderr, "FAIL: g_host_vma_overflow did not fail closed\n");
            return 1;
        }
        g_host_vma_overflow = 0;
    }

    // 2. Targeted & fuzzed parse_dec_i64, timerfd, eventfd, epoll, port remap, resolve_dump_pc
    {
        int64_t val = 0;
        const char *p = "9223372036854775807";
        if (!parse_dec_i64(&p, &val) || val != INT64_MAX) { fprintf(stderr, "FAIL: INT64_MAX\n"); return 1; }
        p = "9223372036854775808";
        if (parse_dec_i64(&p, &val)) { fprintf(stderr, "FAIL: INT64_MAX+1 accepted\n"); return 1; }
        p = "-9223372036854775808";
        if (!parse_dec_i64(&p, &val) || val != INT64_MIN) { fprintf(stderr, "FAIL: INT64_MIN\n"); return 1; }
        p = "-9223372036854775809";
        if (parse_dec_i64(&p, &val)) { fprintf(stderr, "FAIL: INT64_MIN-1 accepted\n"); return 1; }

        // Streaming epoll fdinfo: >4 KiB with 64 items OK, 65 items -> -ENOSPC, oversized line -> -EINVAL
        char *ebuf = calloc(1, 16384);
        size_t epos = 0;
        epos += (size_t)snprintf(ebuf + epos, 16384 - epos, "pos:\t0\nflags:\t02000000\n");
        for (int k = 0; k < 64; k++) {
            epos += (size_t)snprintf(ebuf + epos, 16384 - epos,
                                     "tfd: %8d events: %8x data: %016llx  pos:0 ino:12 sdev:0\n",
                                     k + 3, 0x19u, (unsigned long long)(0xdeadbeef0000ULL + (uint64_t)k));
        }
        struct ckpt_epoll_desc ed;
        if (epos <= 4096 || run_epoll_stream_test(ebuf, epos, &ed) != 0 ||
            ed.item_count != 64 || ed.items[63].tfd != 66) {
            fprintf(stderr, "FAIL: streaming epoll 64 items failed (epos=%zu cnt=%u)\n", epos, ed.item_count);
            return 1;
        }
        epos += (size_t)snprintf(ebuf + epos, 16384 - epos,
                                 "tfd: 99 events: 1 data: 2 pos:0 ino:12 sdev:0\n");
        if (run_epoll_stream_test(ebuf, epos, &ed) != -ENOSPC) {
            fprintf(stderr, "FAIL: epoll >64 items did not return -ENOSPC\n");
            return 1;
        }
        memset(ebuf, 'A', 600);
        memcpy(ebuf, "tfd: 5 ", 7);
        ebuf[599] = '\n';
        if (run_epoll_stream_test(ebuf, 600, &ed) != -EINVAL) {
            fprintf(stderr, "FAIL: oversized tfd line did not fail with -EINVAL\n");
            return 1;
        }
        free(ebuf);

        // resolve_dump_pc across mock island
        g_mock_isl_cnt = 1;
        g_mock_isl_base = 0x5700000000ULL;
        uint64_t cpc = 0;
        if (resolve_dump_pc(0x5500001000ULL, &cpc) != -EAGAIN ||
            resolve_dump_pc(g_mock_isl_base + 16, &cpc) != -EAGAIN ||
            resolve_dump_pc(g_mock_isl_base + 32 + 12, &cpc) != -EAGAIN ||
            resolve_dump_pc(g_mock_isl_base + 32 + 24, &cpc) != 0 ||
            resolve_dump_pc(g_mock_isl_base + 32 + 28, &cpc) != 0 ||
            resolve_dump_pc(0x10000100ULL, &cpc) != 0) {
            fprintf(stderr, "FAIL: resolve_dump_pc mismatch\n");
            return 1;
        }
        g_mock_isl_cnt = 0;

        // Port remap with published port_maps
        struct vkernel_state mock_vs;
        memset(&mock_vs, 0, sizeof(mock_vs));
        mock_vs.port_map_count = 1;
        mock_vs.port_maps[0].guest_port = 80;
        mock_vs.port_maps[0].host_port = 18080;
        mock_vs.port_maps[0].bind_ip = htonl(INADDR_LOOPBACK);
        g_vstate = &mock_vs;
        struct ckpt_sock_desc rsd;
        memset(&rsd, 0, sizeof(rsd));
        rsd.domain = AF_INET;
        rsd.type = SOCK_STREAM;
        rsd.addr_len = sizeof(struct sockaddr_in);
        struct sockaddr_in rsin;
        memset(&rsin, 0, sizeof(rsin));
        rsin.sin_family = AF_INET;
        rsin.sin_port = htons(10080);
        memcpy(rsd.addr, &rsin, sizeof(rsin));
        rsd.addr[CKPT_SOCK_GP_OFF + 0] = 'V';
        rsd.addr[CKPT_SOCK_GP_OFF + 1] = 'R';
        rsd.addr[CKPT_SOCK_GP_OFF + 2] = 'G';
        rsd.addr[CKPT_SOCK_GP_OFF + 3] = 'P';
        rsd.addr[CKPT_SOCK_GP_OFF + 4] = 80;
        rsd.addr[CKPT_SOCK_GP_OFF + 5] = 0;
        rsd.addr[CKPT_SOCK_GP_OFF + 6] = CKPT_SOCK_FLAG_PUBLISHED;
        uint8_t out_addr[128];
        ckpt_apply_sock_port_remap(&rsd, out_addr);
        memcpy(&rsin, out_addr, sizeof(rsin));
        if (ntohs(rsin.sin_port) != 18080 || rsin.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
            fprintf(stderr, "FAIL: ckpt_apply_sock_port_remap mismatch\n");
            return 1;
        }
        g_vstate = NULL;
    }

    // 3. Pure .vckpt v6 binary validator + targeted & bit-flip fuzzing (10,000 iters)
    {
        size_t img_cap = 131072;
        uint8_t *valid_img = malloc(img_cap);
        uint8_t *mut_img = malloc(img_cap);
        size_t valid_len = build_valid_v6_image(valid_img, img_cap, 0x20000000ULL, 65536);
        const char *err = NULL;
        if (valid_len == 0 || ckpt_validate_image_buf(valid_img, valid_len, 65536, 4096, &err) != 0) {
            fprintf(stderr, "FAIL: valid v6 image rejected: %s\n", err ? err : "unknown");
            return 1;
        }

        // Duplicate FD rejection with recomputed CRC-32 (legacy v6 layout)
        size_t fd_tbl_off = sizeof(struct ckpt_header) + sizeof(struct ckpt_v6_ext) +
                            sizeof(struct ckpt_thread_desc) + sizeof(struct ckpt_pipe_desc) +
                            sizeof(struct ckpt_sock_desc) + sizeof(struct ckpt_epoll_desc);
        memcpy(mut_img, valid_img, valid_len);
        int32_t dup_fd = 3;
        memcpy(mut_img + fd_tbl_off + sizeof(struct ckpt_fd_desc), &dup_fd, sizeof(dup_fd));
        fuzz_recompute_crc32(mut_img, valid_len);
        if (ckpt_validate_image_buf(mut_img, valid_len, 65536, 4096, &err) == 0 ||
            !err || strcmp(err, "duplicate fd descriptor") != 0) {
            fprintf(stderr, "FAIL: duplicate FD not rejected cleanly: %s\n", err ? err : "none");
            return 1;
        }

        // Bad CRC rejection
        memcpy(mut_img, valid_img, valid_len);
        mut_img[valid_len - 1] ^= 0x01;
        if (ckpt_validate_image_buf(mut_img, valid_len, 65536, 4096, &err) == 0) {
            fprintf(stderr, "FAIL: corrupted CRC image accepted\n");
            return 1;
        }

        int v6_val_ok = 0;
        for (int i = 0; i < 10000; i++) {
            size_t tlen = valid_len;
            memcpy(mut_img, valid_img, valid_len);
            if ((i & 3) == 0) {
                tlen = (size_t)(xrand64() % valid_len);
            } else {
                int flips = 1 + (int)(xrand64() % 4);
                for (int f = 0; f < flips; f++) {
                    size_t idx = (size_t)(xrand64() % valid_len);
                    mut_img[idx] ^= (uint8_t)(1U << (xrand64() & 7U));
                }
                if ((i & 1) == 0 && tlen >= VROOT_CKPT_CRC_OFF + 4) {
                    fuzz_recompute_crc32(mut_img, tlen);
                }
            }
            if (ckpt_validate_image_buf(mut_img, tlen, 65536, 4096, &err) == 0) {
                v6_val_ok++;
            }
        }
        (void)v6_val_ok;
        free(valid_img);
        free(mut_img);
    }

    // 4. 20,000 adversarial maps/VMA + 10,000 parser fuzz iterations
    static const char *paths[] = {
        "", "[vdso]", "[vvar]", "[stack]", "[heap]", "/system/lib64/libc.so",
        "/apex/com.android.runtime/lib64/bionic/libc.so", "/vendor/lib64/egl.so",
        "/dev/__properties__/u:object_r:default_prop:s0", "/lib/ld-musl-aarch64.so.1",
        "/usr/bin/python3", "/var/vroot/upper/.vroot_meta",
    };
    const int N = 20000;
    int parsed_ok = 0, emitted_total = 0;
    uint32_t crc_acc = 0xffffffffU;
    struct ckpt_vma_desc vmas[64];

    for (int i = 0; i < N; i++) {
        char line[320];
        if ((i & 3) == 0) {
            size_t len = (size_t)(xrand64() % (sizeof(line) - 1));
            for (size_t k = 0; k < len; k++) {
                uint8_t b = (uint8_t)(xrand64() & 0xffU);
                line[k] = (b == 0) ? ' ' : (char)b;
            }
            line[len] = '\0';
        } else {
            uint64_t a = (xrand64() & 0x7ffffffff000ULL);
            uint64_t b = a + ((xrand64() % 32ULL) * 4096ULL);
            if ((i & 7) == 1) b = a - 4096ULL;
            char r = (xrand64() & 1) ? 'r' : '-';
            char w = (xrand64() & 1) ? 'w' : '-';
            char x = (xrand64() & 1) ? 'x' : '-';
            const char *p = paths[xrand64() % (sizeof(paths) / sizeof(paths[0]))];
            snprintf(line, sizeof(line), "%llx-%llx %c%c%cp %08llx %02x:%02x %llu   %s",
                     (unsigned long long)a, (unsigned long long)b, r, w, x,
                     (unsigned long long)(xrand64() & 0xfffff000ULL),
                     (unsigned)(xrand64() & 0xff), (unsigned)(xrand64() & 0xff),
                     (unsigned long long)(xrand64() & 0xffffff), p);
        }

        uint64_t lo = 0, hi = 0;
        uint32_t pr = 0;
        const char *mp = NULL;
        if (parse_maps_line(line, &lo, &hi, &pr, &mp) && hi > lo) {
            parsed_ok++;
            uint32_t cnt = 0;
            (void)emit_guest_vma_subtracted(lo, hi, pr, mp, vmas, &cnt);
            if (cnt > 64) {
                fprintf(stderr, "FAIL: VMA count exceeded buffer!\n");
                return 1;
            }
            for (uint32_t j = 0; j < cnt; j++) {
                if (vmas[j].end <= vmas[j].start) {
                    fprintf(stderr, "FAIL: inverted emitted VMA!\n");
                    return 1;
                }
                if (is_host_or_internal_vma((uintptr_t)vmas[j].start, (uintptr_t)vmas[j].end, mp)) {
                    fprintf(stderr, "FAIL: host/internal VMA leaked into emitted list!\n");
                    return 1;
                }
            }
            emitted_total += (int)cnt;
        }
        crc_acc = ckpt_crc32_update(crc_acc, (const uint8_t *)line, strlen(line));
    }

    // 5. Fuzz parse_dec_i64, parse_timerfd_pair/buf, parse_eventfd_fdinfo_buf, epoll stream, port remap, resolve_dump_pc
    for (int i = 0; i < 5000; i++) {
        char buf[256];
        size_t blen = (size_t)(xrand64() % (sizeof(buf) - 1));
        for (size_t k = 0; k < blen; k++) {
            uint8_t c = (uint8_t)(xrand64() & 0xffU);
            buf[k] = c ? (char)c : ' ';
        }
        buf[blen] = '\0';
        const char *dp = buf;
        int64_t dv = 0, sv = 0, nsv = 0;
        (void)parse_dec_i64(&dp, &dv);
        (void)parse_timerfd_pair(buf, &sv, &nsv);
        struct ckpt_timerfd_desc td;
        (void)parse_timerfd_fdinfo_buf(buf, &td);
        uint64_t ec = 0;
        int esem = 0;
        (void)parse_eventfd_fdinfo_buf(buf, &ec, &esem);

        struct ckpt_sock_desc fsd;
        memset(&fsd, 0, sizeof(fsd));
        for (size_t k = 0; k < sizeof(fsd); k += 8) {
            uint64_t r = xrand64();
            size_t cp = (sizeof(fsd) - k < 8) ? (sizeof(fsd) - k) : 8;
            memcpy(((uint8_t *)&fsd) + k, &r, cp);
        }
        uint8_t remapped[128];
        ckpt_apply_sock_port_remap(&fsd, remapped);

        uint64_t opc = 0;
        (void)resolve_dump_pc(xrand64(), &opc);

        if (i < 1000) {
            struct ckpt_epoll_desc fed;
            (void)run_epoll_stream_test(buf, blen, &fed);
        }
    }

    printf("FUZZ_CKPT_OK total=%d parsed=%d emitted=%d crc=%08x\n",
           N, parsed_ok, emitted_total, ~crc_acc);
    return 0;
}
