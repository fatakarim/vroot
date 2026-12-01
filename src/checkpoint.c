// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"
#include <asm/sigcontext.h>

// --- Rootless Live Process Checkpoint & Restore Engine (Mini-CRIU) ---
// Captures and restores a live running ARM64 Linux container completely in userspace
// (zero root, zero CAP_SYS_ADMIN, zero kernel CONFIG_CHECKPOINT_RESTORE):
//   - Full ARM64 CPU context: x0..x30, sp, pc, pstate, TPIDR_EL0 (TLS), NEON v0..v31, fpsr, fpcr
//   - Complete guest virtual address space (ELF, .so, heap, stack, .bss, + Zero-SIGSYS islands)
//   - Open file descriptors (regular files, dirs, chrdevs) with exact lseek() cursor offsets & flags
//   - Process metadata (cwd, /proc/self/exe, PR_SET_NAME, virtual UID/GID, hostname)

#define VROOT_CKPT_MAGIC   0x3154504B435256ULL // "VRCKPT01"
#define VROOT_CKPT_VERSION 2U

// Standard reflected CRC-32 (poly 0xEDB88320). 'crc' is the RUNNING value:
// start each stream at 0xFFFFFFFF and finish with crc ^ 0xFFFFFFFF. Used as a
// whole-file integrity stamp so truncated/tampered checkpoint images are
// rejected before any memory is restored!
static uint32_t ckpt_crc32_update(uint32_t crc, const uint8_t *buf, size_t n) {
    static uint32_t tbl[256];
    static int tbl_ready = 0;
    if (!tbl_ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
            tbl[i] = c;
        }
        tbl_ready = 1;
    }
    for (size_t i = 0; i < n; i++) crc = tbl[(crc ^ buf[i]) & 0xFFu] ^ (crc >> 8);
    return crc;
}
#define VROOT_CKPT_CRC_OFF (__builtin_offsetof(struct ckpt_header, crc32))
#define MAX_HOST_VMAS      256
#define MAX_CKPT_VMAS      512
#define MAX_CKPT_FDS       128

struct vma_range {
    uintptr_t start;
    uintptr_t end;
};

struct ckpt_header {
    uint64_t magic;
    uint32_t version;
    uint32_t vma_count;
    uint32_t island_count;
    uint32_t fd_count;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint64_t tpidr_el0;
    uint32_t has_fpsimd;
    uint32_t fpsr;
    uint32_t fpcr;
    uint32_t _pad;
    uint8_t  vregs[32 * 16];
    uid_t    virt_uid, virt_euid, virt_suid;
    gid_t    virt_gid, virt_egid, virt_sgid;
    char     current_exe[MAX_PATH];
    char     cwd_guest[MAX_PATH];
    char     hostname[65];
    uint32_t crc32;
    char     _pad2[3];
};

struct ckpt_vma_desc {
    uint64_t start;
    uint64_t end;
    uint32_t prot;
    uint32_t is_island;
    uint64_t data_bytes;
};

struct ckpt_fd_desc {
    int32_t  fd;
    int32_t  open_flags;
    int32_t  fd_flags;
    int32_t  is_dir;
    int64_t  offset;
    char     guest_path[MAX_PATH];
};

static struct vma_range g_host_vmas[MAX_HOST_VMAS];
static int g_host_vma_count = 0;

char g_ckpt_ctl_path[MAX_PATH];
char g_restore_img_path[MAX_PATH];
int g_restore_fd = -1;

// Restore context staging (used by self-tgkill(VROOT_CKPT_SIG) -> rt_sigreturn!)
static volatile int g_restore_ctx_armed = 0;
static struct ckpt_header g_restore_hdr;

// --- Freestanding Hex & Line Parsing Helpers (safe inside signal handler!) ---
static int parse_hex_u64(const char **pp, uint64_t *out) {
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

static int parse_maps_line(const char *line, uint64_t *lo, uint64_t *hi, uint32_t *prot, const char **path_out) {
    const char *p = line;
    if (!parse_hex_u64(&p, lo) || *p != '-') return 0;
    p++;
    if (!parse_hex_u64(&p, hi) || *p != ' ') return 0;
    p++;
    uint32_t pr = 0;
    if (p[0] == 'r') pr |= PROT_READ;
    if (p[1] == 'w') pr |= PROT_WRITE;
    if (p[2] == 'x') pr |= PROT_EXEC;
    *prot = pr;
    // Skip perms, offset, dev, inode (4 space-separated fields)
    for (int f = 0; f < 4 && *p; f++) {
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
    }
    *path_out = p;
    return 1;
}

static long write_all_svc(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 65536) chunk = 65536;
        long r = svc3(__NR_write, fd, (long)(p + done), (long)chunk);
        if (r < 0) {
            if (r == -EINTR) continue;
            return r;
        }
        if (r == 0) return -EIO;
        done += (size_t)r;
    }
    return (long)done;
}

static long read_all_svc(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 65536) chunk = 65536;
        long r = svc3(__NR_read, fd, (long)(p + done), (long)chunk);
        if (r < 0) {
            if (r == -EINTR) continue;
            return r;
        }
        if (r == 0) return (long)done;
        done += (size_t)r;
    }
    return (long)done;
}

static void record_host_vma(uintptr_t start, uintptr_t end) {
    if (start >= end || g_host_vma_count >= MAX_HOST_VMAS) return;
    for (int i = 0; i < g_host_vma_count; i++) {
        if (g_host_vmas[i].start == start && g_host_vmas[i].end == end) return;
    }
    g_host_vmas[g_host_vma_count].start = start;
    g_host_vmas[g_host_vma_count].end = end;
    g_host_vma_count++;
}

static int is_host_or_internal_vma(uintptr_t start, uintptr_t end, const char *path) {
    // Special kernel mappings must never be dumped or overwritten
    if (path) {
        if (k_strncmp(path, "[vdso]", 6) == 0 ||
            k_strncmp(path, "[vvar]", 6) == 0 ||
            k_strncmp(path, "[vsyscall]", 10) == 0 ||
            k_strncmp(path, "[vectors]", 9) == 0 ||
            k_strncmp(path, "[stack]", 7) == 0 ||
            k_strncmp(path, "[heap]", 6) == 0) {
            return 1;
        }
        // Host Android/Termux binaries & libraries
        if (k_strncmp(path, "/system/", 8) == 0 ||
            k_strncmp(path, "/apex/", 6) == 0 ||
            k_strncmp(path, "/vendor/", 8) == 0 ||
            k_strncmp(path, "/dev/__properties__", 19) == 0) {
            return 1;
        }
    }
    // Check explicit vroot internal buffers
    if (g_vstate) {
        uintptr_t lo = (uintptr_t)g_vstate;
        uintptr_t hi = lo + ((sizeof(struct vkernel_state) + 4095) & ~(size_t)4095);
        if (start < hi && end > lo) return 1;
    }
    if (g_altstack_mem) {
        uintptr_t lo = (uintptr_t)g_altstack_mem;
        if (start < lo + ALTSTACK_SZ && end > lo) return 1;
    }
    if (g_loader_stack_mem) {
        uintptr_t lo = (uintptr_t)g_loader_stack_mem;
        if (start < lo + LOADER_STACK_SZ && end > lo) return 1;
    }
    if (g_vk_stack_arena) {
        uintptr_t lo = g_vk_stack_arena;
        uintptr_t hi = lo + (64UL * 65536UL);
        if (start < hi && end > lo) return 1;
    }
    if (g_ovl_shm) {
        uintptr_t lo = (uintptr_t)g_ovl_shm;
        if (start < lo + 4096 && end > lo) return 1;
    }
    // Check baseline host VMAs snapshotted before guest ELF load
    for (int i = 0; i < g_host_vma_count; i++) {
        if (start < g_host_vmas[i].end && end > g_host_vmas[i].start) return 1;
    }
    return 0;
}

void vroot_snapshot_host_vmas(void) {
    // Called once in main() right before install_vroot_seccomp() and before any guest ELF is mapped!
    g_host_vma_count = 0;
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        uint64_t lo = 0, hi = 0;
        uint32_t pr = 0;
        const char *path = NULL;
        if (parse_maps_line(line, &lo, &hi, &pr, &path)) {
            record_host_vma((uintptr_t)lo, (uintptr_t)hi);
        }
    }
    fclose(fp);
}

static struct fpsimd_context *find_fpsimd_ctx(ucontext_t *uc) {
    // Walk ARM64 aarch64_ctx records inside uc->uc_mcontext.__reserved
    uint8_t *p = (uint8_t *)uc->uc_mcontext.__reserved;
    size_t off = 0;
    while (off + sizeof(struct _aarch64_ctx) <= sizeof(uc->uc_mcontext.__reserved)) {
        struct _aarch64_ctx *ctx = (struct _aarch64_ctx *)(p + off);
        if (ctx->magic == 0 || ctx->size == 0) break;
        if (ctx->magic == FPSIMD_MAGIC && ctx->size >= sizeof(struct fpsimd_context)) {
            return (struct fpsimd_context *)ctx;
        }
        if (ctx->size < sizeof(struct _aarch64_ctx)) break;
        off += ctx->size;
    }
    return NULL;
}

static void write_ctl_status(const char *status) {
    if (!g_ckpt_ctl_path[0]) return;
    char done_path[MAX_PATH];
    k_strlcpy(done_path, g_ckpt_ctl_path, sizeof(done_path));
    size_t l = k_strlen(done_path);
    k_strlcpy(done_path + l, ".done", sizeof(done_path) - l);
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)done_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        write_all_svc(fd, status, k_strlen(status));
        svc1(__NR_close, fd);
    }
}

static int resolve_dump_pc(uint64_t raw_pc, uint64_t *out_pc) {
    // Reject checkpoint if interrupted inside vroot's own C/asm bridge (caller will retry 1ms later!)
    if (g_self_lo && raw_pc >= g_self_lo && raw_pc < g_self_hi) return -EAGAIN;
    // Check if raw_pc is inside a Zero-SIGSYS trampoline island!
    int n_isl = vroot_rw_island_count();
    for (int i = 0; i < n_isl; i++) {
        uintptr_t ib = vroot_rw_island_base(i);
        uint32_t isz = vroot_rw_island_size();
        if (ib && raw_pc >= ib && raw_pc < ib + isz) {
            // Inside stub_i_fallback:
            //   +0x18 (offset 24): `svc #0` (kernel backed up PC under SA_RESTART; all guest regs & sp restored!)
            //   +0x1C (offset 28): `b (P + 4)` (right after svc #0 returned -EINTR; all guest regs & sp restored!)
            // Since Trampoline Islands are dumped & restored at their exact VA, BOTH are 100% clean restore PCs!
            uintptr_t rel = (uintptr_t)raw_pc - ib;
            uintptr_t off_in_stub = (rel >= 32) ? ((rel - 32) % 32) : 0;
            if (rel >= 32 && (off_in_stub == 24 || off_in_stub == 28)) {
                *out_pc = raw_pc;
                return 0;
            }
            return -EAGAIN;
        }
    }
    *out_pc = raw_pc;
    return 0;
}

static void emit_guest_vma_subtracted(uint64_t lo, uint64_t hi, uint32_t pr, const char *mpath,
                                      struct ckpt_vma_desc *vmas, uint32_t *vma_cnt) {
    // Skip named kernel/host mappings directly
    if (mpath) {
        if (k_strncmp(mpath, "[vdso]", 6) == 0 ||
            k_strncmp(mpath, "[vvar]", 6) == 0 ||
            k_strncmp(mpath, "[vsyscall]", 10) == 0 ||
            k_strncmp(mpath, "[vectors]", 9) == 0 ||
            k_strncmp(mpath, "[stack]", 7) == 0 ||
            k_strncmp(mpath, "[heap]", 6) == 0 ||
            k_strncmp(mpath, "/system/", 8) == 0 ||
            k_strncmp(mpath, "/apex/", 6) == 0 ||
            k_strncmp(mpath, "/vendor/", 8) == 0 ||
            k_strncmp(mpath, "/dev/__properties__", 19) == 0) {
            return;
        }
    }
    // Subtract any overlapping host/vroot intervals so Linux vma_merge() of adjacent rw-p
    // anonymous mappings NEVER drops guest stack or guest heap pages!
    struct vma_range segs[32];
    int nsegs = 1;
    segs[0].start = (uintptr_t)lo;
    segs[0].end = (uintptr_t)hi;

    for (int h = 0; h < g_host_vma_count && nsegs > 0; h++) {
        uintptr_t hlo = g_host_vmas[h].start;
        uintptr_t hhi = g_host_vmas[h].end;
        struct vma_range next[32];
        int nnext = 0;
        for (int s = 0; s < nsegs; s++) {
            uintptr_t slo = segs[s].start, shi = segs[s].end;
            if (shi <= hlo || slo >= hhi) {
                if (nnext < 32) { next[nnext].start = slo; next[nnext].end = shi; nnext++; }
            } else {
                if (slo < hlo && nnext < 32) { next[nnext].start = slo; next[nnext].end = hlo; nnext++; }
                if (shi > hhi && nnext < 32) { next[nnext].start = hhi; next[nnext].end = shi; nnext++; }
            }
        }
        nsegs = nnext;
        for (int s = 0; s < nsegs; s++) segs[s] = next[s];
    }

    for (int s = 0; s < nsegs && *vma_cnt < MAX_CKPT_VMAS; s++) {
        if (segs[s].end <= segs[s].start) continue;
        if (is_host_or_internal_vma(segs[s].start, segs[s].end, mpath)) continue;
        struct ckpt_vma_desc *d = &vmas[(*vma_cnt)++];
        d->start = (uint64_t)segs[s].start;
        d->end = (uint64_t)segs[s].end;
        d->prot = pr;
        d->is_island = 0;
        d->data_bytes = (pr & PROT_READ) ? (d->end - d->start) : 0;
    }
}

static void perform_live_checkpoint(ucontext_t *uc) {
    if (!g_ckpt_ctl_path[0]) return;

    // 1. Verify PC is at a clean guest boundary (never mid-vroot C code!)
    uint64_t clean_pc = 0;
    if (resolve_dump_pc(uc->uc_mcontext.pc, &clean_pc) != 0) {
        write_ctl_status("RETRY\n");
        return;
    }

    // 2. Read target checkpoint output file path from control file
    char out_path[MAX_PATH];
    k_memset(out_path, 0, sizeof(out_path));
    int cfd = (int)svc4(__NR_openat, AT_FDCWD, (long)g_ckpt_ctl_path, O_RDONLY | O_CLOEXEC, 0);
    if (cfd < 0) {
        write_ctl_status("ERR_NO_CTL\n");
        return;
    }
    long cn = svc3(__NR_read, cfd, (long)out_path, sizeof(out_path) - 1);
    svc1(__NR_close, cfd);
    if (cn <= 0) {
        write_ctl_status("ERR_EMPTY_CTL\n");
        return;
    }
    while (cn > 0 && (out_path[cn - 1] == '\n' || out_path[cn - 1] == '\r' || out_path[cn - 1] == ' ')) {
        out_path[--cn] = '\0';
    }

    // 3. Collect all guest VMAs from /proc/self/maps (read in full into static buffer)
    static char maps_buf[65536];
    int mfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
    if (mfd < 0) {
        write_ctl_status("ERR_MAPS\n");
        return;
    }
    size_t mlen = 0;
    while (mlen + 1 < sizeof(maps_buf)) {
        long r = svc3(__NR_read, mfd, (long)(maps_buf + mlen), (long)(sizeof(maps_buf) - 1 - mlen));
        if (r <= 0) break;
        mlen += (size_t)r;
    }
    svc1(__NR_close, mfd);
    maps_buf[mlen] = '\0';

    static struct ckpt_vma_desc vmas[MAX_CKPT_VMAS];
    uint32_t vma_cnt = 0;
    uint32_t isl_cnt = 0;
    int n_isl = vroot_rw_island_count();
    uint32_t isz = vroot_rw_island_size();

    char *cur = maps_buf;
    while (*cur && vma_cnt < MAX_CKPT_VMAS) {
        char *nl = cur;
        while (*nl && *nl != '\n') nl++;
        char saved_c = *nl;
        *nl = '\0';

        uint64_t lo = 0, hi = 0;
        uint32_t pr = 0;
        const char *mpath = NULL;
        if (parse_maps_line(cur, &lo, &hi, &pr, &mpath) && hi > lo) {
            int is_isl = 0;
            for (int k = 0; k < n_isl; k++) {
                uintptr_t ib = vroot_rw_island_base(k);
                if (ib && lo == (uint64_t)ib && hi == (uint64_t)(ib + isz)) {
                    is_isl = 1;
                    break;
                }
            }
            if (is_isl) {
                vmas[vma_cnt].start = lo;
                vmas[vma_cnt].end = hi;
                vmas[vma_cnt].prot = pr;
                vmas[vma_cnt].is_island = 1;
                vmas[vma_cnt].data_bytes = (pr & PROT_READ) ? (hi - lo) : 0;
                isl_cnt++;
                vma_cnt++;
            } else {
                emit_guest_vma_subtracted(lo, hi, pr, mpath, vmas, &vma_cnt);
            }
        }

        if (!saved_c) break;
        cur = nl + 1;
    }

    // 4. Open checkpoint image output file BEFORE enumerating FDs so we skip out_fd itself
    int out_fd = (int)svc4(__NR_openat, AT_FDCWD, (long)out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        write_ctl_status("ERR_OPEN_OUT\n");
        return;
    }

    // 5. Enumerate open guest FDs (>= 3) with exact lseek() cursor offsets & flags
    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    uint32_t fd_cnt = 0;
    int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd >= 0) {
        char dbuf[4096];
        for (;;) {
            long n = svc3(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
            if (n <= 0) break;
            long pos = 0;
            while (pos < n && fd_cnt < MAX_CKPT_FDS) {
                struct v_dirent64 *d = (struct v_dirent64 *)(dbuf + pos);
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    int gfd = (int)k_atou(d->d_name);
                    if (gfd >= 3 && gfd != dfd && gfd != out_fd) {
                        char lpath[64], htarget[MAX_PATH];
                        k_strlcpy(lpath, "/proc/self/fd/", sizeof(lpath));
                        k_strlcpy(lpath + 14, d->d_name, sizeof(lpath) - 14);
                        long rl = svc4(__NR_readlinkat, AT_FDCWD, (long)lpath, (long)htarget, sizeof(htarget) - 1);
                        if (rl > 0) {
                            htarget[rl] = '\0';
                            struct stat fst;
                            if (svc2(__NR_fstat, gfd, (long)&fst) == 0 &&
                                (S_ISREG(fst.st_mode) || S_ISDIR(fst.st_mode) || S_ISCHR(fst.st_mode))) {
                                long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                long off = S_ISREG(fst.st_mode) ? svc3(__NR_lseek, gfd, 0, SEEK_CUR) : 0;
                                if (off < 0) off = 0;
                                struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                k_memset(ent, 0, sizeof(*ent));
                                ent->fd = gfd;
                                ent->open_flags = (int32_t)(fl >= 0 ? fl : O_RDONLY);
                                ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                ent->is_dir = S_ISDIR(fst.st_mode) ? 1 : 0;
                                ent->offset = off;
                                host_to_guest(htarget, ent->guest_path, sizeof(ent->guest_path));
                            }
                        }
                    }
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, dfd);
    }

    // 6. Populate checkpoint header (CPU GPRs + PC + SP + PSTATE + TPIDR_EL0 + NEON v0..v31)
    static struct ckpt_header hdr;
    k_memset(&hdr, 0, sizeof(hdr));
    hdr.magic = VROOT_CKPT_MAGIC;
    hdr.version = VROOT_CKPT_VERSION;
    hdr.vma_count = vma_cnt;
    hdr.island_count = isl_cnt;
    hdr.fd_count = fd_cnt;
    for (int i = 0; i < 31; i++) hdr.regs[i] = uc->uc_mcontext.regs[i];
    hdr.sp = uc->uc_mcontext.sp;
    hdr.pc = clean_pc;
    hdr.pstate = uc->uc_mcontext.pstate;
    uint64_t tpidr = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tpidr));
    hdr.tpidr_el0 = tpidr;

    struct fpsimd_context *fp = find_fpsimd_ctx(uc);
    if (fp) {
        hdr.has_fpsimd = 1;
        hdr.fpsr = fp->fpsr;
        hdr.fpcr = fp->fpcr;
        k_memcpy(hdr.vregs, fp->vregs, sizeof(hdr.vregs));
    }

    hdr.virt_uid = g_virt_uid; hdr.virt_euid = g_virt_euid; hdr.virt_suid = g_virt_suid;
    hdr.virt_gid = g_virt_gid; hdr.virt_egid = g_virt_egid; hdr.virt_sgid = g_virt_sgid;
    k_strlcpy(hdr.current_exe, g_current_exe, sizeof(hdr.current_exe));
    char host_cwd[MAX_PATH];
    if (svc2(__NR_getcwd, (long)host_cwd, sizeof(host_cwd)) > 0) {
        host_to_guest(host_cwd, hdr.cwd_guest, sizeof(hdr.cwd_guest));
    } else {
        k_strlcpy(hdr.cwd_guest, "/", sizeof(hdr.cwd_guest));
    }
    if (g_vstate) k_strlcpy(hdr.hostname, g_vstate->hostname, sizeof(hdr.hostname));

    // 7. Write Header + FD descriptors + VMA descriptors + Raw VMA Pages!
    int ok = 1;
    if (write_all_svc(out_fd, &hdr, sizeof(hdr)) < 0) ok = 0;
    if (ok && fd_cnt > 0 && write_all_svc(out_fd, fds, fd_cnt * sizeof(fds[0])) < 0) ok = 0;
    if (ok && vma_cnt > 0 && write_all_svc(out_fd, vmas, vma_cnt * sizeof(vmas[0])) < 0) ok = 0;

    // Dump VMA page data page-by-page (so if a file-backed tail page beyond EOF returns -EFAULT,
    // write zero page cleanly instead of crashing!)
    static uint8_t zero_page[4096];
    for (uint32_t i = 0; ok && i < vma_cnt; i++) {
        if (vmas[i].data_bytes == 0) continue;
        uint64_t rem = vmas[i].data_bytes;
        uintptr_t addr = (uintptr_t)vmas[i].start;
        while (rem > 0) {
            size_t chunk = (rem > 65536) ? 65536 : (size_t)rem;
            long wr = svc3(__NR_write, out_fd, (long)addr, (long)chunk);
            if (wr > 0) {
                addr += (uintptr_t)wr;
                rem -= (uint64_t)wr;
            } else if (wr == -EINTR) {
                continue;
            } else {
                // Fallback page-by-page (handles tail pages past file EOF cleanly!)
                size_t pg = (rem > 4096) ? 4096 : (size_t)rem;
                long pw = svc3(__NR_write, out_fd, (long)addr, (long)pg);
                if (pw <= 0) {
                    if (write_all_svc(out_fd, zero_page, pg) < 0) { ok = 0; break; }
                } else if ((size_t)pw < pg) {
                    if (write_all_svc(out_fd, zero_page, pg - (size_t)pw) < 0) { ok = 0; break; }
                }
                addr += pg;
                rem -= pg;
            }
        }
    }

    // 8. Stamp whole-image CRC-32 (the crc32 header field itself is hashed as
    // zero on both sides, so truncation/tampering is detected at restore) —
    // written via pwrite64 into the already-serialized header!
    if (ok) {
        int rfd = (int)svc4(__NR_openat, AT_FDCWD, (long)out_path, O_RDONLY | O_CLOEXEC, 0);
        if (rfd < 0) {
            ok = 0;
        } else {
            uint32_t crc = 0xFFFFFFFFu;
            static uint8_t cb[65536];
            uint64_t foff = 0;
            for (;;) {
                long r = svc4(__NR_pread64, rfd, (long)cb, (long)sizeof(cb), (long)foff);
                if (r < 0) { ok = 0; break; }
                if (r == 0) break;
                size_t zs = 0, zn = 0; // zero the crc32 field bytes wherever they land in this chunk!
                if (foff <= (uint64_t)VROOT_CKPT_CRC_OFF) {
                    if (foff + (uint64_t)r > (uint64_t)VROOT_CKPT_CRC_OFF) {
                        zs = (size_t)((uint64_t)VROOT_CKPT_CRC_OFF - foff);
                        uint64_t avail = (uint64_t)r - zs;
                        zn = (avail < 4) ? (size_t)avail : 4;
                    }
                } else if (foff < (uint64_t)VROOT_CKPT_CRC_OFF + 4) {
                    uint64_t avail = (uint64_t)(VROOT_CKPT_CRC_OFF + 4) - foff;
                    zn = (avail < (uint64_t)r) ? (size_t)avail : (size_t)r;
                }
                for (size_t z = 0; z < zn; z++) cb[zs + z] = 0;
                crc = ckpt_crc32_update(crc, cb, (size_t)r);
                foff += (uint64_t)r;
            }
            svc1(__NR_close, rfd);
            if (ok) {
                hdr.crc32 = crc ^ 0xFFFFFFFFu;
                if (svc4(__NR_pwrite64, out_fd, (long)&hdr.crc32, 4, (long)VROOT_CKPT_CRC_OFF) != 4) ok = 0;
            }
        }
    }

    svc1(__NR_close, out_fd);
    if (ok) {
        char msg[128], nb[32];
        k_strlcpy(msg, "OK vmas=", sizeof(msg));
        k_utoa(vma_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
        k_strlcpy(msg + k_strlen(msg), " islands=", sizeof(msg) - k_strlen(msg));
        k_utoa(isl_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
        k_strlcpy(msg + k_strlen(msg), " fds=", sizeof(msg) - k_strlen(msg));
        k_utoa(fd_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
        k_strlcpy(msg + k_strlen(msg), "\n", sizeof(msg) - k_strlen(msg));
        write_ctl_status(msg);
    } else {
        write_ctl_status("ERR_WRITE\n");
    }
}

void vroot_ckpt_signal_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;

    // Mode 1: Restore Path — self-tgkill(VROOT_CKPT_SIG) uses EL1 rt_sigreturn to atomically
    // restore ALL 31 GPRs, SP, PC, PSTATE, TPIDR_EL0, and 32 NEON registers (q0..q31)!
    if (g_restore_ctx_armed) {
        g_restore_ctx_armed = 0;
        for (int i = 0; i < 31; i++) uc->uc_mcontext.regs[i] = g_restore_hdr.regs[i];
        uc->uc_mcontext.sp = g_restore_hdr.sp;
        uc->uc_mcontext.pc = g_restore_hdr.pc;
        uc->uc_mcontext.pstate = g_restore_hdr.pstate;
        if (g_restore_hdr.has_fpsimd) {
            struct fpsimd_context *fp = find_fpsimd_ctx(uc);
            if (fp) {
                fp->fpsr = g_restore_hdr.fpsr;
                fp->fpcr = g_restore_hdr.fpcr;
                k_memcpy(fp->vregs, g_restore_hdr.vregs, sizeof(g_restore_hdr.vregs));
            }
        }
        uint64_t tpidr = g_restore_hdr.tpidr_el0;
        __asm__ volatile("msr tpidr_el0, %0" :: "r"(tpidr));
        return;
    }

    // Mode 2: Live Checkpoint Dump Path
    perform_live_checkpoint(uc);
}

static void __attribute__((noreturn)) restore_on_loader_stack(void) {
    int fd = g_restore_fd;
    if (fd < 0) {
        fd = (int)svc4(__NR_openat, AT_FDCWD, (long)g_restore_img_path, O_RDONLY | O_CLOEXEC, 0);
    }
    if (fd < 0) {
        k_write_str(2, "vroot-restore: cannot open checkpoint image\n");
        svc1(__NR_exit_group, 125);
    }

    if (read_all_svc(fd, &g_restore_hdr, sizeof(g_restore_hdr)) != (long)sizeof(g_restore_hdr) ||
        g_restore_hdr.magic != VROOT_CKPT_MAGIC || g_restore_hdr.version != VROOT_CKPT_VERSION ||
        g_restore_hdr.vma_count > MAX_CKPT_VMAS || g_restore_hdr.fd_count > MAX_CKPT_FDS) {
        k_write_str(2, "vroot-restore: invalid checkpoint header\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    // Whole-image CRC-32 integrity gate (crc32 field itself hashed as zero —
    // identical to the save-side stamp): reject truncated or tampered images
    // BEFORE any fd/vma table or memory page is trusted!
    {
        uint32_t crc = 0xFFFFFFFFu;
        static uint8_t cb[65536];
        uint64_t foff = 0;
        for (;;) {
            long r = svc4(__NR_pread64, fd, (long)cb, (long)sizeof(cb), (long)foff);
            if (r < 0) {
                k_write_str(2, "vroot-restore: CRC read error\n");
                svc1(__NR_close, fd);
                svc1(__NR_exit_group, 125);
            }
            if (r == 0) break;
            size_t zs = 0, zn = 0;
            if (foff <= (uint64_t)VROOT_CKPT_CRC_OFF) {
                if (foff + (uint64_t)r > (uint64_t)VROOT_CKPT_CRC_OFF) {
                    zs = (size_t)((uint64_t)VROOT_CKPT_CRC_OFF - foff);
                    uint64_t avail = (uint64_t)r - zs;
                    zn = (avail < 4) ? (size_t)avail : 4;
                }
            } else if (foff < (uint64_t)VROOT_CKPT_CRC_OFF + 4) {
                uint64_t avail = (uint64_t)(VROOT_CKPT_CRC_OFF + 4) - foff;
                zn = (avail < (uint64_t)r) ? (size_t)avail : (size_t)r;
            }
            for (size_t z = 0; z < zn; z++) cb[zs + z] = 0;
            crc = ckpt_crc32_update(crc, cb, (size_t)r);
            foff += (uint64_t)r;
        }
        if ((crc ^ 0xFFFFFFFFu) != g_restore_hdr.crc32) {
            k_write_str(2, "vroot-restore: checkpoint image CRC32 mismatch (truncated or tampered)\n");
            svc1(__NR_close, fd);
            svc1(__NR_exit_group, 125);
        }
    }

    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    static struct ckpt_vma_desc vmas[MAX_CKPT_VMAS];
    if (g_restore_hdr.fd_count > 0) {
        size_t fsz = (size_t)g_restore_hdr.fd_count * sizeof(fds[0]);
        if (read_all_svc(fd, fds, fsz) != (long)fsz) {
            k_write_str(2, "vroot-restore: truncated fd table\n");
            svc1(__NR_exit_group, 125);
        }
    }
    if (g_restore_hdr.vma_count > 0) {
        size_t vsz = (size_t)g_restore_hdr.vma_count * sizeof(vmas[0]);
        if (read_all_svc(fd, vmas, vsz) != (long)vsz) {
            k_write_str(2, "vroot-restore: truncated vma table\n");
            svc1(__NR_exit_group, 125);
        }
    }

    // 1. Verify zero address-space collision with this process's host/vroot VMAs!
    for (uint32_t i = 0; i < g_restore_hdr.vma_count; i++) {
        if (is_host_or_internal_vma((uintptr_t)vmas[i].start, (uintptr_t)vmas[i].end, NULL)) {
            k_write_str(2, "vroot-restore: EADDRINUSE VA collision with host ASLR (retry restore)\n");
            svc1(__NR_close, fd);
            svc1(__NR_exit_group, 75); // EX_TEMPFAIL -> vrun restore auto-retries!
        }
    }

    // 2. Restore every Guest VMA + Zero-SIGSYS Trampoline Island at its EXACT virtual address!
    vroot_rewriter_reset_on_exec();
    for (uint32_t i = 0; i < g_restore_hdr.vma_count; i++) {
        uintptr_t lo = (uintptr_t)vmas[i].start;
        size_t len = (size_t)(vmas[i].end - vmas[i].start);
        uint32_t prot = vmas[i].prot;

        if (vmas[i].data_bytes == 0) {
            long m = svc6(__NR_mmap, (long)lo, (long)len, (long)prot,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m < 0 && m > -4096) {
                k_write_str(2, "vroot-restore: mmap PROT_NONE failed\n");
                svc1(__NR_exit_group, 125);
            }
            continue;
        }

        long m = svc6(__NR_mmap, (long)lo, (long)len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (m < 0 && m > -4096) {
            k_write_str(2, "vroot-restore: mmap MAP_FIXED failed\n");
            svc1(__NR_exit_group, 125);
        }
        if (read_all_svc(fd, (void *)lo, (size_t)vmas[i].data_bytes) != (long)vmas[i].data_bytes) {
            k_write_str(2, "vroot-restore: truncated vma pages\n");
            svc1(__NR_exit_group, 125);
        }

        // Re-bind Zero-SIGSYS Trampoline Island dispatch target to THIS process's vroot_rewriter_bridge!
        if (vmas[i].is_island && len >= 16) {
            uint64_t new_bridge = (uint64_t)(uintptr_t)vroot_rewriter_bridge;
            k_memcpy((void *)(lo + 8), &new_bridge, sizeof(new_bridge));
            vroot_rw_register_restored_island(lo);
        }

        if (prot & PROT_EXEC) {
            __builtin___clear_cache((char *)lo, (char *)(lo + len));
        }
        if (prot != (PROT_READ | PROT_WRITE)) {
            svc3(__NR_mprotect, (long)lo, (long)len, (long)prot);
        }
    }
    svc1(__NR_close, fd);

    // 3. Restore process identity, comm name, hostname, and CWD
    g_virt_uid = g_restore_hdr.virt_uid;
    g_virt_euid = g_restore_hdr.virt_euid;
    g_virt_suid = g_restore_hdr.virt_suid;
    g_virt_gid = g_restore_hdr.virt_gid;
    g_virt_egid = g_restore_hdr.virt_egid;
    g_virt_sgid = g_restore_hdr.virt_sgid;
    k_strlcpy(g_current_exe, g_restore_hdr.current_exe, sizeof(g_current_exe));
    {
        const char *comm = g_current_exe;
        for (const char *q = g_current_exe; *q; q++) if (*q == '/') comm = q + 1;
        svc5(__NR_prctl, PR_SET_NAME, (long)comm, 0, 0, 0);
    }
    if (g_vstate && g_restore_hdr.hostname[0]) {
        k_strlcpy(g_vstate->hostname, g_restore_hdr.hostname, sizeof(g_vstate->hostname));
    }
    if (g_restore_hdr.cwd_guest[0]) {
        char hcwd[MAX_PATH];
        if (resolve_path(AT_FDCWD, g_restore_hdr.cwd_guest, hcwd, sizeof(hcwd), NULL, 0, 1) == 0) {
            svc1(__NR_chdir, (long)hcwd);
        }
    }

    // 4. Restore open Guest FDs at exact FD numbers + exact lseek() cursor offsets!
    for (uint32_t i = 0; i < g_restore_hdr.fd_count; i++) {
        char hpath[MAX_PATH];
        if (resolve_path(AT_FDCWD, fds[i].guest_path, hpath, sizeof(hpath), NULL, 0, 1) != 0) continue;
        int ofl = fds[i].open_flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC);
        int nfd = (int)svc4(__NR_openat, AT_FDCWD, (long)hpath, ofl, 0);
        if (nfd < 0) continue;
        if (nfd != fds[i].fd) {
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            long dr = svc3(__NR_dup3, nfd, fds[i].fd, dflags);
            svc1(__NR_close, nfd);
            if (dr < 0) continue;
        } else if (fds[i].fd_flags & FD_CLOEXEC) {
            svc3(__NR_fcntl, fds[i].fd, F_SETFD, FD_CLOEXEC);
        }
        if (!fds[i].is_dir && fds[i].offset > 0) {
            svc3(__NR_lseek, fds[i].fd, (long)fds[i].offset, SEEK_SET);
        }
    }

    // 5. Unblock VROOT_CKPT_SIG and trigger atomic EL1 hardware context resurrection via rt_sigreturn!
    uint64_t unblock = (1ULL << (VROOT_CKPT_SIG - 1)) | (1ULL << (SIGSYS - 1));
    svc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock, 0, 8);
    g_restore_ctx_armed = 1;
    long pid = svc1(__NR_getpid, 0);
    long tid = svc1(__NR_gettid, 0);
    svc3(__NR_tgkill, pid, tid, VROOT_CKPT_SIG);

    // Unreachable — rt_sigreturn teleports directly to restored guest PC!
    svc1(__NR_exit_group, 124);
    for (;;) {}
}

void __attribute__((noreturn)) in_process_restore_trampoline(void) {
    // Pivot onto g_loader_stack_mem before mapping guest VMAs & firing rt_sigreturn!
    uintptr_t loader_sp = (uintptr_t)(g_loader_stack_mem + LOADER_STACK_SZ - 16);
    __asm__ volatile(
        "mov sp, %0\n"
        "br  %1\n"
        :
        : "r"(loader_sp), "r"(restore_on_loader_stack)
        : "memory"
    );
    __builtin_unreachable();
}
