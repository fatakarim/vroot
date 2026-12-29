// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// src/libvulkan_vroot.c - Zero-Libc Compute-Only Vulkan 1.1/1.2 Guest ICD (M1: Handshake & Discovery)
// Compiled with `-shared -fPIC -nostdlib -fno-stack-protector -fno-builtin` (ZERO DT_NEEDED!) so
// the exact same .so loads seamlessly inside Alpine (musl), Debian/Ubuntu (glibc), AND Termux (Bionic).
// Talks to host `vgpud` over /run/vgpu.sock (or $VROOT_VGPU_SOCK) without needing /dev/kgsl-3d0 or /dev/mali0!

#include <stddef.h>
#include <stdint.h>
#include "vgpu_proto.h"

#define VKAPI_EXPORT __attribute__((visibility("default")))

// Linux AArch64 syscall numbers
#define SYS_openat   56L
#define SYS_close    57L
#define SYS_read     63L
#define SYS_write    64L
#define SYS_socket   198L
#define SYS_connect  203L
#define SYS_sendmsg  211L
#define SYS_recvmsg  212L
#define SYS_munmap   215L
#define SYS_mmap     222L
#define SYS_prctl    167L
#define SYS_getpid   172L

#define AT_FDCWD_VAL        (-100L)
#define O_RDONLY_VAL        0L
#define O_CLOEXEC_VAL       02000000L
#define AF_UNIX_VAL         1L
#define SOCK_STREAM_VAL     1L
#define SOCK_CLOEXEC_VAL    02000000L
#define VK_SOL_SOCKET       1
#define VK_SCM_RIGHTS       1
#define VK_MSG_CMSG_CLOEXEC 0x40000000L
#define PROT_RW_VAL         3L
#define MAP_SHARED_VAL      0x01L
#define MAP_PRIV_ANON       0x22L
#define EINTR_VAL           4L

// Kernel AArch64 ABI socket control message structs
struct vk_iovec {
    void  *iov_base;
    size_t iov_len;
};

struct vk_msghdr {
    void            *msg_name;
    uint32_t         msg_namelen;
    uint32_t         _pad0;
    struct vk_iovec *msg_iov;
    size_t           msg_iovlen;
    void            *msg_control;
    size_t           msg_controllen;
    uint32_t         msg_flags;
    uint32_t         _pad1;
};

struct vk_cmsghdr {
    size_t cmsg_len;
    int    cmsg_level;
    int    cmsg_type;
};

static inline long vk_svc1(long nr, long a0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline long vk_svc2(long nr, long a0, long a1) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}

static inline long vk_svc3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static inline long vk_svc4(long nr, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}

static inline long vk_svc5(long nr, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}

static inline long vk_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

// Freestanding helpers (zero libc!)
static void icd_memset(void *dst, int v, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)v;
}

static void icd_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

static size_t icd_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static int icd_strcmp(const char *a, const char *b) {
    if (!a || !b) return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static int icd_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i];
        if (!a[i]) return 0;
    }
    return 0;
}

static void icd_lock(volatile int *l) {
    while (__atomic_exchange_n(l, 1, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static void icd_unlock(volatile int *l) {
    __atomic_store_n(l, 0, __ATOMIC_RELEASE);
}

static int icd_read_exact_fd(int fd, void *buf, size_t n, int *out_fd) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    if (out_fd) *out_fd = -1;
    while (got < n) {
        if (out_fd && *out_fd < 0) {
            union {
                struct vk_cmsghdr hdr;
                uint8_t raw[32];
            } cbuf;
            icd_memset(cbuf.raw, 0, sizeof(cbuf.raw));
            struct vk_iovec iov = { p + got, n - got };
            struct vk_msghdr msg;
            icd_memset(&msg, 0, sizeof(msg));
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.raw;
            msg.msg_controllen = sizeof(cbuf.raw);
            long r = vk_svc3(SYS_recvmsg, fd, (long)&msg, VK_MSG_CMSG_CLOEXEC);
            if (r == -EINTR_VAL) continue;
            if (r <= 0) return -1;
            if (msg.msg_controllen >= sizeof(struct vk_cmsghdr) + sizeof(int) &&
                cbuf.hdr.cmsg_level == VK_SOL_SOCKET &&
                cbuf.hdr.cmsg_type == VK_SCM_RIGHTS) {
                int rfd = -1;
                icd_memcpy(&rfd, cbuf.raw + sizeof(struct vk_cmsghdr), sizeof(int));
                *out_fd = rfd;
            }
            got += (size_t)r;
        } else {
            long r = vk_svc3(SYS_read, fd, (long)(p + got), (long)(n - got));
            if (r == -EINTR_VAL) continue;
            if (r <= 0) return -1;
            got += (size_t)r;
        }
    }
    return 0;
}

static int icd_read_exact(int fd, void *buf, size_t n) {
    return icd_read_exact_fd(fd, buf, n, NULL);
}

static int icd_write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        long w = vk_svc3(SYS_write, fd, (long)(p + sent), (long)(n - sent));
        if (w == -EINTR_VAL) continue;
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int g_trace_missing = -1;

static int icd_env_get(const char *key, char *out, size_t out_cap) {
    size_t klen = icd_strlen(key);
    int fd = (int)vk_svc4(SYS_openat, AT_FDCWD_VAL, (long)"/proc/self/environ",
                          O_RDONLY_VAL | O_CLOEXEC_VAL, 0);
    if (fd < 0) return 0;

    char buf[4096];
    char kv[256];
    size_t kv_len = 0;
    int skip_entry = 0;
    for (;;) {
        long nr = vk_svc3(SYS_read, fd, (long)buf, sizeof(buf));
        if (nr <= 0) break;
        for (long i = 0; i < nr; i++) {
            char ch = buf[i];
            if (ch == '\0') {
                kv[kv_len] = '\0';
                if (!skip_entry && kv_len > klen + 1 && kv[klen] == '=' &&
                    icd_strncmp(kv, key, klen) == 0) {
                    const char *val = kv + klen + 1;
                    size_t vl = icd_strlen(val);
                    if (vl > 0 && vl < out_cap) {
                        icd_memcpy(out, val, vl + 1);
                        vk_svc1(SYS_close, fd);
                        return 1;
                    }
                }
                kv_len = 0;
                skip_entry = 0;
            } else if (!skip_entry) {
                if (kv_len + 1 < sizeof(kv)) kv[kv_len++] = ch;
                else skip_entry = 1;
            }
        }
    }
    vk_svc1(SYS_close, fd);
    return 0;
}

static void icd_trace_missing_sym(const char *scope, const char *pName) {
    if (!pName) return;
    if (g_trace_missing < 0) {
        char val[16];
        g_trace_missing = (icd_env_get("VGPU_TRACE_MISSING", val, sizeof(val)) && val[0] == '1') ? 1 : 0;
    }
    if (!g_trace_missing) return;
    char line[320];
    static const char pfx[] = "[vgpu-icd] MISSING(";
    size_t pos = 0;
    icd_memcpy(line + pos, pfx, sizeof(pfx) - 1); pos += sizeof(pfx) - 1;
    size_t sl = icd_strlen(scope);
    if (sl > 16) sl = 16;
    icd_memcpy(line + pos, scope, sl); pos += sl;
    line[pos++] = ')'; line[pos++] = ':'; line[pos++] = ' ';
    size_t nl = icd_strlen(pName);
    if (pos + nl + 2 > sizeof(line)) nl = sizeof(line) - pos - 2;
    icd_memcpy(line + pos, pName, nl); pos += nl;
    line[pos++] = '\n';
    (void)vk_svc3(SYS_write, 2, (long)line, (long)pos);
}

static void icd_get_sock_path(char out[108]) {
    static const char def_path[] = "/run/vgpu.sock";
    icd_memcpy(out, def_path, sizeof(def_path));
    (void)icd_env_get("VROOT_VGPU_SOCK", out, 108);
}

static int icd_connect_vgpud(void) {
    char path[108];
    icd_get_sock_path(path);

    int fd = (int)vk_svc3(SYS_socket, AF_UNIX_VAL, SOCK_STREAM_VAL | SOCK_CLOEXEC_VAL, 0);
    if (fd < 0) return -1;

    struct {
        uint16_t sun_family;
        char sun_path[108];
    } su;
    icd_memset(&su, 0, sizeof(su));
    su.sun_family = (uint16_t)AF_UNIX_VAL;
    size_t pl = icd_strlen(path);
    if (pl >= sizeof(su.sun_path)) pl = sizeof(su.sun_path) - 1;
    icd_memcpy(su.sun_path, path, pl);
    su.sun_path[pl] = '\0';

    long rc = vk_svc3(SYS_connect, fd, (long)&su, (long)(2 + pl + 1));
    if (rc < 0) {
        vk_svc1(SYS_close, fd);
        return -1;
    }
    return fd;
}

// Lab Exp #2: Guest-resident ICD checkpoint registry in .bss (restored automatically with guest VMAs!)
static struct vgpu_icd_ckpt_table g_icd_ckpt_table;
static volatile int g_icd_ckpt_registered = 0;
static volatile int32_t g_icd_ckpt_pid = 0;

static void icd_ensure_ckpt_table_registered(void) {
    int32_t cur_pid = (int32_t)vk_svc1(SYS_getpid, 0);
    if (!__atomic_load_n(&g_icd_ckpt_registered, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&g_icd_ckpt_pid, __ATOMIC_ACQUIRE) != cur_pid) {
        icd_lock(&g_icd_ckpt_table.lock);
        if (!g_icd_ckpt_registered || g_icd_ckpt_pid != cur_pid) {
            if (g_icd_ckpt_pid != 0 && g_icd_ckpt_pid != cur_pid) {
                icd_memset(g_icd_ckpt_table.socks, 0, sizeof(g_icd_ckpt_table.socks));
                icd_memset(g_icd_ckpt_table.mems, 0, sizeof(g_icd_ckpt_table.mems));
                __atomic_store_n(&g_icd_ckpt_table.rpc_inflight, 0, __ATOMIC_RELEASE);
            }
            g_icd_ckpt_table.magic = VGPU_ICD_CKPT_MAGIC;
            g_icd_ckpt_table.version = VGPU_ICD_CKPT_VERSION;
            g_icd_ckpt_table.struct_bytes = (uint32_t)sizeof(g_icd_ckpt_table);
            (void)vk_svc5(SYS_prctl, (long)VROOT_PR_SET_GPU_TABLE, (long)(uintptr_t)&g_icd_ckpt_table, 0, 0, 0);
            __atomic_store_n(&g_icd_ckpt_pid, cur_pid, __ATOMIC_RELEASE);
            __atomic_store_n(&g_icd_ckpt_registered, 1, __ATOMIC_RELEASE);
        }
        icd_unlock(&g_icd_ckpt_table.lock);
    }
}

static int icd_ckpt_reg_sock(uint32_t session_id, int32_t *sock_fd_ptr) {
    icd_ensure_ckpt_table_registered();
    icd_lock(&g_icd_ckpt_table.lock);
    int slot = -1;
    for (uint32_t i = 0; i < VGPU_ICD_MAX_SOCK_SLOTS; i++) {
        if (!g_icd_ckpt_table.socks[i].in_use) {
            g_icd_ckpt_table.socks[i].in_use = 1U;
            g_icd_ckpt_table.socks[i].session_id = session_id;
            g_icd_ckpt_table.socks[i].sock_fd = *sock_fd_ptr;
            g_icd_ckpt_table.socks[i].sock_fd_ptr_addr = (uint64_t)(uintptr_t)sock_fd_ptr;
            slot = (int)i;
            break;
        }
    }
    icd_unlock(&g_icd_ckpt_table.lock);
    return slot;
}

static void icd_ckpt_unreg_sock(int slot) {
    if (slot < 0 || (uint32_t)slot >= VGPU_ICD_MAX_SOCK_SLOTS) return;
    if ((int32_t)vk_svc1(SYS_getpid, 0) != __atomic_load_n(&g_icd_ckpt_pid, __ATOMIC_ACQUIRE)) return;
    icd_lock(&g_icd_ckpt_table.lock);
    icd_memset(&g_icd_ckpt_table.socks[slot], 0, sizeof(g_icd_ckpt_table.socks[slot]));
    icd_unlock(&g_icd_ckpt_table.lock);
}

static int icd_ckpt_reg_mem(uint32_t session_id, uint64_t device_id, uint64_t mem_id,
                            uint64_t *mapped_sz_ptr, uint32_t *flags_ptr, int32_t *fd_ptr) {
    icd_ensure_ckpt_table_registered();
    icd_lock(&g_icd_ckpt_table.lock);
    int slot = -1;
    for (uint32_t i = 0; i < VGPU_ICD_MAX_MEM_SLOTS; i++) {
        if (!g_icd_ckpt_table.mems[i].in_use) {
            struct vgpu_icd_mem_slot *ms = &g_icd_ckpt_table.mems[i];
            ms->in_use = 1U;
            ms->session_id = session_id;
            ms->device_id = device_id;
            ms->mem_id = mem_id;
            ms->mapped_size = *mapped_sz_ptr;
            ms->base_addr = 0;
            ms->mem_flags = *flags_ptr;
            ms->fd = *fd_ptr;
            ms->fd_ptr_addr = (uint64_t)(uintptr_t)fd_ptr;
            ms->flags_ptr_addr = (uint64_t)(uintptr_t)flags_ptr;
            ms->mapped_sz_ptr_addr = (uint64_t)(uintptr_t)mapped_sz_ptr;
            slot = (int)i;
            break;
        }
    }
    icd_unlock(&g_icd_ckpt_table.lock);
    return slot;
}

static void icd_ckpt_set_mem_map(int slot, void *base_ptr) {
    if (slot < 0 || (uint32_t)slot >= VGPU_ICD_MAX_MEM_SLOTS) return;
    if ((int32_t)vk_svc1(SYS_getpid, 0) != __atomic_load_n(&g_icd_ckpt_pid, __ATOMIC_ACQUIRE)) return;
    icd_lock(&g_icd_ckpt_table.lock);
    if (g_icd_ckpt_table.mems[slot].in_use) {
        g_icd_ckpt_table.mems[slot].base_addr = (uint64_t)(uintptr_t)base_ptr;
    }
    icd_unlock(&g_icd_ckpt_table.lock);
}

static void icd_ckpt_unreg_mem(int slot) {
    if (slot < 0 || (uint32_t)slot >= VGPU_ICD_MAX_MEM_SLOTS) return;
    if ((int32_t)vk_svc1(SYS_getpid, 0) != __atomic_load_n(&g_icd_ckpt_pid, __ATOMIC_ACQUIRE)) return;
    icd_lock(&g_icd_ckpt_table.lock);
    icd_memset(&g_icd_ckpt_table.mems[slot], 0, sizeof(g_icd_ckpt_table.mems[slot]));
    icd_unlock(&g_icd_ckpt_table.lock);
}

static int icd_rpc_call_fd(int fd, uint32_t op, const void *req, uint32_t req_len,
                           void *resp, uint32_t resp_cap, uint32_t *resp_len_out,
                           int32_t *status_out, int *out_fd) {
    __atomic_add_fetch(&g_icd_ckpt_table.rpc_inflight, 1, __ATOMIC_ACQ_REL);
    int rc = -1;
    struct vgpu_vk_hdr hdr = {
        .magic = VGPU_VK_MAGIC,
        .opcode = op,
        .payload_len = req_len,
        .status = 0,
    };
    if (icd_write_exact(fd, &hdr, sizeof(hdr)) != 0) goto out;
    if (req_len > 0 && req && icd_write_exact(fd, req, req_len) != 0) goto out;

    if (out_fd) *out_fd = -1;
    struct vgpu_vk_hdr rh;
    if (icd_read_exact_fd(fd, &rh, sizeof(rh), out_fd) != 0) {
        if (out_fd && *out_fd >= 0) { vk_svc1(SYS_close, *out_fd); *out_fd = -1; }
        goto out;
    }
    if (rh.magic != VGPU_VK_MAGIC || rh.opcode != op) {
        if (out_fd && *out_fd >= 0) { vk_svc1(SYS_close, *out_fd); *out_fd = -1; }
        goto out;
    }
    if (status_out) *status_out = rh.status;
    if (resp_len_out) *resp_len_out = rh.payload_len;

    if (rh.payload_len > 0) {
        uint32_t to_read = (resp && resp_cap > 0)
                           ? ((rh.payload_len <= resp_cap) ? rh.payload_len : resp_cap)
                           : 0;
        if (to_read > 0) {
            if (icd_read_exact(fd, resp, to_read) != 0) {
                if (out_fd && *out_fd >= 0) { vk_svc1(SYS_close, *out_fd); *out_fd = -1; }
                goto out;
            }
        }
        uint32_t drain = rh.payload_len - to_read;
        uint8_t sink[256];
        while (drain > 0) {
            uint32_t chunk = (drain < sizeof(sink)) ? drain : (uint32_t)sizeof(sink);
            if (icd_read_exact(fd, sink, chunk) != 0) {
                if (out_fd && *out_fd >= 0) { vk_svc1(SYS_close, *out_fd); *out_fd = -1; }
                goto out;
            }
            drain -= chunk;
        }
    }
    rc = 0;
out:
    __atomic_sub_fetch(&g_icd_ckpt_table.rpc_inflight, 1, __ATOMIC_RELEASE);
    return rc;
}

static int icd_rpc_call(int fd, uint32_t op, const void *req, uint32_t req_len,
                        void *resp, uint32_t resp_cap, uint32_t *resp_len_out, int32_t *status_out) {
    return icd_rpc_call_fd(fd, op, req, req_len, resp, resp_cap, resp_len_out, status_out, NULL);
}

static int icd_rpc_finish_reply(int fd, uint32_t op, void *resp, uint32_t resp_cap,
                                uint32_t *resp_len_out, int32_t *status_out) {
    struct vgpu_vk_hdr rh;
    if (icd_read_exact(fd, &rh, sizeof(rh)) != 0) return -1;
    if (rh.magic != VGPU_VK_MAGIC || rh.opcode != op) return -1;
    if (status_out) *status_out = rh.status;
    if (resp_len_out) *resp_len_out = rh.payload_len;
    if (rh.payload_len > 0) {
        uint32_t to_read = (resp && resp_cap > 0)
                           ? ((rh.payload_len <= resp_cap) ? rh.payload_len : resp_cap)
                           : 0;
        if (to_read > 0) {
            if (icd_read_exact(fd, resp, to_read) != 0) return -1;
        }
        uint32_t drain = rh.payload_len - to_read;
        uint8_t sink[256];
        while (drain > 0) {
            uint32_t chunk = (drain < sizeof(sink)) ? drain : (uint32_t)sizeof(sink);
            if (icd_read_exact(fd, sink, chunk) != 0) return -1;
            drain -= chunk;
        }
    }
    return 0;
}

static int icd_rpc_call_parts(int fd, uint32_t op,
                              const void *p1, uint32_t l1,
                              const void *p2, uint32_t l2,
                              const void *p3, uint32_t l3,
                              void *resp, uint32_t resp_cap,
                              uint32_t *resp_len_out, int32_t *status_out) {
    uint64_t total = (uint64_t)l1 + (uint64_t)l2 + (uint64_t)l3;
    if (total > VGPU_VK_MAX_PAYLOAD) return -1;
    struct vgpu_vk_hdr hdr;
    hdr.magic = VGPU_VK_MAGIC;
    hdr.opcode = op;
    hdr.payload_len = (uint32_t)total;
    hdr.status = 0;
    __atomic_add_fetch(&g_icd_ckpt_table.rpc_inflight, 1, __ATOMIC_ACQ_REL);
    int rc = -1;
    if (icd_write_exact(fd, &hdr, sizeof(hdr)) != 0) goto out;
    if (l1 > 0 && p1 && icd_write_exact(fd, p1, l1) != 0) goto out;
    if (l2 > 0 && p2 && icd_write_exact(fd, p2, l2) != 0) goto out;
    if (l3 > 0 && p3 && icd_write_exact(fd, p3, l3) != 0) goto out;
    rc = icd_rpc_finish_reply(fd, op, resp, resp_cap, resp_len_out, status_out);
out:
    __atomic_sub_fetch(&g_icd_ckpt_table.rpc_inflight, 1, __ATOMIC_RELEASE);
    return rc;
}

// --- Dispatchable Vulkan Objects (OFFSET 0 MUST BE ICD_LOADER_MAGIC = 0x01CDC0DE!) ---
struct vroot_vk_instance;

struct vroot_vk_phys_dev {
    uintptr_t loader_magic; // Offset 0: overwritten by Khronos Vulkan Loader with dispatch table!
    struct vroot_vk_instance *inst;
    uint64_t host_id;
};

struct vroot_vk_instance {
    uintptr_t loader_magic; // Offset 0: overwritten by Khronos Vulkan Loader with dispatch table!
    int sock_fd;
    volatile int lock;
    size_t alloc_sz;
    uint64_t host_inst_id;
    uint32_t host_api_version;
    uint32_t caps_flags;
    uint32_t session_id;
    int      ckpt_sock_slot;
    uint32_t phys_count;
    struct vroot_vk_phys_dev phys[1];
    int have_props;
    int have_feats;
    int have_mem;
    int have_qfams;
    int have_exts;
    struct vgpu_vk_phys_props_resp props;
    struct vgpu_vk_phys_feats_resp feats;
    struct vgpu_vk_mem_props_resp mem;
    struct vgpu_vk_qfams_resp qfams;
    uint32_t ext_count;
    struct vgpu_vk_ext_entry exts[VGPU_VK_MAX_EXTS];
};

// --- Minimal Vulkan Struct Helpers for pNext Walking ---
struct vk_base_out {
    uint32_t sType;
    struct vk_base_out *pNext;
};

struct vk_ext_props {
    char extensionName[256];
    uint32_t specVersion;
};

struct vk_app_info {
    uint32_t sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
};

struct vk_inst_create_info {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const struct vk_app_info *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
};

// Send HELLO handshake, attaching the 32-byte per-container token from /run/vgpu.token
// (never read from an environment variable so it cannot leak via ps or logs).
static int icd_send_hello(int fd, struct vgpu_vk_hello_resp *hresp) {
    char tpath[128];
    static const char def_tpath[] = "/run/vgpu.token";
    icd_memcpy(tpath, def_tpath, sizeof(def_tpath));
    (void)icd_env_get("VROOT_VGPU_TOKEN_FILE", tpath, sizeof(tpath));

    uint8_t tok[VGPU_AUTH_TOKEN_LEN];
    int has_tok = 0;
    int tfd = (int)vk_svc4(SYS_openat, AT_FDCWD_VAL, (long)tpath,
                           O_RDONLY_VAL | O_CLOEXEC_VAL, 0);
    if (tfd >= 0) {
        size_t got = 0;
        while (got < sizeof(tok)) {
            long r = vk_svc3(SYS_read, tfd, (long)(tok + got), (long)(sizeof(tok) - got));
            if (r == -EINTR_VAL) continue;
            if (r <= 0) break;
            got += (size_t)r;
        }
        vk_svc1(SYS_close, tfd);
        if (got == sizeof(tok)) has_tok = 1;
    }

    uint32_t rlen = 0;
    int32_t st = 0;
    int rc;
    if (has_tok) {
        struct vgpu_vk_hello_auth_req areq;
        areq.proto_ver = VGPU_VK_PROTO_VER;
        areq.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN | VGPU_HELLO_FLAG_SYNC_V2;
        icd_memcpy(areq.auth_token, tok, sizeof(tok));
        rc = icd_rpc_call(fd, VGPU_VK_OP_HELLO, &areq, sizeof(areq),
                          hresp, sizeof(*hresp), &rlen, &st);
        volatile uint8_t *vp = (volatile uint8_t *)&areq;
        for (size_t i = 0; i < sizeof(areq); i++) vp[i] = 0;
    } else {
        struct vgpu_vk_hello_req hreq = { VGPU_VK_PROTO_VER, VGPU_HELLO_FLAG_SYNC_V2 };
        rc = icd_rpc_call(fd, VGPU_VK_OP_HELLO, &hreq, sizeof(hreq),
                          hresp, sizeof(*hresp), &rlen, &st);
    }
    volatile uint8_t *vt = (volatile uint8_t *)tok;
    for (size_t i = 0; i < sizeof(tok); i++) vt[i] = 0;
    if (rc != 0 || st != VGPU_VK_SUCCESS || rlen < sizeof(*hresp)) return -1;
    return 0;
}

static inline int icd_sync_v2(const struct vroot_vk_instance *inst) {
    return inst && ((inst->caps_flags & VGPU_HELLO_CAPS_SYNC_V2) != 0U);
}

// --- Instance-Level Functions ---
static int32_t vroot_vkEnumerateInstanceVersion(uint32_t *pApiVersion) {
    if (!pApiVersion) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    // Query live host version if vgpud is reachable; default to Vulkan 1.1.0 otherwise
    uint32_t ver = (1U << 22) | (1U << 12);
    int fd = icd_connect_vgpud();
    if (fd >= 0) {
        struct vgpu_vk_hello_resp hresp;
        if (icd_send_hello(fd, &hresp) == 0 && hresp.host_api_version >= ver) {
            ver = hresp.host_api_version;
        }
        vk_svc1(SYS_close, fd);
    }
    *pApiVersion = ver;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkEnumerateInstanceExtensionProperties(const char *pLayerName,
                                                            uint32_t *pPropertyCount,
                                                            struct vk_ext_props *pProperties) {
    if (pLayerName != NULL) return VGPU_VK_ERROR_EXTENSION_NOT_PRESENT;
    static const struct { const char *name; uint32_t ver; } inst_exts[] = {
        { "VK_KHR_get_physical_device_properties2", 2 },
        { "VK_KHR_external_memory_capabilities", 1 },
    };
    const uint32_t total = (uint32_t)(sizeof(inst_exts) / sizeof(inst_exts[0]));
    if (!pProperties) {
        *pPropertyCount = total;
        return VGPU_VK_SUCCESS;
    }
    uint32_t to_copy = (*pPropertyCount < total) ? *pPropertyCount : total;
    for (uint32_t i = 0; i < to_copy; i++) {
        icd_memset(pProperties[i].extensionName, 0, 256);
        size_t l = icd_strlen(inst_exts[i].name);
        icd_memcpy(pProperties[i].extensionName, inst_exts[i].name, l);
        pProperties[i].specVersion = inst_exts[i].ver;
    }
    *pPropertyCount = to_copy;
    return (to_copy < total) ? VGPU_VK_INCOMPLETE : VGPU_VK_SUCCESS;
}

static int32_t vroot_vkEnumerateInstanceLayerProperties(uint32_t *pPropertyCount, void *pProperties) {
    (void)pProperties;
    if (pPropertyCount) *pPropertyCount = 0;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkCreateInstance(const struct vk_inst_create_info *pCreateInfo,
                                      const void *pAllocator,
                                      struct vroot_vk_instance **pInstance) {
    (void)pAllocator;
    if (!pInstance) return VGPU_VK_ERROR_INITIALIZATION_FAILED;

    int fd = icd_connect_vgpud();
    if (fd < 0) return VGPU_VK_ERROR_INCOMPATIBLE_DRIVER;

    struct vgpu_vk_hello_resp hresp;
    uint32_t rlen = 0;
    int32_t st = 0;
    if (icd_send_hello(fd, &hresp) != 0) {
        vk_svc1(SYS_close, fd);
        return VGPU_VK_ERROR_INCOMPATIBLE_DRIVER;
    }

    struct vgpu_vk_create_inst_req creq = {
        .requested_api_version = (pCreateInfo && pCreateInfo->pApplicationInfo)
                                     ? pCreateInfo->pApplicationInfo->apiVersion
                                     : ((1U << 22) | (1U << 12)),
        .reserved = 0,
    };
    struct vgpu_vk_create_inst_resp cresp;
    if (icd_rpc_call(fd, VGPU_VK_OP_CREATE_INSTANCE, &creq, sizeof(creq),
                     &cresp, sizeof(cresp), &rlen, &st) != 0 || st != VGPU_VK_SUCCESS) {
        vk_svc1(SYS_close, fd);
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }

    size_t sz = (sizeof(struct vroot_vk_instance) + 65535UL) & ~65535UL;
    long m = vk_svc6(SYS_mmap, 0, (long)sz, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
    if (m < 0 && m > -4096) {
        vk_svc1(SYS_close, fd);
        return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    }

    struct vroot_vk_instance *inst = (struct vroot_vk_instance *)(uintptr_t)m;
    icd_memset(inst, 0, sizeof(*inst));
    inst->loader_magic = VGPU_ICD_LOADER_MAGIC;
    inst->sock_fd = fd;
    inst->alloc_sz = sz;
    inst->host_inst_id = cresp.inst_id;
    inst->host_api_version = hresp.host_api_version;
    inst->caps_flags = hresp.caps_flags;
    inst->session_id = hresp.session_id;
    inst->ckpt_sock_slot = icd_ckpt_reg_sock(inst->session_id, &inst->sock_fd);

    struct vgpu_vk_id_req ereq = { .id = cresp.inst_id };
    struct vgpu_vk_enum_phys_resp eresp;
    if (icd_rpc_call(fd, VGPU_VK_OP_ENUM_PHYS_DEVS, &ereq, sizeof(ereq),
                     &eresp, sizeof(eresp), &rlen, &st) == 0 &&
        st == VGPU_VK_SUCCESS && eresp.count > 0) {
        inst->phys_count = 1;
        inst->phys[0].loader_magic = VGPU_ICD_LOADER_MAGIC;
        inst->phys[0].inst = inst;
        inst->phys[0].host_id = eresp.phys_ids[0];
    }

    *pInstance = inst;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyInstance(struct vroot_vk_instance *inst, const void *pAllocator) {
    (void)pAllocator;
    if (!inst) return;
    icd_ckpt_unreg_sock(inst->ckpt_sock_slot);
    inst->ckpt_sock_slot = -1;
    if (inst->sock_fd >= 0) {
        struct vgpu_vk_id_req dreq = { .id = inst->host_inst_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        (void)icd_rpc_call(inst->sock_fd, VGPU_VK_OP_DESTROY_INSTANCE, &dreq, sizeof(dreq),
                           NULL, 0, &rlen, &st);
        vk_svc1(SYS_close, inst->sock_fd);
    }
    size_t sz = inst->alloc_sz;
    vk_svc2(SYS_munmap, (long)(uintptr_t)inst, (long)sz);
}

static int32_t vroot_vkEnumeratePhysicalDevices(struct vroot_vk_instance *inst,
                                                uint32_t *pPhysicalDeviceCount,
                                                struct vroot_vk_phys_dev **pPhysicalDevices) {
    if (!inst || !pPhysicalDeviceCount) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    if (!pPhysicalDevices) {
        *pPhysicalDeviceCount = inst->phys_count;
        return VGPU_VK_SUCCESS;
    }
    uint32_t n = (*pPhysicalDeviceCount < inst->phys_count) ? *pPhysicalDeviceCount : inst->phys_count;
    for (uint32_t i = 0; i < n; i++) {
        pPhysicalDevices[i] = &inst->phys[i];
    }
    *pPhysicalDeviceCount = n;
    return (n < inst->phys_count) ? VGPU_VK_INCOMPLETE : VGPU_VK_SUCCESS;
}

// --- Lazy-Cached Host PhysicalDevice Fetchers ---
static int ensure_props(struct vroot_vk_phys_dev *pd) {
    struct vroot_vk_instance *inst = pd->inst;
    icd_lock(&inst->lock);
    if (!inst->have_props) {
        struct vgpu_vk_id_req q = { .id = pd->host_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        if (icd_rpc_call(inst->sock_fd, VGPU_VK_OP_GET_PHYS_PROPS, &q, sizeof(q),
                         &inst->props, sizeof(inst->props), &rlen, &st) == 0 && st == VGPU_VK_SUCCESS) {
            inst->have_props = 1;
        }
    }
    int ok = inst->have_props;
    icd_unlock(&inst->lock);
    return ok;
}

static int ensure_feats(struct vroot_vk_phys_dev *pd) {
    struct vroot_vk_instance *inst = pd->inst;
    icd_lock(&inst->lock);
    if (!inst->have_feats) {
        struct vgpu_vk_id_req q = { .id = pd->host_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        if (icd_rpc_call(inst->sock_fd, VGPU_VK_OP_GET_PHYS_FEATURES, &q, sizeof(q),
                         &inst->feats, sizeof(inst->feats), &rlen, &st) == 0 && st == VGPU_VK_SUCCESS) {
            inst->have_feats = 1;
        }
    }
    int ok = inst->have_feats;
    icd_unlock(&inst->lock);
    return ok;
}

static int ensure_mem(struct vroot_vk_phys_dev *pd) {
    struct vroot_vk_instance *inst = pd->inst;
    icd_lock(&inst->lock);
    if (!inst->have_mem) {
        struct vgpu_vk_id_req q = { .id = pd->host_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        if (icd_rpc_call(inst->sock_fd, VGPU_VK_OP_GET_PHYS_MEM_PROPS, &q, sizeof(q),
                         &inst->mem, sizeof(inst->mem), &rlen, &st) == 0 && st == VGPU_VK_SUCCESS) {
            inst->have_mem = 1;
        }
    }
    int ok = inst->have_mem;
    icd_unlock(&inst->lock);
    return ok;
}

static int ensure_qfams(struct vroot_vk_phys_dev *pd) {
    struct vroot_vk_instance *inst = pd->inst;
    icd_lock(&inst->lock);
    if (!inst->have_qfams) {
        struct vgpu_vk_id_req q = { .id = pd->host_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        if (icd_rpc_call(inst->sock_fd, VGPU_VK_OP_GET_PHYS_QUEUE_FAMS, &q, sizeof(q),
                         &inst->qfams, sizeof(inst->qfams), &rlen, &st) == 0 && st == VGPU_VK_SUCCESS) {
            inst->have_qfams = 1;
        }
    }
    int ok = inst->have_qfams;
    icd_unlock(&inst->lock);
    return ok;
}

static int ensure_exts(struct vroot_vk_phys_dev *pd) {
    struct vroot_vk_instance *inst = pd->inst;
    icd_lock(&inst->lock);
    if (!inst->have_exts) {
        struct vgpu_vk_id_req q = { .id = pd->host_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        if (icd_rpc_call(inst->sock_fd, VGPU_VK_OP_ENUM_DEV_EXTS, &q, sizeof(q),
                         inst->exts, sizeof(inst->exts), &rlen, &st) == 0 && st == VGPU_VK_SUCCESS) {
            inst->ext_count = rlen / (uint32_t)sizeof(struct vgpu_vk_ext_entry);
            if (inst->ext_count > VGPU_VK_MAX_EXTS) inst->ext_count = VGPU_VK_MAX_EXTS;
            inst->have_exts = 1;
        }
    }
    int ok = inst->have_exts;
    icd_unlock(&inst->lock);
    return ok;
}

// --- Physical Device Queries (100% Honest Host Capabilities Pass-Through) ---
static void vroot_vkGetPhysicalDeviceProperties(struct vroot_vk_phys_dev *pd, void *pProperties) {
    if (!pd || !pProperties || !ensure_props(pd)) return;
    icd_memcpy(pProperties, pd->inst->props.raw_props, VGPU_VK_PHYS_PROPS_BYTES);
}

static void vroot_vkGetPhysicalDeviceProperties2(struct vroot_vk_phys_dev *pd, void *pProperties2) {
    if (!pd || !pProperties2 || !ensure_props(pd)) return;
    const struct vgpu_vk_phys_props_resp *pr = &pd->inst->props;
    icd_memcpy((uint8_t *)pProperties2 + 16, pr->raw_props, VGPU_VK_PHYS_PROPS_BYTES);

    struct vk_base_out *n = ((struct vk_base_out *)pProperties2)->pNext;
    while (n) {
        if (n->sType == VGPU_STYPE_PHYS_DEV_SUBGROUP_PROPERTIES && pr->has_subgroup) {
            struct { uint32_t sType; void *pNext; uint32_t sz, stages, ops, quad; } *o = (void *)n;
            o->sz = pr->subgroup_size;
            o->stages = pr->subgroup_stages;
            o->ops = pr->subgroup_ops;
            o->quad = pr->subgroup_quad_all_stages;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_MAINTENANCE_3_PROPERTIES && pr->has_maint3) {
            struct { uint32_t sType; void *pNext; uint32_t maxPerSet; uint32_t pad; uint64_t maxAlloc; } *o = (void *)n;
            o->maxPerSet = pr->max_per_set_descriptors;
            o->maxAlloc = pr->max_memory_allocation_size;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_DRIVER_PROPERTIES) {
            // Exact Khronos AArch64 size: 536 bytes (520 bytes payload after sType+pNext)
            icd_memset((uint8_t *)n + 16, 0, 520);
            if (pr->has_driver_props) {
                struct { uint32_t sType; void *pNext; uint32_t id; char name[256]; char info[256]; uint8_t conf[4]; } *o = (void *)n;
                o->id = pr->driver_id;
                icd_memcpy(o->name, pr->driver_name, 256);
                icd_memcpy(o->info, pr->driver_info, 256);
                icd_memcpy(o->conf, pr->conformance_ver, 4);
            }
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_VULKAN_1_2_PROPERTIES) {
            // Exact Khronos AArch64 size: 736 bytes (720 bytes payload after sType+pNext).
            // Zero ALL trailing fields first so unpopulated fields never expose caller stack/heap garbage!
            icd_memset((uint8_t *)n + 16, 0, 720);
            if (pr->has_driver_props) {
                struct { uint32_t sType; void *pNext; uint32_t id; char name[256]; char info[256]; uint8_t conf[4]; } *o = (void *)n;
                o->id = pr->driver_id;
                icd_memcpy(o->name, pr->driver_name, 256);
                icd_memcpy(o->info, pr->driver_info, 256);
                icd_memcpy(o->conf, pr->conformance_ver, 4);
            }
            // Exact Khronos AArch64 offsets verified against vulkan_core.h:
            // 720: maxTimelineSemaphoreValueDifference, 728: framebufferIntegerColorSampleCounts
            *(uint64_t *)((uint8_t *)n + 720) = UINT64_MAX;
            *(uint32_t *)((uint8_t *)n + 728) = 1U;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_VULKAN_1_1_PROPERTIES) {
            // Exact Khronos AArch64 size: 112 bytes (96 bytes payload after sType+pNext).
            // 64: subgroupSize, 68: stages, 72: ops, 76: quad, 96: maxPerSetDescriptors, 104: maxMemoryAllocationSize
            icd_memset((uint8_t *)n + 16, 0, 96);
            if (pr->has_subgroup) {
                uint32_t *u = (uint32_t *)((uint8_t *)n + 64);
                u[0] = pr->subgroup_size;
                u[1] = pr->subgroup_stages;
                u[2] = pr->subgroup_ops;
                u[3] = pr->subgroup_quad_all_stages;
            }
            uint64_t max_alloc = pr->max_memory_allocation_size ? pr->max_memory_allocation_size : (1024ULL * 1024ULL * 1024ULL);
            uint32_t max_per_set = pr->max_per_set_descriptors ? pr->max_per_set_descriptors : 1024U;
            *(uint32_t *)((uint8_t *)n + 96) = max_per_set;
            *(uint64_t *)((uint8_t *)n + 104) = max_alloc;
        } else if (n->sType == 1000413001U /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_PROPERTIES */) {
            uint64_t max_alloc = pr->max_memory_allocation_size ? pr->max_memory_allocation_size : (1024ULL * 1024ULL * 1024ULL);
            *(uint64_t *)((uint8_t *)n + 16) = max_alloc;
        } else if (n->sType == 54U /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_PROPERTIES */) {
            // Exact Khronos AArch64 size: 216 bytes (200 bytes payload after sType+pNext).
            // 16: minSubgroupSize, 20: maxSubgroupSize, 24: maxComputeWorkgroupSubgroups,
            // 28: requiredSubgroupSizeStages, 208: maxBufferSize
            icd_memset((uint8_t *)n + 16, 0, 200);
            uint32_t sg = pr->subgroup_size ? pr->subgroup_size : 32U;
            *(uint32_t *)((uint8_t *)n + 16) = sg;
            *(uint32_t *)((uint8_t *)n + 20) = sg;
            *(uint32_t *)((uint8_t *)n + 24) = 32U;
            *(uint32_t *)((uint8_t *)n + 28) = 0x20U;
            uint64_t max_alloc = pr->max_memory_allocation_size ? pr->max_memory_allocation_size : (1024ULL * 1024ULL * 1024ULL);
            *(uint64_t *)((uint8_t *)n + 208) = max_alloc;
        } else if (n->sType == 1000225000U /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_PROPERTIES */) {
            uint32_t sg = pr->subgroup_size ? pr->subgroup_size : 32U;
            *(uint32_t *)((uint8_t *)n + 16) = sg;
            *(uint32_t *)((uint8_t *)n + 20) = sg;
            *(uint32_t *)((uint8_t *)n + 24) = 32U;
            *(uint32_t *)((uint8_t *)n + 28) = 0x20U;
        }
        n = n->pNext;
    }
}

static void vroot_vkGetPhysicalDeviceFeatures(struct vroot_vk_phys_dev *pd, void *pFeatures) {
    if (!pd || !pFeatures || !ensure_feats(pd)) return;
    icd_memcpy(pFeatures, pd->inst->feats.raw_features, VGPU_VK_PHYS_FEATURES_BYTES);
}

static void vroot_vkGetPhysicalDeviceFeatures2(struct vroot_vk_phys_dev *pd, void *pFeatures2) {
    if (!pd || !pFeatures2 || !ensure_feats(pd)) return;
    const struct vgpu_vk_phys_feats_resp *fr = &pd->inst->feats;
    icd_memcpy((uint8_t *)pFeatures2 + 16, fr->raw_features, VGPU_VK_PHYS_FEATURES_BYTES);

    struct vk_base_out *n = ((struct vk_base_out *)pFeatures2)->pNext;
    while (n) {
        if (n->sType == VGPU_STYPE_PHYS_DEV_16BIT_STORAGE_FEATURES && fr->has_16bit_storage) {
            struct { uint32_t sType; void *pNext; uint32_t sb16, u16, pc16, io16; } *o = (void *)n;
            o->sb16 = fr->storage_buf_16bit;
            o->u16 = fr->uniform_storage_16bit;
            o->pc16 = fr->push_const_16bit;
            o->io16 = fr->io_16bit;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_8BIT_STORAGE_FEATURES && fr->has_8bit_storage) {
            struct { uint32_t sType; void *pNext; uint32_t sb8, u8, pc8; } *o = (void *)n;
            o->sb8 = fr->storage_buf_8bit;
            o->u8 = fr->uniform_storage_8bit;
            o->pc8 = fr->push_const_8bit;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_FLOAT16_INT8_FEATURES && fr->has_fp16_int8) {
            struct { uint32_t sType; void *pNext; uint32_t fp16, i8; } *o = (void *)n;
            o->fp16 = fr->shader_float16;
            o->i8 = fr->shader_int8;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_SUBGROUP_SIZE_CTRL_FEAT && fr->has_subgroup_size_ctrl) {
            struct { uint32_t sType; void *pNext; uint32_t ctrl, full; } *o = (void *)n;
            o->ctrl = fr->subgroup_size_control;
            o->full = fr->compute_full_subgroups;
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_VULKAN_1_1_FEATURES) {
            uint32_t *f = (uint32_t *)((uint8_t *)n + 16);
            icd_memset(f, 0, 12 * sizeof(uint32_t));
            if (fr->has_16bit_storage) {
                f[0] = fr->storage_buf_16bit;
                f[1] = fr->uniform_storage_16bit;
                f[2] = fr->push_const_16bit;
                f[3] = fr->io_16bit;
            }
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_VULKAN_1_2_FEATURES) {
            uint32_t *f = (uint32_t *)((uint8_t *)n + 16);
            icd_memset(f, 0, 48 * sizeof(uint32_t));
            // Exact Khronos AArch64 VkPhysicalDeviceVulkan12Features indices (after sType+pNext at offset 16):
            // 2: storageBuffer8BitAccess, 3: uniformAndStorageBuffer8BitAccess, 4: storagePushConstant8
            // 5: shaderBufferInt64Atomics, 6: shaderSharedInt64Atomics, 7: shaderFloat16, 8: shaderInt8
            if (fr->has_8bit_storage) {
                f[2] = fr->storage_buf_8bit;
                f[3] = fr->uniform_storage_8bit;
                f[4] = fr->push_const_8bit;
            }
            if (fr->has_fp16_int8) {
                f[7] = fr->shader_float16;
                f[8] = fr->shader_int8;
            }
        }
        n = n->pNext;
    }
}

static void vroot_vkGetPhysicalDeviceMemoryProperties(struct vroot_vk_phys_dev *pd, void *pMemProps) {
    if (!pd || !pMemProps || !ensure_mem(pd)) return;
    icd_memcpy(pMemProps, pd->inst->mem.raw_mem_props, VGPU_VK_PHYS_MEMPROPS_BYTES);
}

static void vroot_vkGetPhysicalDeviceMemoryProperties2(struct vroot_vk_phys_dev *pd, void *pMemProps2) {
    if (!pd || !pMemProps2 || !ensure_mem(pd)) return;
    icd_memcpy((uint8_t *)pMemProps2 + 16, pd->inst->mem.raw_mem_props, VGPU_VK_PHYS_MEMPROPS_BYTES);
    struct vk_base_out *n = ((struct vk_base_out *)pMemProps2)->pNext;
    while (n) {
        if (n->sType == 1000237000U /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT */) {
            struct { uint32_t sType; void *pNext; uint64_t heapBudget[16]; uint64_t heapUsage[16]; } *mb = (void *)n;
            const struct {
                uint32_t mtc; struct { uint32_t f, h; } mt[32];
                uint32_t mhc; struct { uint64_t sz; uint32_t f, p; } mh[16];
            } *mp = (const void *)pd->inst->mem.raw_mem_props;
            icd_memset(mb->heapBudget, 0, sizeof(mb->heapBudget));
            icd_memset(mb->heapUsage, 0, sizeof(mb->heapUsage));
            for (uint32_t i = 0; i < mp->mhc && i < 16U; i++) {
                mb->heapBudget[i] = mp->mh[i].sz;
            }
        }
        n = n->pNext;
    }
}

static void vroot_vkGetPhysicalDeviceQueueFamilyProperties(struct vroot_vk_phys_dev *pd,
                                                           uint32_t *pQueueFamilyPropertyCount,
                                                           void *pQueueFamilyProperties) {
    if (!pd || !pQueueFamilyPropertyCount || !ensure_qfams(pd)) return;
    const struct vgpu_vk_qfams_resp *qr = &pd->inst->qfams;
    if (!pQueueFamilyProperties) {
        *pQueueFamilyPropertyCount = qr->count;
        return;
    }
    uint32_t n = (*pQueueFamilyPropertyCount < qr->count) ? *pQueueFamilyPropertyCount : qr->count;
    struct { uint32_t flags, cnt, tsBits, gran[3]; } *out = pQueueFamilyProperties;
    for (uint32_t i = 0; i < n; i++) {
        out[i].flags = qr->qfams[i].queue_flags;
        out[i].cnt = qr->qfams[i].queue_count;
        out[i].tsBits = qr->qfams[i].timestamp_valid_bits;
        out[i].gran[0] = qr->qfams[i].min_img_gran[0];
        out[i].gran[1] = qr->qfams[i].min_img_gran[1];
        out[i].gran[2] = qr->qfams[i].min_img_gran[2];
    }
    *pQueueFamilyPropertyCount = n;
}

static void vroot_vkGetPhysicalDeviceQueueFamilyProperties2(struct vroot_vk_phys_dev *pd,
                                                            uint32_t *pQueueFamilyPropertyCount,
                                                            void *pQueueFamilyProperties2) {
    if (!pd || !pQueueFamilyPropertyCount || !ensure_qfams(pd)) return;
    const struct vgpu_vk_qfams_resp *qr = &pd->inst->qfams;
    if (!pQueueFamilyProperties2) {
        *pQueueFamilyPropertyCount = qr->count;
        return;
    }
    uint32_t n = (*pQueueFamilyPropertyCount < qr->count) ? *pQueueFamilyPropertyCount : qr->count;
    struct { uint32_t sType; void *pNext; uint32_t flags, cnt, tsBits, gran[3]; } *out = pQueueFamilyProperties2;
    for (uint32_t i = 0; i < n; i++) {
        out[i].flags = qr->qfams[i].queue_flags;
        out[i].cnt = qr->qfams[i].queue_count;
        out[i].tsBits = qr->qfams[i].timestamp_valid_bits;
        out[i].gran[0] = qr->qfams[i].min_img_gran[0];
        out[i].gran[1] = qr->qfams[i].min_img_gran[1];
        out[i].gran[2] = qr->qfams[i].min_img_gran[2];
    }
    *pQueueFamilyPropertyCount = n;
}

static int32_t vroot_vkEnumerateDeviceExtensionProperties(struct vroot_vk_phys_dev *pd,
                                                          const char *pLayerName,
                                                          uint32_t *pPropertyCount,
                                                          struct vk_ext_props *pProperties) {
    if (pLayerName != NULL) return VGPU_VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!pd || !pPropertyCount || !ensure_exts(pd)) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    uint32_t total = pd->inst->ext_count;
    if (!pProperties) {
        *pPropertyCount = total;
        return VGPU_VK_SUCCESS;
    }
    uint32_t n = (*pPropertyCount < total) ? *pPropertyCount : total;
    for (uint32_t i = 0; i < n; i++) {
        icd_memcpy(pProperties[i].extensionName, pd->inst->exts[i].extension_name, 256);
        pProperties[i].specVersion = pd->inst->exts[i].spec_version;
    }
    *pPropertyCount = n;
    return (n < total) ? VGPU_VK_INCOMPLETE : VGPU_VK_SUCCESS;
}

static int32_t vroot_vkEnumerateDeviceLayerProperties(struct vroot_vk_phys_dev *pd,
                                                      uint32_t *pPropertyCount,
                                                      void *pProperties) {
    (void)pd; (void)pProperties;
    if (pPropertyCount) *pPropertyCount = 0;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkGetPhysicalDeviceFormatProperties(struct vroot_vk_phys_dev *pd,
                                                      uint32_t format,
                                                      void *pFormatProperties) {
    if (!pd || !pFormatProperties) return;
    struct vroot_vk_instance *inst = pd->inst;
    struct vgpu_vk_format_props_req q = { .phys_id = pd->host_id, .format = format, .reserved = 0 };
    struct vgpu_vk_format_props_resp r;
    icd_memset(&r, 0, sizeof(r));
    uint32_t rlen = 0;
    int32_t st = 0;
    icd_lock(&inst->lock);
    (void)icd_rpc_call(inst->sock_fd, VGPU_VK_OP_GET_PHYS_FORMAT_PROPS, &q, sizeof(q),
                       &r, sizeof(r), &rlen, &st);
    icd_unlock(&inst->lock);
    uint32_t *out = (uint32_t *)pFormatProperties;
    out[0] = r.linear_tiling;
    out[1] = r.optimal_tiling;
    out[2] = r.buffer_features;
}

static void vroot_vkGetPhysicalDeviceFormatProperties2(struct vroot_vk_phys_dev *pd,
                                                       uint32_t format,
                                                       void *pFormatProperties2) {
    if (!pd || !pFormatProperties2) return;
    vroot_vkGetPhysicalDeviceFormatProperties(pd, format, (uint8_t *)pFormatProperties2 + 16);
}

static int32_t vroot_vkGetPhysicalDeviceImageFormatProperties(struct vroot_vk_phys_dev *pd,
                                                              uint32_t format, uint32_t type,
                                                              uint32_t tiling, uint32_t usage,
                                                              uint32_t flags, void *pProps) {
    (void)pd; (void)format; (void)type; (void)tiling; (void)usage; (void)flags;
    if (pProps) icd_memset(pProps, 0, 32);
    return -11; // VK_ERROR_FORMAT_NOT_SUPPORTED (Compute-Only ICD)
}

static int32_t vroot_vkGetPhysicalDeviceImageFormatProperties2(struct vroot_vk_phys_dev *pd,
                                                               const void *pInfo, void *pProps2) {
    (void)pd; (void)pInfo;
    if (pProps2) icd_memset((uint8_t *)pProps2 + 16, 0, 32);
    return -11; // VK_ERROR_FORMAT_NOT_SUPPORTED (Compute-Only ICD)
}

static void vroot_vkGetPhysicalDeviceSparseImageFormatProperties(struct vroot_vk_phys_dev *pd,
                                                                 uint32_t format, uint32_t type,
                                                                 uint32_t samples, uint32_t usage,
                                                                 uint32_t tiling, uint32_t *pCnt,
                                                                 void *pProps) {
    (void)pd; (void)format; (void)type; (void)samples; (void)usage; (void)tiling; (void)pProps;
    if (pCnt) *pCnt = 0;
}

static void vroot_vkGetPhysicalDeviceSparseImageFormatProperties2(struct vroot_vk_phys_dev *pd,
                                                                  const void *pInfo, uint32_t *pCnt,
                                                                  void *pProps2) {
    (void)pd; (void)pInfo; (void)pProps2;
    if (pCnt) *pCnt = 0;
}

static int32_t vroot_vkEnumeratePhysicalDeviceGroups(struct vroot_vk_instance *inst,
                                                     uint32_t *pGroupCount, void *pGroupProps) {
    if (!inst || !pGroupCount) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    if (!pGroupProps) {
        *pGroupCount = (inst->phys_count > 0) ? 1U : 0U;
        return VGPU_VK_SUCCESS;
    }
    if (*pGroupCount == 0 || inst->phys_count == 0) {
        *pGroupCount = 0;
        return (inst->phys_count > 0) ? VGPU_VK_INCOMPLETE : VGPU_VK_SUCCESS;
    }
    struct { uint32_t sType; void *pNext; uint32_t count; void *devs[32]; uint32_t subsetAlloc; } *g = pGroupProps;
    g->count = 1;
    icd_memset(g->devs, 0, sizeof(g->devs));
    g->devs[0] = &inst->phys[0];
    g->subsetAlloc = 0;
    *pGroupCount = 1;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkGetPhysicalDeviceExternalBufferProperties(struct vroot_vk_phys_dev *pd,
                                                              const void *pInfo, void *pProps) {
    (void)pd; (void)pInfo;
    if (pProps) icd_memset((uint8_t *)pProps + 16, 0, 12);
}

static void vroot_vkGetPhysicalDeviceExternalFenceProperties(struct vroot_vk_phys_dev *pd,
                                                             const void *pInfo, void *pProps) {
    (void)pd; (void)pInfo;
    if (pProps) icd_memset((uint8_t *)pProps + 16, 0, 12);
}

static void vroot_vkGetPhysicalDeviceExternalSemaphoreProperties(struct vroot_vk_phys_dev *pd,
                                                                 const void *pInfo, void *pProps) {
    (void)pd; (void)pInfo;
    if (pProps) icd_memset((uint8_t *)pProps + 16, 0, 12);
}

// --- M2a Device, Queue, Buffer & SCM_RIGHTS Memory Objects ---
struct vroot_vk_queue {
    uintptr_t loader_magic; // Offset 0: overwritten by Khronos Vulkan Loader!
    struct vroot_vk_device *dev;
    uint64_t host_id;
    uint32_t qfam;
    uint32_t qidx;
};

struct vroot_vk_mem_slab;

struct vroot_vk_device {
    uintptr_t loader_magic; // Offset 0: overwritten by Khronos Vulkan Loader!
    struct vroot_vk_phys_dev *pd;
    struct vroot_vk_instance *inst;
    uint64_t host_id;
    size_t alloc_sz;
    struct vroot_vk_queue queues[4];
    volatile int sem_lock;
    uint64_t sem_vals[256];
    uint64_t sem_pending[256];
    uint8_t  sem_used[256];
    uint32_t next_sem;
    volatile int mem_slab_lock;
    struct vroot_vk_mem_slab *mem_slabs;
    uint32_t submit_epoch;
    uint32_t map_state_dirty;
    uint64_t pending_reset_fences[16];
    uint32_t pending_reset_cnt;
    struct {
        uint64_t buf_id;
        uint64_t size;
        uint64_t align;
        uint32_t bits;
        uint32_t valid;
    } buf_req_cache[64];
};

struct vroot_vk_memory {
    uint64_t host_id;
    uint64_t alloc_size;
    uint64_t mapped_size;
    uint64_t map_offset;
    uint64_t map_size;
    uint32_t mem_flags;
    int      fd;
    void    *base_ptr;
    struct vroot_vk_mem_slab *slab;
    uint32_t slab_idx;
    uint8_t  is_mapped;
    uint8_t  is_coherent;
    uint8_t  map_state_dirty;
    uint8_t  host_dirty_hint;
    int      ckpt_mem_slot;
    uint32_t last_sync_epoch;
};
_Static_assert(sizeof(struct vroot_vk_memory) == 80, "vroot_vk_memory size changed");

#define VROOT_MEM_SLAB_BYTES 65536UL
#define VROOT_MEM_SLAB_CAP   800U
struct vroot_vk_mem_slab {
    struct vroot_vk_mem_slab *next;
    uint32_t used_count;
    uint32_t _pad;
    uint8_t  used[VROOT_MEM_SLAB_CAP];
    struct vroot_vk_memory slots[VROOT_MEM_SLAB_CAP];
};
_Static_assert(sizeof(struct vroot_vk_mem_slab) <= VROOT_MEM_SLAB_BYTES, "vroot_vk_mem_slab exceeds 64K slab");

static struct vroot_vk_memory *icd_alloc_mem_wrapper(struct vroot_vk_device *dev) {
    icd_lock(&dev->mem_slab_lock);
    for (struct vroot_vk_mem_slab *s = dev->mem_slabs; s; s = s->next) {
        if (s->used_count < VROOT_MEM_SLAB_CAP) {
            for (uint32_t i = 0; i < VROOT_MEM_SLAB_CAP; i++) {
                if (!s->used[i]) {
                    s->used[i] = 1;
                    s->used_count++;
                    struct vroot_vk_memory *m = &s->slots[i];
                    icd_memset(m, 0, sizeof(*m));
                    m->fd = -1;
                    m->slab = s;
                    m->slab_idx = i;
                    m->ckpt_mem_slot = -1;
                    icd_unlock(&dev->mem_slab_lock);
                    return m;
                }
            }
        }
    }
    long wm = vk_svc6(SYS_mmap, 0, (long)VROOT_MEM_SLAB_BYTES, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
    if (wm < 0 && wm > -4096) {
        icd_unlock(&dev->mem_slab_lock);
        return NULL;
    }
    struct vroot_vk_mem_slab *ns = (struct vroot_vk_mem_slab *)(uintptr_t)wm;
    ns->next = dev->mem_slabs;
    ns->used_count = 1;
    ns->used[0] = 1;
    dev->mem_slabs = ns;
    struct vroot_vk_memory *m = &ns->slots[0];
    icd_memset(m, 0, sizeof(*m));
    m->fd = -1;
    m->slab = ns;
    m->slab_idx = 0;
    m->ckpt_mem_slot = -1;
    icd_unlock(&dev->mem_slab_lock);
    return m;
}

static void icd_free_mem_wrapper(struct vroot_vk_device *dev, struct vroot_vk_memory *mem) {
    if (!dev || !mem || !mem->slab || mem->slab_idx >= VROOT_MEM_SLAB_CAP) return;
    icd_lock(&dev->mem_slab_lock);
    struct vroot_vk_mem_slab *s = mem->slab;
    uint32_t idx = mem->slab_idx;
    if (s->used[idx]) {
        s->used[idx] = 0;
        if (s->used_count > 0) s->used_count--;
    }
    icd_memset(mem, 0, sizeof(*mem));
    icd_unlock(&dev->mem_slab_lock);
}

struct vk_dev_queue_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float *pQueuePriorities;
};

struct vk_dev_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t queueCreateInfoCount;
    const struct vk_dev_queue_ci *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
};

struct vk_buf_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint64_t size;
    uint32_t usage;
    uint32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
};

struct vk_mem_req {
    uint64_t size;
    uint64_t alignment;
    uint32_t memoryTypeBits;
    uint32_t _pad;
};

struct vk_mem_alloc_info {
    uint32_t sType;
    const void *pNext;
    uint64_t allocationSize;
    uint32_t memoryTypeIndex;
    uint32_t _pad;
};

struct vk_mapped_mem_range {
    uint32_t sType;
    const void *pNext;
    uint64_t memory;
    uint64_t offset;
    uint64_t size;
};

static void *vroot_vkGetDeviceProcAddr(void *dev, const char *pName);

static int32_t vroot_vkCreateDevice(struct vroot_vk_phys_dev *pd, const struct vk_dev_ci *ci,
                                    const void *al, struct vroot_vk_device **pDevice) {
    (void)al;
    if (!pd || !pd->inst || !pDevice) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    struct vroot_vk_instance *inst = pd->inst;

    uint8_t reqbuf[4096];
    struct vgpu_vk_create_dev_req q;
    icd_memset(&q, 0, sizeof(q));
    q.phys_dev_id = pd->host_id;
    q.queue_family_index = (ci && ci->queueCreateInfoCount > 0 && ci->pQueueCreateInfos)
                               ? ci->pQueueCreateInfos[0].queueFamilyIndex : 0;
    q.queue_count = (ci && ci->queueCreateInfoCount > 0 && ci->pQueueCreateInfos)
                        ? ci->pQueueCreateInfos[0].queueCount : 1;
    q.flags = ci ? ci->flags : 0;

    size_t pos = sizeof(q);
    uint32_t ecnt = 0;
    if (ci && ci->enabledExtensionCount > 0 && ci->ppEnabledExtensionNames) {
        for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
            const char *en = ci->ppEnabledExtensionNames[i];
            if (!en) continue;
            size_t el = icd_strlen(en);
            if (pos + el + 1 > sizeof(reqbuf)) break;
            icd_memcpy(reqbuf + pos, en, el + 1);
            pos += el + 1;
            ecnt++;
        }
    }
    q.enabled_ext_count = ecnt;
    icd_memcpy(reqbuf, &q, sizeof(q));

    struct vgpu_vk_create_dev_resp r;
    icd_memset(&r, 0, sizeof(r));
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_INITIALIZATION_FAILED;
    icd_lock(&inst->lock);
    int rrc = icd_rpc_call(inst->sock_fd, VGPU_VK_OP_CREATE_DEVICE, reqbuf, (uint32_t)pos,
                           &r, sizeof(r), &rlen, &st);
    icd_unlock(&inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.device_id == 0) {
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }

    size_t sz = (sizeof(struct vroot_vk_device) + 65535UL) & ~65535UL;
    long m = vk_svc6(SYS_mmap, 0, (long)sz, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
    if (m < 0 && m > -4096) {
        struct vgpu_vk_id_req dq = { .id = r.device_id };
        uint32_t drlen = 0; int32_t dst = 0;
        icd_lock(&inst->lock);
        (void)icd_rpc_call(inst->sock_fd, VGPU_VK_OP_DESTROY_DEVICE, &dq, sizeof(dq),
                           NULL, 0, &drlen, &dst);
        icd_unlock(&inst->lock);
        return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    struct vroot_vk_device *d = (struct vroot_vk_device *)(uintptr_t)m;
    icd_memset(d, 0, sizeof(*d));
    d->loader_magic = VGPU_ICD_LOADER_MAGIC;
    d->pd = pd;
    d->inst = inst;
    d->host_id = r.device_id;
    d->alloc_sz = sz;
    d->submit_epoch = 1U;
    for (int qi = 0; qi < 4; qi++) {
        d->queues[qi].loader_magic = VGPU_ICD_LOADER_MAGIC;
        d->queues[qi].dev = d;
        d->queues[qi].host_id = r.device_id;
        d->queues[qi].qfam = q.queue_family_index;
        d->queues[qi].qidx = (uint32_t)qi;
    }
    *pDevice = d;
    return VGPU_VK_SUCCESS;
}

static int32_t icd_flush_pending_resets_locked(struct vroot_vk_device *dev) {
    if (!dev || !dev->inst || dev->pending_reset_cnt == 0) return VGPU_VK_SUCCESS;
    struct vgpu_vk_fences_req q;
    q.device_id = dev->host_id;
    q.timeout_ns = 0;
    q.wait_all = 0;
    q.fence_count = dev->pending_reset_cnt;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_RESET_FENCES,
                                 &q, (uint32_t)sizeof(q),
                                 dev->pending_reset_fences, dev->pending_reset_cnt * (uint32_t)sizeof(uint64_t),
                                 NULL, 0, NULL, 0, &rlen, &st);
    dev->pending_reset_cnt = 0;
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static void vroot_vkDestroyDevice(struct vroot_vk_device *dev, const void *al) {
    (void)al;
    if (!dev) return;
    if (dev->inst && dev->inst->sock_fd >= 0) {
        struct vgpu_vk_id_req q = { .id = dev->host_id };
        uint32_t rlen = 0;
        int32_t st = 0;
        icd_lock(&dev->inst->lock);
        (void)icd_flush_pending_resets_locked(dev);
        (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_DEVICE, &q, sizeof(q),
                           NULL, 0, &rlen, &st);
        icd_unlock(&dev->inst->lock);
    }
    struct vroot_vk_mem_slab *s = dev->mem_slabs;
    while (s) {
        struct vroot_vk_mem_slab *nxt = s->next;
        for (uint32_t i = 0; i < VROOT_MEM_SLAB_CAP; i++) {
            if (s->used[i]) {
                struct vroot_vk_memory *m = &s->slots[i];
                icd_ckpt_unreg_mem(m->ckpt_mem_slot);
                m->ckpt_mem_slot = -1;
                if (m->base_ptr && m->mapped_size > 0) {
                    vk_svc2(SYS_munmap, (long)(uintptr_t)m->base_ptr, (long)m->mapped_size);
                }
                if (m->fd >= 0) vk_svc1(SYS_close, m->fd);
            }
        }
        vk_svc2(SYS_munmap, (long)(uintptr_t)s, (long)VROOT_MEM_SLAB_BYTES);
        s = nxt;
    }
    size_t sz = dev->alloc_sz;
    vk_svc2(SYS_munmap, (long)(uintptr_t)dev, (long)sz);
}

static void vroot_vkGetDeviceQueue(struct vroot_vk_device *dev, uint32_t qfam, uint32_t qidx, void **pQueue) {
    if (!dev || !dev->inst || !pQueue) return;
    struct vgpu_vk_get_queue_req q = { .device_id = dev->host_id, .queue_family_index = qfam, .queue_index = qidx };
    struct vgpu_vk_get_queue_resp r = { .queue_id = dev->host_id };
    uint32_t rlen = 0;
    int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_GET_DEVICE_QUEUE, &q, sizeof(q),
                       &r, sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    uint32_t slot = (qidx < 4U) ? qidx : 0U;
    dev->queues[slot].host_id = r.queue_id;
    dev->queues[slot].qfam = qfam;
    dev->queues[slot].qidx = qidx;
    *pQueue = &dev->queues[slot];
}

static void vroot_vkGetDeviceQueue2(struct vroot_vk_device *dev, const void *pQueueInfo, void **pQueue) {
    if (!dev || !pQueueInfo || !pQueue) return;
    // VkDeviceQueueInfo2: sType(4)+pad(4)+pNext(8)+flags(4)+queueFamilyIndex(4)+queueIndex(4)
    const uint32_t *u = (const uint32_t *)((const uint8_t *)pQueueInfo + 16);
    vroot_vkGetDeviceQueue(dev, u[1], u[2], pQueue);
}

static int32_t vroot_vkDeviceWaitIdle(struct vroot_vk_device *dev) {
    if (!dev || !dev->inst) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vgpu_vk_id_req q = { .id = dev->host_id };
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_SUCCESS;
    icd_lock(&dev->inst->lock);
    (void)icd_flush_pending_resets_locked(dev);
    if (icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DEVICE_WAIT_IDLE, &q, sizeof(q),
                     NULL, 0, &rlen, &st) != 0) st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_unlock(&dev->inst->lock);
    return st;
}

static int32_t vroot_vkQueueWaitIdle(struct vroot_vk_queue *queue) {
    if (!queue || !queue->dev || !queue->dev->inst) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vgpu_vk_id_req q = { .id = queue->host_id };
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_SUCCESS;
    icd_lock(&queue->dev->inst->lock);
    (void)icd_flush_pending_resets_locked(queue->dev);
    if (icd_rpc_call(queue->dev->inst->sock_fd, VGPU_VK_OP_QUEUE_WAIT_IDLE, &q, sizeof(q),
                     NULL, 0, &rlen, &st) != 0) st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_unlock(&queue->dev->inst->lock);
    return st;
}

static int32_t vroot_vkCreateBuffer(struct vroot_vk_device *dev, const struct vk_buf_ci *ci,
                                    const void *al, uint64_t *pBuffer) {
    (void)al;
    if (!dev || !dev->inst || !ci || !pBuffer) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    struct vgpu_vk_create_buf_req q = {
        .device_id = dev->host_id,
        .size = ci->size,
        .usage = ci->usage,
        .sharing_mode = ci->sharingMode,
        .flags = ci->flags,
        ._pad = 0,
    };
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
    if (icd_sync_v2(dev->inst)) {
        struct vgpu_vk_create_buf_ex_resp rx;
        icd_memset(&rx, 0, sizeof(rx));
        icd_lock(&dev->inst->lock);
        int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_CREATE_BUFFER_EX, &q, sizeof(q),
                               &rx, sizeof(rx), &rlen, &st);
        if (rrc == 0 && st == VGPU_VK_SUCCESS && rx.buffer_id != 0) {
            uint32_t cidx = (uint32_t)(rx.buffer_id & 63U);
            dev->buf_req_cache[cidx].buf_id = rx.buffer_id;
            dev->buf_req_cache[cidx].size = rx.mem_req_size;
            dev->buf_req_cache[cidx].align = rx.mem_req_alignment;
            dev->buf_req_cache[cidx].bits = rx.mem_req_type_bits;
            dev->buf_req_cache[cidx].valid = 1U;
        }
        icd_unlock(&dev->inst->lock);
        if (rrc != 0 || st != VGPU_VK_SUCCESS) return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_DEVICE_LOST;
        *pBuffer = rx.buffer_id;
        return VGPU_VK_SUCCESS;
    }
    struct vgpu_vk_create_buf_resp r = {0};
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_CREATE_BUFFER, &q, sizeof(q),
                           &r, sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS) return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_DEVICE_LOST;
    *pBuffer = r.buffer_id;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyBuffer(struct vroot_vk_device *dev, uint64_t buffer, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !buffer) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = buffer };
    uint32_t rlen = 0;
    int32_t st = 0;
    icd_lock(&dev->inst->lock);
    uint32_t cidx = (uint32_t)(buffer & 63U);
    if (dev->buf_req_cache[cidx].valid && dev->buf_req_cache[cidx].buf_id == buffer) {
        dev->buf_req_cache[cidx].valid = 0U;
    }
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_BUFFER, &q, sizeof(q),
                       NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static void vroot_vkGetBufferMemoryRequirements(struct vroot_vk_device *dev, uint64_t buffer,
                                                struct vk_mem_req *pMemReq) {
    if (!dev || !dev->inst || !buffer || !pMemReq) return;
    icd_lock(&dev->inst->lock);
    uint32_t cidx = (uint32_t)(buffer & 63U);
    if (dev->buf_req_cache[cidx].valid && dev->buf_req_cache[cidx].buf_id == buffer) {
        pMemReq->size = dev->buf_req_cache[cidx].size;
        pMemReq->alignment = dev->buf_req_cache[cidx].align;
        pMemReq->memoryTypeBits = dev->buf_req_cache[cidx].bits;
        icd_unlock(&dev->inst->lock);
        return;
    }
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = buffer };
    struct vgpu_vk_mem_req_resp r;
    icd_memset(&r, 0, sizeof(r));
    uint32_t rlen = 0;
    int32_t st = 0;
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_GET_BUFFER_MEM_REQ, &q, sizeof(q),
                       &r, sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    pMemReq->size = r.size;
    pMemReq->alignment = r.alignment;
    pMemReq->memoryTypeBits = r.memory_type_bits;
}

static void vroot_vkGetBufferMemoryRequirements2(struct vroot_vk_device *dev, const void *pInfo, void *pMemReq2) {
    if (!dev || !pInfo || !pMemReq2) return;
    uint64_t buf = *(const uint64_t *)((const uint8_t *)pInfo + 16);
    vroot_vkGetBufferMemoryRequirements(dev, buf, (struct vk_mem_req *)((uint8_t *)pMemReq2 + 16));
}

static int32_t vroot_vkAllocateMemory(struct vroot_vk_device *dev, const struct vk_mem_alloc_info *ai,
                                      const void *al, uint64_t *pMemory) {
    (void)al;
    if (!dev || !dev->inst || !ai || !pMemory) return VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
    struct vgpu_vk_alloc_mem_req q = {
        .device_id = dev->host_id,
        .allocation_size = ai->allocationSize,
        .memory_type_index = ai->memoryTypeIndex,
        ._pad = 0,
    };
    struct vgpu_vk_alloc_mem_resp r;
    icd_memset(&r, 0, sizeof(r));
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
    int rx_fd = -1;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_fd(dev->inst->sock_fd, VGPU_VK_OP_ALLOCATE_MEMORY, &q, sizeof(q),
                              &r, sizeof(r), &rlen, &st, &rx_fd);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.mem_id == 0) {
        if (rx_fd >= 0) vk_svc1(SYS_close, rx_fd);
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
    }

    struct vroot_vk_memory *mem = icd_alloc_mem_wrapper(dev);
    if (!mem) {
        if (rx_fd >= 0) vk_svc1(SYS_close, rx_fd);
        struct vgpu_vk_handle_req fq = { .device_id = dev->host_id, .handle_id = r.mem_id };
        icd_lock(&dev->inst->lock);
        (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_FREE_MEMORY, &fq, sizeof(fq), NULL, 0, &rlen, &st);
        icd_unlock(&dev->inst->lock);
        return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    mem->host_id = r.mem_id;
    mem->alloc_size = ai->allocationSize;
    mem->mapped_size = r.mapped_size;
    mem->mem_flags = r.mem_flags;
    mem->fd = rx_fd;
    mem->base_ptr = NULL;
    mem->is_coherent = 1U;
    if (ensure_mem(dev->pd)) {
        const uint8_t *raw = dev->inst->mem.raw_mem_props;
        uint32_t mtc = *(const uint32_t *)raw;
        if (ai->memoryTypeIndex < mtc && ai->memoryTypeIndex < 32U) {
            uint32_t pflags = *(const uint32_t *)(raw + 4 + (size_t)ai->memoryTypeIndex * 8U);
            mem->is_coherent = (pflags & 0x4U) ? 1U : 0U;
        }
    }
    mem->last_sync_epoch = dev->submit_epoch;
    mem->ckpt_mem_slot = icd_ckpt_reg_mem(dev->inst->session_id, dev->host_id, mem->host_id,
                                          &mem->mapped_size, &mem->mem_flags, &mem->fd);
    *pMemory = (uint64_t)(uintptr_t)mem;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkFreeMemory(struct vroot_vk_device *dev, uint64_t memory, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !memory) return;
    struct vroot_vk_memory *mem = (struct vroot_vk_memory *)(uintptr_t)memory;
    icd_ckpt_unreg_mem(mem->ckpt_mem_slot);
    mem->ckpt_mem_slot = -1;
    if (mem->base_ptr && mem->mapped_size > 0) {
        vk_svc2(SYS_munmap, (long)(uintptr_t)mem->base_ptr, (long)mem->mapped_size);
        mem->base_ptr = NULL;
    }
    if (mem->fd >= 0) {
        vk_svc1(SYS_close, mem->fd);
        mem->fd = -1;
    }
    struct vgpu_vk_handle_req fq = { .device_id = dev->host_id, .handle_id = mem->host_id };
    uint32_t rlen = 0;
    int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_FREE_MEMORY, &fq, sizeof(fq), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
    icd_free_mem_wrapper(dev, mem);
}

static int32_t vroot_vkBindBufferMemory(struct vroot_vk_device *dev, uint64_t buffer,
                                        uint64_t memory, uint64_t memoryOffset) {
    if (!dev || !dev->inst || !buffer || !memory) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    struct vroot_vk_memory *mem = (struct vroot_vk_memory *)(uintptr_t)memory;
    struct vgpu_vk_bind_buf_mem_req q = {
        .device_id = dev->host_id,
        .buffer_id = buffer,
        .mem_id = mem->host_id,
        .memory_offset = memoryOffset,
    };
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_BIND_BUFFER_MEMORY, &q, sizeof(q),
                           NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static int32_t vroot_vkBindBufferMemory2(struct vroot_vk_device *dev, uint32_t bindInfoCount,
                                         const void *pBindInfos) {
    if (!dev || !pBindInfos) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    const uint8_t *base = (const uint8_t *)pBindInfos;
    // Khronos VkBindBufferMemoryInfo: sType(4)+pad(4)+pNext(8)+buffer(8)+memory(8)+memoryOffset(8) = 40 bytes
    for (uint32_t i = 0; i < bindInfoCount; i++) {
        const uint8_t *e = base + (size_t)i * 40;
        uint64_t buf = *(const uint64_t *)(e + 16);
        uint64_t mem = *(const uint64_t *)(e + 24);
        uint64_t off = *(const uint64_t *)(e + 32);
        int32_t rc = vroot_vkBindBufferMemory(dev, buf, mem, off);
        if (rc != VGPU_VK_SUCCESS) return rc;
    }
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkMapMemory(struct vroot_vk_device *dev, uint64_t memory,
                                 uint64_t offset, uint64_t size, uint32_t flags, void **ppData) {
    (void)flags;
    if (!dev || !dev->inst || !memory || !ppData) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    struct vroot_vk_memory *mem = (struct vroot_vk_memory *)(uintptr_t)memory;
    if (mem->fd < 0 || mem->mapped_size == 0 || offset >= mem->mapped_size) {
        return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    // Zero-RPC local mmap of host-allocated memfd/DMA-BUF (cached until vkFreeMemory!)
    if (!mem->base_ptr) {
        long m = vk_svc6(SYS_mmap, 0, (long)mem->mapped_size, PROT_RW_VAL, MAP_SHARED_VAL, mem->fd, 0);
        if (m < 0 && m > -4096) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
        mem->base_ptr = (void *)(uintptr_t)m;
        icd_ckpt_set_mem_map(mem->ckpt_mem_slot, mem->base_ptr);
    }
    uint64_t eff_limit = (mem->alloc_size > 0 && mem->alloc_size <= mem->mapped_size)
                             ? mem->alloc_size
                             : mem->mapped_size;
    uint64_t avail = (offset < eff_limit) ? (eff_limit - offset) : (mem->mapped_size - offset);
    uint64_t actual_size = (size == UINT64_MAX || size > avail) ? avail : size;
    if (icd_sync_v2(dev->inst)) {
        if (mem->is_coherent && mem->last_sync_epoch != dev->submit_epoch) {
            struct vgpu_vk_mem_sync_ctrl_req sq = {
                .device_id = dev->host_id,
                .mem_id = mem->host_id,
                .offset = offset,
                .size = actual_size,
                .flags = VGPU_MEM_SYNC_FLAG_MAP_READBACK,
                .is_mapped = 1U,
            };
            uint32_t rlen = 0;
            int32_t st = VGPU_VK_SUCCESS;
            icd_lock(&dev->inst->lock);
            int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_MEM_SYNC_CTRL, &sq, sizeof(sq),
                                   NULL, 0, &rlen, &st);
            icd_unlock(&dev->inst->lock);
            if (rrc != 0 || st != VGPU_VK_SUCCESS) {
                return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_DEVICE_LOST;
            }
            if (offset == 0 && actual_size >= eff_limit) {
                mem->last_sync_epoch = dev->submit_epoch;
            }
            mem->map_state_dirty = 0;
        } else {
            mem->map_state_dirty = 1U;
            dev->map_state_dirty = 1U;
        }
    }
    mem->map_offset = offset;
    mem->map_size = actual_size;
    mem->is_mapped = 1;
    *ppData = (uint8_t *)mem->base_ptr + offset;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkUnmapMemory(struct vroot_vk_device *dev, uint64_t memory) {
    if (!dev || !dev->inst || !memory) return;
    struct vroot_vk_memory *mem = (struct vroot_vk_memory *)(uintptr_t)memory;
    if (mem->base_ptr && mem->is_mapped) {
        if (!(mem->mem_flags & VGPU_MEM_FLAG_ZERO_COPY)) {
            if (icd_sync_v2(dev->inst)) {
                if (mem->is_coherent && mem->map_size > 0) {
                    struct vgpu_vk_mem_sync_ctrl_req sq = {
                        .device_id = dev->host_id,
                        .mem_id = mem->host_id,
                        .offset = mem->map_offset,
                        .size = mem->map_size,
                        .flags = VGPU_MEM_SYNC_FLAG_UNMAP_FLUSH,
                        .is_mapped = 0U,
                    };
                    uint32_t rlen = 0;
                    int32_t st = 0;
                    icd_lock(&dev->inst->lock);
                    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_MEM_SYNC_CTRL, &sq, sizeof(sq),
                                       NULL, 0, &rlen, &st);
                    icd_unlock(&dev->inst->lock);
                    mem->map_state_dirty = 0;
                } else {
                    mem->map_state_dirty = 1U;
                    dev->map_state_dirty = 1U;
                }
            } else if (mem->map_size > 0) {
                struct vgpu_vk_mem_range_req q = {
                    .device_id = dev->host_id,
                    .mem_id = mem->host_id,
                    .offset = mem->map_offset,
                    .size = mem->map_size,
                };
                uint32_t rlen = 0;
                int32_t st = 0;
                icd_lock(&dev->inst->lock);
                (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_FLUSH_MEMORY, &q, sizeof(q), NULL, 0, &rlen, &st);
                icd_unlock(&dev->inst->lock);
            }
        } else if (icd_sync_v2(dev->inst)) {
            mem->host_dirty_hint = 1U;
            mem->map_state_dirty = 1U;
            dev->map_state_dirty = 1U;
        }
    }
    mem->map_offset = 0;
    mem->map_size = 0;
    mem->is_mapped = 0;
}

static int32_t vroot_vkFlushMappedMemoryRanges(struct vroot_vk_device *dev, uint32_t count,
                                               const struct vk_mapped_mem_range *ranges) {
    if (!dev || !dev->inst) return VGPU_VK_ERROR_DEVICE_LOST;
    for (uint32_t i = 0; i < count; i++) {
        if (!ranges[i].memory) continue;
        struct vroot_vk_memory *mem = (struct vroot_vk_memory *)(uintptr_t)ranges[i].memory;
        if ((mem->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && mem->is_coherent) continue;
        struct vgpu_vk_mem_range_req q = {
            .device_id = dev->host_id,
            .mem_id = mem->host_id,
            .offset = ranges[i].offset,
            .size = ranges[i].size,
        };
        uint32_t rlen = 0;
        int32_t st = VGPU_VK_SUCCESS;
        icd_lock(&dev->inst->lock);
        int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_FLUSH_MEMORY, &q, sizeof(q), NULL, 0, &rlen, &st);
        icd_unlock(&dev->inst->lock);
        if (rrc != 0 || st != VGPU_VK_SUCCESS) return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_DEVICE_LOST;
    }
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkInvalidateMappedMemoryRanges(struct vroot_vk_device *dev, uint32_t count,
                                                    const struct vk_mapped_mem_range *ranges) {
    if (!dev || !dev->inst) return VGPU_VK_ERROR_DEVICE_LOST;
    for (uint32_t i = 0; i < count; i++) {
        if (!ranges[i].memory) continue;
        struct vroot_vk_memory *mem = (struct vroot_vk_memory *)(uintptr_t)ranges[i].memory;
        if ((mem->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && mem->is_coherent) continue;
        struct vgpu_vk_mem_range_req q = {
            .device_id = dev->host_id,
            .mem_id = mem->host_id,
            .offset = ranges[i].offset,
            .size = ranges[i].size,
        };
        uint32_t rlen = 0;
        int32_t st = VGPU_VK_SUCCESS;
        icd_lock(&dev->inst->lock);
        int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_INVALIDATE_MEMORY, &q, sizeof(q), NULL, 0, &rlen, &st);
        icd_unlock(&dev->inst->lock);
        if (rrc != 0 || st != VGPU_VK_SUCCESS) return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_DEVICE_LOST;
        if (ranges[i].offset == 0 && ranges[i].size == UINT64_MAX) {
            mem->last_sync_epoch = dev->submit_epoch;
        }
    }
    return VGPU_VK_SUCCESS;
}

// --- M2b: Shaders, Descriptors, Pipelines, Local Command Buffer Recorder, Fences & QueueSubmit ---
struct vk_shader_mod_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    size_t codeSize;
    const uint32_t *pCode;
};

struct vk_dsl_binding {
    uint32_t binding;
    uint32_t descriptorType;
    uint32_t descriptorCount;
    uint32_t stageFlags;
    const void *pImmutableSamplers;
};

struct vk_dsl_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t bindingCount;
    const struct vk_dsl_binding *pBindings;
};

struct vk_push_const_range {
    uint32_t stageFlags;
    uint32_t offset;
    uint32_t size;
};

struct vk_pipe_layout_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t setLayoutCount;
    const uint64_t *pSetLayouts;
    uint32_t pushConstantRangeCount;
    const struct vk_push_const_range *pPushConstantRanges;
};

struct vk_spec_map_entry {
    uint32_t constantID;
    uint32_t offset;
    size_t size;
};

struct vk_spec_info {
    uint32_t mapEntryCount;
    const struct vk_spec_map_entry *pMapEntries;
    size_t dataSize;
    const void *pData;
};

struct vk_pipe_shader_stage_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t stage;
    uint64_t module;
    const char *pName;
    const struct vk_spec_info *pSpecializationInfo;
};

struct vk_compute_pipe_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    struct vk_pipe_shader_stage_ci stage;
    uint64_t layout;
    uint64_t basePipelineHandle;
    int32_t basePipelineIndex;
};

struct vk_desc_pool_size {
    uint32_t type;
    uint32_t descriptorCount;
};

struct vk_desc_pool_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t maxSets;
    uint32_t poolSizeCount;
    const struct vk_desc_pool_size *pPoolSizes;
};

struct vk_desc_set_alloc_info {
    uint32_t sType;
    const void *pNext;
    uint64_t descriptorPool;
    uint32_t descriptorSetCount;
    const uint64_t *pSetLayouts;
};

struct vk_desc_buf_info {
    uint64_t buffer;
    uint64_t offset;
    uint64_t range;
};

struct vk_write_desc_set {
    uint32_t sType;
    const void *pNext;
    uint64_t dstSet;
    uint32_t dstBinding;
    uint32_t dstArrayElement;
    uint32_t descriptorCount;
    uint32_t descriptorType;
    const void *pImageInfo;
    const struct vk_desc_buf_info *pBufferInfo;
    const void *pTexelBufferView;
};

struct vk_cmd_pool_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t queueFamilyIndex;
};

struct vk_cmd_buf_alloc_info {
    uint32_t sType;
    const void *pNext;
    uint64_t commandPool;
    uint32_t level;
    uint32_t commandBufferCount;
};

struct vk_mem_barrier {
    uint32_t sType;
    const void *pNext;
    uint32_t srcAccessMask;
    uint32_t dstAccessMask;
};

struct vk_buf_mem_barrier {
    uint32_t sType;
    const void *pNext;
    uint32_t srcAccessMask;
    uint32_t dstAccessMask;
    uint32_t srcQueueFamilyIndex;
    uint32_t dstQueueFamilyIndex;
    uint64_t buffer;
    uint64_t offset;
    uint64_t size;
};

struct vk_buf_copy {
    uint64_t srcOffset;
    uint64_t dstOffset;
    uint64_t size;
};

struct vk_fence_ci {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
};

struct vk_submit_info {
    uint32_t sType;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const void *pWaitSemaphores;
    const uint32_t *pWaitDstStageMask;
    uint32_t commandBufferCount;
    struct vroot_vk_cmdbuf *const *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const void *pSignalSemaphores;
};

// Dispatchable local CommandBuffer (OFFSET 0 MUST BE VGPU_ICD_LOADER_MAGIC!)
struct vroot_vk_cmdbuf {
    uintptr_t loader_magic;
    struct vroot_vk_device *dev;
    struct vroot_vk_cmdpool *pool;
    struct vroot_vk_cmdbuf *prev;
    struct vroot_vk_cmdbuf *next;
    uint8_t *stream;
    size_t   used;
    size_t   cap;
    int      oom;
    size_t   wrapper_sz;
};

struct vroot_vk_cmdpool {
    struct vroot_vk_device *dev;
    uint32_t qfam;
    size_t   alloc_sz;
    struct vroot_vk_cmdbuf *head;
};

static uint8_t *cmdbuf_reserve(struct vroot_vk_cmdbuf *cb, size_t nbytes) {
    if (!cb || cb->oom) return NULL;
    size_t aligned = (nbytes + 7UL) & ~7UL;
    if (cb->used + aligned > cb->cap) {
        size_t new_cap = cb->cap ? cb->cap * 2UL : 65536UL;
        while (new_cap < cb->used + aligned) new_cap *= 2UL;
        if (new_cap > VGPU_VK_MAX_PAYLOAD) { cb->oom = 1; return NULL; }
        long m = vk_svc6(SYS_mmap, 0, (long)new_cap, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
        if (m < 0 && m > -4096) { cb->oom = 1; return NULL; }
        uint8_t *nb = (uint8_t *)(uintptr_t)m;
        if (cb->stream && cb->used > 0) icd_memcpy(nb, cb->stream, cb->used);
        if (cb->stream && cb->cap > 0) vk_svc2(SYS_munmap, (long)(uintptr_t)cb->stream, (long)cb->cap);
        cb->stream = nb;
        cb->cap = new_cap;
    }
    uint8_t *dst = cb->stream + cb->used;
    icd_memset(dst, 0, aligned);
    cb->used += aligned;
    return dst;
}

static int32_t vroot_vkCreateShaderModule(struct vroot_vk_device *dev, const struct vk_shader_mod_ci *ci,
                                          const void *al, uint64_t *pShaderModule) {
    (void)al;
    if (!dev || !dev->inst || !ci || !ci->pCode || ci->codeSize == 0 ||
        ci->codeSize > (size_t)VGPU_VK_MAX_PAYLOAD || (ci->codeSize & 3U) != 0 || !pShaderModule) {
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    struct vgpu_vk_create_shader_req q;
    q.device_id = dev->host_id;
    q.code_size = (uint32_t)ci->codeSize;
    q.flags = ci->flags;
    struct vgpu_vk_id_resp r;
    r.id = 0;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_INITIALIZATION_FAILED;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_CREATE_SHADER_MODULE,
                                 &q, (uint32_t)sizeof(q), ci->pCode, (uint32_t)ci->codeSize, NULL, 0,
                                 &r, (uint32_t)sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.id == 0) {
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    *pShaderModule = r.id;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyShaderModule(struct vroot_vk_device *dev, uint64_t sm, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !sm) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = sm };
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_SHADER_MODULE, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static int32_t vroot_vkCreateDescriptorSetLayout(struct vroot_vk_device *dev, const struct vk_dsl_ci *ci,
                                                 const void *al, uint64_t *pSetLayout) {
    (void)al;
    if (!dev || !dev->inst || !ci || !pSetLayout || ci->bindingCount > 128U) {
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    struct vgpu_vk_create_dsl_req q;
    q.device_id = dev->host_id;
    q.flags = ci->flags;
    q.binding_count = ci->bindingCount;
    struct vgpu_vk_dsl_binding bds[128];
    for (uint32_t i = 0; i < ci->bindingCount; i++) {
        bds[i].binding = ci->pBindings[i].binding;
        bds[i].descriptor_type = ci->pBindings[i].descriptorType;
        bds[i].descriptor_count = ci->pBindings[i].descriptorCount;
        bds[i].stage_flags = ci->pBindings[i].stageFlags;
    }
    struct vgpu_vk_id_resp r;
    r.id = 0;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_INITIALIZATION_FAILED;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_CREATE_DESC_SET_LAYOUT,
                                 &q, (uint32_t)sizeof(q),
                                 bds, ci->bindingCount * (uint32_t)sizeof(struct vgpu_vk_dsl_binding),
                                 NULL, 0, &r, (uint32_t)sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.id == 0) {
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    *pSetLayout = r.id;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyDescriptorSetLayout(struct vroot_vk_device *dev, uint64_t dsl, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !dsl) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = dsl };
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_DESC_SET_LAYOUT, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static int32_t vroot_vkCreatePipelineLayout(struct vroot_vk_device *dev, const struct vk_pipe_layout_ci *ci,
                                            const void *al, uint64_t *pPipelineLayout) {
    (void)al;
    if (!dev || !dev->inst || !ci || !pPipelineLayout ||
        ci->setLayoutCount > 32U || ci->pushConstantRangeCount > 32U) {
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    struct vgpu_vk_create_pipe_layout_req q;
    q.device_id = dev->host_id;
    q.flags = ci->flags;
    q.set_layout_count = ci->setLayoutCount;
    q.push_const_range_count = ci->pushConstantRangeCount;
    q._pad = 0;
    struct vgpu_vk_push_const_range pcrs[32];
    for (uint32_t i = 0; i < ci->pushConstantRangeCount; i++) {
        pcrs[i].stage_flags = ci->pPushConstantRanges[i].stageFlags;
        pcrs[i].offset = ci->pPushConstantRanges[i].offset;
        pcrs[i].size = ci->pPushConstantRanges[i].size;
        pcrs[i]._pad = 0;
    }
    struct vgpu_vk_id_resp r;
    r.id = 0;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_INITIALIZATION_FAILED;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_CREATE_PIPELINE_LAYOUT,
                                 &q, (uint32_t)sizeof(q),
                                 ci->pSetLayouts, ci->setLayoutCount * (uint32_t)sizeof(uint64_t),
                                 pcrs, ci->pushConstantRangeCount * (uint32_t)sizeof(struct vgpu_vk_push_const_range),
                                 &r, (uint32_t)sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.id == 0) {
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    *pPipelineLayout = r.id;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyPipelineLayout(struct vroot_vk_device *dev, uint64_t pl, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !pl) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = pl };
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_PIPELINE_LAYOUT, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static int32_t vroot_vkCreateComputePipelines(struct vroot_vk_device *dev, uint64_t cache,
                                              uint32_t createInfoCount, const struct vk_compute_pipe_ci *cis,
                                              const void *al, uint64_t *pPipelines) {
    (void)cache; (void)al;
    if (!dev || !dev->inst || !cis || !pPipelines) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    for (uint32_t k = 0; k < createInfoCount; k++) {
        pPipelines[k] = 0;
        const struct vk_compute_pipe_ci *ci = &cis[k];
        struct vgpu_vk_create_compute_pipe_req q;
        icd_memset(&q, 0, sizeof(q));
        q.device_id = dev->host_id;
        q.shader_module_id = ci->stage.module;
        q.layout_id = ci->layout;
        q.flags = ci->flags;
        q.stage_flags = ci->stage.flags;
        const char *en = (ci->stage.pName && ci->stage.pName[0]) ? ci->stage.pName : "main";
        size_t el = icd_strlen(en);
        if (el >= sizeof(q.entry_name)) el = sizeof(q.entry_name) - 1;
        icd_memcpy(q.entry_name, en, el);
        q.entry_name[el] = '\0';

        struct vgpu_vk_spec_map_entry smap[64];
        const void *sdata = NULL;
        uint32_t sdata_sz = 0;
        uint32_t scnt = 0;
        if (ci->stage.pSpecializationInfo && ci->stage.pSpecializationInfo->mapEntryCount > 0 &&
            ci->stage.pSpecializationInfo->pMapEntries && ci->stage.pSpecializationInfo->pData &&
            ci->stage.pSpecializationInfo->dataSize > 0) {
            scnt = ci->stage.pSpecializationInfo->mapEntryCount;
            if (scnt > 64U || ci->stage.pSpecializationInfo->dataSize > (size_t)VGPU_VK_MAX_PAYLOAD) {
                return VGPU_VK_ERROR_INITIALIZATION_FAILED;
            }
            for (uint32_t i = 0; i < scnt; i++) {
                smap[i].constant_id = ci->stage.pSpecializationInfo->pMapEntries[i].constantID;
                smap[i].offset = ci->stage.pSpecializationInfo->pMapEntries[i].offset;
                smap[i].size = (uint64_t)ci->stage.pSpecializationInfo->pMapEntries[i].size;
            }
            sdata = ci->stage.pSpecializationInfo->pData;
            sdata_sz = (uint32_t)ci->stage.pSpecializationInfo->dataSize;
        }
        q.spec_map_count = scnt;
        q.spec_data_size = sdata_sz;

        struct vgpu_vk_id_resp r;
        r.id = 0;
        uint32_t rlen = 0;
        int32_t st = VGPU_VK_ERROR_INITIALIZATION_FAILED;
        icd_lock(&dev->inst->lock);
        int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_CREATE_COMPUTE_PIPELINE,
                                     &q, (uint32_t)sizeof(q),
                                     smap, scnt * (uint32_t)sizeof(struct vgpu_vk_spec_map_entry),
                                     sdata, sdata_sz,
                                     &r, (uint32_t)sizeof(r), &rlen, &st);
        icd_unlock(&dev->inst->lock);
        if (rrc != 0 || st != VGPU_VK_SUCCESS || r.id == 0) {
            return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_INITIALIZATION_FAILED;
        }
        pPipelines[k] = r.id;
    }
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyPipeline(struct vroot_vk_device *dev, uint64_t pipe, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !pipe) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = pipe };
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_PIPELINE, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static int32_t vroot_vkCreateDescriptorPool(struct vroot_vk_device *dev, const struct vk_desc_pool_ci *ci,
                                            const void *al, uint64_t *pPool) {
    (void)al;
    if (!dev || !dev->inst || !ci || !pPool || ci->poolSizeCount > 32U) {
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    struct vgpu_vk_create_desc_pool_req q;
    q.device_id = dev->host_id;
    q.flags = ci->flags;
    q.max_sets = ci->maxSets;
    q.pool_size_count = ci->poolSizeCount;
    q._pad = 0;
    struct vgpu_vk_desc_pool_size ps[32];
    for (uint32_t i = 0; i < ci->poolSizeCount; i++) {
        ps[i].type = ci->pPoolSizes[i].type;
        ps[i].descriptor_count = ci->pPoolSizes[i].descriptorCount;
    }
    struct vgpu_vk_id_resp r;
    r.id = 0;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_INITIALIZATION_FAILED;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_CREATE_DESC_POOL,
                                 &q, (uint32_t)sizeof(q),
                                 ps, ci->poolSizeCount * (uint32_t)sizeof(struct vgpu_vk_desc_pool_size),
                                 NULL, 0, &r, (uint32_t)sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.id == 0) {
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    *pPool = r.id;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyDescriptorPool(struct vroot_vk_device *dev, uint64_t pool, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !pool) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = pool };
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_DESC_POOL, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static int32_t vroot_vkResetDescriptorPool(struct vroot_vk_device *dev, uint64_t pool, uint32_t flags) {
    (void)flags;
    if (!dev || !dev->inst || !pool) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = pool };
    uint32_t rlen = 0; int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_RESET_DESC_POOL, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static int32_t vroot_vkAllocateDescriptorSets(struct vroot_vk_device *dev, const struct vk_desc_set_alloc_info *ai,
                                              uint64_t *pSets) {
    if (!dev || !dev->inst || !ai || !pSets || ai->descriptorSetCount == 0 || ai->descriptorSetCount > 64U) {
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    struct vgpu_vk_alloc_desc_sets_req q;
    q.device_id = dev->host_id;
    q.pool_id = ai->descriptorPool;
    q.set_count = ai->descriptorSetCount;
    q._pad = 0;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_ALLOC_DESC_SETS,
                                 &q, (uint32_t)sizeof(q),
                                 ai->pSetLayouts, ai->descriptorSetCount * (uint32_t)sizeof(uint64_t),
                                 NULL, 0,
                                 pSets, ai->descriptorSetCount * (uint32_t)sizeof(uint64_t),
                                 &rlen, &st);
    icd_unlock(&dev->inst->lock);
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static int32_t vroot_vkFreeDescriptorSets(struct vroot_vk_device *dev, uint64_t pool,
                                          uint32_t count, const uint64_t *pSets) {
    if (!dev || !dev->inst || !pool || count > 64U) return VGPU_VK_ERROR_DEVICE_LOST;
    if (count == 0 || !pSets) return VGPU_VK_SUCCESS;
    struct vgpu_vk_free_desc_sets_req q;
    q.device_id = dev->host_id;
    q.pool_id = pool;
    q.set_count = count;
    q._pad = 0;
    uint32_t rlen = 0; int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_FREE_DESC_SETS,
                                 &q, (uint32_t)sizeof(q),
                                 pSets, count * (uint32_t)sizeof(uint64_t),
                                 NULL, 0, NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static void vroot_vkUpdateDescriptorSets(struct vroot_vk_device *dev,
                                         uint32_t writeCount, const struct vk_write_desc_set *pWrites,
                                         uint32_t copyCount, const void *pCopies) {
    (void)copyCount; (void)pCopies;
    if (!dev || !dev->inst || writeCount == 0 || !pWrites) return;
    struct vgpu_vk_write_desc_buf flat[128];
    uint32_t nf = 0;
    for (uint32_t i = 0; i < writeCount; i++) {
        if (!pWrites[i].pBufferInfo) continue;
        for (uint32_t j = 0; j < pWrites[i].descriptorCount; j++) {
            flat[nf].dst_set_id = pWrites[i].dstSet;
            flat[nf].buffer_id = pWrites[i].pBufferInfo[j].buffer;
            flat[nf].offset = pWrites[i].pBufferInfo[j].offset;
            flat[nf].range = pWrites[i].pBufferInfo[j].range;
            flat[nf].dst_binding = pWrites[i].dstBinding;
            flat[nf].dst_array_elem = pWrites[i].dstArrayElement + j;
            flat[nf].descriptor_type = pWrites[i].descriptorType;
            flat[nf]._pad = 0;
            nf++;
            if (nf == 128U) {
                struct vgpu_vk_update_desc_sets_req q = { .device_id = dev->host_id, .write_count = nf, ._pad = 0 };
                uint32_t rlen = 0; int32_t st = 0;
                icd_lock(&dev->inst->lock);
                (void)icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_UPDATE_DESC_SETS,
                                         &q, (uint32_t)sizeof(q),
                                         flat, nf * (uint32_t)sizeof(struct vgpu_vk_write_desc_buf),
                                         NULL, 0, NULL, 0, &rlen, &st);
                icd_unlock(&dev->inst->lock);
                nf = 0;
            }
        }
    }
    if (nf == 0) return;
    struct vgpu_vk_update_desc_sets_req q;
    q.device_id = dev->host_id;
    q.write_count = nf;
    q._pad = 0;
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    (void)icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_UPDATE_DESC_SETS,
                             &q, (uint32_t)sizeof(q),
                             flat, nf * (uint32_t)sizeof(struct vgpu_vk_write_desc_buf),
                             NULL, 0, NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

// --- Zero-RPC Local Command Pool & Command Buffer Recorder ---
static void cmdbuf_destroy_one(struct vroot_vk_cmdbuf *cb) {
    if (!cb) return;
    if (cb->pool) {
        if (cb->prev) cb->prev->next = cb->next;
        else if (cb->pool->head == cb) cb->pool->head = cb->next;
        if (cb->next) cb->next->prev = cb->prev;
        cb->prev = NULL;
        cb->next = NULL;
    }
    if (cb->stream && cb->cap > 0) vk_svc2(SYS_munmap, (long)(uintptr_t)cb->stream, (long)cb->cap);
    size_t wsz = cb->wrapper_sz;
    vk_svc2(SYS_munmap, (long)(uintptr_t)cb, (long)wsz);
}

static int32_t vroot_vkCreateCommandPool(struct vroot_vk_device *dev, const struct vk_cmd_pool_ci *ci,
                                         const void *al, uint64_t *pCommandPool) {
    (void)al;
    if (!dev || !pCommandPool) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    size_t sz = (sizeof(struct vroot_vk_cmdpool) + 65535UL) & ~65535UL;
    long m = vk_svc6(SYS_mmap, 0, (long)sz, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
    if (m < 0 && m > -4096) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    struct vroot_vk_cmdpool *p = (struct vroot_vk_cmdpool *)(uintptr_t)m;
    icd_memset(p, 0, sizeof(*p));
    p->dev = dev;
    p->qfam = ci ? ci->queueFamilyIndex : 0;
    p->alloc_sz = sz;
    *pCommandPool = (uint64_t)(uintptr_t)p;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyCommandPool(struct vroot_vk_device *dev, uint64_t pool, const void *al) {
    (void)dev; (void)al;
    if (!pool) return;
    struct vroot_vk_cmdpool *p = (struct vroot_vk_cmdpool *)(uintptr_t)pool;
    while (p->head) {
        cmdbuf_destroy_one(p->head);
    }
    size_t sz = p->alloc_sz;
    vk_svc2(SYS_munmap, (long)(uintptr_t)p, (long)sz);
}

static int32_t vroot_vkResetCommandPool(struct vroot_vk_device *dev, uint64_t pool, uint32_t flags) {
    (void)dev; (void)flags;
    if (!pool) return VGPU_VK_SUCCESS;
    struct vroot_vk_cmdpool *p = (struct vroot_vk_cmdpool *)(uintptr_t)pool;
    for (struct vroot_vk_cmdbuf *cb = p->head; cb; cb = cb->next) {
        cb->used = 0;
        cb->oom = 0;
    }
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkAllocateCommandBuffers(struct vroot_vk_device *dev,
                                              const struct vk_cmd_buf_alloc_info *ai,
                                              struct vroot_vk_cmdbuf **pCommandBuffers) {
    if (!dev || !ai || !pCommandBuffers || ai->commandBufferCount == 0) {
        return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    }
    struct vroot_vk_cmdpool *pool = (struct vroot_vk_cmdpool *)(uintptr_t)ai->commandPool;
    size_t wsz = (sizeof(struct vroot_vk_cmdbuf) + 65535UL) & ~65535UL;
    for (uint32_t i = 0; i < ai->commandBufferCount; i++) {
        long m = vk_svc6(SYS_mmap, 0, (long)wsz, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
        if (m < 0 && m > -4096) {
            for (uint32_t j = 0; j < i; j++) {
                if (pCommandBuffers[j]) {
                    cmdbuf_destroy_one(pCommandBuffers[j]);
                    pCommandBuffers[j] = NULL;
                }
            }
            return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        struct vroot_vk_cmdbuf *cb = (struct vroot_vk_cmdbuf *)(uintptr_t)m;
        icd_memset(cb, 0, sizeof(*cb));
        cb->loader_magic = VGPU_ICD_LOADER_MAGIC; // MANDATORY at offset 0 for Khronos Loader!
        cb->dev = dev;
        cb->pool = pool;
        cb->wrapper_sz = wsz;
        if (pool) {
            cb->next = pool->head;
            if (pool->head) pool->head->prev = cb;
            pool->head = cb;
        }
        pCommandBuffers[i] = cb;
    }
    return VGPU_VK_SUCCESS;
}

static void vroot_vkFreeCommandBuffers(struct vroot_vk_device *dev, uint64_t pool,
                                       uint32_t count, struct vroot_vk_cmdbuf *const *pCommandBuffers) {
    (void)dev; (void)pool;
    if (!pCommandBuffers) return;
    for (uint32_t i = 0; i < count; i++) {
        if (pCommandBuffers[i]) cmdbuf_destroy_one(pCommandBuffers[i]);
    }
}

static int32_t vroot_vkBeginCommandBuffer(struct vroot_vk_cmdbuf *cb, const void *pBeginInfo) {
    (void)pBeginInfo;
    if (!cb) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    cb->used = 0;
    cb->oom = 0;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkEndCommandBuffer(struct vroot_vk_cmdbuf *cb) {
    if (!cb) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    return cb->oom ? VGPU_VK_ERROR_OUT_OF_HOST_MEMORY : VGPU_VK_SUCCESS;
}

static int32_t vroot_vkResetCommandBuffer(struct vroot_vk_cmdbuf *cb, uint32_t flags) {
    (void)flags;
    if (!cb) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    cb->used = 0;
    cb->oom = 0;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkCmdBindPipeline(struct vroot_vk_cmdbuf *cb, uint32_t bindPoint, uint64_t pipeline) {
    uint8_t *dst = cmdbuf_reserve(cb, sizeof(struct vgpu_cmd_bind_pipeline));
    if (!dst) return;
    struct vgpu_cmd_bind_pipeline c;
    c.h.op = VGPU_CMD_BIND_PIPELINE;
    c.h.byte_size = (uint32_t)sizeof(c);
    c.pipeline_id = pipeline;
    c.bind_point = bindPoint;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
}

static void vroot_vkCmdBindDescriptorSets(struct vroot_vk_cmdbuf *cb, uint32_t bindPoint,
                                          uint64_t layout, uint32_t firstSet,
                                          uint32_t descriptorSetCount, const uint64_t *pDescriptorSets,
                                          uint32_t dynamicOffsetCount, const uint32_t *pDynamicOffsets) {
    if (!cb || descriptorSetCount > 32U || dynamicOffsetCount > 64U) return;
    size_t raw = sizeof(struct vgpu_cmd_bind_desc_sets) +
                 (size_t)descriptorSetCount * sizeof(uint64_t) +
                 (size_t)dynamicOffsetCount * sizeof(uint32_t);
    size_t aligned = (raw + 7UL) & ~7UL;
    uint8_t *dst = cmdbuf_reserve(cb, aligned);
    if (!dst) return;
    struct vgpu_cmd_bind_desc_sets c;
    c.h.op = VGPU_CMD_BIND_DESC_SETS;
    c.h.byte_size = (uint32_t)aligned;
    c.layout_id = layout;
    c.bind_point = bindPoint;
    c.first_set = firstSet;
    c.set_count = descriptorSetCount;
    c.dyn_offset_count = dynamicOffsetCount;
    icd_memcpy(dst, &c, sizeof(c));
    size_t pos = sizeof(c);
    if (descriptorSetCount > 0 && pDescriptorSets) {
        icd_memcpy(dst + pos, pDescriptorSets, (size_t)descriptorSetCount * sizeof(uint64_t));
        pos += (size_t)descriptorSetCount * sizeof(uint64_t);
    }
    if (dynamicOffsetCount > 0 && pDynamicOffsets) {
        icd_memcpy(dst + pos, pDynamicOffsets, (size_t)dynamicOffsetCount * sizeof(uint32_t));
    }
}

static void vroot_vkCmdPushConstants(struct vroot_vk_cmdbuf *cb, uint64_t layout, uint32_t stageFlags,
                                     uint32_t offset, uint32_t size, const void *pValues) {
    if (!cb || !pValues || size == 0 || size > 4096U) return;
    size_t raw = sizeof(struct vgpu_cmd_push_constants) + (size_t)size;
    size_t aligned = (raw + 7UL) & ~7UL;
    uint8_t *dst = cmdbuf_reserve(cb, aligned);
    if (!dst) return;
    struct vgpu_cmd_push_constants c;
    c.h.op = VGPU_CMD_PUSH_CONSTANTS;
    c.h.byte_size = (uint32_t)aligned;
    c.layout_id = layout;
    c.stage_flags = stageFlags;
    c.offset = offset;
    c.size = size;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
    icd_memcpy(dst + sizeof(c), pValues, size);
}

static void vroot_vkCmdDispatch(struct vroot_vk_cmdbuf *cb, uint32_t gx, uint32_t gy, uint32_t gz) {
    uint8_t *dst = cmdbuf_reserve(cb, sizeof(struct vgpu_cmd_dispatch));
    if (!dst) return;
    struct vgpu_cmd_dispatch c;
    c.h.op = VGPU_CMD_DISPATCH;
    c.h.byte_size = (uint32_t)sizeof(c);
    c.group_x = gx;
    c.group_y = gy;
    c.group_z = gz;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
}

static void vroot_vkCmdPipelineBarrier(struct vroot_vk_cmdbuf *cb,
                                       uint32_t srcStageMask, uint32_t dstStageMask, uint32_t depFlags,
                                       uint32_t memBarrierCount, const struct vk_mem_barrier *pMemBarriers,
                                       uint32_t bufBarrierCount, const struct vk_buf_mem_barrier *pBufBarriers,
                                       uint32_t imgBarrierCount, const void *pImgBarriers) {
    (void)imgBarrierCount; (void)pImgBarriers;
    if (!cb) return;
    if (memBarrierCount > 32U) memBarrierCount = 32U;
    if (bufBarrierCount > 64U) bufBarrierCount = 64U;
    size_t raw = sizeof(struct vgpu_cmd_pipeline_barrier) +
                 (size_t)memBarrierCount * sizeof(struct vgpu_cmd_mem_barrier) +
                 (size_t)bufBarrierCount * sizeof(struct vgpu_cmd_buf_barrier);
    size_t aligned = (raw + 7UL) & ~7UL;
    uint8_t *dst = cmdbuf_reserve(cb, aligned);
    if (!dst) return;
    struct vgpu_cmd_pipeline_barrier c;
    c.h.op = VGPU_CMD_PIPELINE_BARRIER;
    c.h.byte_size = (uint32_t)aligned;
    c.src_stage_mask = srcStageMask;
    c.dst_stage_mask = dstStageMask;
    c.dep_flags = depFlags;
    c.mem_barrier_count = pMemBarriers ? memBarrierCount : 0;
    c.buf_barrier_count = pBufBarriers ? bufBarrierCount : 0;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
    size_t pos = sizeof(c);
    for (uint32_t i = 0; i < c.mem_barrier_count; i++) {
        struct vgpu_cmd_mem_barrier m;
        m.src_access_mask = pMemBarriers[i].srcAccessMask;
        m.dst_access_mask = pMemBarriers[i].dstAccessMask;
        icd_memcpy(dst + pos, &m, sizeof(m));
        pos += sizeof(m);
    }
    for (uint32_t i = 0; i < c.buf_barrier_count; i++) {
        struct vgpu_cmd_buf_barrier b;
        b.buffer_id = pBufBarriers[i].buffer;
        b.offset = pBufBarriers[i].offset;
        b.size = pBufBarriers[i].size;
        b.src_access_mask = pBufBarriers[i].srcAccessMask;
        b.dst_access_mask = pBufBarriers[i].dstAccessMask;
        icd_memcpy(dst + pos, &b, sizeof(b));
        pos += sizeof(b);
    }
}

static void vroot_vkCmdCopyBuffer(struct vroot_vk_cmdbuf *cb, uint64_t srcBuffer, uint64_t dstBuffer,
                                  uint32_t regionCount, const struct vk_buf_copy *pRegions) {
    if (!cb || regionCount == 0 || regionCount > 64U || !pRegions) return;
    size_t raw = sizeof(struct vgpu_cmd_copy_buffer) +
                 (size_t)regionCount * sizeof(struct vgpu_cmd_copy_region);
    size_t aligned = (raw + 7UL) & ~7UL;
    uint8_t *dst = cmdbuf_reserve(cb, aligned);
    if (!dst) return;
    struct vgpu_cmd_copy_buffer c;
    c.h.op = VGPU_CMD_COPY_BUFFER;
    c.h.byte_size = (uint32_t)aligned;
    c.src_buffer_id = srcBuffer;
    c.dst_buffer_id = dstBuffer;
    c.region_count = regionCount;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
    size_t pos = sizeof(c);
    for (uint32_t i = 0; i < regionCount; i++) {
        struct vgpu_cmd_copy_region r;
        r.src_offset = pRegions[i].srcOffset;
        r.dst_offset = pRegions[i].dstOffset;
        r.size = pRegions[i].size;
        icd_memcpy(dst + pos, &r, sizeof(r));
        pos += sizeof(r);
    }
}

static void vroot_vkCmdFillBuffer(struct vroot_vk_cmdbuf *cb, uint64_t dstBuffer,
                                  uint64_t dstOffset, uint64_t size, uint32_t data) {
    uint8_t *dst = cmdbuf_reserve(cb, sizeof(struct vgpu_cmd_fill_buffer));
    if (!dst) return;
    struct vgpu_cmd_fill_buffer c;
    c.h.op = VGPU_CMD_FILL_BUFFER;
    c.h.byte_size = (uint32_t)sizeof(c);
    c.dst_buffer_id = dstBuffer;
    c.dst_offset = dstOffset;
    c.size = size;
    c.data = data;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
}

// --- Fences & Batched vkQueueSubmit ---
static int32_t vroot_vkCreateFence(struct vroot_vk_device *dev, const struct vk_fence_ci *ci,
                                   const void *al, uint64_t *pFence) {
    (void)al;
    if (!dev || !dev->inst || !pFence) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    struct vgpu_vk_create_fence_req q;
    q.device_id = dev->host_id;
    q.flags = ci ? ci->flags : 0;
    q._pad = 0;
    struct vgpu_vk_id_resp r;
    r.id = 0;
    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_CREATE_FENCE, &q, sizeof(q),
                           &r, sizeof(r), &rlen, &st);
    icd_unlock(&dev->inst->lock);
    if (rrc != 0 || st != VGPU_VK_SUCCESS || r.id == 0) {
        return (st != VGPU_VK_SUCCESS) ? st : VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    *pFence = r.id;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyFence(struct vroot_vk_device *dev, uint64_t fence, const void *al) {
    (void)al;
    if (!dev || !dev->inst || !fence) return;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = fence };
    uint32_t rlen = 0; int32_t st = 0;
    icd_lock(&dev->inst->lock);
    for (uint32_t i = 0; i < dev->pending_reset_cnt; i++) {
        if (dev->pending_reset_fences[i] == fence) {
            dev->pending_reset_fences[i] = dev->pending_reset_fences[--dev->pending_reset_cnt];
            break;
        }
    }
    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_DESTROY_FENCE, &q, sizeof(q), NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
}

static int32_t vroot_vkResetFences(struct vroot_vk_device *dev, uint32_t count, const uint64_t *pFences) {
    if (!dev || !dev->inst || count == 0 || count > 64U || !pFences) return VGPU_VK_ERROR_DEVICE_LOST;
    if (icd_sync_v2(dev->inst) && count <= 16U) {
        icd_lock(&dev->inst->lock);
        if (dev->pending_reset_cnt + count > 16U) {
            int32_t frc = icd_flush_pending_resets_locked(dev);
            if (frc != VGPU_VK_SUCCESS) {
                icd_unlock(&dev->inst->lock);
                return frc;
            }
        }
        for (uint32_t i = 0; i < count; i++) {
            int dup = 0;
            for (uint32_t j = 0; j < dev->pending_reset_cnt; j++) {
                if (dev->pending_reset_fences[j] == pFences[i]) { dup = 1; break; }
            }
            if (!dup) dev->pending_reset_fences[dev->pending_reset_cnt++] = pFences[i];
        }
        icd_unlock(&dev->inst->lock);
        return VGPU_VK_SUCCESS;
    }
    struct vgpu_vk_fences_req q;
    q.device_id = dev->host_id;
    q.timeout_ns = 0;
    q.wait_all = 0;
    q.fence_count = count;
    uint32_t rlen = 0; int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    int rrc = icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_RESET_FENCES,
                                 &q, (uint32_t)sizeof(q),
                                 pFences, count * (uint32_t)sizeof(uint64_t),
                                 NULL, 0, NULL, 0, &rlen, &st);
    icd_unlock(&dev->inst->lock);
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static int32_t vroot_vkWaitForFences(struct vroot_vk_device *dev, uint32_t count, const uint64_t *pFences,
                                     uint32_t waitAll, uint64_t timeout) {
    if (!dev || !dev->inst || count == 0 || count > 64U || !pFences) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vgpu_vk_fences_req q;
    q.device_id = dev->host_id;
    q.timeout_ns = timeout;
    q.wait_all = waitAll;
    q.fence_count = count;
    uint32_t rlen = 0; int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    int32_t frc = icd_flush_pending_resets_locked(dev);
    int rrc = (frc == VGPU_VK_SUCCESS)
                  ? icd_rpc_call_parts(dev->inst->sock_fd, VGPU_VK_OP_WAIT_FOR_FENCES,
                                       &q, (uint32_t)sizeof(q),
                                       pFences, count * (uint32_t)sizeof(uint64_t),
                                       NULL, 0, NULL, 0, &rlen, &st)
                  : -1;
    icd_unlock(&dev->inst->lock);
    if (frc != VGPU_VK_SUCCESS) return frc;
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static int32_t vroot_vkGetFenceStatus(struct vroot_vk_device *dev, uint64_t fence) {
    if (!dev || !dev->inst || !fence) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vgpu_vk_handle_req q = { .device_id = dev->host_id, .handle_id = fence };
    uint32_t rlen = 0; int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    int32_t frc = icd_flush_pending_resets_locked(dev);
    int rrc = (frc == VGPU_VK_SUCCESS)
                  ? icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_GET_FENCE_STATUS, &q, sizeof(q), NULL, 0, &rlen, &st)
                  : -1;
    icd_unlock(&dev->inst->lock);
    if (frc != VGPU_VK_SUCCESS) return frc;
    return (rrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

static int32_t vroot_vkQueueSubmit(struct vroot_vk_queue *queue, uint32_t submitCount,
                                   const struct vk_submit_info *pSubmits, uint64_t fence) {
    if (!queue || !queue->dev || !queue->dev->inst) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vroot_vk_device *dev = queue->dev;

    // Sum total concatenated command stream bytes across all submits & command buffers
    uint64_t total_stream = 0;
    for (uint32_t s = 0; s < submitCount && pSubmits; s++) {
        for (uint32_t c = 0; c < pSubmits[s].commandBufferCount && pSubmits[s].pCommandBuffers; c++) {
            struct vroot_vk_cmdbuf *cb = pSubmits[s].pCommandBuffers[c];
            if (cb && cb->oom) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
            if (cb && cb->used > 0) total_stream += cb->used;
        }
    }
    if (sizeof(struct vgpu_vk_queue_submit_req) + total_stream > VGPU_VK_MAX_PAYLOAD) {
        return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    }

    struct vgpu_vk_hdr hdr;
    hdr.magic = VGPU_VK_MAGIC;
    hdr.opcode = VGPU_VK_OP_QUEUE_SUBMIT;
    hdr.payload_len = (uint32_t)(sizeof(struct vgpu_vk_queue_submit_req) + total_stream);
    hdr.status = 0;

    struct vgpu_vk_queue_submit_req q;
    q.device_id = dev->host_id;
    q.queue_id = queue->host_id;
    q.fence_id = fence;
    q.stream_bytes = (uint32_t)total_stream;
    q.flags = 0;

    struct vgpu_vk_submit_map_hdr map_hdr;
    struct vgpu_vk_mem_map_entry m_ents[VGPU_SUBMIT_MAX_MAP_UPDATES];
    uint32_t m_cnt = 0;

    uint32_t rlen = 0;
    int32_t st = VGPU_VK_ERROR_DEVICE_LOST;
    icd_lock(&dev->inst->lock);
    if (fence != 0) {
        for (uint32_t i = 0; i < dev->pending_reset_cnt; i++) {
            if (dev->pending_reset_fences[i] == fence) {
                dev->pending_reset_fences[i] = dev->pending_reset_fences[--dev->pending_reset_cnt];
                q.flags |= VGPU_SUBMIT_FLAG_RESET_FENCE;
                break;
            }
        }
    }
    if (icd_sync_v2(dev->inst) && dev->map_state_dirty) {
        icd_lock(&dev->mem_slab_lock);
        for (struct vroot_vk_mem_slab *sb = dev->mem_slabs; sb; sb = sb->next) {
            if (sb->used_count == 0) continue;
            for (uint32_t i = 0; i < VROOT_MEM_SLAB_CAP; i++) {
                if (!sb->used[i]) continue;
                struct vroot_vk_memory *mem = &sb->slots[i];
                if (!mem->map_state_dirty) continue;
                if (m_cnt < VGPU_SUBMIT_MAX_MAP_UPDATES) {
                    m_ents[m_cnt].mem_id = mem->host_id;
                    m_ents[m_cnt].map_offset = mem->map_offset;
                    m_ents[m_cnt].map_size = mem->map_size;
                    m_ents[m_cnt].is_mapped = mem->is_mapped ? 1U : 0U;
                    m_ents[m_cnt].flags = mem->host_dirty_hint ? 1U : 0U;
                    m_cnt++;
                    mem->map_state_dirty = 0;
                    mem->host_dirty_hint = 0;
                } else {
                    struct vgpu_vk_mem_sync_ctrl_req sq = {
                        .device_id = dev->host_id,
                        .mem_id = mem->host_id,
                        .offset = mem->map_offset,
                        .size = mem->map_size,
                        .flags = VGPU_MEM_SYNC_FLAG_SET_STATE,
                        .is_mapped = mem->is_mapped ? 1U : 0U,
                    };
                    uint32_t srlen = 0;
                    int32_t sst = 0;
                    (void)icd_rpc_call(dev->inst->sock_fd, VGPU_VK_OP_MEM_SYNC_CTRL, &sq, sizeof(sq),
                                       NULL, 0, &srlen, &sst);
                    mem->map_state_dirty = 0;
                    mem->host_dirty_hint = 0;
                }
            }
        }
        dev->map_state_dirty = 0;
        icd_unlock(&dev->mem_slab_lock);
    }
    if (m_cnt > 0) {
        size_t tail_bytes = sizeof(map_hdr) + (size_t)m_cnt * sizeof(m_ents[0]);
        if ((uint64_t)hdr.payload_len + (uint64_t)tail_bytes <= VGPU_VK_MAX_PAYLOAD) {
            q.flags |= VGPU_SUBMIT_FLAG_HAS_MAP_UPDATES;
            map_hdr.count = m_cnt;
            map_hdr._pad = 0;
            hdr.payload_len += (uint32_t)tail_bytes;
        } else {
            icd_unlock(&dev->inst->lock);
            return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }

    __atomic_add_fetch(&g_icd_ckpt_table.rpc_inflight, 1, __ATOMIC_ACQ_REL);
    int wrc = icd_write_exact(dev->inst->sock_fd, &hdr, sizeof(hdr));
    if (wrc == 0) wrc = icd_write_exact(dev->inst->sock_fd, &q, sizeof(q));
    for (uint32_t s = 0; wrc == 0 && s < submitCount && pSubmits; s++) {
        for (uint32_t c = 0; wrc == 0 && c < pSubmits[s].commandBufferCount && pSubmits[s].pCommandBuffers; c++) {
            struct vroot_vk_cmdbuf *cb = pSubmits[s].pCommandBuffers[c];
            if (cb && cb->used > 0 && cb->stream) {
                wrc = icd_write_exact(dev->inst->sock_fd, cb->stream, cb->used);
            }
        }
    }
    if (wrc == 0 && m_cnt > 0) {
        wrc = icd_write_exact(dev->inst->sock_fd, &map_hdr, sizeof(map_hdr));
        if (wrc == 0) {
            wrc = icd_write_exact(dev->inst->sock_fd, m_ents, m_cnt * sizeof(m_ents[0]));
        }
    }
    if (wrc == 0) {
        wrc = icd_rpc_finish_reply(dev->inst->sock_fd, VGPU_VK_OP_QUEUE_SUBMIT, NULL, 0, &rlen, &st);
    }
    __atomic_sub_fetch(&g_icd_ckpt_table.rpc_inflight, 1, __ATOMIC_RELEASE);
    if (wrc == 0 && st == VGPU_VK_SUCCESS) {
        dev->submit_epoch++;
        if (dev->submit_epoch == 0U) dev->submit_epoch = 1U;
    }
    icd_unlock(&dev->inst->lock);
    return (wrc == 0) ? st : VGPU_VK_ERROR_DEVICE_LOST;
}

// --- M3: ggml-vulkan / vulkan.hpp Compute Support (PipelineCache, Semaphores, QueryPool, Events, CmdUpdateBuffer, *2) ---
static void vroot_vkCmdUpdateBuffer(struct vroot_vk_cmdbuf *cb, uint64_t dstBuffer,
                                    uint64_t dstOffset, uint64_t dataSize, const void *pData) {
    if (!cb || !pData || dataSize == 0 || dataSize > 65536ULL) return;
    size_t raw = sizeof(struct vgpu_cmd_update_buffer) + (size_t)dataSize;
    size_t aligned = (raw + 7UL) & ~7UL;
    uint8_t *dst = cmdbuf_reserve(cb, aligned);
    if (!dst) return;
    struct vgpu_cmd_update_buffer c;
    c.h.op = VGPU_CMD_UPDATE_BUFFER;
    c.h.byte_size = (uint32_t)aligned;
    c.dst_buffer_id = dstBuffer;
    c.dst_offset = dstOffset;
    c.data_size = (uint32_t)dataSize;
    c._pad = 0;
    icd_memcpy(dst, &c, sizeof(c));
    icd_memcpy(dst + sizeof(c), pData, (size_t)dataSize);
}

static void vroot_vkCmdCopyBuffer2(struct vroot_vk_cmdbuf *cb, const void *pCopyBufferInfo) {
    if (!cb || !pCopyBufferInfo) return;
    // VkCopyBufferInfo2: sType(4)+pad(4)+pNext(8)+srcBuffer(8)+dstBuffer(8)+regionCount(4)+pad(4)+pRegions(8)
    const uint8_t *b = (const uint8_t *)pCopyBufferInfo;
    uint64_t src = *(const uint64_t *)(b + 16);
    uint64_t dst = *(const uint64_t *)(b + 24);
    uint32_t rcnt = *(const uint32_t *)(b + 32);
    const uint8_t *regs2 = *(const uint8_t *const *)(b + 40);
    if (!regs2 || rcnt == 0 || rcnt > 64U) return;
    // VkBufferCopy2: sType(4)+pad(4)+pNext(8)+srcOffset(8)+dstOffset(8)+size(8) = 40 bytes
    struct vk_buf_copy regs[64];
    for (uint32_t i = 0; i < rcnt; i++) {
        const uint8_t *e = regs2 + (size_t)i * 40;
        regs[i].srcOffset = *(const uint64_t *)(e + 16);
        regs[i].dstOffset = *(const uint64_t *)(e + 24);
        regs[i].size = *(const uint64_t *)(e + 32);
    }
    vroot_vkCmdCopyBuffer(cb, src, dst, rcnt, regs);
}

static void vroot_vkCmdPipelineBarrier2(struct vroot_vk_cmdbuf *cb, const void *pDepInfo) {
    (void)pDepInfo;
    if (!cb) return;
    struct vk_mem_barrier mb;
    mb.sType = 46; mb.pNext = NULL;
    mb.srcAccessMask = 0x00018000U; // MEMORY_READ | MEMORY_WRITE
    mb.dstAccessMask = 0x00018000U;
    vroot_vkCmdPipelineBarrier(cb, 0x00010000U /* ALL_COMMANDS */, 0x00010000U, 0, 1, &mb, 0, NULL, 0, NULL);
}

static int32_t vroot_vkCreatePipelineCache(struct vroot_vk_device *dev, const void *ci, const void *al, uint64_t *pCache) {
    (void)dev; (void)ci; (void)al;
    if (!pCache) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    *pCache = 0xCA0E0001ULL;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyPipelineCache(struct vroot_vk_device *dev, uint64_t cache, const void *al) {
    (void)dev; (void)cache; (void)al;
}

static int32_t vroot_vkGetPipelineCacheData(struct vroot_vk_device *dev, uint64_t cache, size_t *pSize, void *pData) {
    (void)dev; (void)cache; (void)pData;
    if (pSize) *pSize = 0;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkMergePipelineCaches(struct vroot_vk_device *dev, uint64_t dst, uint32_t cnt, const uint64_t *srcs) {
    (void)dev; (void)dst; (void)cnt; (void)srcs;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkCreateSemaphore(struct vroot_vk_device *dev, const void *ci, const void *al, uint64_t *pSem) {
    (void)al;
    if (!dev || !pSem) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    uint64_t init_val = 0;
    if (ci) {
        const struct vk_base_out *n = ((const struct vk_base_out *)ci)->pNext;
        while (n) {
            if (n->sType == 1000207002U /* VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO */) {
                init_val = *(const uint64_t *)((const uint8_t *)n + 24);
                break;
            }
            n = n->pNext;
        }
    }
    icd_lock(&dev->sem_lock);
    int found = -1;
    for (uint32_t k = 0; k < 256U; k++) {
        uint32_t idx = (dev->next_sem + k) & 255U;
        if (!dev->sem_used[idx]) {
            found = (int)idx;
            dev->next_sem = (idx + 1U) & 255U;
            dev->sem_used[idx] = 1;
            dev->sem_vals[idx] = init_val;
            dev->sem_pending[idx] = init_val;
            break;
        }
    }
    icd_unlock(&dev->sem_lock);
    if (found < 0) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    *pSem = (uint64_t)((uint32_t)found + 1U);
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroySemaphore(struct vroot_vk_device *dev, uint64_t sem, const void *al) {
    (void)al;
    if (!dev || sem == 0 || sem > 256U) return;
    icd_lock(&dev->sem_lock);
    uint32_t idx = (uint32_t)(sem - 1U);
    dev->sem_used[idx] = 0;
    dev->sem_vals[idx] = 0;
    dev->sem_pending[idx] = 0;
    icd_unlock(&dev->sem_lock);
}

static int32_t vroot_vkGetSemaphoreCounterValue(struct vroot_vk_device *dev, uint64_t sem, uint64_t *pVal) {
    if (!dev || !pVal || sem == 0 || sem > 256U) return VGPU_VK_ERROR_DEVICE_LOST;
    uint32_t idx = (uint32_t)(sem - 1U);
    icd_lock(&dev->sem_lock);
    int used = dev->sem_used[idx];
    int need_wait = (used && dev->sem_pending[idx] > dev->sem_vals[idx]);
    uint64_t cur = dev->sem_vals[idx];
    icd_unlock(&dev->sem_lock);
    if (!used) return VGPU_VK_ERROR_DEVICE_LOST;
    if (need_wait) {
        // Ensure submitted GPU work + VRAM sync complete BEFORE exposing the signaled counter value!
        int32_t wrc = vroot_vkDeviceWaitIdle(dev);
        if (wrc != VGPU_VK_SUCCESS) return wrc;
        icd_lock(&dev->sem_lock);
        for (uint32_t j = 0; j < 256U; j++) {
            if (dev->sem_used[j] && dev->sem_pending[j] > dev->sem_vals[j]) {
                dev->sem_vals[j] = dev->sem_pending[j];
            }
        }
        cur = dev->sem_vals[idx];
        icd_unlock(&dev->sem_lock);
    }
    *pVal = cur;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkSignalSemaphore(struct vroot_vk_device *dev, const void *pSignalInfo) {
    if (!dev || !pSignalInfo) return VGPU_VK_ERROR_DEVICE_LOST;
    const uint8_t *b = (const uint8_t *)pSignalInfo;
    uint64_t sem = *(const uint64_t *)(b + 16);
    uint64_t val = *(const uint64_t *)(b + 24);
    if (sem > 0 && sem <= 256U) {
        icd_lock(&dev->sem_lock);
        uint32_t idx = (uint32_t)(sem - 1U);
        if (dev->sem_used[idx]) {
            dev->sem_vals[idx] = val;
            if (dev->sem_pending[idx] < val) dev->sem_pending[idx] = val;
        }
        icd_unlock(&dev->sem_lock);
    }
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkWaitSemaphores(struct vroot_vk_device *dev, const void *pWaitInfo, uint64_t timeout) {
    (void)timeout;
    if (!dev || !pWaitInfo) return VGPU_VK_ERROR_DEVICE_LOST;
    // Wait idle on host device so GPU work + auto-sync VRAM -> memfd complete before guest reads!
    int32_t rc = vroot_vkDeviceWaitIdle(dev);
    const uint8_t *b = (const uint8_t *)pWaitInfo;
    uint32_t cnt = *(const uint32_t *)(b + 20);
    const uint64_t *sems = *(const uint64_t *const *)(b + 24);
    const uint64_t *vals = *(const uint64_t *const *)(b + 32);
    icd_lock(&dev->sem_lock);
    for (uint32_t j = 0; j < 256U; j++) {
        if (dev->sem_used[j] && dev->sem_pending[j] > dev->sem_vals[j]) {
            dev->sem_vals[j] = dev->sem_pending[j];
        }
    }
    for (uint32_t i = 0; i < cnt && sems && vals; i++) {
        if (sems[i] > 0 && sems[i] <= 256U) {
            uint32_t idx = (uint32_t)(sems[i] - 1U);
            if (dev->sem_used[idx] && dev->sem_vals[idx] < vals[i]) {
                dev->sem_vals[idx] = vals[i];
                if (dev->sem_pending[idx] < vals[i]) dev->sem_pending[idx] = vals[i];
            }
        }
    }
    icd_unlock(&dev->sem_lock);
    return rc;
}

static int32_t vroot_vkCreateEvent(struct vroot_vk_device *dev, const void *ci, const void *al, uint64_t *pEv) {
    (void)dev; (void)ci; (void)al;
    if (!pEv) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    *pEv = 0xE7E70001ULL;
    return VGPU_VK_SUCCESS;
}
static void vroot_vkDestroyEvent(struct vroot_vk_device *dev, uint64_t ev, const void *al) { (void)dev; (void)ev; (void)al; }
static int32_t vroot_vkSetEvent(struct vroot_vk_device *dev, uint64_t ev) { (void)dev; (void)ev; return VGPU_VK_SUCCESS; }
static int32_t vroot_vkResetEvent(struct vroot_vk_device *dev, uint64_t ev) { (void)dev; (void)ev; return VGPU_VK_SUCCESS; }
static int32_t vroot_vkGetEventStatus(struct vroot_vk_device *dev, uint64_t ev) { (void)dev; (void)ev; return 3 /* VK_EVENT_SET */; }
static void vroot_vkCmdSetEvent(struct vroot_vk_cmdbuf *cb, uint64_t ev, uint32_t sm) { (void)cb; (void)ev; (void)sm; }
static void vroot_vkCmdResetEvent(struct vroot_vk_cmdbuf *cb, uint64_t ev, uint32_t sm) { (void)cb; (void)ev; (void)sm; }
static void vroot_vkCmdWaitEvents(struct vroot_vk_cmdbuf *cb, uint32_t cnt, const uint64_t *evs,
                                  uint32_t src, uint32_t dst, uint32_t mc, const struct vk_mem_barrier *mb,
                                  uint32_t bc, const struct vk_buf_mem_barrier *bb, uint32_t ic, const void *ib) {
    (void)cnt; (void)evs;
    vroot_vkCmdPipelineBarrier(cb, src, dst, 0, mc, mb, bc, bb, ic, ib);
}

static int32_t vroot_vkCreateQueryPool(struct vroot_vk_device *dev, const void *ci, const void *al, uint64_t *pQP) {
    (void)dev; (void)ci; (void)al;
    if (!pQP) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    *pQP = 0x90010001ULL;
    return VGPU_VK_SUCCESS;
}
static void vroot_vkDestroyQueryPool(struct vroot_vk_device *dev, uint64_t qp, const void *al) { (void)dev; (void)qp; (void)al; }
static void vroot_vkResetQueryPool(struct vroot_vk_device *dev, uint64_t qp, uint32_t f, uint32_t c) { (void)dev; (void)qp; (void)f; (void)c; }
static int32_t vroot_vkGetQueryPoolResults(struct vroot_vk_device *dev, uint64_t qp, uint32_t f, uint32_t c,
                                           size_t dataSize, void *pData, uint64_t stride, uint32_t flags) {
    (void)dev; (void)qp; (void)f; (void)c; (void)stride; (void)flags;
    if (pData && dataSize > 0) icd_memset(pData, 0, dataSize);
    return VGPU_VK_SUCCESS;
}
static void vroot_vkCmdResetQueryPool(struct vroot_vk_cmdbuf *cb, uint64_t qp, uint32_t f, uint32_t c) { (void)cb; (void)qp; (void)f; (void)c; }
static void vroot_vkCmdWriteTimestamp(struct vroot_vk_cmdbuf *cb, uint32_t st, uint64_t qp, uint32_t q) { (void)cb; (void)st; (void)qp; (void)q; }
static void vroot_vkCmdWriteTimestamp2(struct vroot_vk_cmdbuf *cb, uint64_t st, uint64_t qp, uint32_t q) { (void)cb; (void)st; (void)qp; (void)q; }
static void vroot_vkCmdCopyQueryPoolResults(struct vroot_vk_cmdbuf *cb, uint64_t qp, uint32_t fq, uint32_t qc,
                                            uint64_t dstBuf, uint64_t dstOff, uint64_t stride, uint32_t flags) {
    (void)cb; (void)qp; (void)fq; (void)qc; (void)dstBuf; (void)dstOff; (void)stride; (void)flags;
}
static void vroot_vkTrimCommandPool(struct vroot_vk_device *dev, uint64_t pool, uint32_t flags) { (void)dev; (void)pool; (void)flags; }

static int32_t vroot_vkMapMemory2(struct vroot_vk_device *dev, const void *pInfo, void **ppData) {
    if (!dev || !pInfo || !ppData) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    const uint8_t *b = (const uint8_t *)pInfo;
    // VkMemoryMapInfo: sType(4)+pad(4)+pNext(8)+flags(4)+pad(4)+memory(8)+offset(8)+size(8)
    uint32_t flags = *(const uint32_t *)(b + 16);
    uint64_t mem = *(const uint64_t *)(b + 24);
    uint64_t off = *(const uint64_t *)(b + 32);
    uint64_t sz = *(const uint64_t *)(b + 40);
    return vroot_vkMapMemory(dev, mem, off, sz, flags, ppData);
}

static int32_t vroot_vkUnmapMemory2(struct vroot_vk_device *dev, const void *pInfo) {
    if (!dev || !pInfo) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    const uint8_t *b = (const uint8_t *)pInfo;
    uint64_t mem = *(const uint64_t *)(b + 24);
    vroot_vkUnmapMemory(dev, mem);
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkQueueSubmit2(struct vroot_vk_queue *queue, uint32_t submitCount,
                                    const void *pSubmits2, uint64_t fence) {
    if (!queue || !queue->dev) return VGPU_VK_ERROR_DEVICE_LOST;
    struct vroot_vk_cmdbuf *cbs[64];
    uint32_t ncb = 0;
    uint64_t sig_sems[64];
    uint64_t sig_vals[64];
    uint32_t nsig = 0;
    // VkSubmitInfo2: sType(4)+pad(4)+pNext(8)+flags(4)+waitSemCnt(4)+pWaitSems(8)+cbInfoCnt(4)+pad(4)+pCbInfos(8)+sigSemCnt(4)+pad(4)+pSigSems(8) = 64 bytes
    const uint8_t *base = (const uint8_t *)pSubmits2;
    for (uint32_t s = 0; s < submitCount && base; s++) {
        const uint8_t *e = base + (size_t)s * 64;
        uint32_t cbc = *(const uint32_t *)(e + 32);
        const uint8_t *cbi = *(const uint8_t *const *)(e + 40);
        // VkCommandBufferSubmitInfo: sType(4)+pad(4)+pNext(8)+commandBuffer(8)+deviceMask(4)+pad(4) = 32 bytes
        for (uint32_t c = 0; c < cbc && cbi; c++) {
            if (ncb >= 64U) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
            cbs[ncb++] = *(struct vroot_vk_cmdbuf *const *)(cbi + (size_t)c * 32 + 16);
        }
        uint32_t ssc = *(const uint32_t *)(e + 48);
        const uint8_t *ssi = *(const uint8_t *const *)(e + 56);
        // VkSemaphoreSubmitInfo: sType(4)+pad(4)+pNext(8)+semaphore(8)+value(8)+stageMask(8)+deviceIndex(4)+pad(4) = 48 bytes
        for (uint32_t k = 0; k < ssc && ssi; k++) {
            if (nsig >= 64U) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
            sig_sems[nsig] = *(const uint64_t *)(ssi + (size_t)k * 48 + 16);
            sig_vals[nsig] = *(const uint64_t *)(ssi + (size_t)k * 48 + 24);
            nsig++;
        }
    }
    struct vk_submit_info si;
    icd_memset(&si, 0, sizeof(si));
    si.sType = 4;
    si.commandBufferCount = ncb;
    si.pCommandBuffers = cbs;
    int32_t rc = vroot_vkQueueSubmit(queue, ncb ? 1U : 0U, ncb ? &si : NULL, fence);
    if (rc == VGPU_VK_SUCCESS && nsig > 0) {
        // Record pending signal targets AFTER submit succeeds (never advance sem_vals early before GPU completes!)
        icd_lock(&queue->dev->sem_lock);
        for (uint32_t k = 0; k < nsig; k++) {
            uint64_t sem = sig_sems[k];
            uint64_t val = sig_vals[k];
            if (sem > 0 && sem <= 256U) {
                uint32_t idx = (uint32_t)(sem - 1U);
                if (queue->dev->sem_used[idx] && val > queue->dev->sem_pending[idx]) {
                    queue->dev->sem_pending[idx] = val;
                }
            }
        }
        icd_unlock(&queue->dev->sem_lock);
    }
    return rc;
}

static void *vroot_lookup_device_proc(const char *pName) {
    if (!pName) return NULL;
    if (icd_strcmp(pName, "vkGetDeviceProcAddr") == 0) return (void *)vroot_vkGetDeviceProcAddr;
    if (icd_strcmp(pName, "vkDestroyDevice") == 0) return (void *)vroot_vkDestroyDevice;
    if (icd_strcmp(pName, "vkGetDeviceQueue") == 0) return (void *)vroot_vkGetDeviceQueue;
    if (icd_strcmp(pName, "vkGetDeviceQueue2") == 0) return (void *)vroot_vkGetDeviceQueue2;
    if (icd_strcmp(pName, "vkDeviceWaitIdle") == 0) return (void *)vroot_vkDeviceWaitIdle;
    if (icd_strcmp(pName, "vkQueueWaitIdle") == 0) return (void *)vroot_vkQueueWaitIdle;
    if (icd_strcmp(pName, "vkCreateBuffer") == 0) return (void *)vroot_vkCreateBuffer;
    if (icd_strcmp(pName, "vkDestroyBuffer") == 0) return (void *)vroot_vkDestroyBuffer;
    if (icd_strcmp(pName, "vkGetBufferMemoryRequirements") == 0) return (void *)vroot_vkGetBufferMemoryRequirements;
    if (icd_strcmp(pName, "vkGetBufferMemoryRequirements2") == 0 ||
        icd_strcmp(pName, "vkGetBufferMemoryRequirements2KHR") == 0) return (void *)vroot_vkGetBufferMemoryRequirements2;
    if (icd_strcmp(pName, "vkAllocateMemory") == 0) return (void *)vroot_vkAllocateMemory;
    if (icd_strcmp(pName, "vkFreeMemory") == 0) return (void *)vroot_vkFreeMemory;
    if (icd_strcmp(pName, "vkBindBufferMemory") == 0) return (void *)vroot_vkBindBufferMemory;
    if (icd_strcmp(pName, "vkBindBufferMemory2") == 0 ||
        icd_strcmp(pName, "vkBindBufferMemory2KHR") == 0) return (void *)vroot_vkBindBufferMemory2;
    if (icd_strcmp(pName, "vkMapMemory") == 0) return (void *)vroot_vkMapMemory;
    if (icd_strcmp(pName, "vkUnmapMemory") == 0) return (void *)vroot_vkUnmapMemory;
    if (icd_strcmp(pName, "vkMapMemory2") == 0 || icd_strcmp(pName, "vkMapMemory2KHR") == 0) return (void *)vroot_vkMapMemory2;
    if (icd_strcmp(pName, "vkUnmapMemory2") == 0 || icd_strcmp(pName, "vkUnmapMemory2KHR") == 0) return (void *)vroot_vkUnmapMemory2;
    if (icd_strcmp(pName, "vkFlushMappedMemoryRanges") == 0) return (void *)vroot_vkFlushMappedMemoryRanges;
    if (icd_strcmp(pName, "vkInvalidateMappedMemoryRanges") == 0) return (void *)vroot_vkInvalidateMappedMemoryRanges;
    // M2b: Shaders, Descriptors, Pipelines, Command Buffers, Fences & QueueSubmit
    if (icd_strcmp(pName, "vkCreateShaderModule") == 0) return (void *)vroot_vkCreateShaderModule;
    if (icd_strcmp(pName, "vkDestroyShaderModule") == 0) return (void *)vroot_vkDestroyShaderModule;
    if (icd_strcmp(pName, "vkCreateDescriptorSetLayout") == 0) return (void *)vroot_vkCreateDescriptorSetLayout;
    if (icd_strcmp(pName, "vkDestroyDescriptorSetLayout") == 0) return (void *)vroot_vkDestroyDescriptorSetLayout;
    if (icd_strcmp(pName, "vkCreatePipelineLayout") == 0) return (void *)vroot_vkCreatePipelineLayout;
    if (icd_strcmp(pName, "vkDestroyPipelineLayout") == 0) return (void *)vroot_vkDestroyPipelineLayout;
    if (icd_strcmp(pName, "vkCreateComputePipelines") == 0) return (void *)vroot_vkCreateComputePipelines;
    if (icd_strcmp(pName, "vkDestroyPipeline") == 0) return (void *)vroot_vkDestroyPipeline;
    if (icd_strcmp(pName, "vkCreatePipelineCache") == 0) return (void *)vroot_vkCreatePipelineCache;
    if (icd_strcmp(pName, "vkDestroyPipelineCache") == 0) return (void *)vroot_vkDestroyPipelineCache;
    if (icd_strcmp(pName, "vkGetPipelineCacheData") == 0) return (void *)vroot_vkGetPipelineCacheData;
    if (icd_strcmp(pName, "vkMergePipelineCaches") == 0) return (void *)vroot_vkMergePipelineCaches;
    if (icd_strcmp(pName, "vkCreateDescriptorPool") == 0) return (void *)vroot_vkCreateDescriptorPool;
    if (icd_strcmp(pName, "vkDestroyDescriptorPool") == 0) return (void *)vroot_vkDestroyDescriptorPool;
    if (icd_strcmp(pName, "vkResetDescriptorPool") == 0) return (void *)vroot_vkResetDescriptorPool;
    if (icd_strcmp(pName, "vkAllocateDescriptorSets") == 0) return (void *)vroot_vkAllocateDescriptorSets;
    if (icd_strcmp(pName, "vkFreeDescriptorSets") == 0) return (void *)vroot_vkFreeDescriptorSets;
    if (icd_strcmp(pName, "vkUpdateDescriptorSets") == 0) return (void *)vroot_vkUpdateDescriptorSets;
    if (icd_strcmp(pName, "vkCreateCommandPool") == 0) return (void *)vroot_vkCreateCommandPool;
    if (icd_strcmp(pName, "vkDestroyCommandPool") == 0) return (void *)vroot_vkDestroyCommandPool;
    if (icd_strcmp(pName, "vkResetCommandPool") == 0) return (void *)vroot_vkResetCommandPool;
    if (icd_strcmp(pName, "vkTrimCommandPool") == 0 || icd_strcmp(pName, "vkTrimCommandPoolKHR") == 0) return (void *)vroot_vkTrimCommandPool;
    if (icd_strcmp(pName, "vkAllocateCommandBuffers") == 0) return (void *)vroot_vkAllocateCommandBuffers;
    if (icd_strcmp(pName, "vkFreeCommandBuffers") == 0) return (void *)vroot_vkFreeCommandBuffers;
    if (icd_strcmp(pName, "vkBeginCommandBuffer") == 0) return (void *)vroot_vkBeginCommandBuffer;
    if (icd_strcmp(pName, "vkEndCommandBuffer") == 0) return (void *)vroot_vkEndCommandBuffer;
    if (icd_strcmp(pName, "vkResetCommandBuffer") == 0) return (void *)vroot_vkResetCommandBuffer;
    if (icd_strcmp(pName, "vkCmdBindPipeline") == 0) return (void *)vroot_vkCmdBindPipeline;
    if (icd_strcmp(pName, "vkCmdBindDescriptorSets") == 0) return (void *)vroot_vkCmdBindDescriptorSets;
    if (icd_strcmp(pName, "vkCmdPushConstants") == 0) return (void *)vroot_vkCmdPushConstants;
    if (icd_strcmp(pName, "vkCmdDispatch") == 0) return (void *)vroot_vkCmdDispatch;
    if (icd_strcmp(pName, "vkCmdPipelineBarrier") == 0) return (void *)vroot_vkCmdPipelineBarrier;
    if (icd_strcmp(pName, "vkCmdPipelineBarrier2") == 0 || icd_strcmp(pName, "vkCmdPipelineBarrier2KHR") == 0) return (void *)vroot_vkCmdPipelineBarrier2;
    if (icd_strcmp(pName, "vkCmdCopyBuffer") == 0) return (void *)vroot_vkCmdCopyBuffer;
    if (icd_strcmp(pName, "vkCmdCopyBuffer2") == 0 || icd_strcmp(pName, "vkCmdCopyBuffer2KHR") == 0) return (void *)vroot_vkCmdCopyBuffer2;
    if (icd_strcmp(pName, "vkCmdFillBuffer") == 0) return (void *)vroot_vkCmdFillBuffer;
    if (icd_strcmp(pName, "vkCmdUpdateBuffer") == 0) return (void *)vroot_vkCmdUpdateBuffer;
    if (icd_strcmp(pName, "vkCreateFence") == 0) return (void *)vroot_vkCreateFence;
    if (icd_strcmp(pName, "vkDestroyFence") == 0) return (void *)vroot_vkDestroyFence;
    if (icd_strcmp(pName, "vkResetFences") == 0) return (void *)vroot_vkResetFences;
    if (icd_strcmp(pName, "vkWaitForFences") == 0) return (void *)vroot_vkWaitForFences;
    if (icd_strcmp(pName, "vkGetFenceStatus") == 0) return (void *)vroot_vkGetFenceStatus;
    if (icd_strcmp(pName, "vkCreateSemaphore") == 0) return (void *)vroot_vkCreateSemaphore;
    if (icd_strcmp(pName, "vkDestroySemaphore") == 0) return (void *)vroot_vkDestroySemaphore;
    if (icd_strcmp(pName, "vkGetSemaphoreCounterValue") == 0 || icd_strcmp(pName, "vkGetSemaphoreCounterValueKHR") == 0) return (void *)vroot_vkGetSemaphoreCounterValue;
    if (icd_strcmp(pName, "vkSignalSemaphore") == 0 || icd_strcmp(pName, "vkSignalSemaphoreKHR") == 0) return (void *)vroot_vkSignalSemaphore;
    if (icd_strcmp(pName, "vkWaitSemaphores") == 0 || icd_strcmp(pName, "vkWaitSemaphoresKHR") == 0) return (void *)vroot_vkWaitSemaphores;
    if (icd_strcmp(pName, "vkCreateEvent") == 0) return (void *)vroot_vkCreateEvent;
    if (icd_strcmp(pName, "vkDestroyEvent") == 0) return (void *)vroot_vkDestroyEvent;
    if (icd_strcmp(pName, "vkSetEvent") == 0) return (void *)vroot_vkSetEvent;
    if (icd_strcmp(pName, "vkResetEvent") == 0) return (void *)vroot_vkResetEvent;
    if (icd_strcmp(pName, "vkGetEventStatus") == 0) return (void *)vroot_vkGetEventStatus;
    if (icd_strcmp(pName, "vkCmdSetEvent") == 0) return (void *)vroot_vkCmdSetEvent;
    if (icd_strcmp(pName, "vkCmdResetEvent") == 0) return (void *)vroot_vkCmdResetEvent;
    if (icd_strcmp(pName, "vkCmdWaitEvents") == 0) return (void *)vroot_vkCmdWaitEvents;
    if (icd_strcmp(pName, "vkCreateQueryPool") == 0) return (void *)vroot_vkCreateQueryPool;
    if (icd_strcmp(pName, "vkDestroyQueryPool") == 0) return (void *)vroot_vkDestroyQueryPool;
    if (icd_strcmp(pName, "vkResetQueryPool") == 0 || icd_strcmp(pName, "vkResetQueryPoolEXT") == 0) return (void *)vroot_vkResetQueryPool;
    if (icd_strcmp(pName, "vkGetQueryPoolResults") == 0) return (void *)vroot_vkGetQueryPoolResults;
    if (icd_strcmp(pName, "vkCmdResetQueryPool") == 0) return (void *)vroot_vkCmdResetQueryPool;
    if (icd_strcmp(pName, "vkCmdWriteTimestamp") == 0) return (void *)vroot_vkCmdWriteTimestamp;
    if (icd_strcmp(pName, "vkCmdWriteTimestamp2") == 0 || icd_strcmp(pName, "vkCmdWriteTimestamp2KHR") == 0) return (void *)vroot_vkCmdWriteTimestamp2;
    if (icd_strcmp(pName, "vkCmdCopyQueryPoolResults") == 0) return (void *)vroot_vkCmdCopyQueryPoolResults;
    if (icd_strcmp(pName, "vkQueueSubmit") == 0) return (void *)vroot_vkQueueSubmit;
    if (icd_strcmp(pName, "vkQueueSubmit2") == 0 || icd_strcmp(pName, "vkQueueSubmit2KHR") == 0) return (void *)vroot_vkQueueSubmit2;
    return NULL;
}

static void *vroot_vkGetDeviceProcAddr(void *dev, const char *pName) {
    if (!dev || !pName) return NULL;
    void *fn = vroot_lookup_device_proc(pName);
    if (!fn) icd_trace_missing_sym("dev", pName);
    return fn;
}

// --- Khronos Vulkan Loader ICD Interface Exports (v5) ---
VKAPI_EXPORT int32_t vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pSupportedVersion) {
    if (!pSupportedVersion) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    if (*pSupportedVersion > 5U) *pSupportedVersion = 5U;
    return VGPU_VK_SUCCESS;
}

VKAPI_EXPORT void *vk_icdGetInstanceProcAddr(void *instance, const char *pName) {
    if (!pName) return NULL;

    // Global commands (callable with instance == NULL)
    if (icd_strcmp(pName, "vkGetInstanceProcAddr") == 0) return (void *)vk_icdGetInstanceProcAddr;
    if (icd_strcmp(pName, "vkEnumerateInstanceVersion") == 0) return (void *)vroot_vkEnumerateInstanceVersion;
    if (icd_strcmp(pName, "vkEnumerateInstanceExtensionProperties") == 0) return (void *)vroot_vkEnumerateInstanceExtensionProperties;
    if (icd_strcmp(pName, "vkEnumerateInstanceLayerProperties") == 0) return (void *)vroot_vkEnumerateInstanceLayerProperties;
    if (icd_strcmp(pName, "vkCreateInstance") == 0) return (void *)vroot_vkCreateInstance;

    if (!instance) return NULL;

    if (icd_strcmp(pName, "vkDestroyInstance") == 0) return (void *)vroot_vkDestroyInstance;
    if (icd_strcmp(pName, "vkEnumeratePhysicalDevices") == 0) return (void *)vroot_vkEnumeratePhysicalDevices;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceProperties") == 0) return (void *)vroot_vkGetPhysicalDeviceProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceProperties2;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceFeatures") == 0) return (void *)vroot_vkGetPhysicalDeviceFeatures;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceFeatures2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceFeatures2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceFeatures2;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceMemoryProperties") == 0) return (void *)vroot_vkGetPhysicalDeviceMemoryProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceMemoryProperties2;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties") == 0) return (void *)vroot_vkGetPhysicalDeviceQueueFamilyProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceQueueFamilyProperties2;
    if (icd_strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0) return (void *)vroot_vkEnumerateDeviceExtensionProperties;
    if (icd_strcmp(pName, "vkEnumerateDeviceLayerProperties") == 0) return (void *)vroot_vkEnumerateDeviceLayerProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceFormatProperties") == 0) return (void *)vroot_vkGetPhysicalDeviceFormatProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceFormatProperties2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceFormatProperties2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceFormatProperties2;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties") == 0) return (void *)vroot_vkGetPhysicalDeviceImageFormatProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceImageFormatProperties2;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceSparseImageFormatProperties") == 0) return (void *)vroot_vkGetPhysicalDeviceSparseImageFormatProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceSparseImageFormatProperties2") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceSparseImageFormatProperties2KHR") == 0) return (void *)vroot_vkGetPhysicalDeviceSparseImageFormatProperties2;
    if (icd_strcmp(pName, "vkEnumeratePhysicalDeviceGroups") == 0 ||
        icd_strcmp(pName, "vkEnumeratePhysicalDeviceGroupsKHR") == 0) return (void *)vroot_vkEnumeratePhysicalDeviceGroups;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceExternalBufferProperties") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceExternalBufferPropertiesKHR") == 0) return (void *)vroot_vkGetPhysicalDeviceExternalBufferProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceExternalFenceProperties") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceExternalFencePropertiesKHR") == 0) return (void *)vroot_vkGetPhysicalDeviceExternalFenceProperties;
    if (icd_strcmp(pName, "vkGetPhysicalDeviceExternalSemaphoreProperties") == 0 ||
        icd_strcmp(pName, "vkGetPhysicalDeviceExternalSemaphorePropertiesKHR") == 0) return (void *)vroot_vkGetPhysicalDeviceExternalSemaphoreProperties;
    if (icd_strcmp(pName, "vkCreateDevice") == 0) return (void *)vroot_vkCreateDevice;
    if (icd_strcmp(pName, "vkGetDeviceProcAddr") == 0) return (void *)vroot_vkGetDeviceProcAddr;
    // Also expose device-level entrypoints via vkGetInstanceProcAddr (standard Vulkan loader dispatch!)
    void *dev_fn = vroot_lookup_device_proc(pName);
    if (dev_fn) return dev_fn;

    icd_trace_missing_sym("inst", pName);
    return NULL;
}

VKAPI_EXPORT void *vk_icdGetPhysicalDeviceProcAddr(void *instance, const char *pName) {
    if (!instance || !pName) return NULL;
    if (icd_strncmp(pName, "vkGetPhysicalDevice", 19) == 0 ||
        icd_strncmp(pName, "vkEnumerateDevice", 17) == 0) {
        return vk_icdGetInstanceProcAddr(instance, pName);
    }
    return NULL;
}
