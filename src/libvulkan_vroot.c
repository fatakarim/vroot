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
#define SYS_munmap   215L
#define SYS_mmap     222L

#define AT_FDCWD_VAL     (-100L)
#define O_RDONLY_VAL     0L
#define O_CLOEXEC_VAL    02000000L
#define AF_UNIX_VAL      1L
#define SOCK_STREAM_VAL  1L
#define SOCK_CLOEXEC_VAL 02000000L
#define PROT_RW_VAL      3L
#define MAP_PRIV_ANON    0x22L
#define EINTR_VAL        4L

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

static int icd_read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        long r = vk_svc3(SYS_read, fd, (long)(p + got), (long)(n - got));
        if (r == -EINTR_VAL) continue;
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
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

static void icd_get_sock_path(char out[108]) {
    static const char def_path[] = "/run/vgpu.sock";
    icd_memcpy(out, def_path, sizeof(def_path));

    int fd = (int)vk_svc4(SYS_openat, AT_FDCWD_VAL, (long)"/proc/self/environ",
                          O_RDONLY_VAL | O_CLOEXEC_VAL, 0);
    if (fd < 0) return;

    char buf[4096];
    size_t carry = 0;
    char kv[160];
    size_t kv_len = 0;
    int skip_entry = 0;
    (void)carry;
    for (;;) {
        long nr = vk_svc3(SYS_read, fd, (long)buf, sizeof(buf));
        if (nr <= 0) break;
        for (long i = 0; i < nr; i++) {
            char ch = buf[i];
            if (ch == '\0') {
                kv[kv_len] = '\0';
                if (!skip_entry && kv_len > 16 && icd_strncmp(kv, "VROOT_VGPU_SOCK=", 16) == 0) {
                    const char *val = kv + 16;
                    size_t vl = icd_strlen(val);
                    if (vl > 0 && vl < 108) {
                        icd_memcpy(out, val, vl + 1);
                        vk_svc1(SYS_close, fd);
                        return;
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

static int icd_rpc_call(int fd, uint32_t op, const void *req, uint32_t req_len,
                        void *resp, uint32_t resp_cap, uint32_t *resp_len_out, int32_t *status_out) {
    struct vgpu_vk_hdr hdr = {
        .magic = VGPU_VK_MAGIC,
        .opcode = op,
        .payload_len = req_len,
        .status = 0,
    };
    if (icd_write_exact(fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (req_len > 0 && req && icd_write_exact(fd, req, req_len) != 0) return -1;

    struct vgpu_vk_hdr rh;
    if (icd_read_exact(fd, &rh, sizeof(rh)) != 0) return -1;
    if (rh.magic != VGPU_VK_MAGIC || rh.opcode != op) return -1;
    if (status_out) *status_out = rh.status;
    if (resp_len_out) *resp_len_out = rh.payload_len;

    if (rh.payload_len > 0) {
        uint32_t to_read = (rh.payload_len <= resp_cap) ? rh.payload_len : resp_cap;
        if (to_read > 0 && resp) {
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

// --- Instance-Level Functions ---
static int32_t vroot_vkEnumerateInstanceVersion(uint32_t *pApiVersion) {
    if (!pApiVersion) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    // Query live host version if vgpud is reachable; default to Vulkan 1.1.0 otherwise
    uint32_t ver = (1U << 22) | (1U << 12);
    int fd = icd_connect_vgpud();
    if (fd >= 0) {
        struct vgpu_vk_hello_req hreq = { VGPU_VK_PROTO_VER, 0 };
        struct vgpu_vk_hello_resp hresp;
        uint32_t rlen = 0;
        int32_t st = 0;
        if (icd_rpc_call(fd, VGPU_VK_OP_HELLO, &hreq, sizeof(hreq),
                         &hresp, sizeof(hresp), &rlen, &st) == 0 &&
            st == VGPU_VK_SUCCESS && rlen >= sizeof(hresp) && hresp.host_api_version >= ver) {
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

    struct vgpu_vk_hello_req hreq = { VGPU_VK_PROTO_VER, 0 };
    struct vgpu_vk_hello_resp hresp;
    uint32_t rlen = 0;
    int32_t st = 0;
    if (icd_rpc_call(fd, VGPU_VK_OP_HELLO, &hreq, sizeof(hreq),
                     &hresp, sizeof(hresp), &rlen, &st) != 0 || st != VGPU_VK_SUCCESS) {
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
        } else if ((n->sType == VGPU_STYPE_PHYS_DEV_DRIVER_PROPERTIES ||
                    n->sType == VGPU_STYPE_PHYS_DEV_VULKAN_1_2_PROPERTIES) && pr->has_driver_props) {
            struct { uint32_t sType; void *pNext; uint32_t id; char name[256]; char info[256]; uint8_t conf[4]; } *o = (void *)n;
            o->id = pr->driver_id;
            icd_memcpy(o->name, pr->driver_name, 256);
            icd_memcpy(o->info, pr->driver_info, 256);
            icd_memcpy(o->conf, pr->conformance_ver, 4);
        } else if (n->sType == VGPU_STYPE_PHYS_DEV_VULKAN_1_1_PROPERTIES && pr->has_subgroup) {
            // Khronos VkPhysicalDeviceVulkan11Properties: subgroupSize at offset 64 (16 + 16*3 + 4(nodeMask) + 4(luidValid) -> offset 72!)
            // Keep safe: fill subgroup fields at exact spec offsets (after deviceUUID[16]+driverUUID[16]+deviceLUID[8]+deviceNodeMask[4]+deviceLUIDValid[4] = 48B -> offset 64)
            uint32_t *u = (uint32_t *)((uint8_t *)n + 64);
            u[0] = pr->subgroup_size;
            u[1] = pr->subgroup_stages;
            u[2] = pr->subgroup_ops;
            u[3] = pr->subgroup_quad_all_stages;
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
            icd_memset(f, 0, 47 * sizeof(uint32_t));
            // Khronos VkPhysicalDeviceVulkan12Features field indices (after sType+pNext):
            // 2: storageBuffer8BitAccess, 3: uniformAndStorageBuffer8BitAccess, 4: storagePushConstant8
            // 6: shaderFloat16, 7: shaderInt8
            if (fr->has_8bit_storage) {
                f[2] = fr->storage_buf_8bit;
                f[3] = fr->uniform_storage_8bit;
                f[4] = fr->push_const_8bit;
            }
            if (fr->has_fp16_int8) {
                f[6] = fr->shader_float16;
                f[7] = fr->shader_int8;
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

struct vroot_vk_device {
    uintptr_t loader_magic; // Offset 0: overwritten by Khronos Vulkan Loader!
    struct vroot_vk_phys_dev *pd;
    size_t alloc_sz;
    struct {
        uintptr_t loader_magic; // Offset 0: overwritten by Khronos Vulkan Loader!
        struct vroot_vk_device *dev;
        uint32_t qfam;
        uint32_t qidx;
    } queue;
};

static void *vroot_vkGetDeviceProcAddr(void *dev, const char *pName);

static int32_t vroot_vkCreateDevice(struct vroot_vk_phys_dev *pd, const void *ci,
                                    const void *al, struct vroot_vk_device **pDevice) {
    (void)ci; (void)al;
    if (!pd || !pDevice) return VGPU_VK_ERROR_INITIALIZATION_FAILED;
    size_t sz = (sizeof(struct vroot_vk_device) + 65535UL) & ~65535UL;
    long m = vk_svc6(SYS_mmap, 0, (long)sz, PROT_RW_VAL, MAP_PRIV_ANON, -1, 0);
    if (m < 0 && m > -4096) return VGPU_VK_ERROR_OUT_OF_HOST_MEMORY;
    struct vroot_vk_device *d = (struct vroot_vk_device *)(uintptr_t)m;
    icd_memset(d, 0, sizeof(*d));
    d->loader_magic = VGPU_ICD_LOADER_MAGIC;
    d->pd = pd;
    d->alloc_sz = sz;
    d->queue.loader_magic = VGPU_ICD_LOADER_MAGIC;
    d->queue.dev = d;
    *pDevice = d;
    return VGPU_VK_SUCCESS;
}

static void vroot_vkDestroyDevice(struct vroot_vk_device *dev, const void *al) {
    (void)al;
    if (!dev) return;
    size_t sz = dev->alloc_sz;
    vk_svc2(SYS_munmap, (long)(uintptr_t)dev, (long)sz);
}

static void vroot_vkGetDeviceQueue(struct vroot_vk_device *dev, uint32_t qfam, uint32_t qidx, void **pQueue) {
    if (!dev || !pQueue) return;
    dev->queue.qfam = qfam;
    dev->queue.qidx = qidx;
    *pQueue = &dev->queue;
}

static int32_t vroot_vkDeviceWaitIdle(struct vroot_vk_device *dev) {
    (void)dev;
    return VGPU_VK_SUCCESS;
}

static int32_t vroot_vkQueueWaitIdle(void *queue) {
    (void)queue;
    return VGPU_VK_SUCCESS;
}

static void *vroot_vkGetDeviceProcAddr(void *dev, const char *pName) {
    if (!dev || !pName) return NULL;
    if (icd_strcmp(pName, "vkGetDeviceProcAddr") == 0) return (void *)vroot_vkGetDeviceProcAddr;
    if (icd_strcmp(pName, "vkDestroyDevice") == 0) return (void *)vroot_vkDestroyDevice;
    if (icd_strcmp(pName, "vkGetDeviceQueue") == 0) return (void *)vroot_vkGetDeviceQueue;
    if (icd_strcmp(pName, "vkDeviceWaitIdle") == 0) return (void *)vroot_vkDeviceWaitIdle;
    if (icd_strcmp(pName, "vkQueueWaitIdle") == 0) return (void *)vroot_vkQueueWaitIdle;
    return NULL;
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
    if (icd_strcmp(pName, "vkDestroyDevice") == 0) return (void *)vroot_vkDestroyDevice;
    if (icd_strcmp(pName, "vkGetDeviceQueue") == 0) return (void *)vroot_vkGetDeviceQueue;
    if (icd_strcmp(pName, "vkDeviceWaitIdle") == 0) return (void *)vroot_vkDeviceWaitIdle;
    if (icd_strcmp(pName, "vkQueueWaitIdle") == 0) return (void *)vroot_vkQueueWaitIdle;
    if (icd_strcmp(pName, "vkGetDeviceProcAddr") == 0) return (void *)vroot_vkGetDeviceProcAddr;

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
