// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// src/vgpu_proto.h - Binary Wire Protocol v2 for vroot Compute-Only Vulkan ICD
// Shared by host `vgpud` and zero-libc guest `libvulkan_vroot.so` over /run/vgpu.sock.
// Zero external Vulkan SDK headers required (uses exact Khronos Vulkan 1.1/1.2 AArch64 ABI).

#ifndef VGPU_PROTO_H
#define VGPU_PROTO_H

#include <stddef.h>
#include <stdint.h>

// Wire protocol magic & version (distinct from vgpud v1 VGPU_MAGIC = 0x56475055)
#define VGPU_VK_MAGIC       0x564B5634U // "VKV4"
#define VGPU_VK_PROTO_VER   1U
#define VGPU_VK_MAX_PAYLOAD (4U * 1024U * 1024U)
#define VGPU_VK_MAX_EXTS    256U
#define VGPU_VK_MAX_QFAMS   16U

// Official Khronos Vulkan Loader ICD dispatchable object magic (offset 0 of every dispatchable struct!)
#define VGPU_ICD_LOADER_MAGIC ((uintptr_t)0x01CDC0DEUL)

// Common VkResult values (Khronos Vulkan spec)
#define VGPU_VK_SUCCESS                       0
#define VGPU_VK_INCOMPLETE                    5
#define VGPU_VK_ERROR_OUT_OF_HOST_MEMORY     -1
#define VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY   -2
#define VGPU_VK_ERROR_INITIALIZATION_FAILED  -3
#define VGPU_VK_ERROR_DEVICE_LOST            -4
#define VGPU_VK_ERROR_EXTENSION_NOT_PRESENT  -7
#define VGPU_VK_ERROR_FEATURE_NOT_PRESENT    -8
#define VGPU_VK_ERROR_INCOMPATIBLE_DRIVER    -9

// Exact Khronos Vulkan ABI sizes on 64-bit AArch64
#define VGPU_VK_PHYS_PROPS_BYTES    824U // sizeof(VkPhysicalDeviceProperties)
#define VGPU_VK_PHYS_FEATURES_BYTES 220U // sizeof(VkPhysicalDeviceFeatures) = 55 * VkBool32
#define VGPU_VK_PHYS_MEMPROPS_BYTES 520U // sizeof(VkPhysicalDeviceMemoryProperties)

// Standard Khronos sType constants for Properties2 / Features2 pNext chains
#define VGPU_STYPE_PHYS_DEV_FEATURES_2               1000059000U
#define VGPU_STYPE_PHYS_DEV_PROPERTIES_2             1000059001U
#define VGPU_STYPE_FORMAT_PROPERTIES_2               1000059002U
#define VGPU_STYPE_QUEUE_FAMILY_PROPERTIES_2         1000059005U
#define VGPU_STYPE_PHYS_DEV_MEM_PROPERTIES_2         1000059006U
#define VGPU_STYPE_PHYS_DEV_16BIT_STORAGE_FEATURES   1000083000U
#define VGPU_STYPE_PHYS_DEV_FLOAT16_INT8_FEATURES    1000082000U
#define VGPU_STYPE_PHYS_DEV_SUBGROUP_PROPERTIES      1000094000U
#define VGPU_STYPE_PHYS_DEV_MAINTENANCE_3_PROPERTIES 1000168000U
#define VGPU_STYPE_PHYS_DEV_8BIT_STORAGE_FEATURES    1000177000U
#define VGPU_STYPE_PHYS_DEV_DRIVER_PROPERTIES        1000196000U
#define VGPU_STYPE_PHYS_DEV_SUBGROUP_SIZE_CTRL_FEAT  1000225002U
#define VGPU_STYPE_PHYS_DEV_VULKAN_1_1_FEATURES      49U
#define VGPU_STYPE_PHYS_DEV_VULKAN_1_1_PROPERTIES    50U
#define VGPU_STYPE_PHYS_DEV_VULKAN_1_2_FEATURES      51U
#define VGPU_STYPE_PHYS_DEV_VULKAN_1_2_PROPERTIES    52U

// Queue flags
#define VGPU_VK_QUEUE_GRAPHICS_BIT       0x00000001U
#define VGPU_VK_QUEUE_COMPUTE_BIT        0x00000002U
#define VGPU_VK_QUEUE_TRANSFER_BIT       0x00000004U
#define VGPU_VK_QUEUE_SPARSE_BINDING_BIT 0x00000008U

// RPC v2 Opcodes
// M1: Handshake & Discovery (0x0100..0x01FF)
#define VGPU_VK_OP_HELLO                 0x0100U
#define VGPU_VK_OP_CREATE_INSTANCE       0x0101U
#define VGPU_VK_OP_DESTROY_INSTANCE      0x0102U
#define VGPU_VK_OP_ENUM_PHYS_DEVS        0x0103U
#define VGPU_VK_OP_GET_PHYS_PROPS        0x0104U
#define VGPU_VK_OP_GET_PHYS_FEATURES     0x0105U
#define VGPU_VK_OP_GET_PHYS_MEM_PROPS    0x0106U
#define VGPU_VK_OP_GET_PHYS_QUEUE_FAMS   0x0107U
#define VGPU_VK_OP_ENUM_DEV_EXTS         0x0108U
#define VGPU_VK_OP_GET_PHYS_FORMAT_PROPS 0x0109U

// M2a: Compute Device, Queue, Buffer, Memory (SCM_RIGHTS memfd/DMA-BUF) (0x0200..0x021F)
#define VGPU_VK_OP_CREATE_DEVICE         0x0200U
#define VGPU_VK_OP_DESTROY_DEVICE        0x0201U
#define VGPU_VK_OP_GET_DEVICE_QUEUE      0x0202U
#define VGPU_VK_OP_CREATE_BUFFER         0x0203U
#define VGPU_VK_OP_DESTROY_BUFFER        0x0204U
#define VGPU_VK_OP_GET_BUFFER_MEM_REQ    0x0205U
#define VGPU_VK_OP_ALLOCATE_MEMORY       0x0206U /* Host reply attaches SCM_RIGHTS fd if HOST_VISIBLE */
#define VGPU_VK_OP_FREE_MEMORY           0x0207U
#define VGPU_VK_OP_BIND_BUFFER_MEMORY    0x0208U
#define VGPU_VK_OP_FLUSH_MEMORY          0x0209U /* memfd -> GPU (no-op on true DMA-BUF zero-copy) */
#define VGPU_VK_OP_INVALIDATE_MEMORY     0x020AU /* GPU -> memfd (no-op on true DMA-BUF zero-copy) */
#define VGPU_VK_OP_DEVICE_WAIT_IDLE      0x020BU
#define VGPU_VK_OP_QUEUE_WAIT_IDLE       0x020CU

// M2b (Reserved): Shaders, Descriptors, Pipelines & Batched QueueSubmit (0x0220..0x023F)
#define VGPU_VK_OP_CREATE_SHADER         0x0220U
#define VGPU_VK_OP_CREATE_PIPELINE       0x0221U
#define VGPU_VK_OP_QUEUE_SUBMIT          0x0222U
#define VGPU_VK_OP_WAIT_FENCE            0x0223U

// Memory allocation response flags
#define VGPU_MEM_FLAG_HAS_FD             (1U << 0) /* Host sent shm/dma-buf fd via SCM_RIGHTS */
#define VGPU_MEM_FLAG_ZERO_COPY          (1U << 1) /* FD is native DMA-BUF (no staging memcpy) */

// Fixed 16-byte RPC frame header (identical size to vgpud v1 struct vgpu_req!)
struct vgpu_vk_hdr {
    uint32_t magic;       // VGPU_VK_MAGIC
    uint32_t opcode;      // VGPU_VK_OP_*
    uint32_t payload_len; // Byte length of payload immediately following header
    int32_t  status;      // VkResult on response (0 on request)
};

// M1 Payloads
struct vgpu_vk_hello_req {
    uint32_t proto_ver;
    uint32_t client_flags;
};

struct vgpu_vk_hello_resp {
    uint32_t proto_ver;
    uint32_t host_api_version;
    uint32_t caps_flags;  // bit0: dmabuf_zero_copy, bit1: has_props2, bit2: has_feats2
    uint32_t reserved;
};

struct vgpu_vk_create_inst_req {
    uint32_t requested_api_version;
    uint32_t reserved;
};

struct vgpu_vk_create_inst_resp {
    uint64_t inst_id;
};

struct vgpu_vk_id_req {
    uint64_t id;
};

struct vgpu_vk_enum_phys_resp {
    uint32_t count;
    uint32_t reserved;
    uint64_t phys_ids[8];
};

// Exact host physical device properties + common Properties2 chain structs (honest pass-through)
struct vgpu_vk_phys_props_resp {
    uint8_t  raw_props[VGPU_VK_PHYS_PROPS_BYTES]; // exact VkPhysicalDeviceProperties
    // SubgroupProperties (Vulkan 1.1)
    uint32_t has_subgroup;
    uint32_t subgroup_size;
    uint32_t subgroup_stages;
    uint32_t subgroup_ops;
    uint32_t subgroup_quad_all_stages;
    // Maintenance3Properties (Vulkan 1.1)
    uint32_t has_maint3;
    uint32_t max_per_set_descriptors;
    uint32_t _pad0;
    uint64_t max_memory_allocation_size;
    // DriverProperties (Vulkan 1.2 / VK_KHR_driver_properties)
    uint32_t has_driver_props;
    uint32_t driver_id;
    char     driver_name[256];
    char     driver_info[256];
    uint8_t  conformance_ver[4];
    uint32_t _pad1;
};

// Exact host physical device features + ggml-vulkan quantization/fp16/int8 chain structs
struct vgpu_vk_phys_feats_resp {
    uint8_t  raw_features[VGPU_VK_PHYS_FEATURES_BYTES]; // exact VkPhysicalDeviceFeatures
    uint32_t has_16bit_storage;
    uint32_t storage_buf_16bit;
    uint32_t uniform_storage_16bit;
    uint32_t push_const_16bit;
    uint32_t io_16bit;
    uint32_t has_8bit_storage;
    uint32_t storage_buf_8bit;
    uint32_t uniform_storage_8bit;
    uint32_t push_const_8bit;
    uint32_t has_fp16_int8;
    uint32_t shader_float16;
    uint32_t shader_int8;
    uint32_t has_subgroup_size_ctrl;
    uint32_t subgroup_size_control;
    uint32_t compute_full_subgroups;
};

struct vgpu_vk_mem_props_resp {
    uint8_t raw_mem_props[VGPU_VK_PHYS_MEMPROPS_BYTES];
};

struct vgpu_vk_qfam_entry {
    uint32_t queue_flags;
    uint32_t queue_count;
    uint32_t timestamp_valid_bits;
    uint32_t min_img_gran[3];
    uint32_t host_qfam_index;
    uint32_t reserved;
};

struct vgpu_vk_qfams_resp {
    uint32_t count;
    uint32_t reserved;
    struct vgpu_vk_qfam_entry qfams[VGPU_VK_MAX_QFAMS];
};

struct vgpu_vk_ext_entry {
    char     extension_name[256];
    uint32_t spec_version;
};

struct vgpu_vk_format_props_req {
    uint64_t phys_id;
    uint32_t format;
    uint32_t reserved;
};

struct vgpu_vk_format_props_resp {
    uint32_t linear_tiling;
    uint32_t optimal_tiling;
    uint32_t buffer_features;
    uint32_t reserved;
};

// --- M2a Payloads (8-byte aligned, zero hidden padding) ---
struct vgpu_vk_create_dev_req {
    uint64_t phys_dev_id;
    uint32_t queue_family_index;
    uint32_t queue_count;
    uint32_t enabled_ext_count; /* followed by null-terminated ext strings if > 0 */
    uint32_t flags;
};

struct vgpu_vk_create_dev_resp {
    uint64_t device_id;
};

struct vgpu_vk_get_queue_req {
    uint64_t device_id;
    uint32_t queue_family_index;
    uint32_t queue_index;
};

struct vgpu_vk_get_queue_resp {
    uint64_t queue_id;
};

struct vgpu_vk_create_buf_req {
    uint64_t device_id;
    uint64_t size;
    uint32_t usage;
    uint32_t sharing_mode;
    uint32_t flags;
    uint32_t _pad;
};

struct vgpu_vk_create_buf_resp {
    uint64_t buffer_id;
};

struct vgpu_vk_handle_req {
    uint64_t device_id;
    uint64_t handle_id; /* buffer_id or mem_id */
};

struct vgpu_vk_mem_req_resp {
    uint64_t size;
    uint64_t alignment;
    uint32_t memory_type_bits;
    uint32_t _pad;
};

struct vgpu_vk_alloc_mem_req {
    uint64_t device_id;
    uint64_t allocation_size;
    uint32_t memory_type_index;
    uint32_t _pad;
};

struct vgpu_vk_alloc_mem_resp {
    uint64_t mem_id;
    uint64_t mapped_size; /* page-aligned backing memfd/dma-buf size */
    uint32_t mem_flags;   /* VGPU_MEM_FLAG_* */
    uint32_t _pad;
};

struct vgpu_vk_bind_buf_mem_req {
    uint64_t device_id;
    uint64_t buffer_id;
    uint64_t mem_id;
    uint64_t memory_offset;
};

struct vgpu_vk_mem_range_req {
    uint64_t device_id;
    uint64_t mem_id;
    uint64_t offset;
    uint64_t size; /* UINT64_MAX = VK_WHOLE_SIZE */
};

#endif // VGPU_PROTO_H
