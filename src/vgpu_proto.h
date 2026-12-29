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
#define VGPU_VK_MAX_PAYLOAD (16U * 1024U * 1024U)
#define VGPU_VK_MAX_EXTS    256U
#define VGPU_VK_MAX_QFAMS   16U

// Official Khronos Vulkan Loader ICD dispatchable object magic (offset 0 of every dispatchable struct!)
#define VGPU_ICD_LOADER_MAGIC ((uintptr_t)0x01CDC0DEUL)

// Common VkResult values (Khronos Vulkan spec)
#define VGPU_VK_SUCCESS                       0
#define VGPU_VK_NOT_READY                     1
#define VGPU_VK_TIMEOUT                       2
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
#define VGPU_VK_OP_MEM_SYNC_CTRL         0x020DU
#define VGPU_VK_OP_CREATE_BUFFER_EX      0x020EU

// M2b: Shaders, Descriptors, Pipelines, Fences & Batched QueueSubmit (0x0220..0x023F)
#define VGPU_VK_OP_CREATE_SHADER_MODULE       0x0220U
#define VGPU_VK_OP_DESTROY_SHADER_MODULE      0x0221U
#define VGPU_VK_OP_CREATE_DESC_SET_LAYOUT     0x0222U
#define VGPU_VK_OP_DESTROY_DESC_SET_LAYOUT    0x0223U
#define VGPU_VK_OP_CREATE_PIPELINE_LAYOUT     0x0224U
#define VGPU_VK_OP_DESTROY_PIPELINE_LAYOUT    0x0225U
#define VGPU_VK_OP_CREATE_COMPUTE_PIPELINE    0x0226U
#define VGPU_VK_OP_DESTROY_PIPELINE           0x0227U
#define VGPU_VK_OP_CREATE_DESC_POOL           0x0228U
#define VGPU_VK_OP_DESTROY_DESC_POOL          0x0229U
#define VGPU_VK_OP_RESET_DESC_POOL            0x022AU
#define VGPU_VK_OP_ALLOC_DESC_SETS            0x022BU
#define VGPU_VK_OP_FREE_DESC_SETS             0x022CU
#define VGPU_VK_OP_UPDATE_DESC_SETS           0x022DU
#define VGPU_VK_OP_CREATE_FENCE               0x022EU
#define VGPU_VK_OP_DESTROY_FENCE              0x022FU
#define VGPU_VK_OP_RESET_FENCES               0x0230U
#define VGPU_VK_OP_WAIT_FOR_FENCES            0x0231U
#define VGPU_VK_OP_GET_FENCE_STATUS           0x0232U
#define VGPU_VK_OP_QUEUE_SUBMIT               0x0233U

// Lab Exp #2: GPU Checkpoint Session Attach & Memory FD Rebind (0x0240..0x024F)
#define VGPU_VK_OP_ATTACH_SESSION             0x0240U
#define VGPU_VK_OP_REBIND_MEM_FD              0x0241U

// Host-only control socket protocol (--ctl-socket, mode 0600, NEVER bind-mounted into container!)
#define VGPU_CTL_MAGIC                        0x5643544CU // "VCTL"
#define VGPU_CTL_OP_STATUS                    1U
#define VGPU_CTL_OP_DUMP_SESSIONS             2U /* payload: NUL-terminated output file path */
#define VGPU_CTL_OP_RESTORE_REPLAY            3U /* payload: NUL-terminated input file path */
#define VGPU_CTL_OP_DROP_STAGED               4U /* drop unclaimed staged replay sessions */

// Guest ICD -> vroot prctl registration code & shared checkpoint metadata table (Lab Exp #2 Phase 2)
#define VROOT_PR_SET_GPU_TABLE                0x56524750UL // "VRGP"
#define VGPU_ICD_CKPT_MAGIC                   0x56475442U  // "VGTB"
#define VGPU_ICD_CKPT_VERSION                 1U
#define VGPU_ICD_MAX_SOCK_SLOTS               16U
#define VGPU_ICD_MAX_MEM_SLOTS                2048U

struct vgpu_icd_sock_slot {
    uint32_t in_use;
    uint32_t session_id;
    int32_t  sock_fd;
    uint32_t _pad;
    uint64_t sock_fd_ptr_addr; /* &inst->sock_fd inside guest VMA */
};

struct vgpu_icd_mem_slot {
    uint32_t in_use;
    uint32_t session_id;
    uint64_t device_id;
    uint64_t mem_id;
    uint64_t mapped_size;
    uint64_t base_addr;         /* cached vkMapMemory address (0 if unmapped) */
    uint32_t mem_flags;
    int32_t  fd;
    uint64_t fd_ptr_addr;       /* &mem->fd inside guest VMA */
    uint64_t flags_ptr_addr;    /* &mem->mem_flags inside guest VMA */
    uint64_t mapped_sz_ptr_addr;/* &mem->mapped_size inside guest VMA */
};

struct vgpu_icd_ckpt_table {
    uint32_t magic;        /* VGPU_ICD_CKPT_MAGIC */
    uint32_t version;      /* VGPU_ICD_CKPT_VERSION */
    uint32_t struct_bytes; /* sizeof(struct vgpu_icd_ckpt_table) */
    volatile int32_t rpc_inflight;
    volatile int     lock;
    uint32_t _pad;
    struct vgpu_icd_sock_slot socks[VGPU_ICD_MAX_SOCK_SLOTS];
    struct vgpu_icd_mem_slot  mems[VGPU_ICD_MAX_MEM_SLOTS];
};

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

// Authentication token length (256-bit random token read from /run/vgpu.token)
#define VGPU_AUTH_TOKEN_LEN              32U
#define VGPU_HELLO_FLAG_HAS_TOKEN        (1U << 0)
#define VGPU_HELLO_FLAG_SYNC_V2          (1U << 1)
#define VGPU_HELLO_CAPS_SYNC_V2          (1U << 4)

// M1 Payloads
struct vgpu_vk_hello_req {
    uint32_t proto_ver;
    uint32_t client_flags;
};

struct vgpu_vk_hello_auth_req {
    uint32_t proto_ver;
    uint32_t client_flags; // VGPU_HELLO_FLAG_HAS_TOKEN
    uint8_t  auth_token[VGPU_AUTH_TOKEN_LEN];
};

struct vgpu_vk_hello_resp {
    uint32_t proto_ver;
    uint32_t host_api_version;
    uint32_t caps_flags;  // bit0: dmabuf_zero_copy, bit1: has_props2, bit2: has_feats2, bit3: ckpt_ready, bit4: sync_v2
    uint32_t session_id;  // Lab Exp #2: unique non-zero session ID (identical 16-byte ABI!)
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

#define VGPU_MEM_SYNC_FLAG_MAP_READBACK  (1U << 0)
#define VGPU_MEM_SYNC_FLAG_UNMAP_FLUSH   (1U << 1)
#define VGPU_MEM_SYNC_FLAG_SET_STATE     (1U << 2)

struct vgpu_vk_mem_sync_ctrl_req {
    uint64_t device_id;
    uint64_t mem_id;
    uint64_t offset;
    uint64_t size; /* UINT64_MAX = VK_WHOLE_SIZE */
    uint32_t flags;
    uint32_t is_mapped;
};

struct vgpu_vk_create_buf_ex_resp {
    uint64_t buffer_id;
    uint64_t mem_req_size;
    uint64_t mem_req_alignment;
    uint32_t mem_req_type_bits;
    uint32_t _pad;
};

// --- M2b Payloads (8-byte aligned, zero hidden padding) ---
struct vgpu_vk_id_resp {
    uint64_t id;
};

struct vgpu_vk_create_shader_req {
    uint64_t device_id;
    uint32_t code_size; /* bytes (multiple of 4), followed by SPIR-V bytes */
    uint32_t flags;
};

struct vgpu_vk_dsl_binding {
    uint32_t binding;
    uint32_t descriptor_type;
    uint32_t descriptor_count;
    uint32_t stage_flags;
};

struct vgpu_vk_create_dsl_req {
    uint64_t device_id;
    uint32_t flags;
    uint32_t binding_count; /* followed by binding_count * vgpu_vk_dsl_binding */
};

struct vgpu_vk_push_const_range {
    uint32_t stage_flags;
    uint32_t offset;
    uint32_t size;
    uint32_t _pad;
};

struct vgpu_vk_create_pipe_layout_req {
    uint64_t device_id;
    uint32_t flags;
    uint32_t set_layout_count;       /* followed by set_layout_count * uint64_t */
    uint32_t push_const_range_count; /* followed by push_const_range_count * vgpu_vk_push_const_range */
    uint32_t _pad;
};

struct vgpu_vk_spec_map_entry {
    uint32_t constant_id;
    uint32_t offset;
    uint64_t size;
};

struct vgpu_vk_create_compute_pipe_req {
    uint64_t device_id;
    uint64_t shader_module_id;
    uint64_t layout_id;
    uint32_t flags;
    uint32_t stage_flags;
    uint32_t spec_map_count; /* followed by spec_map_count * vgpu_vk_spec_map_entry */
    uint32_t spec_data_size; /* followed by spec_data_size bytes */
    char     entry_name[64]; /* NUL-terminated SPIR-V entry point (default "main") */
};

struct vgpu_vk_desc_pool_size {
    uint32_t type;
    uint32_t descriptor_count;
};

struct vgpu_vk_create_desc_pool_req {
    uint64_t device_id;
    uint32_t flags;
    uint32_t max_sets;
    uint32_t pool_size_count; /* followed by pool_size_count * vgpu_vk_desc_pool_size */
    uint32_t _pad;
};

struct vgpu_vk_alloc_desc_sets_req {
    uint64_t device_id;
    uint64_t pool_id;
    uint32_t set_count; /* followed by set_count * uint64_t (dsl_ids) */
    uint32_t _pad;
};

struct vgpu_vk_free_desc_sets_req {
    uint64_t device_id;
    uint64_t pool_id;
    uint32_t set_count; /* followed by set_count * uint64_t (desc_set_ids) */
    uint32_t _pad;
};

struct vgpu_vk_write_desc_buf {
    uint64_t dst_set_id;
    uint64_t buffer_id;
    uint64_t offset;
    uint64_t range;
    uint32_t dst_binding;
    uint32_t dst_array_elem;
    uint32_t descriptor_type;
    uint32_t _pad;
};

struct vgpu_vk_update_desc_sets_req {
    uint64_t device_id;
    uint32_t write_count; /* followed by write_count * vgpu_vk_write_desc_buf */
    uint32_t _pad;
};

struct vgpu_vk_create_fence_req {
    uint64_t device_id;
    uint32_t flags; /* bit 0 = VK_FENCE_CREATE_SIGNALED_BIT */
    uint32_t _pad;
};

struct vgpu_vk_fences_req {
    uint64_t device_id;
    uint64_t timeout_ns; /* WAIT_FOR_FENCES only */
    uint32_t wait_all;   /* WAIT_FOR_FENCES only */
    uint32_t fence_count; /* followed by fence_count * uint64_t (fence_ids) */
};

// Local guest command buffer recorder stream (zero RPC per vkCmd*, replayed on vkQueueSubmit!)
#define VGPU_CMD_BIND_PIPELINE    1U
#define VGPU_CMD_BIND_DESC_SETS   2U
#define VGPU_CMD_PUSH_CONSTANTS   3U
#define VGPU_CMD_DISPATCH         4U
#define VGPU_CMD_PIPELINE_BARRIER 5U
#define VGPU_CMD_COPY_BUFFER      6U
#define VGPU_CMD_FILL_BUFFER      7U
#define VGPU_CMD_UPDATE_BUFFER    8U

struct vgpu_cmd_hdr {
    uint32_t op;
    uint32_t byte_size; /* total packet bytes including header, always 8-byte aligned */
};

struct vgpu_cmd_bind_pipeline {
    struct vgpu_cmd_hdr h;
    uint64_t pipeline_id;
    uint32_t bind_point;
    uint32_t _pad;
};

struct vgpu_cmd_bind_desc_sets {
    struct vgpu_cmd_hdr h;
    uint64_t layout_id;
    uint32_t bind_point;
    uint32_t first_set;
    uint32_t set_count;        /* followed by set_count * uint64_t */
    uint32_t dyn_offset_count; /* followed by dyn_offset_count * uint32_t (padded to 8) */
};

struct vgpu_cmd_push_constants {
    struct vgpu_cmd_hdr h;
    uint64_t layout_id;
    uint32_t stage_flags;
    uint32_t offset;
    uint32_t size; /* followed by size bytes (padded to 8) */
    uint32_t _pad;
};

struct vgpu_cmd_dispatch {
    struct vgpu_cmd_hdr h;
    uint32_t group_x;
    uint32_t group_y;
    uint32_t group_z;
    uint32_t _pad;
};

struct vgpu_cmd_mem_barrier {
    uint32_t src_access_mask;
    uint32_t dst_access_mask;
};

struct vgpu_cmd_buf_barrier {
    uint64_t buffer_id;
    uint64_t offset;
    uint64_t size;
    uint32_t src_access_mask;
    uint32_t dst_access_mask;
};

struct vgpu_cmd_pipeline_barrier {
    struct vgpu_cmd_hdr h;
    uint32_t src_stage_mask;
    uint32_t dst_stage_mask;
    uint32_t dep_flags;
    uint32_t mem_barrier_count; /* followed by mem_barrier_count * vgpu_cmd_mem_barrier */
    uint32_t buf_barrier_count; /* followed by buf_barrier_count * vgpu_cmd_buf_barrier */
    uint32_t _pad;
};

struct vgpu_cmd_copy_region {
    uint64_t src_offset;
    uint64_t dst_offset;
    uint64_t size;
};

struct vgpu_cmd_copy_buffer {
    struct vgpu_cmd_hdr h;
    uint64_t src_buffer_id;
    uint64_t dst_buffer_id;
    uint32_t region_count; /* followed by region_count * vgpu_cmd_copy_region */
    uint32_t _pad;
};

struct vgpu_cmd_fill_buffer {
    struct vgpu_cmd_hdr h;
    uint64_t dst_buffer_id;
    uint64_t dst_offset;
    uint64_t size;
    uint32_t data;
    uint32_t _pad;
};

struct vgpu_cmd_update_buffer {
    struct vgpu_cmd_hdr h;
    uint64_t dst_buffer_id;
    uint64_t dst_offset;
    uint32_t data_size; /* followed by data_size bytes (padded to 8) */
    uint32_t _pad;
};

#define VGPU_SUBMIT_FLAG_RESET_FENCE     (1U << 0)
#define VGPU_SUBMIT_FLAG_HAS_MAP_UPDATES (1U << 1)
#define VGPU_SUBMIT_MAX_MAP_UPDATES      64U

struct vgpu_vk_submit_map_hdr {
    uint32_t count;
    uint32_t _pad;
};

struct vgpu_vk_mem_map_entry {
    uint64_t mem_id;
    uint64_t map_offset;
    uint64_t map_size;
    uint32_t is_mapped;
    uint32_t flags; /* bit0: host_dirty_hint */
};

struct vgpu_vk_queue_submit_req {
    uint64_t device_id;
    uint64_t queue_id;
    uint64_t fence_id;     /* 0 if VK_NULL_HANDLE */
    uint32_t stream_bytes; /* concatenated command stream bytes following this struct */
    uint32_t flags;        /* VGPU_SUBMIT_FLAG_* (0 for legacy callers) */
};

// Lab Exp #2: Guest session re-attach & memory FD rebind payloads
struct vgpu_vk_attach_sess_req {
    uint32_t session_id;
    uint32_t flags;
};

struct vgpu_vk_attach_sess_resp {
    uint32_t session_id;
    uint32_t dev_count;
    uint32_t mem_count;
    uint32_t reserved;
};

struct vgpu_vk_rebind_mem_resp {
    uint64_t mem_id;
    uint64_t mapped_size;
    uint32_t mem_flags;   /* VGPU_MEM_FLAG_* */
    uint32_t _pad;
};

// Lab Exp #2: Host-only control socket header & stats response
struct vgpu_ctl_hdr {
    uint32_t magic;       // VGPU_CTL_MAGIC
    uint32_t op;          // VGPU_CTL_OP_*
    uint32_t payload_len; // bytes following header (<= 4096)
    int32_t  status;      // 0 on success, negative errno / VkResult on failure
};

struct vgpu_ctl_stats_resp {
    uint32_t active_sessions;
    uint32_t staged_sessions;
    uint32_t mem_count;
    uint32_t _pad;
    uint64_t total_vram_orig;
    uint64_t img_bytes;
};

#endif // VGPU_PROTO_H
