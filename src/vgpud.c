// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "vgpu_proto.h"

// --- vgpud v2: Bare-Metal Adreno Turnip Vulkan 1.3 Zero-Copy DMA-BUF Compute Server ---
// Zero compile-time Vulkan SDK headers required (loads libvulkan.so + Turnip Freedreno ICD at runtime).
// Exposes Unix socket RPC (/run/vgpu.sock inside --gpu containers):
//   OP_INFO          (1): Live Adreno hardware, Vulkan 1.3 & DMA-BUF Zero-Copy capability JSON
//   OP_SAXPY         (2): Hardware Vulkan Compute Shader C[i] = alpha * A[i] + B[i] (float32)
//   OP_SGEMM         (3): Hardware Vulkan Compute Shader C = A x B (N x N float32 matrix multiply)
//   OP_ALLOC_DMABUF  (5): Allocate kernel DMA-BUF (/dev/dma_heap/system) & return FD via SCM_RIGHTS
//   OP_SGEMM_FD      (6): Zero-Copy DMA-BUF (or memfd fallback) SGEMM via SCM_RIGHTS FD
//   OP_SGEMM_RELU_FD (7): Zero-Copy DMA-BUF (or memfd fallback) Neural Dense Layer C = ReLU(A x B)

struct dma_heap_allocation_data {
    uint64_t len;
    uint32_t fd;
    uint32_t fd_flags;
    uint64_t heap_flags;
};
#define DMA_HEAP_IOCTL_ALLOC _IOWR('H', 0x0, struct dma_heap_allocation_data)

struct dma_buf_sync_data {
    uint64_t flags;
};
#define DMA_BUF_SYNC_READ      (1ULL << 0)
#define DMA_BUF_SYNC_WRITE     (2ULL << 0)
#define DMA_BUF_SYNC_RW        (DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE)
#define DMA_BUF_SYNC_START     (0ULL << 2)
#define DMA_BUF_SYNC_END       (1ULL << 2)
#define DMA_BUF_IOCTL_SYNC     _IOW('b', 0, struct dma_buf_sync_data)

// --- Minimal Vulkan 1.0/1.3 ABI Definitions (Zero external header dependencies!) ---
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef int32_t  VkResult;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *VkQueue;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkBuffer;
typedef uint64_t VkShaderModule;
typedef uint64_t VkDescriptorSetLayout;
typedef uint64_t VkPipelineLayout;
typedef uint64_t VkPipeline;
typedef uint64_t VkDescriptorPool;
typedef uint64_t VkDescriptorSet;
typedef uint64_t VkCommandPool;
typedef void *VkCommandBuffer;
typedef uint64_t VkFence;

typedef struct {
    uint32_t sType; const void *pNext;
    const char *pApplicationName; uint32_t applicationVersion;
    const char *pEngineName; uint32_t engineVersion;
    uint32_t apiVersion;
} VkApplicationInfo;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct {
    uint32_t queueFlags; uint32_t queueCount;
    uint32_t timestampValidBits; uint32_t minImg[3];
} VkQueueFamilyProperties;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t queueFamilyIndex; uint32_t queueCount;
    const float *pQueuePriorities;
} VkDeviceQueueCreateInfo;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t queueCreateInfoCount; const VkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDeviceCreateInfo;

typedef struct { uint32_t propertyFlags; uint32_t heapIndex; } VkMemoryType;
typedef struct { VkDeviceSize size; uint32_t flags; } VkMemoryHeap;
typedef struct {
    uint32_t memoryTypeCount; VkMemoryType memoryTypes[32];
    uint32_t memoryHeapCount; VkMemoryHeap memoryHeaps[16];
} VkPhysicalDeviceMemoryProperties;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    VkDeviceSize size; VkFlags usage; uint32_t sharingMode;
    uint32_t queueFamilyIndexCount; const uint32_t *pQueueFamilyIndices;
} VkBufferCreateInfo;

typedef struct { VkDeviceSize size; VkDeviceSize alignment; uint32_t memoryTypeBits; } VkMemoryRequirements;

typedef struct {
    uint32_t sType; const void *pNext;
    VkDeviceSize allocationSize; uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    size_t codeSize; const uint32_t *pCode;
} VkShaderModuleCreateInfo;

typedef struct {
    uint32_t binding; uint32_t descriptorType; uint32_t descriptorCount;
    VkFlags stageFlags; const void *pImmutableSamplers;
} VkDescriptorSetLayoutBinding;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t bindingCount; const VkDescriptorSetLayoutBinding *pBindings;
} VkDescriptorSetLayoutCreateInfo;

typedef struct { uint32_t stageFlags; uint32_t offset; uint32_t size; } VkPushConstantRange;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t setLayoutCount; const VkDescriptorSetLayout *pSetLayouts;
    uint32_t pushConstantRangeCount; const VkPushConstantRange *pPushConstantRanges;
} VkPipelineLayoutCreateInfo;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t stage; VkShaderModule module; const char *pName;
    const void *pSpecializationInfo;
} VkPipelineShaderStageCreateInfo;

typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    VkPipelineShaderStageCreateInfo stage;
    VkPipelineLayout layout;
    VkPipeline basePipelineHandle; int32_t basePipelineIndex;
} VkComputePipelineCreateInfo;

typedef struct { uint32_t type; uint32_t descriptorCount; } VkDescriptorPoolSize;
typedef struct {
    uint32_t sType; const void *pNext; VkFlags flags;
    uint32_t maxSets; uint32_t poolSizeCount; const VkDescriptorPoolSize *pPoolSizes;
} VkDescriptorPoolCreateInfo;

typedef struct {
    uint32_t sType; const void *pNext;
    VkDescriptorPool descriptorPool; uint32_t descriptorSetCount;
    const VkDescriptorSetLayout *pSetLayouts;
} VkDescriptorSetAllocateInfo;

typedef struct { VkBuffer buffer; VkDeviceSize offset; VkDeviceSize range; } VkDescriptorBufferInfo;
typedef struct {
    uint32_t sType; const void *pNext;
    VkDescriptorSet dstSet; uint32_t dstBinding; uint32_t dstArrayElement;
    uint32_t descriptorCount; uint32_t descriptorType;
    const void *pImageInfo; const VkDescriptorBufferInfo *pBufferInfo; const void *pTexelBufferView;
} VkWriteDescriptorSet;

typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; } VkCommandPoolCreateInfo;
typedef struct {
    uint32_t sType; const void *pNext;
    VkCommandPool commandPool; uint32_t level; uint32_t commandBufferCount;
} VkCommandBufferAllocateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const void *pInheritanceInfo; } VkCommandBufferBeginInfo;
typedef struct {
    uint32_t sType; const void *pNext;
    uint32_t waitSemaphoreCount; const void *pWaitSemaphores; const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount; const VkCommandBuffer *pCommandBuffers;
    uint32_t signalSemaphoreCount; const void *pSignalSemaphores;
} VkSubmitInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; } VkFenceCreateInfo;
typedef struct { char extensionName[256]; uint32_t specVersion; } VkExtensionProperties;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleTypes; } VkExternalMemoryBufferCreateInfo;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleType; int fd; } VkImportMemoryFdInfoKHR;
typedef struct { uint32_t sType; void *pNext; uint32_t memoryTypeBits; } VkMemoryFdPropertiesKHR;

#define VK_STYPE_EXTERNAL_MEMORY_BUFFER_CI 1000072008U
#define VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR 1000074000U
#define VK_STYPE_MEMORY_FD_PROPS_KHR       1000074001U
#define VK_EXT_MEM_HANDLE_DMABUF_BIT       0x00000200U

// --- Vulkan Function Pointers ---
static struct {
    VkResult (*CreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *);
    void (*DestroyInstance)(VkInstance, const void *);
    VkResult (*EnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
    VkResult (*EnumerateDeviceExtensionProperties)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *);
    void (*GetPhysicalDeviceProperties)(VkPhysicalDevice, void *);
    void (*GetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t *, VkQueueFamilyProperties *);
    void (*GetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *);
    VkResult (*CreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo *, const void *, VkDevice *);
    void (*DestroyDevice)(VkDevice, const void *);
    void *(*GetInstanceProcAddr)(VkInstance, const char *);
    void *(*GetDeviceProcAddr)(VkDevice, const char *);
    void (*GetPhysicalDeviceFeatures)(VkPhysicalDevice, void *);
    void (*GetPhysicalDeviceFormatProperties)(VkPhysicalDevice, uint32_t, void *);
    void (*GetPhysicalDeviceProperties2)(VkPhysicalDevice, void *);
    void (*GetPhysicalDeviceFeatures2)(VkPhysicalDevice, void *);
    VkResult (*GetMemoryFdPropertiesKHR)(VkDevice, uint32_t, int, VkMemoryFdPropertiesKHR *);
    void (*GetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *);
    VkResult (*CreateBuffer)(VkDevice, const VkBufferCreateInfo *, const void *, VkBuffer *);
    void (*DestroyBuffer)(VkDevice, VkBuffer, const void *);
    void (*GetBufferMemoryRequirements)(VkDevice, VkBuffer, VkMemoryRequirements *);
    VkResult (*AllocateMemory)(VkDevice, const VkMemoryAllocateInfo *, const void *, VkDeviceMemory *);
    void (*FreeMemory)(VkDevice, VkDeviceMemory, const void *);
    VkResult (*BindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
    VkResult (*MapMemory)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **);
    void (*UnmapMemory)(VkDevice, VkDeviceMemory);
    VkResult (*CreateShaderModule)(VkDevice, const VkShaderModuleCreateInfo *, const void *, VkShaderModule *);
    void (*DestroyShaderModule)(VkDevice, VkShaderModule, const void *);
    VkResult (*CreateDescriptorSetLayout)(VkDevice, const VkDescriptorSetLayoutCreateInfo *, const void *, VkDescriptorSetLayout *);
    void (*DestroyDescriptorSetLayout)(VkDevice, VkDescriptorSetLayout, const void *);
    VkResult (*CreatePipelineLayout)(VkDevice, const VkPipelineLayoutCreateInfo *, const void *, VkPipelineLayout *);
    void (*DestroyPipelineLayout)(VkDevice, VkPipelineLayout, const void *);
    VkResult (*CreateComputePipelines)(VkDevice, uint64_t, uint32_t, const VkComputePipelineCreateInfo *, const void *, VkPipeline *);
    void (*DestroyPipeline)(VkDevice, VkPipeline, const void *);
    VkResult (*CreateDescriptorPool)(VkDevice, const VkDescriptorPoolCreateInfo *, const void *, VkDescriptorPool *);
    void (*DestroyDescriptorPool)(VkDevice, VkDescriptorPool, const void *);
    VkResult (*AllocateDescriptorSets)(VkDevice, const VkDescriptorSetAllocateInfo *, VkDescriptorSet *);
    void (*UpdateDescriptorSets)(VkDevice, uint32_t, const VkWriteDescriptorSet *, uint32_t, const void *);
    VkResult (*CreateCommandPool)(VkDevice, const VkCommandPoolCreateInfo *, const void *, VkCommandPool *);
    void (*DestroyCommandPool)(VkDevice, VkCommandPool, const void *);
    VkResult (*AllocateCommandBuffers)(VkDevice, const VkCommandBufferAllocateInfo *, VkCommandBuffer *);
    void (*FreeCommandBuffers)(VkDevice, VkCommandPool, uint32_t, const VkCommandBuffer *);
    VkResult (*BeginCommandBuffer)(VkCommandBuffer, const VkCommandBufferBeginInfo *);
    VkResult (*EndCommandBuffer)(VkCommandBuffer);
    void (*CmdBindPipeline)(VkCommandBuffer, uint32_t, VkPipeline);
    void (*CmdBindDescriptorSets)(VkCommandBuffer, uint32_t, VkPipelineLayout, uint32_t, uint32_t, const VkDescriptorSet *, uint32_t, const uint32_t *);
    void (*CmdPushConstants)(VkCommandBuffer, VkPipelineLayout, VkFlags, uint32_t, uint32_t, const void *);
    void (*CmdDispatch)(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
    VkResult (*QueueSubmit)(VkQueue, uint32_t, const VkSubmitInfo *, VkFence);
    VkResult (*CreateFence)(VkDevice, const VkFenceCreateInfo *, const void *, VkFence *);
    void (*DestroyFence)(VkDevice, VkFence, const void *);
    VkResult (*WaitForFences)(VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t);
} vk;

static VkInstance g_inst = NULL;
static VkPhysicalDevice g_phys = NULL;
static VkDevice g_dev = NULL;
static VkQueue g_queue = NULL;
static VkCommandPool g_cmdpool = 0;
static uint32_t g_qfam = 0;
static VkPhysicalDeviceMemoryProperties g_memprops;
static char g_gpu_name[256] = "Unknown";
static uint32_t g_api_ver = 0, g_vendor_id = 0, g_dev_id = 0;
static uint32_t g_gmem_kb = 0;
static int g_has_dmabuf_ext = 0;
static int g_has_dma_heap = 0;
static int g_has_driver_props_ext = 0;
static int g_has_16bit_ext = 0;
static int g_has_8bit_ext = 0;
static int g_has_fp16_int8_ext = 0;
static int g_has_subgroup_ctrl_ext = 0;
static pthread_mutex_t g_vgpu_compute_mu = PTHREAD_MUTEX_INITIALIZER;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

// --- Tiny Spec-Compliant SPIR-V 1.0 Compute Shader Assembler (Zero glslang/shaderc dependency!) ---
struct spv_buf { uint32_t w[1024]; size_t n; };
static void spv_op(struct spv_buf *b, uint16_t op, uint16_t wc) { b->w[b->n++] = ((uint32_t)wc << 16) | op; }
static void spv_u32(struct spv_buf *b, uint32_t v) { b->w[b->n++] = v; }

// Build SPIR-V 1.0 Compute Shader for SAXPY:
//   layout(local_size_x = 64) in;
//   layout(set=0, binding=0) buffer BufA { float a[]; };
//   layout(set=0, binding=1) buffer BufB { float b[]; };
//   layout(set=0, binding=2) buffer BufC { float c[]; };
//   layout(push_constant) uniform PC { uint N; float alpha; };
//   void main() { uint i = gl_GlobalInvocationID.x; if (i < N) c[i] = alpha * a[i] + b[i]; }
static void build_spv_saxpy(struct spv_buf *b) {
    b->n = 0;
    // Header
    spv_u32(b, 0x07230203U); spv_u32(b, 0x00010000U); spv_u32(b, 0); spv_u32(b, 64); spv_u32(b, 0);
    // OpCapability Shader (1)
    spv_op(b, 17, 2); spv_u32(b, 1);
    // OpMemoryModel Logical(0) GLSL450(1)
    spv_op(b, 14, 3); spv_u32(b, 0); spv_u32(b, 1);
    // OpEntryPoint GLCompute(5) %main(4) "main" %gl_GID(14)
    spv_op(b, 15, 6); spv_u32(b, 5); spv_u32(b, 4); spv_u32(b, 0x6e69616dU); spv_u32(b, 0); spv_u32(b, 14);
    // OpExecutionMode %main(4) LocalSize(17) 64 1 1
    spv_op(b, 16, 6); spv_u32(b, 4); spv_u32(b, 17); spv_u32(b, 64); spv_u32(b, 1); spv_u32(b, 1);

    // Decorations
    // %gl_GID(14) BuiltIn(11) GlobalInvocationId(28)
    spv_op(b, 71, 4); spv_u32(b, 14); spv_u32(b, 11); spv_u32(b, 28);
    // %rt_arr_f32(15) ArrayStride(6) 4
    spv_op(b, 71, 4); spv_u32(b, 15); spv_u32(b, 6); spv_u32(b, 4);
    // %ssbo_struct(16) BufferBlock(3)  (SPIR-V 1.0 Uniform storage class BufferBlock)
    spv_op(b, 71, 3); spv_u32(b, 16); spv_u32(b, 3);
    // MemberDecorate %ssbo_struct(16) member 0 Offset(35) 0
    spv_op(b, 72, 5); spv_u32(b, 16); spv_u32(b, 0); spv_u32(b, 35); spv_u32(b, 0);
    // DescriptorSet 0 & Bindings 0,1,2 for vars 18,19,20
    for (uint32_t k = 0; k < 3; k++) {
        spv_op(b, 71, 4); spv_u32(b, 18 + k); spv_u32(b, 34); spv_u32(b, 0);
        spv_op(b, 71, 4); spv_u32(b, 18 + k); spv_u32(b, 33); spv_u32(b, k);
    }
    // PushConstant struct %pc_struct(21): Block(2), member 0 Offset 0, member 1 Offset 4
    spv_op(b, 71, 3); spv_u32(b, 21); spv_u32(b, 2);
    spv_op(b, 72, 5); spv_u32(b, 21); spv_u32(b, 0); spv_u32(b, 35); spv_u32(b, 0);
    spv_op(b, 72, 5); spv_u32(b, 21); spv_u32(b, 1); spv_u32(b, 35); spv_u32(b, 4);

    // Types
    spv_op(b, 19, 2); spv_u32(b, 2);                         // %2 = void
    spv_op(b, 33, 3); spv_u32(b, 3); spv_u32(b, 2);          // %3 = fn() -> void
    spv_op(b, 20, 2); spv_u32(b, 5);                         // %5 = bool
    spv_op(b, 21, 4); spv_u32(b, 6); spv_u32(b, 32); spv_u32(b, 0); // %6 = u32
    spv_op(b, 22, 3); spv_u32(b, 7); spv_u32(b, 32);         // %7 = f32
    spv_op(b, 23, 4); spv_u32(b, 8); spv_u32(b, 6); spv_u32(b, 3);  // %8 = uvec3
    spv_op(b, 32, 4); spv_u32(b, 9); spv_u32(b, 1); spv_u32(b, 8);  // %9 = ptr Input uvec3
    spv_op(b, 32, 4); spv_u32(b, 10); spv_u32(b, 1); spv_u32(b, 6); // %10 = ptr Input u32
    spv_op(b, 43, 4); spv_u32(b, 6); spv_u32(b, 11); spv_u32(b, 0); // %11 = const u32 0
    spv_op(b, 43, 4); spv_u32(b, 6); spv_u32(b, 12); spv_u32(b, 1); // %12 = const u32 1
    spv_op(b, 59, 4); spv_u32(b, 9); spv_u32(b, 14); spv_u32(b, 1); // %14 = var Input uvec3 (gl_GID)

    spv_op(b, 29, 3); spv_u32(b, 15); spv_u32(b, 7);                // %15 = RuntimeArray f32
    spv_op(b, 30, 3); spv_u32(b, 16); spv_u32(b, 15);               // %16 = struct { f32[] }
    spv_op(b, 32, 4); spv_u32(b, 17); spv_u32(b, 2); spv_u32(b, 16);// %17 = ptr Uniform %16
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 18); spv_u32(b, 2);// %18 = BufA
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 19); spv_u32(b, 2);// %19 = BufB
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 20); spv_u32(b, 2);// %20 = BufC

    spv_op(b, 30, 4); spv_u32(b, 21); spv_u32(b, 6); spv_u32(b, 7); // %21 = struct { u32 N; f32 alpha; }
    spv_op(b, 32, 4); spv_u32(b, 22); spv_u32(b, 9); spv_u32(b, 21);// %22 = ptr PushConstant %21
    spv_op(b, 59, 4); spv_u32(b, 22); spv_u32(b, 23); spv_u32(b, 9);// %23 = var PushConstant
    spv_op(b, 32, 4); spv_u32(b, 24); spv_u32(b, 9); spv_u32(b, 6); // %24 = ptr PushConstant u32
    spv_op(b, 32, 4); spv_u32(b, 25); spv_u32(b, 9); spv_u32(b, 7); // %25 = ptr PushConstant f32
    spv_op(b, 32, 4); spv_u32(b, 26); spv_u32(b, 2); spv_u32(b, 7); // %26 = ptr Uniform f32

    // Function %main(4)
    spv_op(b, 54, 5); spv_u32(b, 2); spv_u32(b, 4); spv_u32(b, 0); spv_u32(b, 3);
    spv_op(b, 248, 2); spv_u32(b, 30);                               // %30 = entry label
    // i = gl_GID.x
    spv_op(b, 65, 5); spv_u32(b, 10); spv_u32(b, 31); spv_u32(b, 14); spv_u32(b, 11);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 32); spv_u32(b, 31);
    // N = pc.N
    spv_op(b, 65, 5); spv_u32(b, 24); spv_u32(b, 33); spv_u32(b, 23); spv_u32(b, 11);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 34); spv_u32(b, 33);
    // if (i < N) goto %36 else %37
    spv_op(b, 176, 5); spv_u32(b, 5); spv_u32(b, 35); spv_u32(b, 32); spv_u32(b, 34); // OpULessThan
    spv_op(b, 247, 3); spv_u32(b, 37); spv_u32(b, 0);                                 // OpSelectionMerge %37
    spv_op(b, 250, 4); spv_u32(b, 35); spv_u32(b, 36); spv_u32(b, 37);                // OpBranchConditional

    // %36: body
    spv_op(b, 248, 2); spv_u32(b, 36);
    // alpha = pc.alpha
    spv_op(b, 65, 5); spv_u32(b, 25); spv_u32(b, 38); spv_u32(b, 23); spv_u32(b, 12);
    spv_op(b, 61, 4); spv_u32(b, 7);  spv_u32(b, 39); spv_u32(b, 38);
    // va = BufA.a[i]
    spv_op(b, 65, 6); spv_u32(b, 26); spv_u32(b, 40); spv_u32(b, 18); spv_u32(b, 11); spv_u32(b, 32);
    spv_op(b, 61, 4); spv_u32(b, 7);  spv_u32(b, 41); spv_u32(b, 40);
    // vb = BufB.b[i]
    spv_op(b, 65, 6); spv_u32(b, 26); spv_u32(b, 42); spv_u32(b, 19); spv_u32(b, 11); spv_u32(b, 32);
    spv_op(b, 61, 4); spv_u32(b, 7);  spv_u32(b, 43); spv_u32(b, 42);
    // vc = alpha * va + vb
    spv_op(b, 133, 5); spv_u32(b, 7); spv_u32(b, 44); spv_u32(b, 39); spv_u32(b, 41); // OpFMul
    spv_op(b, 129, 5); spv_u32(b, 7); spv_u32(b, 45); spv_u32(b, 44); spv_u32(b, 43); // OpFAdd
    // BufC.c[i] = vc
    spv_op(b, 65, 6); spv_u32(b, 26); spv_u32(b, 46); spv_u32(b, 20); spv_u32(b, 11); spv_u32(b, 32);
    spv_op(b, 62, 3); spv_u32(b, 46); spv_u32(b, 45);
    spv_op(b, 249, 2); spv_u32(b, 37);

    // %37: merge & return
    spv_op(b, 248, 2); spv_u32(b, 37);
    spv_op(b, 253, 1); // OpReturn
    spv_op(b, 56, 1);  // OpFunctionEnd
}

// Build SPIR-V 1.0 Compute Shader for SGEMM (C = A x B, N x N float32):
//   layout(local_size_x = 16, local_size_y = 16) in;
//   layout(set=0, binding=0..2) buffer BufA/B/C { float data[]; };
//   layout(push_constant) uniform PC { uint N; };
//   void main() {
//     uint col = gl_GID.x, row = gl_GID.y;
//     if (row < N && col < N) {
//       float acc = 0.0;
//       for (uint k = 0; k < N; k++) acc += A[row*N + k] * B[k*N + col];
//       C[row*N + col] = acc;
//     }
//   }
static void build_spv_sgemm_ex(struct spv_buf *b, int apply_relu) {
    b->n = 0;
    spv_u32(b, 0x07230203U); spv_u32(b, 0x00010000U); spv_u32(b, 0); spv_u32(b, 96); spv_u32(b, 0);
    spv_op(b, 17, 2); spv_u32(b, 1);
    spv_op(b, 14, 3); spv_u32(b, 0); spv_u32(b, 1);
    spv_op(b, 15, 6); spv_u32(b, 5); spv_u32(b, 4); spv_u32(b, 0x6e69616dU); spv_u32(b, 0); spv_u32(b, 14);
    spv_op(b, 16, 6); spv_u32(b, 4); spv_u32(b, 17); spv_u32(b, 16); spv_u32(b, 16); spv_u32(b, 1);

    spv_op(b, 71, 4); spv_u32(b, 14); spv_u32(b, 11); spv_u32(b, 28);
    spv_op(b, 71, 4); spv_u32(b, 15); spv_u32(b, 6); spv_u32(b, 4);
    spv_op(b, 71, 3); spv_u32(b, 16); spv_u32(b, 3);
    spv_op(b, 72, 5); spv_u32(b, 16); spv_u32(b, 0); spv_u32(b, 35); spv_u32(b, 0);
    for (uint32_t k = 0; k < 3; k++) {
        spv_op(b, 71, 4); spv_u32(b, 18 + k); spv_u32(b, 34); spv_u32(b, 0);
        spv_op(b, 71, 4); spv_u32(b, 18 + k); spv_u32(b, 33); spv_u32(b, k);
    }
    spv_op(b, 71, 3); spv_u32(b, 21); spv_u32(b, 2);
    spv_op(b, 72, 5); spv_u32(b, 21); spv_u32(b, 0); spv_u32(b, 35); spv_u32(b, 0);

    // Types
    spv_op(b, 19, 2); spv_u32(b, 2);
    spv_op(b, 33, 3); spv_u32(b, 3); spv_u32(b, 2);
    spv_op(b, 20, 2); spv_u32(b, 5);
    spv_op(b, 21, 4); spv_u32(b, 6); spv_u32(b, 32); spv_u32(b, 0);
    spv_op(b, 22, 3); spv_u32(b, 7); spv_u32(b, 32);
    spv_op(b, 23, 4); spv_u32(b, 8); spv_u32(b, 6); spv_u32(b, 3);
    spv_op(b, 32, 4); spv_u32(b, 9); spv_u32(b, 1); spv_u32(b, 8);
    spv_op(b, 32, 4); spv_u32(b, 10); spv_u32(b, 1); spv_u32(b, 6);
    spv_op(b, 43, 4); spv_u32(b, 6); spv_u32(b, 11); spv_u32(b, 0); // 0u
    spv_op(b, 43, 4); spv_u32(b, 6); spv_u32(b, 12); spv_u32(b, 1); // 1u
    spv_op(b, 43, 4); spv_u32(b, 7); spv_u32(b, 13); spv_u32(b, 0); // 0.0f
    spv_op(b, 59, 4); spv_u32(b, 9); spv_u32(b, 14); spv_u32(b, 1);

    spv_op(b, 29, 3); spv_u32(b, 15); spv_u32(b, 7);
    spv_op(b, 30, 3); spv_u32(b, 16); spv_u32(b, 15);
    spv_op(b, 32, 4); spv_u32(b, 17); spv_u32(b, 2); spv_u32(b, 16);
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 18); spv_u32(b, 2);
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 19); spv_u32(b, 2);
    spv_op(b, 59, 4); spv_u32(b, 17); spv_u32(b, 20); spv_u32(b, 2);

    spv_op(b, 30, 3); spv_u32(b, 21); spv_u32(b, 6);
    spv_op(b, 32, 4); spv_u32(b, 22); spv_u32(b, 9); spv_u32(b, 21);
    spv_op(b, 59, 4); spv_u32(b, 22); spv_u32(b, 23); spv_u32(b, 9);
    spv_op(b, 32, 4); spv_u32(b, 24); spv_u32(b, 9); spv_u32(b, 6);
    spv_op(b, 32, 4); spv_u32(b, 26); spv_u32(b, 2); spv_u32(b, 7);
    spv_op(b, 32, 4); spv_u32(b, 27); spv_u32(b, 7); spv_u32(b, 6); // ptr Function u32
    spv_op(b, 32, 4); spv_u32(b, 28); spv_u32(b, 7); spv_u32(b, 7); // ptr Function f32

    // Function %main(4)
    spv_op(b, 54, 5); spv_u32(b, 2); spv_u32(b, 4); spv_u32(b, 0); spv_u32(b, 3);
    spv_op(b, 248, 2); spv_u32(b, 30);
    // Function local vars %31 (k: u32), %32 (acc: f32) MUST be at top of entry block!
    spv_op(b, 59, 4); spv_u32(b, 27); spv_u32(b, 31); spv_u32(b, 7);
    spv_op(b, 59, 4); spv_u32(b, 28); spv_u32(b, 32); spv_u32(b, 7);

    // col = gl_GID.x (%34), row = gl_GID.y (%36), N = pc.N (%38)
    spv_op(b, 65, 5); spv_u32(b, 10); spv_u32(b, 33); spv_u32(b, 14); spv_u32(b, 11);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 34); spv_u32(b, 33);
    spv_op(b, 65, 5); spv_u32(b, 10); spv_u32(b, 35); spv_u32(b, 14); spv_u32(b, 12);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 36); spv_u32(b, 35);
    spv_op(b, 65, 5); spv_u32(b, 24); spv_u32(b, 37); spv_u32(b, 23); spv_u32(b, 11);
    spv_op(b, 61, 4); spv_u32(b, 6);  spv_u32(b, 38); spv_u32(b, 37);

    // cond = (row < N) && (col < N)
    spv_op(b, 176, 5); spv_u32(b, 5); spv_u32(b, 39); spv_u32(b, 36); spv_u32(b, 38);
    spv_op(b, 176, 5); spv_u32(b, 5); spv_u32(b, 40); spv_u32(b, 34); spv_u32(b, 38);
    spv_op(b, 167, 5); spv_u32(b, 5); spv_u32(b, 41); spv_u32(b, 39); spv_u32(b, 40); // OpLogicalAnd
    spv_op(b, 247, 3); spv_u32(b, 43); spv_u32(b, 0);
    spv_op(b, 250, 4); spv_u32(b, 41); spv_u32(b, 42); spv_u32(b, 43);

    // %42: init loop: k = 0, acc = 0.0f, rowN = row * N (%44)
    spv_op(b, 248, 2); spv_u32(b, 42);
    spv_op(b, 62, 3); spv_u32(b, 31); spv_u32(b, 11);
    spv_op(b, 62, 3); spv_u32(b, 32); spv_u32(b, 13);
    spv_op(b, 132, 5); spv_u32(b, 6); spv_u32(b, 44); spv_u32(b, 36); spv_u32(b, 38); // OpIMul row*N
    spv_op(b, 249, 2); spv_u32(b, 45);

    // %45: loop header (merge=%48, continue=%47)
    spv_op(b, 248, 2); spv_u32(b, 45);
    spv_op(b, 61, 4); spv_u32(b, 6); spv_u32(b, 49); spv_u32(b, 31); // kv = k
    spv_op(b, 176, 5); spv_u32(b, 5); spv_u32(b, 50); spv_u32(b, 49); spv_u32(b, 38); // kv < N
    spv_op(b, 246, 4); spv_u32(b, 48); spv_u32(b, 47); spv_u32(b, 0); // OpLoopMerge
    spv_op(b, 250, 4); spv_u32(b, 50); spv_u32(b, 46); spv_u32(b, 48);

    // %46: loop body: acc += A[rowN + kv] * B[kv*N + col]
    spv_op(b, 248, 2); spv_u32(b, 46);
    spv_op(b, 128, 5); spv_u32(b, 6); spv_u32(b, 51); spv_u32(b, 44); spv_u32(b, 49); // idxA = rowN + kv
    spv_op(b, 65, 6);  spv_u32(b, 26); spv_u32(b, 52); spv_u32(b, 18); spv_u32(b, 11); spv_u32(b, 51);
    spv_op(b, 61, 4);  spv_u32(b, 7); spv_u32(b, 53); spv_u32(b, 52);
    spv_op(b, 132, 5); spv_u32(b, 6); spv_u32(b, 54); spv_u32(b, 49); spv_u32(b, 38); // kv * N
    spv_op(b, 128, 5); spv_u32(b, 6); spv_u32(b, 55); spv_u32(b, 54); spv_u32(b, 34); // idxB = kv*N + col
    spv_op(b, 65, 6);  spv_u32(b, 26); spv_u32(b, 56); spv_u32(b, 19); spv_u32(b, 11); spv_u32(b, 55);
    spv_op(b, 61, 4);  spv_u32(b, 7); spv_u32(b, 57); spv_u32(b, 56);
    spv_op(b, 133, 5); spv_u32(b, 7); spv_u32(b, 58); spv_u32(b, 53); spv_u32(b, 57); // prod
    spv_op(b, 61, 4);  spv_u32(b, 7); spv_u32(b, 59); spv_u32(b, 32);                 // old acc
    spv_op(b, 129, 5); spv_u32(b, 7); spv_u32(b, 60); spv_u32(b, 59); spv_u32(b, 58); // new acc
    spv_op(b, 62, 3);  spv_u32(b, 32); spv_u32(b, 60);
    spv_op(b, 249, 2); spv_u32(b, 47);

    // %47: continue: k = kv + 1
    spv_op(b, 248, 2); spv_u32(b, 47);
    spv_op(b, 128, 5); spv_u32(b, 6); spv_u32(b, 61); spv_u32(b, 49); spv_u32(b, 12);
    spv_op(b, 62, 3);  spv_u32(b, 31); spv_u32(b, 61);
    spv_op(b, 249, 2); spv_u32(b, 45);

    // %48: loop exit: C[rowN + col] = apply_relu ? max(acc, 0.0f) : acc
    spv_op(b, 248, 2); spv_u32(b, 48);
    spv_op(b, 128, 5); spv_u32(b, 6); spv_u32(b, 62); spv_u32(b, 44); spv_u32(b, 34);
    spv_op(b, 61, 4);  spv_u32(b, 7); spv_u32(b, 63); spv_u32(b, 32);
    uint32_t out_id = 63;
    if (apply_relu) {
        spv_op(b, 186, 5); spv_u32(b, 5); spv_u32(b, 65); spv_u32(b, 63); spv_u32(b, 13); // OpFOrdGreaterThan(acc, 0.0f)
        spv_op(b, 169, 6); spv_u32(b, 7); spv_u32(b, 66); spv_u32(b, 65); spv_u32(b, 63); spv_u32(b, 13); // OpSelect
        out_id = 66;
    }
    spv_op(b, 65, 6);  spv_u32(b, 26); spv_u32(b, 64); spv_u32(b, 20); spv_u32(b, 11); spv_u32(b, 62);
    spv_op(b, 62, 3);  spv_u32(b, 64); spv_u32(b, out_id);
    spv_op(b, 249, 2); spv_u32(b, 43);

    // %43: return
    spv_op(b, 248, 2); spv_u32(b, 43);
    spv_op(b, 253, 1);
    spv_op(b, 56, 1);
}

static void build_spv_sgemm(struct spv_buf *b) { build_spv_sgemm_ex(b, 0); }
static void build_spv_sgemm_relu(struct spv_buf *b) { build_spv_sgemm_ex(b, 1); }

static uint32_t find_mem_type(uint32_t type_bits, uint32_t req_flags) {
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        if ((type_bits & (1U << i)) && (g_memprops.memoryTypes[i].propertyFlags & req_flags) == req_flags) {
            return i;
        }
    }
    return 0;
}

static int create_host_buffer(VkDeviceSize sz, VkBuffer *out_buf, VkDeviceMemory *out_mem) {
    VkBufferCreateInfo bi = { .sType = 12, .size = sz, .usage = 0x20 /* STORAGE_BUFFER */, .sharingMode = 0 };
    if (vk.CreateBuffer(g_dev, &bi, NULL, out_buf) != 0) return -1;
    VkMemoryRequirements mr;
    vk.GetBufferMemoryRequirements(g_dev, *out_buf, &mr);
    // HOST_VISIBLE (0x2) | HOST_COHERENT (0x4)
    VkMemoryAllocateInfo ai = { .sType = 5, .allocationSize = mr.size, .memoryTypeIndex = find_mem_type(mr.memoryTypeBits, 0x6) };
    if (vk.AllocateMemory(g_dev, &ai, NULL, out_mem) != 0) return -1;
    if (vk.BindBufferMemory(g_dev, *out_buf, *out_mem, 0) != 0) return -1;
    return 0;
}

static int run_3buf_compute(const uint32_t *spv, size_t spv_words,
                            const void *inA, size_t szA,
                            const void *inB, size_t szB,
                            void *outC, size_t szC,
                            const void *pc_data, uint32_t pc_sz,
                            uint32_t gx, uint32_t gy, uint32_t gz,
                            double *gpu_ms_out) {
    VkBuffer bufs[3] = {0};
    VkDeviceMemory mems[3] = {0};
    size_t szs[3] = { szA, szB, szC };
    for (int i = 0; i < 3; i++) {
        if (create_host_buffer(szs[i], &bufs[i], &mems[i]) != 0) return -1;
    }
    void *p = NULL;
    vk.MapMemory(g_dev, mems[0], 0, szA, 0, &p); memcpy(p, inA, szA); vk.UnmapMemory(g_dev, mems[0]);
    vk.MapMemory(g_dev, mems[1], 0, szB, 0, &p); memcpy(p, inB, szB); vk.UnmapMemory(g_dev, mems[1]);

    VkShaderModule sm = 0;
    VkShaderModuleCreateInfo smci = { .sType = 16, .codeSize = spv_words * 4, .pCode = spv };
    if (vk.CreateShaderModule(g_dev, &smci, NULL, &sm) != 0) return -2;

    VkDescriptorSetLayoutBinding bds[3];
    for (uint32_t i = 0; i < 3; i++) {
        bds[i] = (VkDescriptorSetLayoutBinding){ .binding = i, .descriptorType = 7 /* STORAGE_BUFFER */, .descriptorCount = 1, .stageFlags = 0x20 /* COMPUTE */ };
    }
    VkDescriptorSetLayout dsl = 0;
    VkDescriptorSetLayoutCreateInfo dslci = { .sType = 32, .bindingCount = 3, .pBindings = bds };
    vk.CreateDescriptorSetLayout(g_dev, &dslci, NULL, &dsl);

    VkPushConstantRange pcr = { .stageFlags = 0x20, .offset = 0, .size = pc_sz };
    VkPipelineLayout pl = 0;
    VkPipelineLayoutCreateInfo plci = {
        .sType = 30, .setLayoutCount = 1, .pSetLayouts = &dsl,
        .pushConstantRangeCount = pc_sz ? 1 : 0, .pPushConstantRanges = pc_sz ? &pcr : NULL,
    };
    vk.CreatePipelineLayout(g_dev, &plci, NULL, &pl);

    VkPipeline pipe = 0;
    VkComputePipelineCreateInfo cpci = {
        .sType = 29,
        .stage = { .sType = 18, .stage = 0x20, .module = sm, .pName = "main" },
        .layout = pl, .basePipelineIndex = -1,
    };
    if (vk.CreateComputePipelines(g_dev, 0, 1, &cpci, NULL, &pipe) != 0) return -3;

    VkDescriptorPoolSize dps = { .type = 7, .descriptorCount = 3 };
    VkDescriptorPool dp = 0;
    VkDescriptorPoolCreateInfo dpci = { .sType = 33, .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &dps };
    vk.CreateDescriptorPool(g_dev, &dpci, NULL, &dp);

    VkDescriptorSet ds = 0;
    VkDescriptorSetAllocateInfo dsai = { .sType = 34, .descriptorPool = dp, .descriptorSetCount = 1, .pSetLayouts = &dsl };
    vk.AllocateDescriptorSets(g_dev, &dsai, &ds);

    VkDescriptorBufferInfo dbis[3];
    VkWriteDescriptorSet wds[3];
    for (uint32_t i = 0; i < 3; i++) {
        dbis[i] = (VkDescriptorBufferInfo){ .buffer = bufs[i], .offset = 0, .range = szs[i] };
        wds[i] = (VkWriteDescriptorSet){
            .sType = 35, .dstSet = ds, .dstBinding = i, .descriptorCount = 1,
            .descriptorType = 7, .pBufferInfo = &dbis[i],
        };
    }
    vk.UpdateDescriptorSets(g_dev, 3, wds, 0, NULL);

    VkCommandBuffer cb = NULL;
    VkCommandBufferAllocateInfo cbai = { .sType = 40, .commandPool = g_cmdpool, .level = 0, .commandBufferCount = 1 };
    vk.AllocateCommandBuffers(g_dev, &cbai, &cb);
    VkCommandBufferBeginInfo cbbi = { .sType = 42, .flags = 1 /* ONE_TIME_SUBMIT */ };
    vk.BeginCommandBuffer(cb, &cbbi);
    vk.CmdBindPipeline(cb, 1 /* COMPUTE */, pipe);
    vk.CmdBindDescriptorSets(cb, 1, pl, 0, 1, &ds, 0, NULL);
    if (pc_sz) vk.CmdPushConstants(cb, pl, 0x20, 0, pc_sz, pc_data);
    vk.CmdDispatch(cb, gx, gy, gz);
    vk.EndCommandBuffer(cb);

    VkFence fence = 0;
    VkFenceCreateInfo fci = { .sType = 8 };
    vk.CreateFence(g_dev, &fci, NULL, &fence);

    VkSubmitInfo si = { .sType = 4, .commandBufferCount = 1, .pCommandBuffers = &cb };
    double t0 = now_ms();
    VkResult sr = vk.QueueSubmit(g_queue, 1, &si, fence);
    if (sr == 0) vk.WaitForFences(g_dev, 1, &fence, 1, 10000000000ULL);
    double t1 = now_ms();
    if (gpu_ms_out) *gpu_ms_out = t1 - t0;

    if (sr == 0) {
        vk.MapMemory(g_dev, mems[2], 0, szC, 0, &p); memcpy(outC, p, szC); vk.UnmapMemory(g_dev, mems[2]);
    }

    vk.DestroyFence(g_dev, fence, NULL);
    vk.FreeCommandBuffers(g_dev, g_cmdpool, 1, &cb);
    vk.DestroyDescriptorPool(g_dev, dp, NULL);
    vk.DestroyPipeline(g_dev, pipe, NULL);
    vk.DestroyPipelineLayout(g_dev, pl, NULL);
    vk.DestroyDescriptorSetLayout(g_dev, dsl, NULL);
    vk.DestroyShaderModule(g_dev, sm, NULL);
    for (int i = 0; i < 3; i++) {
        vk.DestroyBuffer(g_dev, bufs[i], NULL);
        vk.FreeMemory(g_dev, mems[i], NULL);
    }
    return sr == 0 ? 0 : -4;
}

static size_t align4k(size_t n) { return (n + 4095U) & ~(size_t)4095U; }

static int alloc_dma_buf(size_t sz) {
    int hfd = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    if (hfd < 0) return -1;
    struct dma_heap_allocation_data d = {
        .len = (uint64_t)align4k(sz),
        .fd = 0,
        .fd_flags = O_RDWR | O_CLOEXEC,
        .heap_flags = 0,
    };
    int rc = ioctl(hfd, DMA_HEAP_IOCTL_ALLOC, &d);
    close(hfd);
    return (rc == 0) ? (int)d.fd : -1;
}

// TRUE ZERO-COPY DMA-BUF Compute: imports a single kernel DMA-BUF FD holding [A | B | C]
// directly into a single Turnip Vulkan 1.3 VkBuffer (0 bytes memcpy, 0 socket payload copy)!
static int run_3buf_dmabuf_zero_copy(const uint32_t *spv, size_t spv_words,
                                     int dmabuf_fd, size_t total_sz,
                                     size_t szA, size_t offB, size_t szB, size_t offC, size_t szC,
                                     const void *pc_data, uint32_t pc_sz,
                                     uint32_t gx, uint32_t gy, uint32_t gz,
                                     double *gpu_ms_out) {
    if (!g_has_dmabuf_ext || !vk.GetMemoryFdPropertiesKHR) return -10;

    VkMemoryFdPropertiesKHR fdprops = { .sType = VK_STYPE_MEMORY_FD_PROPS_KHR, .pNext = NULL, .memoryTypeBits = 0 };
    if (vk.GetMemoryFdPropertiesKHR(g_dev, VK_EXT_MEM_HANDLE_DMABUF_BIT, dmabuf_fd, &fdprops) != 0) {
        return -11; // Not a DMA-BUF (e.g. plain memfd) -> caller falls back cleanly!
    }

    VkExternalMemoryBufferCreateInfo embi = {
        .sType = VK_STYPE_EXTERNAL_MEMORY_BUFFER_CI,
        .pNext = NULL,
        .handleTypes = VK_EXT_MEM_HANDLE_DMABUF_BIT,
    };
    VkBufferCreateInfo bi = {
        .sType = 12, .pNext = &embi, .size = total_sz,
        .usage = 0x20 /* STORAGE_BUFFER */, .sharingMode = 0,
    };
    VkBuffer buf = 0;
    if (vk.CreateBuffer(g_dev, &bi, NULL, &buf) != 0) return -12;

    VkMemoryRequirements mr;
    vk.GetBufferMemoryRequirements(g_dev, buf, &mr);
    uint32_t valid_bits = mr.memoryTypeBits & fdprops.memoryTypeBits;
    if (!valid_bits) { vk.DestroyBuffer(g_dev, buf, NULL); return -13; }

    int dup_fd = dup(dmabuf_fd);
    if (dup_fd < 0) { vk.DestroyBuffer(g_dev, buf, NULL); return -14; }

    VkImportMemoryFdInfoKHR imp = {
        .sType = VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR,
        .pNext = NULL,
        .handleType = VK_EXT_MEM_HANDLE_DMABUF_BIT,
        .fd = dup_fd,
    };
    uint32_t mem_idx = 0;
    for (uint32_t i = 0; i < g_memprops.memoryTypeCount; i++) {
        if (valid_bits & (1U << i)) { mem_idx = i; break; }
    }
    VkMemoryAllocateInfo ai = {
        .sType = 5, .pNext = &imp,
        .allocationSize = (mr.size > total_sz) ? mr.size : total_sz,
        .memoryTypeIndex = mem_idx,
    };
    VkDeviceMemory mem = 0;
    if (vk.AllocateMemory(g_dev, &ai, NULL, &mem) != 0) {
        close(dup_fd); // Only close on failure; Vulkan owns dup_fd on success
        vk.DestroyBuffer(g_dev, buf, NULL);
        return -15;
    }
    if (vk.BindBufferMemory(g_dev, buf, mem, 0) != 0) {
        vk.DestroyBuffer(g_dev, buf, NULL);
        vk.FreeMemory(g_dev, mem, NULL);
        return -16;
    }

    // Flush CPU writes to physical RAM for Adreno GPU visibility
    struct dma_buf_sync_data s_end = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE };
    (void)ioctl(dmabuf_fd, DMA_BUF_IOCTL_SYNC, &s_end);

    VkShaderModule sm = 0;
    VkShaderModuleCreateInfo smci = { .sType = 16, .codeSize = spv_words * 4, .pCode = spv };
    if (vk.CreateShaderModule(g_dev, &smci, NULL, &sm) != 0) {
        vk.DestroyBuffer(g_dev, buf, NULL); vk.FreeMemory(g_dev, mem, NULL); return -2;
    }
    VkDescriptorSetLayoutBinding bds[3];
    for (uint32_t i = 0; i < 3; i++) {
        bds[i] = (VkDescriptorSetLayoutBinding){ .binding = i, .descriptorType = 7, .descriptorCount = 1, .stageFlags = 0x20 };
    }
    VkDescriptorSetLayout dsl = 0;
    VkDescriptorSetLayoutCreateInfo dslci = { .sType = 32, .bindingCount = 3, .pBindings = bds };
    vk.CreateDescriptorSetLayout(g_dev, &dslci, NULL, &dsl);

    VkPushConstantRange pcr = { .stageFlags = 0x20, .offset = 0, .size = pc_sz };
    VkPipelineLayout pl = 0;
    VkPipelineLayoutCreateInfo plci = {
        .sType = 30, .setLayoutCount = 1, .pSetLayouts = &dsl,
        .pushConstantRangeCount = pc_sz ? 1 : 0, .pPushConstantRanges = pc_sz ? &pcr : NULL,
    };
    vk.CreatePipelineLayout(g_dev, &plci, NULL, &pl);

    VkPipeline pipe = 0;
    VkComputePipelineCreateInfo cpci = {
        .sType = 29,
        .stage = { .sType = 18, .stage = 0x20, .module = sm, .pName = "main" },
        .layout = pl, .basePipelineIndex = -1,
    };
    if (vk.CreateComputePipelines(g_dev, 0, 1, &cpci, NULL, &pipe) != 0) {
        vk.DestroyPipelineLayout(g_dev, pl, NULL); vk.DestroyDescriptorSetLayout(g_dev, dsl, NULL);
        vk.DestroyShaderModule(g_dev, sm, NULL); vk.DestroyBuffer(g_dev, buf, NULL); vk.FreeMemory(g_dev, mem, NULL);
        return -3;
    }

    VkDescriptorPoolSize dps = { .type = 7, .descriptorCount = 3 };
    VkDescriptorPool dp = 0;
    VkDescriptorPoolCreateInfo dpci = { .sType = 33, .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &dps };
    vk.CreateDescriptorPool(g_dev, &dpci, NULL, &dp);

    VkDescriptorSet ds = 0;
    VkDescriptorSetAllocateInfo dsai = { .sType = 34, .descriptorPool = dp, .descriptorSetCount = 1, .pSetLayouts = &dsl };
    vk.AllocateDescriptorSets(g_dev, &dsai, &ds);

    VkDescriptorBufferInfo dbis[3] = {
        { .buffer = buf, .offset = 0,    .range = szA },
        { .buffer = buf, .offset = offB, .range = szB },
        { .buffer = buf, .offset = offC, .range = szC },
    };
    VkWriteDescriptorSet wds[3];
    for (uint32_t i = 0; i < 3; i++) {
        wds[i] = (VkWriteDescriptorSet){
            .sType = 35, .dstSet = ds, .dstBinding = i, .descriptorCount = 1,
            .descriptorType = 7, .pBufferInfo = &dbis[i],
        };
    }
    vk.UpdateDescriptorSets(g_dev, 3, wds, 0, NULL);

    VkCommandBuffer cb = NULL;
    VkCommandBufferAllocateInfo cbai = { .sType = 40, .commandPool = g_cmdpool, .level = 0, .commandBufferCount = 1 };
    vk.AllocateCommandBuffers(g_dev, &cbai, &cb);
    VkCommandBufferBeginInfo cbbi = { .sType = 42, .flags = 1 };
    vk.BeginCommandBuffer(cb, &cbbi);
    vk.CmdBindPipeline(cb, 1, pipe);
    vk.CmdBindDescriptorSets(cb, 1, pl, 0, 1, &ds, 0, NULL);
    if (pc_sz) vk.CmdPushConstants(cb, pl, 0x20, 0, pc_sz, pc_data);
    vk.CmdDispatch(cb, gx, gy, gz);
    vk.EndCommandBuffer(cb);

    VkFence fence = 0;
    VkFenceCreateInfo fci = { .sType = 8 };
    vk.CreateFence(g_dev, &fci, NULL, &fence);

    VkSubmitInfo si = { .sType = 4, .commandBufferCount = 1, .pCommandBuffers = &cb };
    double t0 = now_ms();
    VkResult sr = vk.QueueSubmit(g_queue, 1, &si, fence);
    if (sr == 0) vk.WaitForFences(g_dev, 1, &fence, 1, 10000000000ULL);
    double t1 = now_ms();
    if (gpu_ms_out) *gpu_ms_out = t1 - t0;

    // Invalidate CPU cache so guest reads fresh Adreno GPU output directly from its DMA-BUF mmap!
    struct dma_buf_sync_data s_rd = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ };
    (void)ioctl(dmabuf_fd, DMA_BUF_IOCTL_SYNC, &s_rd);

    vk.DestroyFence(g_dev, fence, NULL);
    vk.FreeCommandBuffers(g_dev, g_cmdpool, 1, &cb);
    vk.DestroyDescriptorPool(g_dev, dp, NULL);
    vk.DestroyPipeline(g_dev, pipe, NULL);
    vk.DestroyPipelineLayout(g_dev, pl, NULL);
    vk.DestroyDescriptorSetLayout(g_dev, dsl, NULL);
    vk.DestroyShaderModule(g_dev, sm, NULL);
    vk.DestroyBuffer(g_dev, buf, NULL);
    vk.FreeMemory(g_dev, mem, NULL);
    return sr == 0 ? 0 : -4;
}

static int run_3buf_shared_fd(const uint32_t *spv, size_t spv_words,
                              int shm_fd, size_t szA, size_t szB, size_t szC,
                              const void *pc_data, uint32_t pc_sz,
                              uint32_t gx, uint32_t gy, uint32_t gz,
                              double *gpu_ms_out, int *used_dmabuf_out) {
    size_t offB = align4k(szA);
    size_t offC = offB + align4k(szB);
    size_t total = offC + align4k(szC);
    struct stat st;
    if (fstat(shm_fd, &st) != 0 || (size_t)st.st_size < total) return -1;

    if (used_dmabuf_out) *used_dmabuf_out = 0;
    if (g_has_dmabuf_ext &&
        run_3buf_dmabuf_zero_copy(spv, spv_words, shm_fd, total, szA, offB, szB, offC, szC,
                                  pc_data, pc_sz, gx, gy, gz, gpu_ms_out) == 0) {
        if (used_dmabuf_out) *used_dmabuf_out = 1;
        return 0;
    }
    // Fallback for plain memfd (still zero Unix-socket copy!)
    uint8_t *base = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (base == MAP_FAILED) return -2;
    int rc = run_3buf_compute(spv, spv_words, base, szA, base + offB, szB, base + offC, szC,
                              pc_data, pc_sz, gx, gy, gz, gpu_ms_out);
    munmap(base, total);
    return rc;
}

static int try_open_vk_loader(const char *lib_path, int require_hw_gpu, void **lib_out) {
    void *lib = dlopen(lib_path, RTLD_NOW);
    if (!lib) return -1;

#define LOAD_VK(fn) do { *(void **)(&vk.fn) = dlsym(lib, "vk" #fn); if (!vk.fn) { dlclose(lib); return -1; } } while (0)
    LOAD_VK(CreateInstance); LOAD_VK(DestroyInstance); LOAD_VK(EnumeratePhysicalDevices);
    LOAD_VK(EnumerateDeviceExtensionProperties);
    LOAD_VK(GetPhysicalDeviceProperties); LOAD_VK(GetPhysicalDeviceQueueFamilyProperties);
    LOAD_VK(GetPhysicalDeviceMemoryProperties); LOAD_VK(GetPhysicalDeviceFeatures);
    LOAD_VK(GetPhysicalDeviceFormatProperties);
    LOAD_VK(CreateDevice); LOAD_VK(DestroyDevice);
    LOAD_VK(GetInstanceProcAddr); LOAD_VK(GetDeviceProcAddr);
    LOAD_VK(GetDeviceQueue); LOAD_VK(CreateBuffer); LOAD_VK(DestroyBuffer);
    LOAD_VK(GetBufferMemoryRequirements); LOAD_VK(AllocateMemory); LOAD_VK(FreeMemory);
    LOAD_VK(BindBufferMemory); LOAD_VK(MapMemory); LOAD_VK(UnmapMemory);
    LOAD_VK(CreateShaderModule); LOAD_VK(DestroyShaderModule);
    LOAD_VK(CreateDescriptorSetLayout); LOAD_VK(DestroyDescriptorSetLayout);
    LOAD_VK(CreatePipelineLayout); LOAD_VK(DestroyPipelineLayout);
    LOAD_VK(CreateComputePipelines); LOAD_VK(DestroyPipeline);
    LOAD_VK(CreateDescriptorPool); LOAD_VK(DestroyDescriptorPool);
    LOAD_VK(AllocateDescriptorSets); LOAD_VK(UpdateDescriptorSets);
    LOAD_VK(CreateCommandPool); LOAD_VK(DestroyCommandPool);
    LOAD_VK(AllocateCommandBuffers); LOAD_VK(FreeCommandBuffers);
    LOAD_VK(BeginCommandBuffer); LOAD_VK(EndCommandBuffer);
    LOAD_VK(CmdBindPipeline); LOAD_VK(CmdBindDescriptorSets);
    LOAD_VK(CmdPushConstants); LOAD_VK(CmdDispatch);
    LOAD_VK(QueueSubmit); LOAD_VK(CreateFence); LOAD_VK(DestroyFence); LOAD_VK(WaitForFences);
#undef LOAD_VK

    // Target Vulkan 1.1 so both Mesa Turnip (1.3) and vendor Mali/Xclipse/PowerVR drivers (1.1+) work cleanly!
    VkApplicationInfo app = { .sType = 0, .pApplicationName = "vroot-vgpud", .apiVersion = (1U << 22) | (1U << 12) };
    VkInstanceCreateInfo ici = { .sType = 1, .pApplicationInfo = &app };
    if (vk.CreateInstance(&ici, NULL, &g_inst) != 0) {
        dlclose(lib);
        return -1;
    }

    uint32_t cnt = 0;
    vk.EnumeratePhysicalDevices(g_inst, &cnt, NULL);
    if (cnt == 0) {
        vk.DestroyInstance(g_inst, NULL);
        g_inst = NULL;
        dlclose(lib);
        return -1;
    }
    VkPhysicalDevice devs[8];
    if (cnt > 8) cnt = 8;
    vk.EnumeratePhysicalDevices(g_inst, &cnt, devs);

    // Prefer a real hardware GPU (VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU=1 or DISCRETE_GPU=2)
    // over software CPU rasterizers like Termux llvmpipe (deviceType=4), so Mali/Xclipse devices
    // cleanly skip Termux llvmpipe and fall through to /system/lib64/libvulkan.so!
    VkPhysicalDevice chosen = NULL;
    for (uint32_t d = 0; d < cnt; d++) {
        uint8_t pbuf[1024];
        memset(pbuf, 0, sizeof(pbuf));
        vk.GetPhysicalDeviceProperties(devs[d], pbuf);
        uint32_t dev_type = ((uint32_t *)pbuf)[4];
        if (dev_type == 1U || dev_type == 2U) {
            chosen = devs[d];
            break;
        }
    }
    if (!chosen) {
        if (require_hw_gpu) {
            vk.DestroyInstance(g_inst, NULL);
            g_inst = NULL;
            dlclose(lib);
            return -1;
        }
        chosen = devs[0];
    }
    g_phys = chosen;
    *(void **)(&vk.GetPhysicalDeviceProperties2) = vk.GetInstanceProcAddr(g_inst, "vkGetPhysicalDeviceProperties2");
    if (!vk.GetPhysicalDeviceProperties2) {
        *(void **)(&vk.GetPhysicalDeviceProperties2) = vk.GetInstanceProcAddr(g_inst, "vkGetPhysicalDeviceProperties2KHR");
    }
    *(void **)(&vk.GetPhysicalDeviceFeatures2) = vk.GetInstanceProcAddr(g_inst, "vkGetPhysicalDeviceFeatures2");
    if (!vk.GetPhysicalDeviceFeatures2) {
        *(void **)(&vk.GetPhysicalDeviceFeatures2) = vk.GetInstanceProcAddr(g_inst, "vkGetPhysicalDeviceFeatures2KHR");
    }
    *lib_out = lib;
    return 0;
}

static int init_vulkan_adreno(void) {
    const char *turnip_icd = "/data/data/com.termux/files/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json";
    if (access("/dev/kgsl-3d0", R_OK | W_OK) == 0 && access(turnip_icd, R_OK) == 0) {
        setenv("VK_ICD_FILENAMES", turnip_icd, 0);
        setenv("TU_DEBUG", "noconform", 0);
    }

    static const char *const loaders[] = {
        "/data/data/com.termux/files/usr/lib/libvulkan.so",
        "/system/lib64/libvulkan.so",
        "libvulkan.so.1",
        "libvulkan.so",
    };
    void *lib = NULL;
    const char *used_loader = NULL;
    // Pass 1: Require real hardware GPU (skips Termux llvmpipe on Mali/Xclipse -> loads /system/lib64/libvulkan.so!)
    for (size_t i = 0; i < sizeof(loaders) / sizeof(loaders[0]); i++) {
        if (try_open_vk_loader(loaders[i], 1, &lib) == 0) {
            used_loader = loaders[i];
            break;
        }
    }
    // Pass 2: Fallback to any available Vulkan device (including CPU llvmpipe) if no HW GPU is present
    if (!lib) {
        for (size_t i = 0; i < sizeof(loaders) / sizeof(loaders[0]); i++) {
            if (try_open_vk_loader(loaders[i], 0, &lib) == 0) {
                used_loader = loaders[i];
                break;
            }
        }
    }
    if (!lib) {
        fprintf(stderr, "vgpud: no usable Vulkan 1.1+ GPU loader/device found\n");
        return -1;
    }
    fprintf(stderr, "[vgpud] Loaded Vulkan loader: %s\n", used_loader ? used_loader : "unknown");

    uint8_t pbuf[1024];
    memset(pbuf, 0, sizeof(pbuf));
    vk.GetPhysicalDeviceProperties(g_phys, pbuf);
    uint32_t *u = (uint32_t *)pbuf;
    g_api_ver = u[0]; g_vendor_id = u[2]; g_dev_id = u[3];
    snprintf(g_gpu_name, sizeof(g_gpu_name), "%s", (const char *)(pbuf + 20));
    vk.GetPhysicalDeviceMemoryProperties(g_phys, &g_memprops);

    uint32_t qcnt = 0;
    vk.GetPhysicalDeviceQueueFamilyProperties(g_phys, &qcnt, NULL);
    VkQueueFamilyProperties qprops[16];
    if (qcnt > 16) qcnt = 16;
    vk.GetPhysicalDeviceQueueFamilyProperties(g_phys, &qcnt, qprops);
    g_qfam = 0;
    for (uint32_t i = 0; i < qcnt; i++) {
        if (qprops[i].queueFlags & 0x2) { g_qfam = i; break; }
    }

    uint32_t ecnt = 0;
    vk.EnumerateDeviceExtensionProperties(g_phys, NULL, &ecnt, NULL);
    int has_em = 0, has_em_fd = 0, has_em_dma = 0;
    if (ecnt > 0) {
        if (ecnt > 512) ecnt = 512;
        VkExtensionProperties *exts = calloc(ecnt, sizeof(VkExtensionProperties));
        if (exts) {
            vk.EnumerateDeviceExtensionProperties(g_phys, NULL, &ecnt, exts);
            for (uint32_t i = 0; i < ecnt; i++) {
                if (strcmp(exts[i].extensionName, "VK_KHR_external_memory") == 0) has_em = 1;
                else if (strcmp(exts[i].extensionName, "VK_KHR_external_memory_fd") == 0) has_em_fd = 1;
                else if (strcmp(exts[i].extensionName, "VK_EXT_external_memory_dma_buf") == 0) has_em_dma = 1;
                else if (strcmp(exts[i].extensionName, "VK_KHR_driver_properties") == 0) g_has_driver_props_ext = 1;
                else if (strcmp(exts[i].extensionName, "VK_KHR_16bit_storage") == 0) g_has_16bit_ext = 1;
                else if (strcmp(exts[i].extensionName, "VK_KHR_8bit_storage") == 0) g_has_8bit_ext = 1;
                else if (strcmp(exts[i].extensionName, "VK_KHR_shader_float16_int8") == 0) g_has_fp16_int8_ext = 1;
                else if (strcmp(exts[i].extensionName, "VK_EXT_subgroup_size_control") == 0) g_has_subgroup_ctrl_ext = 1;
            }
            free(exts);
        }
    }
    const char *dev_exts[3] = {
        "VK_KHR_external_memory",
        "VK_KHR_external_memory_fd",
        "VK_EXT_external_memory_dma_buf",
    };
    uint32_t dev_ext_cnt = (has_em && has_em_fd && has_em_dma) ? 3U : 0U;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo dqci = { .sType = 2, .queueFamilyIndex = g_qfam, .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = {
        .sType = 3, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dqci,
        .enabledExtensionCount = dev_ext_cnt,
        .ppEnabledExtensionNames = dev_ext_cnt ? dev_exts : NULL,
    };
    if (vk.CreateDevice(g_phys, &dci, NULL, &g_dev) != 0) return -1;
    vk.GetDeviceQueue(g_dev, g_qfam, 0, &g_queue);
    if (dev_ext_cnt == 3U) {
        *(void **)(&vk.GetMemoryFdPropertiesKHR) = vk.GetDeviceProcAddr(g_dev, "vkGetMemoryFdPropertiesKHR");
        if (vk.GetMemoryFdPropertiesKHR) g_has_dmabuf_ext = 1;
    }
    int probe_dmabuf = alloc_dma_buf(4096);
    if (probe_dmabuf >= 0) { g_has_dma_heap = 1; close(probe_dmabuf); }

    VkCommandPoolCreateInfo cpci = { .sType = 39, .flags = 0x2 /* RESET */, .queueFamilyIndex = g_qfam };
    if (vk.CreateCommandPool(g_dev, &cpci, NULL, &g_cmdpool) != 0) return -1;

    // Also query KGSL GMEM size if /dev/kgsl-3d0 is accessible
    int kfd = open("/dev/kgsl-3d0", O_RDWR);
    if (kfd >= 0) {
        struct { uint32_t dev_id, chip_id, mmu; uint64_t gmem_base; uint32_t gpu_id; size_t gmem_sz; } ki;
        struct { uint32_t type; uint32_t pad; void *val; size_t sz; } gp = { 1, 0, &ki, sizeof(ki) };
        if (ioctl(kfd, _IOWR(0x09, 0x02, gp), &gp) == 0) g_gmem_kb = (uint32_t)(ki.gmem_sz / 1024);
        close(kfd);
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

// RPC Protocol:
//   Req header:  uint32_t magic (0x56475055 "VGPU"), uint32_t op, uint32_t p1, uint32_t p2
//   Resp header: uint32_t status (0=OK), uint32_t payload_bytes, double gpu_ms, double gflops
#define VGPU_MAGIC 0x56475055U
#define VGPU_OP_INFO          1
#define VGPU_OP_SAXPY         2
#define VGPU_OP_SGEMM         3
#define VGPU_OP_ALLOC_DMABUF  5
#define VGPU_OP_SGEMM_FD      6
#define VGPU_OP_SGEMM_RELU_FD 7

struct vgpu_req { uint32_t magic, op, p1, p2; };
struct vgpu_resp { uint32_t status, payload_bytes; double gpu_ms, gflops; };

static int send_fd_with_resp(int sock, const struct vgpu_resp *resp, int fd) {
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec iov = { .iov_base = (void *)resp, .iov_len = sizeof(*resp) };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fd >= 0) {
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    }
    return sendmsg(sock, &msg, 0) == (ssize_t)sizeof(*resp) ? 0 : -1;
}

static int recv_req_opt_fd(int sock, struct vgpu_req *req, int *fd_out) {
    *fd_out = -1;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec iov = { .iov_base = req, .iov_len = sizeof(*req) };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(sock, &msg, 0);
    if (n <= 0) return -1;
    size_t got = (size_t)n;
    if (got < sizeof(*req) && read_exact(sock, ((uint8_t *)req) + got, sizeof(*req) - got) != 0) return -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(fd_out, CMSG_DATA(cm), sizeof(int));
            break;
        }
    }
    return 0;
}

// --- v4.0 Compute-Only Vulkan ICD RPC v2 Handler (M1: Handshake & Discovery) ---
static int vgpu_vk_ext_allowed(const char *name) {
    // Filter out WSI/display/graphics-only extensions; expose compute/storage/memory/subgroup/driver extensions.
    static const char *const blocked_substr[] = {
        "swapchain", "surface", "display", "present", "xlib", "xcb", "wayland",
        "android_", "win32", "metal", "directfb", "fuchsia", "ggp", "vi_", "qnx",
        "mesh_shader", "ray_tracing", "ray_query", "acceleration_structure",
        "fragment_", "vertex_", "graphics_pipeline", "rasterization", "blend_",
        "line_raster", "provoking_vertex", "transform_feedback", "shading_rate",
        "color_write", "depth_clip", "image_view", "video_", "renderpass",
        "dynamic_rendering", "multisampled", "sample_locations", "stencil",
        "attachment", "framebuffer", "tessellation", "geometry", "viewport",
        "scissor", "calibrated_timestamps", "external_memory_dma_buf",
    };
    for (size_t i = 0; i < sizeof(blocked_substr) / sizeof(blocked_substr[0]); i++) {
        if (strstr(name, blocked_substr[i]) != NULL) return 0;
    }
    return 1;
}

static int vgpu_vk_send(int cfd, uint32_t opcode, int32_t status, const void *payload, uint32_t plen) {
    struct vgpu_vk_hdr rh = {
        .magic = VGPU_VK_MAGIC,
        .opcode = opcode,
        .payload_len = plen,
        .status = status,
    };
    if (write_exact(cfd, &rh, sizeof(rh)) != 0) return -1;
    if (plen > 0 && payload && write_exact(cfd, payload, plen) != 0) return -1;
    return 0;
}

static void vgpu_vk_fill_phys_props(struct vgpu_vk_phys_props_resp *out) {
    memset(out, 0, sizeof(*out));
    uint8_t pbuf[1024];
    memset(pbuf, 0, sizeof(pbuf));
    vk.GetPhysicalDeviceProperties(g_phys, pbuf);
    memcpy(out->raw_props, pbuf, VGPU_VK_PHYS_PROPS_BYTES);

    if (!vk.GetPhysicalDeviceProperties2) return;

    struct { uint32_t sType; void *pNext; uint32_t subgroupSize, supportedStages, supportedOperations, quadOps; } sgp;
    struct { uint32_t sType; void *pNext; uint32_t maxPerSet; uint32_t _pad; uint64_t maxMemAlloc; } m3p;
    struct { uint32_t sType; void *pNext; uint32_t driverID; char driverName[256]; char driverInfo[256]; uint8_t conf[4]; } drvp;
    struct { uint32_t sType; void *pNext; uint8_t props[VGPU_VK_PHYS_PROPS_BYTES]; } p2;

    memset(&sgp, 0, sizeof(sgp));
    memset(&m3p, 0, sizeof(m3p));
    memset(&drvp, 0, sizeof(drvp));
    memset(&p2, 0, sizeof(p2));

    uint32_t minor = (g_api_ver >> 12) & 0x3ffU;
    void *chain = NULL;
    if (minor >= 1U) {
        sgp.sType = VGPU_STYPE_PHYS_DEV_SUBGROUP_PROPERTIES;
        sgp.pNext = chain;
        chain = &sgp;

        m3p.sType = VGPU_STYPE_PHYS_DEV_MAINTENANCE_3_PROPERTIES;
        m3p.pNext = chain;
        chain = &m3p;
    }
    int ask_drv = (minor >= 2U || g_has_driver_props_ext);
    if (ask_drv) {
        drvp.sType = VGPU_STYPE_PHYS_DEV_DRIVER_PROPERTIES;
        drvp.pNext = chain;
        chain = &drvp;
    }
    p2.sType = VGPU_STYPE_PHYS_DEV_PROPERTIES_2;
    p2.pNext = chain;
    vk.GetPhysicalDeviceProperties2(g_phys, &p2);
    memcpy(out->raw_props, p2.props, VGPU_VK_PHYS_PROPS_BYTES);

    if (minor >= 1U) {
        out->has_subgroup = 1;
        out->subgroup_size = sgp.subgroupSize;
        out->subgroup_stages = sgp.supportedStages;
        out->subgroup_ops = sgp.supportedOperations;
        out->subgroup_quad_all_stages = sgp.quadOps;

        out->has_maint3 = 1;
        out->max_per_set_descriptors = m3p.maxPerSet;
        out->max_memory_allocation_size = m3p.maxMemAlloc;
    }
    if (ask_drv) {
        out->has_driver_props = 1;
        out->driver_id = drvp.driverID;
        memcpy(out->driver_name, drvp.driverName, 256);
        memcpy(out->driver_info, drvp.driverInfo, 256);
        memcpy(out->conformance_ver, drvp.conf, 4);
    }
}

static void vgpu_vk_fill_phys_feats(struct vgpu_vk_phys_feats_resp *out) {
    memset(out, 0, sizeof(*out));
    uint8_t fbuf[256];
    memset(fbuf, 0, sizeof(fbuf));
    vk.GetPhysicalDeviceFeatures(g_phys, fbuf);
    memcpy(out->raw_features, fbuf, VGPU_VK_PHYS_FEATURES_BYTES);

    if (!vk.GetPhysicalDeviceFeatures2) return;

    struct { uint32_t sType; void *pNext; uint32_t sb16, u16, pc16, io16; } f16s;
    struct { uint32_t sType; void *pNext; uint32_t sb8, u8, pc8; } f8s;
    struct { uint32_t sType; void *pNext; uint32_t fp16, i8; } f16i8;
    struct { uint32_t sType; void *pNext; uint32_t ctrl, full; } fsgc;
    struct { uint32_t sType; void *pNext; uint8_t feats[VGPU_VK_PHYS_FEATURES_BYTES]; } f2;

    memset(&f16s, 0, sizeof(f16s));
    memset(&f8s, 0, sizeof(f8s));
    memset(&f16i8, 0, sizeof(f16i8));
    memset(&fsgc, 0, sizeof(fsgc));
    memset(&f2, 0, sizeof(f2));

    uint32_t minor = (g_api_ver >> 12) & 0x3ffU;
    void *chain = NULL;
    int ask_16 = (minor >= 1U || g_has_16bit_ext);
    int ask_8  = (minor >= 2U || g_has_8bit_ext);
    int ask_fi = (minor >= 2U || g_has_fp16_int8_ext);
    int ask_sg = (minor >= 3U || g_has_subgroup_ctrl_ext);
    if (ask_16) { f16s.sType = VGPU_STYPE_PHYS_DEV_16BIT_STORAGE_FEATURES; f16s.pNext = chain; chain = &f16s; }
    if (ask_8)  { f8s.sType  = VGPU_STYPE_PHYS_DEV_8BIT_STORAGE_FEATURES;  f8s.pNext  = chain; chain = &f8s; }
    if (ask_fi) { f16i8.sType = VGPU_STYPE_PHYS_DEV_FLOAT16_INT8_FEATURES; f16i8.pNext = chain; chain = &f16i8; }
    if (ask_sg) { fsgc.sType = VGPU_STYPE_PHYS_DEV_SUBGROUP_SIZE_CTRL_FEAT; fsgc.pNext = chain; chain = &fsgc; }

    f2.sType = VGPU_STYPE_PHYS_DEV_FEATURES_2;
    f2.pNext = chain;
    vk.GetPhysicalDeviceFeatures2(g_phys, &f2);
    memcpy(out->raw_features, f2.feats, VGPU_VK_PHYS_FEATURES_BYTES);

    if (ask_16) {
        out->has_16bit_storage = 1;
        out->storage_buf_16bit = f16s.sb16;
        out->uniform_storage_16bit = f16s.u16;
        out->push_const_16bit = f16s.pc16;
        out->io_16bit = f16s.io16;
    }
    if (ask_8) {
        out->has_8bit_storage = 1;
        out->storage_buf_8bit = f8s.sb8;
        out->uniform_storage_8bit = f8s.u8;
        out->push_const_8bit = f8s.pc8;
    }
    if (ask_fi) {
        out->has_fp16_int8 = 1;
        out->shader_float16 = f16i8.fp16;
        out->shader_int8 = f16i8.i8;
    }
    if (ask_sg) {
        out->has_subgroup_size_ctrl = 1;
        out->subgroup_size_control = fsgc.ctrl;
        out->compute_full_subgroups = fsgc.full;
    }
}

static void vgpu_handle_vk_session(int cfd, const struct vgpu_vk_hdr *first_hdr) {
    struct vgpu_vk_hdr hdr = *first_hdr;
    uint64_t next_inst_id = 1;
    uint8_t *pbuf = NULL;
    size_t pbuf_cap = 0;

    for (;;) {
        if (hdr.magic != VGPU_VK_MAGIC || hdr.payload_len > VGPU_VK_MAX_PAYLOAD) break;
        if (hdr.payload_len > 0) {
            if (hdr.payload_len > pbuf_cap) {
                uint8_t *nb = realloc(pbuf, hdr.payload_len);
                if (!nb) break;
                pbuf = nb;
                pbuf_cap = hdr.payload_len;
            }
            if (read_exact(cfd, pbuf, hdr.payload_len) != 0) break;
        }

        int s_rc = 0;
        switch (hdr.opcode) {
        case VGPU_VK_OP_HELLO: {
            struct vgpu_vk_hello_resp r;
            memset(&r, 0, sizeof(r));
            r.proto_ver = VGPU_VK_PROTO_VER;
            r.host_api_version = g_api_ver;
            r.caps_flags = ((g_has_dmabuf_ext && g_has_dma_heap) ? 1U : 0U) |
                           (vk.GetPhysicalDeviceProperties2 ? 2U : 0U) |
                           (vk.GetPhysicalDeviceFeatures2 ? 4U : 0U);
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_CREATE_INSTANCE: {
            struct vgpu_vk_create_inst_resp r = { .inst_id = next_inst_id++ };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_INSTANCE: {
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_ENUM_PHYS_DEVS: {
            struct vgpu_vk_enum_phys_resp r;
            memset(&r, 0, sizeof(r));
            r.count = 1;
            r.phys_ids[0] = 1ULL;
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_GET_PHYS_PROPS: {
            struct vgpu_vk_phys_props_resp r;
            vgpu_vk_fill_phys_props(&r);
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_GET_PHYS_FEATURES: {
            struct vgpu_vk_phys_feats_resp r;
            vgpu_vk_fill_phys_feats(&r);
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_GET_PHYS_MEM_PROPS: {
            struct vgpu_vk_mem_props_resp r;
            memset(&r, 0, sizeof(r));
            memcpy(r.raw_mem_props, &g_memprops, sizeof(g_memprops));
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_GET_PHYS_QUEUE_FAMS: {
            uint32_t qcnt = 0;
            vk.GetPhysicalDeviceQueueFamilyProperties(g_phys, &qcnt, NULL);
            if (qcnt > VGPU_VK_MAX_QFAMS) qcnt = VGPU_VK_MAX_QFAMS;
            VkQueueFamilyProperties hq[VGPU_VK_MAX_QFAMS];
            memset(hq, 0, sizeof(hq));
            if (qcnt > 0) vk.GetPhysicalDeviceQueueFamilyProperties(g_phys, &qcnt, hq);

            struct vgpu_vk_qfams_resp r;
            memset(&r, 0, sizeof(r));
            for (uint32_t i = 0; i < qcnt && r.count < VGPU_VK_MAX_QFAMS; i++) {
                // Expose ONLY compute/transfer capabilities (mask out GRAPHICS_BIT for Compute-Only ICD!)
                uint32_t cf = hq[i].queueFlags & (VGPU_VK_QUEUE_COMPUTE_BIT | VGPU_VK_QUEUE_TRANSFER_BIT);
                if (cf == 0) continue;
                struct vgpu_vk_qfam_entry *e = &r.qfams[r.count++];
                e->queue_flags = cf;
                e->queue_count = hq[i].queueCount;
                e->timestamp_valid_bits = hq[i].timestampValidBits;
                e->min_img_gran[0] = hq[i].minImg[0];
                e->min_img_gran[1] = hq[i].minImg[1];
                e->min_img_gran[2] = hq[i].minImg[2];
                e->host_qfam_index = i;
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_ENUM_DEV_EXTS: {
            uint32_t ecnt = 0;
            vk.EnumerateDeviceExtensionProperties(g_phys, NULL, &ecnt, NULL);
            if (ecnt > 512) ecnt = 512;
            VkExtensionProperties *hexts = ecnt ? calloc(ecnt, sizeof(VkExtensionProperties)) : NULL;
            struct vgpu_vk_ext_entry *out_exts = calloc(VGPU_VK_MAX_EXTS, sizeof(struct vgpu_vk_ext_entry));
            uint32_t out_cnt = 0;
            if (hexts && out_exts) {
                vk.EnumerateDeviceExtensionProperties(g_phys, NULL, &ecnt, hexts);
                for (uint32_t i = 0; i < ecnt && out_cnt < VGPU_VK_MAX_EXTS; i++) {
                    if (!vgpu_vk_ext_allowed(hexts[i].extensionName)) continue;
                    memcpy(out_exts[out_cnt].extension_name, hexts[i].extensionName, 256);
                    out_exts[out_cnt].spec_version = hexts[i].specVersion;
                    out_cnt++;
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS,
                                out_exts, out_cnt * (uint32_t)sizeof(struct vgpu_vk_ext_entry));
            free(hexts);
            free(out_exts);
            break;
        }
        case VGPU_VK_OP_GET_PHYS_FORMAT_PROPS: {
            struct vgpu_vk_format_props_resp r;
            memset(&r, 0, sizeof(r));
            if (hdr.payload_len >= sizeof(struct vgpu_vk_format_props_req)) {
                struct vgpu_vk_format_props_req q;
                memcpy(&q, pbuf, sizeof(q));
                uint32_t fp[3] = {0, 0, 0};
                vk.GetPhysicalDeviceFormatProperties(g_phys, q.format, fp);
                r.linear_tiling = fp[0];
                r.optimal_tiling = fp[1];
                r.buffer_features = fp[2];
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        default:
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
            break;
        }

        if (s_rc != 0) break;
        if (read_exact(cfd, &hdr, sizeof(hdr)) != 0) break;
    }

    free(pbuf);
}

static void handle_v1_client(int cfd, const struct vgpu_req *reqp, int rx_fd) {
    struct vgpu_req req = *reqp;
    struct vgpu_resp resp = { 0, 0, 0.0, 0.0 };

    if (req.op == VGPU_OP_INFO) {
        if (rx_fd >= 0) close(rx_fd);
        char json[512];
        int len = snprintf(json, sizeof(json),
            "{\"gpu\":\"%s\",\"vulkan\":\"%u.%u.%u\",\"vendor\":\"0x%x\",\"device\":\"0x%x\","
            "\"kgsl_gmem_kb\":%u,\"dmabuf_ext\":%d,\"dma_heap\":%d,\"dmabuf_zero_copy\":%d}\n",
            g_gpu_name, (g_api_ver >> 22), (g_api_ver >> 12) & 0x3ff, g_api_ver & 0xfff,
            g_vendor_id, g_dev_id, g_gmem_kb, g_has_dmabuf_ext, g_has_dma_heap,
            (g_has_dmabuf_ext && g_has_dma_heap) ? 1 : 0);
        resp.status = 0;
        resp.payload_bytes = (uint32_t)len;
        write_exact(cfd, &resp, sizeof(resp));
        write_exact(cfd, json, (size_t)len);
        return;
    }

    if (req.op == VGPU_OP_ALLOC_DMABUF) {
        if (rx_fd >= 0) close(rx_fd);
        uint32_t req_sz = req.p1;
        if (req_sz == 0 || req_sz > (64U * 1024U * 1024U)) {
            resp.status = 1;
            write_exact(cfd, &resp, sizeof(resp));
            return;
        }
        int dfd = alloc_dma_buf((size_t)req_sz);
        if (dfd < 0) {
            resp.status = 2;
            write_exact(cfd, &resp, sizeof(resp));
            return;
        }
        resp.status = 0;
        resp.payload_bytes = (uint32_t)align4k(req_sz);
        send_fd_with_resp(cfd, &resp, dfd);
        close(dfd);
        return;
    }

    if (req.op == VGPU_OP_SGEMM_FD || req.op == VGPU_OP_SGEMM_RELU_FD) {
        uint32_t n = req.p1;
        if (rx_fd < 0 || n == 0 || n > 2048) {
            if (rx_fd >= 0) close(rx_fd);
            resp.status = 1;
            write_exact(cfd, &resp, sizeof(resp));
            return;
        }
        size_t bytes = (size_t)n * (size_t)n * sizeof(float);
        struct spv_buf spv;
        build_spv_sgemm_ex(&spv, req.op == VGPU_OP_SGEMM_RELU_FD ? 1 : 0);
        double ms = 0.0;
        int used_dmabuf = 0;
        int rc = run_3buf_shared_fd(spv.w, spv.n, rx_fd, bytes, bytes, bytes,
                                    &n, sizeof(n), (n + 15) / 16, (n + 15) / 16, 1,
                                    &ms, &used_dmabuf);
        close(rx_fd);
        resp.status = (rc == 0) ? 0 : (uint32_t)(-rc);
        resp.payload_bytes = (uint32_t)used_dmabuf; // 1 = TRUE zero-copy DMA-BUF, 0 = memfd zero-socket-copy
        resp.gpu_ms = ms;
        resp.gflops = (ms > 0.0) ? ((2.0 * (double)n * (double)n * (double)n) / (ms * 1e6)) : 0.0;
        write_exact(cfd, &resp, sizeof(resp));
        return;
    }
    if (rx_fd >= 0) close(rx_fd);

    if (req.op == VGPU_OP_SAXPY) {
        uint32_t n = req.p1;
        float alpha;
        memcpy(&alpha, &req.p2, sizeof(alpha));
        if (n == 0 || n > (4U * 1024U * 1024U)) { resp.status = 1; write_exact(cfd, &resp, sizeof(resp)); return; }
        size_t bytes = (size_t)n * sizeof(float);
        float *A = malloc(bytes), *B = malloc(bytes), *C = malloc(bytes);
        if (!A || !B || !C || read_exact(cfd, A, bytes) != 0 || read_exact(cfd, B, bytes) != 0) {
            free(A); free(B); free(C); return;
        }
        struct spv_buf spv;
        build_spv_saxpy(&spv);
        struct { uint32_t N; float alpha; } pc = { n, alpha };
        double ms = 0.0;
        int rc = run_3buf_compute(spv.w, spv.n, A, bytes, B, bytes, C, bytes,
                                  &pc, sizeof(pc), (n + 63) / 64, 1, 1, &ms);
        resp.status = (rc == 0) ? 0 : (uint32_t)(-rc);
        resp.payload_bytes = (rc == 0) ? (uint32_t)bytes : 0;
        resp.gpu_ms = ms;
        resp.gflops = (ms > 0.0) ? ((2.0 * (double)n) / (ms * 1e6)) : 0.0;
        write_exact(cfd, &resp, sizeof(resp));
        if (rc == 0) write_exact(cfd, C, bytes);
        free(A); free(B); free(C);
        return;
    }

    if (req.op == VGPU_OP_SGEMM) {
        uint32_t n = req.p1;
        if (n == 0 || n > 2048) { resp.status = 1; write_exact(cfd, &resp, sizeof(resp)); return; }
        size_t bytes = (size_t)n * (size_t)n * sizeof(float);
        float *A = malloc(bytes), *B = malloc(bytes), *C = malloc(bytes);
        if (!A || !B || !C || read_exact(cfd, A, bytes) != 0 || read_exact(cfd, B, bytes) != 0) {
            free(A); free(B); free(C); return;
        }
        struct spv_buf spv;
        build_spv_sgemm(&spv);
        uint32_t pc_n = n;
        double ms = 0.0;
        int rc = run_3buf_compute(spv.w, spv.n, A, bytes, B, bytes, C, bytes,
                                  &pc_n, sizeof(pc_n), (n + 15) / 16, (n + 15) / 16, 1, &ms);
        resp.status = (rc == 0) ? 0 : (uint32_t)(-rc);
        resp.payload_bytes = (rc == 0) ? (uint32_t)bytes : 0;
        resp.gpu_ms = ms;
        resp.gflops = (ms > 0.0) ? ((2.0 * (double)n * (double)n * (double)n) / (ms * 1e6)) : 0.0;
        write_exact(cfd, &resp, sizeof(resp));
        if (rc == 0) write_exact(cfd, C, bytes);
        free(A); free(B); free(C);
        return;
    }
}

static void handle_client(int cfd) {
    struct vgpu_req req;
    int rx_fd = -1;
    if (recv_req_opt_fd(cfd, &req, &rx_fd) != 0) {
        if (rx_fd >= 0) close(rx_fd);
        return;
    }
    if (req.magic == VGPU_VK_MAGIC) {
        if (rx_fd >= 0) close(rx_fd);
        struct vgpu_vk_hdr vkh;
        memcpy(&vkh, &req, sizeof(vkh));
        vgpu_handle_vk_session(cfd, &vkh);
        return;
    }
    if (req.magic != VGPU_MAGIC) {
        if (rx_fd >= 0) close(rx_fd);
        return;
    }
    pthread_mutex_lock(&g_vgpu_compute_mu);
    handle_v1_client(cfd, &req, rx_fd);
    pthread_mutex_unlock(&g_vgpu_compute_mu);
}

static void *client_thread_fn(void *arg) {
    int cfd = (int)(intptr_t)arg;
    handle_client(cfd);
    close(cfd);
    return NULL;
}

static volatile int g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    const char *sock_path = NULL;
    int self_test = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: vgpud [--socket PATH] [--self-test] [--help]\n"
                   "Host Vulkan Compute Bridge for vroot containers (Adreno/Mali).\n"
                   "  --socket PATH   Unix socket path (default: $TMPDIR/vroot-vgpu.sock or /tmp/vroot-vgpu.sock)\n"
                   "  --self-test     Run standalone Vulkan SAXPY_1M & SGEMM_512 verification and exit\n"
                   "  -h, --help      Show this help message and exit\n");
            return 0;
        }
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--self-test") == 0) self_test = 1;
    }
    if (init_vulkan_adreno() != 0) {
        fprintf(stderr, "vgpud: failed to initialize Vulkan 1.1+ compute device!\n");
        return 1;
    }
    fprintf(stderr, "[vgpud] Initialized %s (Vulkan %u.%u.%u, GMEM=%u KB, Compute QueueFamily=%u)\n",
            g_gpu_name, (g_api_ver >> 22), (g_api_ver >> 12) & 0x3ff, g_api_ver & 0xfff, g_gmem_kb, g_qfam);

    if (self_test) {
        // 1. SAXPY 1,048,576 float32 elements on Adreno 610!
        uint32_t N = 1048576;
        size_t bytes = (size_t)N * sizeof(float);
        float *A = malloc(bytes), *B = malloc(bytes), *C = malloc(bytes);
        for (uint32_t i = 0; i < N; i++) { A[i] = (float)(i % 100) * 0.5f; B[i] = 1.25f; }
        struct spv_buf spv1; build_spv_saxpy(&spv1);
        struct { uint32_t N; float alpha; } pc1 = { N, 3.0f };
        double ms1 = 0.0;
        int r1 = run_3buf_compute(spv1.w, spv1.n, A, bytes, B, bytes, C, bytes, &pc1, sizeof(pc1), (N + 63) / 64, 1, 1, &ms1);
        int ok1 = (r1 == 0);
        for (uint32_t i = 0; ok1 && i < N; i += 1021) {
            float exp = 3.0f * A[i] + B[i];
            if (C[i] - exp > 1e-3f || exp - C[i] > 1e-3f) ok1 = 0;
        }
        printf("SAXPY_1M: rc=%d ok=%d gpu_ms=%.2f ms (%.2f GFLOP/s)\n", r1, ok1, ms1, (2.0 * N) / (ms1 * 1e6));
        free(A); free(B); free(C);

        // 2. SGEMM 512x512 float32 Matrix Multiply (268.4M FLOPs) on Adreno 610!
        uint32_t M = 512;
        size_t mbytes = (size_t)M * (size_t)M * sizeof(float);
        float *MA = malloc(mbytes), *MB = malloc(mbytes), *MC = malloc(mbytes);
        for (uint32_t i = 0; i < M * M; i++) { MA[i] = (float)((i % 7) + 1) * 0.25f; MB[i] = (float)(((i * 3) % 5) + 1) * 0.25f; }
        struct spv_buf spv2; build_spv_sgemm(&spv2);
        double ms2 = 0.0;
        int r2 = run_3buf_compute(spv2.w, spv2.n, MA, mbytes, MB, mbytes, MC, mbytes, &M, sizeof(M), (M + 15) / 16, (M + 15) / 16, 1, &ms2);
        // Spot-check against CPU ground truth
        int ok2 = (r2 == 0);
        for (uint32_t row = 0; ok2 && row < M; row += 127) {
            for (uint32_t col = 0; ok2 && col < M; col += 131) {
                float ref = 0.0f;
                for (uint32_t k = 0; k < M; k++) ref += MA[row * M + k] * MB[k * M + col];
                float got = MC[row * M + col];
                if (got - ref > 1e-1f || ref - got > 1e-1f) ok2 = 0;
            }
        }
        printf("SGEMM_512: rc=%d ok=%d gpu_ms=%.2f ms (%.2f GFLOP/s)\n",
               r2, ok2, ms2, (2.0 * M * M * M) / (ms2 * 1e6));
        free(MA); free(MB); free(MC);

        // 3. Zero-Copy DMA-BUF Neural Dense Layer C = ReLU(A x B) (512x512, signed weights) on Adreno 610!
        int ok3 = 1;
        if (g_has_dmabuf_ext && g_has_dma_heap) {
            size_t offB = align4k(mbytes), offC = offB + align4k(mbytes), tot = offC + align4k(mbytes);
            int dfd = alloc_dma_buf(tot);
            ok3 = 0;
            if (dfd >= 0) {
                uint8_t *base = mmap(NULL, tot, PROT_READ | PROT_WRITE, MAP_SHARED, dfd, 0);
                if (base != MAP_FAILED) {
                    struct dma_buf_sync_data s_wr = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE };
                    (void)ioctl(dfd, DMA_BUF_IOCTL_SYNC, &s_wr);
                    float *DA = (float *)base;
                    float *DB = (float *)(base + offB);
                    float *DC = (float *)(base + offC);
                    for (uint32_t i = 0; i < M * M; i++) {
                        DA[i] = ((float)(i % 9) - 4.0f) * 0.25f;
                        DB[i] = ((float)((i * 5) % 7) - 3.0f) * 0.25f;
                        DC[i] = -999.0f;
                    }
                    struct spv_buf spv3; build_spv_sgemm_relu(&spv3);
                    double ms3 = 0.0;
                    int zc = 0;
                    int r3 = run_3buf_shared_fd(spv3.w, spv3.n, dfd, mbytes, mbytes, mbytes,
                                                &M, sizeof(M), (M + 15) / 16, (M + 15) / 16, 1, &ms3, &zc);
                    ok3 = (r3 == 0 && zc == 1);
                    int saw_zero = 0, saw_pos = 0;
                    for (uint32_t row = 0; ok3 && row < M; row += 67) {
                        for (uint32_t col = 0; ok3 && col < M; col += 71) {
                            float ref = 0.0f;
                            for (uint32_t k = 0; k < M; k++) ref += DA[row * M + k] * DB[k * M + col];
                            if (ref < 0.0f) { ref = 0.0f; saw_zero = 1; } else if (ref > 0.0f) saw_pos = 1;
                            float got = DC[row * M + col];
                            if (got - ref > 1e-1f || ref - got > 1e-1f) ok3 = 0;
                        }
                    }
                    if (!saw_zero || !saw_pos) ok3 = 0;
                    printf("DMABUF_ZERO_COPY_SGEMM_RELU_512: rc=%d zero_copy=%d ok=%d gpu_ms=%.2f ms (%.2f GFLOP/s)\n",
                           r3, zc, ok3, ms3, (2.0 * M * M * M) / (ms3 * 1e6));
                    munmap(base, tot);
                }
                close(dfd);
            }
        }
        return (ok1 && ok2 && ok3) ? 0 : 1;
    }

    char def_sock[256];
    if (!sock_path) {
        const char *tmp = getenv("TMPDIR");
        snprintf(def_sock, sizeof(def_sock), "%s/vroot-vgpu.sock", (tmp && tmp[0] == '/') ? tmp : "/tmp");
        sock_path = def_sock;
    }
    unlink(sock_path);
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);
    if (bind(sfd, (struct sockaddr *)&su, sizeof(su)) != 0 || listen(sfd, 16) != 0) {
        perror("vgpud bind/listen");
        return 1;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    fprintf(stderr, "[vgpud] Listening on %s\n", sock_path);
    while (!g_stop) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, client_thread_fn, (void *)(intptr_t)cfd) != 0) {
            handle_client(cfd);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }
    close(sfd);
    unlink(sock_path);
    return 0;
}
