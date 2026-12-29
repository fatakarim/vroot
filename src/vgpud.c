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
#include <poll.h>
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
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "vgpu_proto.h"
#include "vgpud_ckpt.h"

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
typedef struct { uint32_t constantID; uint32_t offset; size_t size; } VkSpecializationMapEntry;
typedef struct {
    uint32_t mapEntryCount; const VkSpecializationMapEntry *pMapEntries;
    size_t dataSize; const void *pData;
} VkSpecializationInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags srcAccessMask; VkFlags dstAccessMask; } VkMemoryBarrier;
typedef struct {
    uint32_t sType; const void *pNext; VkFlags srcAccessMask; VkFlags dstAccessMask;
    uint32_t srcQueueFamilyIndex; uint32_t dstQueueFamilyIndex;
    VkBuffer buffer; VkDeviceSize offset; VkDeviceSize size;
} VkBufferMemoryBarrier;
typedef struct { VkDeviceSize srcOffset; VkDeviceSize dstOffset; VkDeviceSize size; } VkBufferCopy;
typedef struct { char extensionName[256]; uint32_t specVersion; } VkExtensionProperties;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleTypes; } VkExternalMemoryBufferCreateInfo;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleType; int fd; } VkImportMemoryFdInfoKHR;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleType; void *pHostPointer; } VkImportMemoryHostPointerInfoEXT;
typedef struct { uint32_t sType; void *pNext; uint32_t memoryTypeBits; } VkMemoryFdPropertiesKHR;

#define VK_STYPE_EXTERNAL_MEMORY_BUFFER_CI      1000072008U
#define VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR      1000074000U
#define VK_STYPE_MEMORY_FD_PROPS_KHR            1000074001U
#define VK_STYPE_IMPORT_MEMORY_HOST_PTR_EXT     1000178000U
#define VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT        0x00000080U
#define VK_EXT_MEM_HANDLE_DMABUF_BIT            0x00000200U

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
    VkResult (*FlushMappedMemoryRanges)(VkDevice, uint32_t, const void *);
    VkResult (*InvalidateMappedMemoryRanges)(VkDevice, uint32_t, const void *);
    VkResult (*DeviceWaitIdle)(VkDevice);
    VkResult (*QueueWaitIdle)(VkQueue);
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
    VkResult (*ResetDescriptorPool)(VkDevice, VkDescriptorPool, VkFlags);
    VkResult (*AllocateDescriptorSets)(VkDevice, const VkDescriptorSetAllocateInfo *, VkDescriptorSet *);
    VkResult (*FreeDescriptorSets)(VkDevice, VkDescriptorPool, uint32_t, const VkDescriptorSet *);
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
    void (*CmdPipelineBarrier)(VkCommandBuffer, VkFlags, VkFlags, VkFlags, uint32_t, const VkMemoryBarrier *, uint32_t, const VkBufferMemoryBarrier *, uint32_t, const void *);
    void (*CmdCopyBuffer)(VkCommandBuffer, VkBuffer, VkBuffer, uint32_t, const VkBufferCopy *);
    void (*CmdFillBuffer)(VkCommandBuffer, VkBuffer, VkDeviceSize, VkDeviceSize, uint32_t);
    void (*CmdUpdateBuffer)(VkCommandBuffer, VkBuffer, VkDeviceSize, VkDeviceSize, const void *);
    VkResult (*QueueSubmit)(VkQueue, uint32_t, const VkSubmitInfo *, VkFence);
    VkResult (*CreateFence)(VkDevice, const VkFenceCreateInfo *, const void *, VkFence *);
    void (*DestroyFence)(VkDevice, VkFence, const void *);
    VkResult (*ResetFences)(VkDevice, uint32_t, const VkFence *);
    VkResult (*WaitForFences)(VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t);
    VkResult (*GetFenceStatus)(VkDevice, VkFence);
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
static int g_has_ext_mem_host = 0;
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
    int ret = -1;
    VkBuffer bufs[3] = {0};
    VkDeviceMemory mems[3] = {0};
    VkShaderModule sm = 0;
    VkDescriptorSetLayout dsl = 0;
    VkPipelineLayout pl = 0;
    VkPipeline pipe = 0;
    VkDescriptorPool dp = 0;
    VkCommandBuffer cb = NULL;
    VkFence fence = 0;
    size_t szs[3] = { szA, szB, szC };
    for (int i = 0; i < 3; i++) {
        if (create_host_buffer(szs[i], &bufs[i], &mems[i]) != 0) { ret = -1; goto cleanup; }
    }
    void *p = NULL;
    if (vk.MapMemory(g_dev, mems[0], 0, szA, 0, &p) != 0 || !p) { ret = -1; goto cleanup; }
    memcpy(p, inA, szA);
    vk.UnmapMemory(g_dev, mems[0]);
    p = NULL;
    if (vk.MapMemory(g_dev, mems[1], 0, szB, 0, &p) != 0 || !p) { ret = -1; goto cleanup; }
    memcpy(p, inB, szB);
    vk.UnmapMemory(g_dev, mems[1]);

    VkShaderModuleCreateInfo smci = { .sType = 16, .codeSize = spv_words * 4, .pCode = spv };
    if (vk.CreateShaderModule(g_dev, &smci, NULL, &sm) != 0) { ret = -2; goto cleanup; }

    VkDescriptorSetLayoutBinding bds[3];
    for (uint32_t i = 0; i < 3; i++) {
        bds[i] = (VkDescriptorSetLayoutBinding){ .binding = i, .descriptorType = 7 /* STORAGE_BUFFER */, .descriptorCount = 1, .stageFlags = 0x20 /* COMPUTE */ };
    }
    VkDescriptorSetLayoutCreateInfo dslci = { .sType = 32, .bindingCount = 3, .pBindings = bds };
    if (vk.CreateDescriptorSetLayout(g_dev, &dslci, NULL, &dsl) != 0) { ret = -2; goto cleanup; }

    VkPushConstantRange pcr = { .stageFlags = 0x20, .offset = 0, .size = pc_sz };
    VkPipelineLayoutCreateInfo plci = {
        .sType = 30, .setLayoutCount = 1, .pSetLayouts = &dsl,
        .pushConstantRangeCount = pc_sz ? 1 : 0, .pPushConstantRanges = pc_sz ? &pcr : NULL,
    };
    if (vk.CreatePipelineLayout(g_dev, &plci, NULL, &pl) != 0) { ret = -2; goto cleanup; }

    VkComputePipelineCreateInfo cpci = {
        .sType = 29,
        .stage = { .sType = 18, .stage = 0x20, .module = sm, .pName = "main" },
        .layout = pl, .basePipelineIndex = -1,
    };
    if (vk.CreateComputePipelines(g_dev, 0, 1, &cpci, NULL, &pipe) != 0) { ret = -3; goto cleanup; }

    VkDescriptorPoolSize dps = { .type = 7, .descriptorCount = 3 };
    VkDescriptorPoolCreateInfo dpci = { .sType = 33, .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &dps };
    if (vk.CreateDescriptorPool(g_dev, &dpci, NULL, &dp) != 0) { ret = -3; goto cleanup; }

    VkDescriptorSet ds = 0;
    VkDescriptorSetAllocateInfo dsai = { .sType = 34, .descriptorPool = dp, .descriptorSetCount = 1, .pSetLayouts = &dsl };
    if (vk.AllocateDescriptorSets(g_dev, &dsai, &ds) != 0) { ret = -3; goto cleanup; }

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

    VkCommandBufferAllocateInfo cbai = { .sType = 40, .commandPool = g_cmdpool, .level = 0, .commandBufferCount = 1 };
    if (vk.AllocateCommandBuffers(g_dev, &cbai, &cb) != 0 || !cb) { ret = -4; goto cleanup; }
    VkCommandBufferBeginInfo cbbi = { .sType = 42, .flags = 1 /* ONE_TIME_SUBMIT */ };
    if (vk.BeginCommandBuffer(cb, &cbbi) != 0) { ret = -4; goto cleanup; }
    vk.CmdBindPipeline(cb, 1 /* COMPUTE */, pipe);
    vk.CmdBindDescriptorSets(cb, 1, pl, 0, 1, &ds, 0, NULL);
    if (pc_sz) vk.CmdPushConstants(cb, pl, 0x20, 0, pc_sz, pc_data);
    vk.CmdDispatch(cb, gx, gy, gz);
    if (vk.EndCommandBuffer(cb) != 0) { ret = -4; goto cleanup; }

    VkFenceCreateInfo fci = { .sType = 8 };
    if (vk.CreateFence(g_dev, &fci, NULL, &fence) != 0) { ret = -4; goto cleanup; }

    VkSubmitInfo si = { .sType = 4, .commandBufferCount = 1, .pCommandBuffers = &cb };
    double t0 = now_ms();
    VkResult sr = vk.QueueSubmit(g_queue, 1, &si, fence);
    if (sr == 0) sr = vk.WaitForFences(g_dev, 1, &fence, 1, 10000000000ULL);
    double t1 = now_ms();
    if (gpu_ms_out) *gpu_ms_out = t1 - t0;

    if (sr == 0) {
        p = NULL;
        if (vk.MapMemory(g_dev, mems[2], 0, szC, 0, &p) == 0 && p) {
            memcpy(outC, p, szC);
            vk.UnmapMemory(g_dev, mems[2]);
            ret = 0;
        } else {
            ret = -4;
        }
    } else {
        ret = -4;
    }

cleanup:
    if (fence) vk.DestroyFence(g_dev, fence, NULL);
    if (cb) vk.FreeCommandBuffers(g_dev, g_cmdpool, 1, &cb);
    if (dp) vk.DestroyDescriptorPool(g_dev, dp, NULL);
    if (pipe) vk.DestroyPipeline(g_dev, pipe, NULL);
    if (pl) vk.DestroyPipelineLayout(g_dev, pl, NULL);
    if (dsl) vk.DestroyDescriptorSetLayout(g_dev, dsl, NULL);
    if (sm) vk.DestroyShaderModule(g_dev, sm, NULL);
    for (int i = 0; i < 3; i++) {
        if (bufs[i]) vk.DestroyBuffer(g_dev, bufs[i], NULL);
        if (mems[i]) vk.FreeMemory(g_dev, mems[i], NULL);
    }
    return ret;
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
    if (szA > SIZE_MAX - 4095U || szB > SIZE_MAX - 4095U || szC > SIZE_MAX - 4095U) return -1;
    size_t offB = align4k(szA);
    size_t offC = 0, total = 0;
    if (__builtin_add_overflow(offB, align4k(szB), &offC)) return -1;
    if (__builtin_add_overflow(offC, align4k(szC), &total)) return -1;
    struct stat st;
    if (fstat(shm_fd, &st) != 0 || (size_t)st.st_size < total) return -1;

    if (used_dmabuf_out) *used_dmabuf_out = 0;
    if (g_has_dmabuf_ext &&
        run_3buf_dmabuf_zero_copy(spv, spv_words, shm_fd, total, szA, offB, szB, offC, szC,
                                  pc_data, pc_sz, gx, gy, gz, gpu_ms_out) == 0) {
        if (used_dmabuf_out) *used_dmabuf_out = 1;
        return 0;
    }
    // C-15: Require F_SEAL_SHRINK on guest-supplied shm_fd before mmap so guest cannot ftruncate -> SIGBUS!
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
    int seals = fcntl(shm_fd, F_GET_SEALS);
    if (seals < 0 || !(seals & F_SEAL_SHRINK)) return -2;
    // Fallback for plain memfd (still zero Unix-socket copy!)
    uint8_t *base = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (base == MAP_FAILED) return -2;
    int rc = run_3buf_compute(spv, spv_words, base, szA, base + offB, szB, base + offC, szC,
                              pc_data, pc_sz, gx, gy, gz, gpu_ms_out);
    munmap(base, total);
    return rc;
}

static uint32_t g_max_bound_sets    = 4U;   // Clamped to host limits.maxBoundDescriptorSets (<= 32)
static uint32_t g_max_push_const_sz = 128U; // Clamped to host limits.maxPushConstantsSize (<= 256)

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
    LOAD_VK(FlushMappedMemoryRanges); LOAD_VK(InvalidateMappedMemoryRanges);
    LOAD_VK(DeviceWaitIdle); LOAD_VK(QueueWaitIdle);
    LOAD_VK(CreateShaderModule); LOAD_VK(DestroyShaderModule);
    LOAD_VK(CreateDescriptorSetLayout); LOAD_VK(DestroyDescriptorSetLayout);
    LOAD_VK(CreatePipelineLayout); LOAD_VK(DestroyPipelineLayout);
    LOAD_VK(CreateComputePipelines); LOAD_VK(DestroyPipeline);
    LOAD_VK(CreateDescriptorPool); LOAD_VK(DestroyDescriptorPool); LOAD_VK(ResetDescriptorPool);
    LOAD_VK(AllocateDescriptorSets); LOAD_VK(FreeDescriptorSets); LOAD_VK(UpdateDescriptorSets);
    LOAD_VK(CreateCommandPool); LOAD_VK(DestroyCommandPool);
    LOAD_VK(AllocateCommandBuffers); LOAD_VK(FreeCommandBuffers);
    LOAD_VK(BeginCommandBuffer); LOAD_VK(EndCommandBuffer);
    LOAD_VK(CmdBindPipeline); LOAD_VK(CmdBindDescriptorSets);
    LOAD_VK(CmdPushConstants); LOAD_VK(CmdDispatch);
    LOAD_VK(CmdPipelineBarrier); LOAD_VK(CmdCopyBuffer); LOAD_VK(CmdFillBuffer); LOAD_VK(CmdUpdateBuffer);
    LOAD_VK(QueueSubmit); LOAD_VK(CreateFence); LOAD_VK(DestroyFence);
    LOAD_VK(ResetFences); LOAD_VK(WaitForFences); LOAD_VK(GetFenceStatus);
#undef LOAD_VK

    // Target highest supported host Vulkan version up to 1.3 (falls back cleanly to 1.1 on older drivers)
    uint32_t target_api = (1U << 22) | (1U << 12);
    VkResult (*enum_inst_ver)(uint32_t *) = (VkResult (*)(uint32_t *))dlsym(lib, "vkEnumerateInstanceVersion");
    if (enum_inst_ver) {
        uint32_t iv = 0;
        if (enum_inst_ver(&iv) == 0 && iv >= ((1U << 22) | (2U << 12))) {
            uint32_t v13 = (1U << 22) | (3U << 12);
            target_api = (iv >= v13) ? v13 : iv;
        }
    }
    VkApplicationInfo app = { .sType = 0, .pApplicationName = "vroot-vgpud", .apiVersion = target_api };
    VkInstanceCreateInfo ici = { .sType = 1, .pApplicationInfo = &app };
    if (vk.CreateInstance(&ici, NULL, &g_inst) != 0) {
        if (target_api != ((1U << 22) | (1U << 12))) {
            app.apiVersion = (1U << 22) | (1U << 12);
            if (vk.CreateInstance(&ici, NULL, &g_inst) != 0) {
                dlclose(lib);
                return -1;
            }
        } else {
            dlclose(lib);
            return -1;
        }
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
    {
        struct {
            uint32_t api_ver, drv_ver, vendor_id, device_id, device_type;
            char device_name[256];
            uint8_t uuid[16];
            struct {
                uint32_t d1, d2, d3, cube, layers, texel, ubo, sbo;
                uint32_t max_push_const_sz, max_mem_allocs, max_sampler_allocs;
                uint64_t buf_img_gran, sparse_addr_sz;
                uint32_t max_bound_desc_sets;
            } limits;
            uint8_t _tail[640];
        } pprops;
        memset(&pprops, 0, sizeof(pprops));
        vk.GetPhysicalDeviceProperties(g_phys, &pprops);
        if (pprops.limits.max_bound_desc_sets >= 4U && pprops.limits.max_bound_desc_sets <= 1024U) {
            uint32_t mb = pprops.limits.max_bound_desc_sets;
            g_max_bound_sets = (mb > 32U) ? 32U : mb;
        }
        if (pprops.limits.max_push_const_sz >= 128U && pprops.limits.max_push_const_sz <= 4096U) {
            uint32_t mp = pprops.limits.max_push_const_sz;
            g_max_push_const_sz = (mp > 256U) ? 256U : mp;
        }
    }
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
    const char *force_sw = getenv("VGPU_FORCE_SW");
    int want_sw = (force_sw && force_sw[0] == '1');
    const char *turnip_icd = "/data/data/com.termux/files/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json";
    const char *lvp_icd = "/data/data/com.termux/files/usr/share/vulkan/icd.d/lvp_icd.aarch64.json";
    if (want_sw) {
        if (access(lvp_icd, R_OK) == 0) {
            setenv("VK_DRIVER_FILES", lvp_icd, 1);
            setenv("VK_ICD_FILENAMES", lvp_icd, 1);
        }
    } else if (access("/dev/kgsl-3d0", R_OK | W_OK) == 0 && access(turnip_icd, R_OK) == 0) {
        setenv("VK_ICD_FILENAMES", turnip_icd, 0);
        setenv("TU_DEBUG", "noconform", 0);
    }

    static const char *const loaders[] = {
        "/data/data/com.termux/files/usr/lib/libvulkan.so",
        "/system/lib64/libvulkan.so",
        "libvulkan.so.1",
        "libvulkan.so",
    };
    static void *g_vk_lib = NULL;
    void *lib = NULL;
    const char *used_loader = NULL;
    // Pass 1: Require real hardware GPU (skips Termux llvmpipe on Mali/Xclipse -> loads /system/lib64/libvulkan.so!)
    if (!want_sw) {
        for (size_t i = 0; i < sizeof(loaders) / sizeof(loaders[0]); i++) {
            if (try_open_vk_loader(loaders[i], 1, &lib) == 0) {
                used_loader = loaders[i];
                break;
            }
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
                else if (strcmp(exts[i].extensionName, "VK_EXT_external_memory_host") == 0) g_has_ext_mem_host = 1;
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
    if (vk.CreateDevice(g_phys, &dci, NULL, &g_dev) != 0) goto fail;
    vk.GetDeviceQueue(g_dev, g_qfam, 0, &g_queue);
    if (dev_ext_cnt == 3U) {
        *(void **)(&vk.GetMemoryFdPropertiesKHR) = vk.GetDeviceProcAddr(g_dev, "vkGetMemoryFdPropertiesKHR");
        if (vk.GetMemoryFdPropertiesKHR) g_has_dmabuf_ext = 1;
    }
    int probe_dmabuf = alloc_dma_buf(4096);
    if (probe_dmabuf >= 0) { g_has_dma_heap = 1; close(probe_dmabuf); }

    VkCommandPoolCreateInfo cpci = { .sType = 39, .flags = 0x2 /* RESET */, .queueFamilyIndex = g_qfam };
    if (vk.CreateCommandPool(g_dev, &cpci, NULL, &g_cmdpool) != 0) goto fail;

    // Also query KGSL GMEM size if /dev/kgsl-3d0 is accessible
    int kfd = open("/dev/kgsl-3d0", O_RDWR);
    if (kfd >= 0) {
        struct { uint32_t dev_id, chip_id, mmu; uint64_t gmem_base; uint32_t gpu_id; size_t gmem_sz; } ki;
        struct { uint32_t type; uint32_t pad; void *val; size_t sz; } gp = { 1, 0, &ki, sizeof(ki) };
        if (ioctl(kfd, _IOWR(0x09, 0x02, gp), &gp) == 0) g_gmem_kb = (uint32_t)(ki.gmem_sz / 1024);
        close(kfd);
    }
    if (g_vk_lib && g_vk_lib != lib) dlclose(g_vk_lib);
    g_vk_lib = lib;
    return 0;

fail:
    if (g_cmdpool && g_dev && vk.DestroyCommandPool) {
        vk.DestroyCommandPool(g_dev, g_cmdpool, NULL);
        g_cmdpool = 0;
    }
    if (g_dev && vk.DestroyDevice) {
        vk.DestroyDevice(g_dev, NULL);
        g_dev = 0;
    }
    if (g_inst && vk.DestroyInstance) {
        vk.DestroyInstance(g_inst, NULL);
        g_inst = 0;
    }
    if (lib) dlclose(lib);
    return -1;
}

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0 && errno == EINTR) continue;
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
        if (w < 0 && errno == EINTR) continue;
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
    ssize_t n;
    do {
        n = sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(*resp) ? 0 : -1;
}

static int recv_req_opt_fd(int sock, struct vgpu_req *req, int *fd_out) {
    *fd_out = -1;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    struct iovec iov = { .iov_base = req, .iov_len = sizeof(*req) };
    // Sized for up to 4 FDs so an adversarial peer sending >1 FD is caught and
    // every extra FD is explicitly closed (in addition to MSG_CTRUNC rejection).
    char cbuf[CMSG_SPACE(sizeof(int) * 4)];
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n;
    do {
        n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return -1;

    // Issue #9 M-01 + L-02: Harvest ALL delivered SCM_RIGHTS FDs immediately after recvmsg()
    // BEFORE read_exact() so a truncated header can never leak a kernel-installed FD!
    int got_fd = -1;
    int fd_count = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            size_t payload = cm->cmsg_len - CMSG_LEN(0);
            size_t nfds = payload / sizeof(int);
            const unsigned char *data = CMSG_DATA(cm);
            for (size_t i = 0; i < nfds; i++) {
                int f = -1;
                memcpy(&f, data + i * sizeof(int), sizeof(int));
                if (f < 0) continue;
                fd_count++;
                if (got_fd < 0) got_fd = f;
                else close(f);
            }
        }
    }
    if ((msg.msg_flags & MSG_CTRUNC) || fd_count > 1) {
        if (got_fd >= 0) close(got_fd);
        errno = EINVAL;
        return -1;
    }

    size_t got = (size_t)n;
    if (got < sizeof(*req) && read_exact(sock, ((uint8_t *)req) + got, sizeof(*req) - got) != 0) {
        if (got_fd >= 0) close(got_fd);
        return -1;
    }
    *fd_out = got_fd;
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

static int vgpu_create_shm_fd(size_t size) {
    int fd = -1;
#ifdef __NR_memfd_create
    // Use MFD_ALLOW_SEALING and seal SHRINK|GROW|SEAL so a malicious guest
    // calling ftruncate(fd, 0) cannot SIGBUS-crash vgpud. Fail closed if unavailable.
    fd = (int)syscall(__NR_memfd_create, "vgpu_mem", 0x0003u /* MFD_CLOEXEC | MFD_ALLOW_SEALING */);
#endif
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)size) != 0) {
        close(fd);
        return -1;
    }
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL   0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW   0x0004
#endif
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

#define VGPU_TRACE_DEFAULT_MAX_BYTES (16ULL * 1024ULL * 1024ULL)
#define VGPU_TRACE_HARD_MAX_BYTES    (256ULL * 1024ULL * 1024ULL)

struct vgpu_trace_rec {
    uint64_t seq;
    uint64_t ts_ns;
    uint64_t dur_us;
    uint64_t slab_alloc_us;
    uint64_t sync_us;
    uint64_t vk_exec_us;
    uint64_t fence_wait_us;
    uint64_t alloc_bytes;
    uint64_t sync_bytes;
    uint32_t session_id;
    uint32_t opcode;
    uint32_t req_bytes;
    uint32_t resp_bytes;
    int32_t  status;
    uint32_t sync_ops;
    uint32_t cmd_cnt;
    uint8_t  alloc_path;
    uint8_t  alloc_reused;
    uint8_t  sent_fd;
};

static int g_trace_enabled = 0;
static int g_trace_fd = -1;
static uint64_t g_trace_max_bytes = VGPU_TRACE_DEFAULT_MAX_BYTES;
static uint64_t g_trace_written = 0;
static uint64_t g_trace_seq = 0;
static uint64_t g_trace_dropped = 0;
static pthread_mutex_t g_trace_mu = PTHREAD_MUTEX_INITIALIZER;
static __thread struct vgpu_trace_rec *tls_trace_rec = NULL;

static uint64_t vgpu_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const char *vgpu_vk_op_name(uint32_t op) {
    switch (op) {
        case VGPU_VK_OP_HELLO:                   return "HELLO";
        case VGPU_VK_OP_CREATE_INSTANCE:         return "CREATE_INSTANCE";
        case VGPU_VK_OP_DESTROY_INSTANCE:        return "DESTROY_INSTANCE";
        case VGPU_VK_OP_ENUM_PHYS_DEVS:          return "ENUM_PHYS_DEVS";
        case VGPU_VK_OP_GET_PHYS_PROPS:          return "GET_PHYS_PROPS";
        case VGPU_VK_OP_GET_PHYS_FEATURES:       return "GET_PHYS_FEATURES";
        case VGPU_VK_OP_GET_PHYS_MEM_PROPS:      return "GET_PHYS_MEM_PROPS";
        case VGPU_VK_OP_GET_PHYS_QUEUE_FAMS:     return "GET_PHYS_QUEUE_FAMS";
        case VGPU_VK_OP_ENUM_DEV_EXTS:           return "ENUM_DEV_EXTS";
        case VGPU_VK_OP_GET_PHYS_FORMAT_PROPS:   return "GET_PHYS_FORMAT_PROPS";
        case VGPU_VK_OP_CREATE_DEVICE:           return "CREATE_DEVICE";
        case VGPU_VK_OP_DESTROY_DEVICE:          return "DESTROY_DEVICE";
        case VGPU_VK_OP_GET_DEVICE_QUEUE:        return "GET_DEVICE_QUEUE";
        case VGPU_VK_OP_CREATE_BUFFER:           return "CREATE_BUFFER";
        case VGPU_VK_OP_DESTROY_BUFFER:          return "DESTROY_BUFFER";
        case VGPU_VK_OP_GET_BUFFER_MEM_REQ:      return "GET_BUFFER_MEM_REQ";
        case VGPU_VK_OP_ALLOCATE_MEMORY:         return "ALLOCATE_MEMORY";
        case VGPU_VK_OP_FREE_MEMORY:             return "FREE_MEMORY";
        case VGPU_VK_OP_BIND_BUFFER_MEMORY:      return "BIND_BUFFER_MEMORY";
        case VGPU_VK_OP_FLUSH_MEMORY:            return "FLUSH_MEMORY";
        case VGPU_VK_OP_INVALIDATE_MEMORY:       return "INVALIDATE_MEMORY";
        case VGPU_VK_OP_DEVICE_WAIT_IDLE:        return "DEVICE_WAIT_IDLE";
        case VGPU_VK_OP_QUEUE_WAIT_IDLE:         return "QUEUE_WAIT_IDLE";
        case VGPU_VK_OP_MEM_SYNC_CTRL:           return "MEM_SYNC_CTRL";
        case VGPU_VK_OP_CREATE_BUFFER_EX:        return "CREATE_BUFFER_EX";
        case VGPU_VK_OP_CREATE_SHADER_MODULE:    return "CREATE_SHADER_MODULE";
        case VGPU_VK_OP_DESTROY_SHADER_MODULE:   return "DESTROY_SHADER_MODULE";
        case VGPU_VK_OP_CREATE_DESC_SET_LAYOUT:  return "CREATE_DESC_SET_LAYOUT";
        case VGPU_VK_OP_DESTROY_DESC_SET_LAYOUT: return "DESTROY_DESC_SET_LAYOUT";
        case VGPU_VK_OP_CREATE_PIPELINE_LAYOUT:  return "CREATE_PIPELINE_LAYOUT";
        case VGPU_VK_OP_DESTROY_PIPELINE_LAYOUT: return "DESTROY_PIPELINE_LAYOUT";
        case VGPU_VK_OP_CREATE_COMPUTE_PIPELINE: return "CREATE_COMPUTE_PIPELINE";
        case VGPU_VK_OP_DESTROY_PIPELINE:        return "DESTROY_PIPELINE";
        case VGPU_VK_OP_CREATE_DESC_POOL:        return "CREATE_DESC_POOL";
        case VGPU_VK_OP_DESTROY_DESC_POOL:       return "DESTROY_DESC_POOL";
        case VGPU_VK_OP_RESET_DESC_POOL:         return "RESET_DESC_POOL";
        case VGPU_VK_OP_ALLOC_DESC_SETS:         return "ALLOC_DESC_SETS";
        case VGPU_VK_OP_FREE_DESC_SETS:          return "FREE_DESC_SETS";
        case VGPU_VK_OP_UPDATE_DESC_SETS:        return "UPDATE_DESC_SETS";
        case VGPU_VK_OP_CREATE_FENCE:            return "CREATE_FENCE";
        case VGPU_VK_OP_DESTROY_FENCE:           return "DESTROY_FENCE";
        case VGPU_VK_OP_RESET_FENCES:            return "RESET_FENCES";
        case VGPU_VK_OP_WAIT_FOR_FENCES:         return "WAIT_FOR_FENCES";
        case VGPU_VK_OP_GET_FENCE_STATUS:        return "GET_FENCE_STATUS";
        case VGPU_VK_OP_QUEUE_SUBMIT:            return "QUEUE_SUBMIT";
        case VGPU_VK_OP_ATTACH_SESSION:          return "ATTACH_SESSION";
        case VGPU_VK_OP_REBIND_MEM_FD:           return "REBIND_MEM_FD";
        default:                                 return "UNKNOWN";
    }
}

static void vgpu_trace_write_raw(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static int vgpu_trace_open(const char *path, uint64_t max_bytes) {
    if (!path || !path[0]) return 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    char safe_name[256];
    size_t sp = 0;
    for (size_t i = 0; g_gpu_name[i] && sp + 2 < sizeof(safe_name); i++) {
        unsigned char ch = (unsigned char)g_gpu_name[i];
        if (ch == '"' || ch == '\\') { safe_name[sp++] = '\\'; safe_name[sp++] = (char)ch; }
        else if (ch >= 0x20 && ch < 0x7f) safe_name[sp++] = (char)ch;
    }
    safe_name[sp] = '\0';
    uint64_t cap = (max_bytes > 0) ? max_bytes : VGPU_TRACE_DEFAULT_MAX_BYTES;
    if (cap > VGPU_TRACE_HARD_MAX_BYTES) cap = VGPU_TRACE_HARD_MAX_BYTES;
    char hdr_line[512];
    int n = snprintf(
        hdr_line, sizeof(hdr_line),
        "{\"type\":\"meta\",\"gpu\":\"%s\",\"vulkan\":\"%u.%u.%u\",\"dmabuf_zero_copy\":%d,\"max_bytes\":%llu}\n",
        safe_name, (g_api_ver >> 22), (g_api_ver >> 12) & 0x3ffU, g_api_ver & 0xfffU,
        (g_has_dmabuf_ext && g_has_dma_heap) ? 1 : 0, (unsigned long long)cap
    );
    if (n > 0 && (size_t)n < sizeof(hdr_line)) {
        vgpu_trace_write_raw(fd, hdr_line, (size_t)n);
        g_trace_written = (uint64_t)n;
    } else {
        g_trace_written = 0;
    }
    g_trace_max_bytes = cap;
    g_trace_seq = 0;
    g_trace_dropped = 0;
    g_trace_fd = fd;
    g_trace_enabled = 1;
    return 0;
}

static void vgpu_trace_emit(const struct vgpu_trace_rec *r) {
    if (!__builtin_expect(g_trace_enabled, 0) || !r) return;
    char line[640];
    pthread_mutex_lock(&g_trace_mu);
    if (g_trace_fd >= 0) {
        uint64_t seq = ++g_trace_seq;
        int fn = snprintf(
            line, sizeof(line),
            "{\"type\":\"rpc\",\"seq\":%llu,\"ts_ns\":%llu,\"sid\":%u,\"op\":\"%s\",\"op_hex\":\"0x%04x\","
            "\"req_b\":%u,\"resp_b\":%u,\"status\":%d,\"dur_us\":%llu,"
            "\"slab_alloc_us\":%llu,\"sync_us\":%llu,\"vk_exec_us\":%llu,\"fence_wait_us\":%llu,"
            "\"alloc_b\":%llu,\"alloc_path\":%u,\"alloc_reused\":%u,"
            "\"sync_ops\":%u,\"sync_b\":%llu,\"cmd_cnt\":%u,\"sent_fd\":%u}\n",
            (unsigned long long)seq,
            (unsigned long long)r->ts_ns, r->session_id,
            vgpu_vk_op_name(r->opcode), r->opcode,
            r->req_bytes, r->resp_bytes, r->status, (unsigned long long)r->dur_us,
            (unsigned long long)r->slab_alloc_us, (unsigned long long)r->sync_us,
            (unsigned long long)r->vk_exec_us, (unsigned long long)r->fence_wait_us,
            (unsigned long long)r->alloc_bytes, (unsigned)r->alloc_path, (unsigned)r->alloc_reused,
            r->sync_ops, (unsigned long long)r->sync_bytes, r->cmd_cnt, (unsigned)r->sent_fd
        );
        if (fn > 0 && (size_t)fn < sizeof(line) &&
            g_trace_written + (uint64_t)fn <= g_trace_max_bytes) {
            vgpu_trace_write_raw(g_trace_fd, line, (size_t)fn);
            g_trace_written += (uint64_t)fn;
        } else {
            g_trace_dropped++;
        }
    }
    pthread_mutex_unlock(&g_trace_mu);
}

static void vgpu_trace_close(void) {
    pthread_mutex_lock(&g_trace_mu);
    if (g_trace_fd >= 0) {
        char sum_line[256];
        int n = snprintf(
            sum_line, sizeof(sum_line),
            "{\"type\":\"summary\",\"total_rpcs\":%llu,\"dropped\":%llu,\"written_bytes\":%llu}\n",
            (unsigned long long)g_trace_seq,
            (unsigned long long)g_trace_dropped,
            (unsigned long long)g_trace_written
        );
        if (n > 0 && (size_t)n < sizeof(sum_line)) {
            vgpu_trace_write_raw(g_trace_fd, sum_line, (size_t)n);
        }
        close(g_trace_fd);
        g_trace_fd = -1;
    }
    g_trace_enabled = 0;
    pthread_mutex_unlock(&g_trace_mu);
}

static int vgpu_vk_send_fd(int cfd, uint32_t opcode, int32_t status,
                           const void *payload, uint32_t plen, int fd_to_send) {
    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
        tls_trace_rec->resp_bytes += (uint32_t)sizeof(struct vgpu_vk_hdr) + plen;
        tls_trace_rec->status = status;
        if (fd_to_send >= 0) tls_trace_rec->sent_fd = 1;
    }
    struct vgpu_vk_hdr rh = {
        .magic = VGPU_VK_MAGIC,
        .opcode = opcode,
        .payload_len = plen,
        .status = status,
    };
    if (fd_to_send < 0) {
        if (write_exact(cfd, &rh, sizeof(rh)) != 0) return -1;
        if (plen > 0 && payload && write_exact(cfd, payload, plen) != 0) return -1;
        return 0;
    }

    struct iovec iov[2];
    int iovcnt = 1;
    iov[0].iov_base = &rh;
    iov[0].iov_len = sizeof(rh);
    if (payload && plen > 0) {
        iov[1].iov_base = (void *)payload;
        iov[1].iov_len = plen;
        iovcnt = 2;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = (size_t)iovcnt;

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } u;
    memset(&u, 0, sizeof(u));
    msg.msg_control = u.buf;
    msg.msg_controllen = sizeof(u.buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    ssize_t n;
    do {
        n = sendmsg(cfd, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return -1;

    size_t sent = (size_t)n;
    size_t total = sizeof(rh) + (size_t)plen;
    while (sent < total) {
        const uint8_t *ptr;
        size_t rem;
        if (sent < sizeof(rh)) {
            ptr = ((const uint8_t *)&rh) + sent;
            rem = sizeof(rh) - sent;
        } else {
            ptr = ((const uint8_t *)payload) + (sent - sizeof(rh));
            rem = total - sent;
        }
        ssize_t w;
        do {
            w = send(cfd, ptr, rem, MSG_NOSIGNAL);
        } while (w < 0 && errno == EINTR);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int vgpu_vk_send(int cfd, uint32_t opcode, int32_t status, const void *payload, uint32_t plen) {
    return vgpu_vk_send_fd(cfd, opcode, status, payload, plen, -1);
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

#define VGPU_SESS_MAX_DEVS        8
#define VGPU_SESS_MAX_BUFS        2048
#define VGPU_SESS_MAX_MEMS        2048
#define VGPU_SESS_MAX_SHADERS     2048
#define VGPU_SESS_MAX_DSLS        1024
#define VGPU_SESS_MAX_PIPE_LAY    1024
#define VGPU_SESS_MAX_PIPES       2048
#define VGPU_SESS_MAX_DESC_POOLS  256
#define VGPU_SESS_MAX_DESC_SETS   2048
#define VGPU_SESS_MAX_FENCES      512
#define VGPU_SESS_MAX_PENDING_CBS 128
#define VGPU_CB_TRACK_RANGES      64
#define VGPU_DS_TRACK_MAX         16

#define VGPU_ACCESS_READ         (1U << 0)
#define VGPU_ACCESS_WRITE        (1U << 1)
#define VGPU_ACCESS_RW           (VGPU_ACCESS_READ | VGPU_ACCESS_WRITE)
#define VGPU_ACCESS_OVERWRITE    (1U << 2)
#define VGPU_SPV_MAX_ACCESS_ENTS 64U

#define VGPU_SLAB_POOL_MAX_PER_DEV    16
#define VGPU_SLAB_POOL_MAX_SLAB_BYTES (16ULL * 1024ULL * 1024ULL)
#define VGPU_SLAB_POOL_MAX_LIVE_FDS   64U
#define VGPU_SLAB_POOL_MAX_BYTES      (64ULL * 1024ULL * 1024ULL)

struct vgpu_mem_range {
    uint64_t mem_id;
    uint64_t offset;
    uint64_t size;
    uint8_t  access;
};

struct vgpu_ds_binding {
    uint64_t buf_id;
    uint64_t offset;
    uint64_t range;
    uint32_t binding;
    uint32_t elem;
    uint8_t  whole_size;
    uint8_t  descriptor_type;
};

struct vgpu_spv_binding_access {
    uint32_t set;
    uint32_t binding;
    uint8_t  access;
};

struct vgpu_pipe_access_map {
    uint8_t  conservative;
    uint32_t count;
    struct vgpu_spv_binding_access ents[VGPU_SPV_MAX_ACCESS_ENTS];
};

struct vgpu_slab_pool_ent {
    int            in_use;
    uint64_t       last_used_seq;
    VkDeviceMemory mem;
    VkDeviceSize   vk_alloc_sz;
    size_t         mapped_sz;
    uint64_t       charged_bytes;
    int            shm_fd;
    void          *host_shm_ptr;
    void          *gpu_mapped_ptr;
    uint32_t       mem_type_idx;
    uint32_t       mem_flags;
    uint8_t        is_coherent;
};

#define VGPU_DSL_MAX_BINDINGS     64
#define VGPU_PL_MAX_SETS          32
#define VGPU_PL_MAX_PCRS          32

struct vgpu_dsl_schema_ent {
    uint32_t binding;
    uint32_t descriptor_type;
    uint32_t descriptor_count;
};

struct vgpu_sess_dsl_meta {
    uint32_t count;
    struct vgpu_dsl_schema_ent ents[VGPU_DSL_MAX_BINDINGS];
};

struct vgpu_pl_pcr {
    uint32_t stage_flags;
    uint32_t offset;
    uint32_t size;
};

struct vgpu_sess_pl_meta {
    uint32_t set_count;
    uint32_t pcr_count;
    uint64_t dsl_ids[VGPU_PL_MAX_SETS];
    struct vgpu_pl_pcr pcrs[VGPU_PL_MAX_PCRS];
};

struct vgpu_sess_ds_meta {
    uint64_t dsl_id;
    uint32_t count;
    uint8_t  overflow;
    struct vgpu_ds_binding ents[VGPU_DS_TRACK_MAX];
};

#define VGPU_SESS_STATE_ACTIVE        1
#define VGPU_SESS_STATE_STAGED_REPLAY 2

struct vgpu_shader_meta {
    uint32_t  flags;
    uint32_t  code_size;
    uint32_t *code;
    struct vgpu_pipe_access_map access_map;
};

struct vgpu_dsl_meta {
    uint32_t binding_count;
    uint32_t flags;
    struct vgpu_vk_dsl_binding *bindings;
};

struct vgpu_pipe_layout_meta {
    uint32_t flags;
    uint32_t set_layout_count;
    uint64_t set_layout_ids[VGPU_CKPT_MAX_PL_SETS];
    uint32_t push_const_range_count;
    struct vgpu_vk_push_const_range push_ranges[VGPU_CKPT_MAX_PL_PCR];
};

struct vgpu_pipeline_meta {
    uint64_t shader_id;
    uint64_t layout_id;
    uint32_t flags;
    uint32_t stage_flags;
    uint32_t spec_map_count;
    uint32_t spec_data_size;
    char     entry_name[64];
    struct vgpu_vk_spec_map_entry *spec_map;
    uint8_t *spec_data;
    struct vgpu_pipe_access_map access_map;
};

struct vgpu_desc_pool_meta {
    uint32_t flags;
    uint32_t max_sets;
    uint32_t pool_size_count;
    struct vgpu_vk_desc_pool_size pool_sizes[VGPU_CKPT_MAX_POOL_SIZES];
};

struct vgpu_desc_set_meta {
    uint64_t dsl_id;
    uint32_t write_count;
    uint32_t write_cap;
    struct vgpu_ckpt_desc_write_rec *writes;
};

struct vgpu_sess_dev {
    int in_use;
    uint64_t id;
    VkDevice dev;
    VkQueue queue;
    VkCommandPool replay_pool;
    uint32_t host_qfam;
    uint32_t guest_qfam;
    uint32_t queue_count;
    uint32_t dev_flags;
    uint32_t ext_count;
    uint32_t ext_bytes;
    char    *ext_blob;
    uint32_t pending_cb_count;
    VkCommandBuffer pending_cbs[VGPU_SESS_MAX_PENDING_CBS];
    uint64_t pending_fence_ids[VGPU_SESS_MAX_PENDING_CBS];
    uint32_t pending_range_counts[VGPU_SESS_MAX_PENDING_CBS];
    uint8_t  pending_range_overflow[VGPU_SESS_MAX_PENDING_CBS];
    struct vgpu_mem_range pending_ranges[VGPU_SESS_MAX_PENDING_CBS][VGPU_CB_TRACK_RANGES];
    struct vgpu_slab_pool_ent slab_pool[VGPU_SLAB_POOL_MAX_PER_DEV];
    uint32_t slab_pool_count;
    int destroying;
};

struct vgpu_sess_buf {
    int in_use;
    uint64_t id;
    uint64_t dev_id;
    VkBuffer buf;
    VkDeviceSize size;
    uint64_t mem_id;
    uint64_t mem_offset;
    uint8_t  ever_bound;
    uint32_t usage;
    uint32_t sharing_mode;
    uint32_t flags;
};

struct vgpu_sess_mem {
    int in_use;
    uint64_t id;
    uint64_t dev_id;
    VkDeviceMemory mem;
    VkDeviceSize alloc_sz;
    VkDeviceSize vk_alloc_sz;
    uint64_t charged_bytes;
    size_t mapped_sz;
    int shm_fd;
    void *host_shm_ptr;
    void *gpu_mapped_ptr;
    uint32_t mem_flags;
    uint32_t mem_type_idx;
    int is_dmabuf;
    uint64_t map_offset;
    uint64_t map_size;
    uint64_t host_dirty_off;
    uint64_t host_dirty_end;
    uint64_t gpu_dirty_off;
    uint64_t gpu_dirty_end;
    uint8_t  is_coherent;
    uint8_t  guest_mapped;
    uint8_t  host_dirty;
    uint8_t  gpu_dirty;
    uint8_t  dmabuf_cpu_synced;
    uint8_t  pool_fd_held;
};

struct vgpu_sess_obj {
    int in_use;
    int alive;          /* 1 = live guest handle; 0 = destroyed by guest, retained via refcnt for ckpt */
    uint32_t refcnt;    /* 1 while alive + 1 per dependent pipeline/layout/desc_set */
    uint64_t id;
    uint64_t dev_id;
    uint64_t parent_id; /* desc_pool_id for desc_sets */
    uint64_t handle;    /* VkShaderModule / VkDescriptorSetLayout / VkPipelineLayout / VkPipeline / VkDescriptorPool / VkDescriptorSet / VkFence */
    void    *meta;
};

struct vgpu_vk_session {
    pthread_mutex_t mu;
    uint32_t session_id;
    int state;          /* VGPU_SESS_STATE_ACTIVE or VGPU_SESS_STATE_STAGED_REPLAY */
    uint64_t next_id;
    uint64_t allocated_bytes;
    int authenticated;
    int sync_v2;
    struct vgpu_sess_dev devs[VGPU_SESS_MAX_DEVS];
    struct vgpu_sess_buf bufs[VGPU_SESS_MAX_BUFS];
    struct vgpu_sess_mem mems[VGPU_SESS_MAX_MEMS];
    struct vgpu_sess_obj shaders[VGPU_SESS_MAX_SHADERS];
    struct vgpu_sess_obj dsls[VGPU_SESS_MAX_DSLS];
    struct vgpu_sess_dsl_meta dsl_meta[VGPU_SESS_MAX_DSLS];
    struct vgpu_sess_obj pipe_layouts[VGPU_SESS_MAX_PIPE_LAY];
    struct vgpu_sess_pl_meta pl_meta[VGPU_SESS_MAX_PIPE_LAY];
    struct vgpu_sess_obj pipelines[VGPU_SESS_MAX_PIPES];
    struct vgpu_sess_obj desc_pools[VGPU_SESS_MAX_DESC_POOLS];
    struct vgpu_sess_obj desc_sets[VGPU_SESS_MAX_DESC_SETS];
    struct vgpu_sess_ds_meta ds_meta[VGPU_SESS_MAX_DESC_SETS];
    struct vgpu_sess_obj fences[VGPU_SESS_MAX_FENCES];
};

// Lab Exp #2: Global thread-safe session registry for host-only checkpoint/replay
static pthread_mutex_t g_sessions_mu = PTHREAD_MUTEX_INITIALIZER;
static struct vgpu_vk_session *g_sessions[VGPU_CKPT_MAX_SESSIONS];
static uint32_t g_next_session_id = 1U;

static uint32_t vgpu_alloc_session_id(void) {
    pthread_mutex_lock(&g_sessions_mu);
    uint32_t sid = g_next_session_id++;
    if (g_next_session_id == 0U) g_next_session_id = 1U;
    if (sid == 0U) sid = g_next_session_id++;
    pthread_mutex_unlock(&g_sessions_mu);
    return sid;
}

static int vgpu_reg_session_locked(struct vgpu_vk_session *s) {
    for (uint32_t i = 0; i < VGPU_CKPT_MAX_SESSIONS; i++) {
        if (!g_sessions[i]) {
            g_sessions[i] = s;
            return 0;
        }
    }
    return -1;
}

static void vgpu_unreg_session_locked(struct vgpu_vk_session *s) {
    for (uint32_t i = 0; i < VGPU_CKPT_MAX_SESSIONS; i++) {
        if (g_sessions[i] == s) {
            g_sessions[i] = NULL;
            break;
        }
    }
}

// Resource limits & per-container token authentication (configured in main())
static uint64_t g_max_vram_bytes = 0; // 0 = unlimited; default set to min(2048 MiB, 25% host RAM)
static uint64_t g_max_fence_ns   = 10ULL * 1000000000ULL; // 10s default cap (0 = unlimited)
static int      g_require_auth   = 0;
static uint8_t  g_auth_token[VGPU_AUTH_TOKEN_LEN];
// H3.4: Enforce VRAM quota globally across ALL concurrent sessions!
static pthread_mutex_t g_vram_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_total_vram_bytes = 0;
static uint64_t g_slab_pool_bytes = 0;
static uint32_t g_pool_live_fds = 0;
static uint64_t g_slab_pool_lru_seq = 0;

static int vgpu_pool_fd_try_acquire(void) {
    uint32_t cur = __atomic_load_n(&g_pool_live_fds, __ATOMIC_RELAXED);
    while (cur < VGPU_SLAB_POOL_MAX_LIVE_FDS) {
        if (__atomic_compare_exchange_n(&g_pool_live_fds, &cur, cur + 1U, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            return 1;
        }
    }
    return 0;
}

static void vgpu_pool_fd_release(void) {
    __atomic_sub_fetch(&g_pool_live_fds, 1U, __ATOMIC_RELEASE);
}

static int vram_try_reserve(uint64_t bytes) {
    pthread_mutex_lock(&g_vram_mu);
    if (g_max_vram_bytes > 0 &&
        (bytes > g_max_vram_bytes || g_total_vram_bytes > g_max_vram_bytes - bytes)) {
        pthread_mutex_unlock(&g_vram_mu);
        return 0;
    }
    g_total_vram_bytes += bytes;
    pthread_mutex_unlock(&g_vram_mu);
    return 1;
}

static void vram_release(uint64_t bytes) {
    if (bytes == 0) return;
    pthread_mutex_lock(&g_vram_mu);
    if (g_total_vram_bytes >= bytes) g_total_vram_bytes -= bytes;
    else g_total_vram_bytes = 0;
    pthread_mutex_unlock(&g_vram_mu);
}

static void sess_slab_pool_free_ent(struct vgpu_sess_dev *d, struct vgpu_slab_pool_ent *e) {
    if (!e || !e->in_use) return;
    if (d && d->dev && e->mem) {
        if (e->gpu_mapped_ptr) vk.UnmapMemory(d->dev, e->mem);
        vk.FreeMemory(d->dev, e->mem, NULL);
    }
    if (e->host_shm_ptr && e->mapped_sz > 0) munmap(e->host_shm_ptr, e->mapped_sz);
    if (e->shm_fd >= 0) {
        close(e->shm_fd);
        vgpu_pool_fd_release();
    }
    pthread_mutex_lock(&g_vram_mu);
    if (g_slab_pool_bytes >= e->charged_bytes) g_slab_pool_bytes -= e->charged_bytes;
    else g_slab_pool_bytes = 0;
    if (g_total_vram_bytes >= e->charged_bytes) g_total_vram_bytes -= e->charged_bytes;
    else g_total_vram_bytes = 0;
    pthread_mutex_unlock(&g_vram_mu);
    memset(e, 0, sizeof(*e));
    e->shm_fd = -1;
    if (d && d->slab_pool_count > 0) d->slab_pool_count--;
}

static int sess_slab_pool_evict_lru_dev(struct vgpu_sess_dev *d) {
    if (!d || d->slab_pool_count == 0) return 0;
    int best = -1;
    uint64_t min_seq = UINT64_MAX;
    for (int i = 0; i < VGPU_SLAB_POOL_MAX_PER_DEV; i++) {
        if (d->slab_pool[i].in_use && d->slab_pool[i].last_used_seq <= min_seq) {
            min_seq = d->slab_pool[i].last_used_seq;
            best = i;
        }
    }
    if (best < 0) return 0;
    sess_slab_pool_free_ent(d, &d->slab_pool[best]);
    return 1;
}

static void sess_slab_pool_destroy_all(struct vgpu_sess_dev *d) {
    if (!d) return;
    for (int i = 0; i < VGPU_SLAB_POOL_MAX_PER_DEV; i++) {
        if (d->slab_pool[i].in_use) sess_slab_pool_free_ent(d, &d->slab_pool[i]);
    }
    d->slab_pool_count = 0;
}

static int vram_try_reserve_or_evict(struct vgpu_vk_session *sess, uint64_t bytes) {
    if (vram_try_reserve(bytes)) return 1;
    if (sess) {
        int evicted = 1;
        while (evicted) {
            evicted = 0;
            for (int di = 0; di < VGPU_SESS_MAX_DEVS; di++) {
                if (sess->devs[di].in_use && sess->devs[di].slab_pool_count > 0) {
                    if (sess_slab_pool_evict_lru_dev(&sess->devs[di])) {
                        evicted = 1;
                        if (vram_try_reserve(bytes)) return 1;
                    }
                }
            }
        }
    }
    uint64_t pooled = __atomic_load_n(&g_slab_pool_bytes, __ATOMIC_RELAXED);
    if (pooled > 0 && pthread_mutex_trylock(&g_sessions_mu) == 0) {
        int progress = 1;
        while (progress) {
            progress = 0;
            for (uint32_t si = 0; si < VGPU_CKPT_MAX_SESSIONS; si++) {
                struct vgpu_vk_session *other = g_sessions[si];
                if (!other || other == sess) continue;
                if (pthread_mutex_trylock(&other->mu) == 0) {
                    for (int di = 0; di < VGPU_SESS_MAX_DEVS; di++) {
                        if (other->devs[di].in_use && other->devs[di].slab_pool_count > 0) {
                            if (sess_slab_pool_evict_lru_dev(&other->devs[di])) {
                                progress = 1;
                                if (vram_try_reserve(bytes)) {
                                    pthread_mutex_unlock(&other->mu);
                                    pthread_mutex_unlock(&g_sessions_mu);
                                    return 1;
                                }
                            }
                        }
                    }
                    pthread_mutex_unlock(&other->mu);
                }
            }
        }
        pthread_mutex_unlock(&g_sessions_mu);
    }
    return 0;
}

static uint64_t default_vram_quota_bytes(void) {
    uint64_t cap = 2048ULL * 1024ULL * 1024ULL;
    long pages = sysconf(_SC_PHYS_PAGES);
    long psz = sysconf(_SC_PAGESIZE);
    if (pages > 0 && psz > 0) {
        uint64_t total = (uint64_t)pages * (uint64_t)psz;
        uint64_t quarter = total / 4ULL;
        if (quarter < cap) cap = quarter;
        uint64_t floor_bytes = 128ULL * 1024ULL * 1024ULL;
        if (cap < floor_bytes) cap = floor_bytes;
    }
    return cap;
}

static int ct_memeq32(const uint8_t a[VGPU_AUTH_TOKEN_LEN], const uint8_t b[VGPU_AUTH_TOKEN_LEN]) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < VGPU_AUTH_TOKEN_LEN; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static struct vgpu_sess_obj *sess_alloc_obj(struct vgpu_sess_obj *arr, int max_n) {
    for (int i = 0; i < max_n; i++) {
        if (!arr[i].in_use) return &arr[i];
    }
    return NULL;
}

static struct vgpu_sess_obj *sess_find_obj(struct vgpu_sess_obj *arr, int max_n, uint64_t dev_id, uint64_t id) {
    if (!id) return NULL;
    for (int i = 0; i < max_n; i++) {
        if (arr[i].in_use && arr[i].alive && arr[i].id == id && arr[i].dev_id == dev_id) return &arr[i];
    }
    return NULL;
}

static struct vgpu_sess_obj *sess_find_obj_any(struct vgpu_sess_obj *arr, int max_n, uint64_t dev_id, uint64_t id) {
    if (!id) return NULL;
    for (int i = 0; i < max_n; i++) {
        if (arr[i].in_use && arr[i].id == id && arr[i].dev_id == dev_id) return &arr[i];
    }
    return NULL;
}

static void sess_free_shader_meta(struct vgpu_sess_obj *o) {
    if (!o || !o->meta) return;
    struct vgpu_shader_meta *m = (struct vgpu_shader_meta *)o->meta;
    free(m->code);
    free(m);
    o->meta = NULL;
}

static void sess_free_dsl_meta(struct vgpu_sess_obj *o) {
    if (!o || !o->meta) return;
    struct vgpu_dsl_meta *m = (struct vgpu_dsl_meta *)o->meta;
    free(m->bindings);
    free(m);
    o->meta = NULL;
}

static void sess_free_pipe_layout_meta(struct vgpu_sess_obj *o) {
    if (!o || !o->meta) return;
    free(o->meta);
    o->meta = NULL;
}

static void sess_free_pipeline_meta(struct vgpu_sess_obj *o) {
    if (!o || !o->meta) return;
    struct vgpu_pipeline_meta *m = (struct vgpu_pipeline_meta *)o->meta;
    free(m->spec_map);
    free(m->spec_data);
    free(m);
    o->meta = NULL;
}

static void sess_free_desc_pool_meta(struct vgpu_sess_obj *o) {
    if (!o || !o->meta) return;
    free(o->meta);
    o->meta = NULL;
}

static void sess_free_desc_set_meta(struct vgpu_sess_obj *o) {
    if (!o || !o->meta) return;
    struct vgpu_desc_set_meta *m = (struct vgpu_desc_set_meta *)o->meta;
    free(m->writes);
    free(m);
    o->meta = NULL;
}

static struct vgpu_sess_dev *sess_find_dev(struct vgpu_vk_session *s, uint64_t dev_id);

static void sess_shader_unref(struct vgpu_vk_session *s, uint64_t dev_id, uint64_t shader_id) {
    struct vgpu_sess_obj *o = sess_find_obj_any(s->shaders, VGPU_SESS_MAX_SHADERS, dev_id, shader_id);
    if (!o) return;
    if (o->refcnt > 0) o->refcnt--;
    if (o->refcnt == 0 && !o->alive) {
        struct vgpu_sess_dev *d = sess_find_dev(s, dev_id);
        if (d && d->dev && o->handle) vk.DestroyShaderModule(d->dev, o->handle, NULL);
        if (o->parent_id > 0) { vram_release(o->parent_id); o->parent_id = 0; }
        sess_free_shader_meta(o);
        memset(o, 0, sizeof(*o));
    }
}

static void sess_dsl_unref(struct vgpu_vk_session *s, uint64_t dev_id, uint64_t dsl_id) {
    struct vgpu_sess_obj *o = sess_find_obj_any(s->dsls, VGPU_SESS_MAX_DSLS, dev_id, dsl_id);
    if (!o) return;
    if (o->refcnt > 0) o->refcnt--;
    if (o->refcnt == 0 && !o->alive) {
        struct vgpu_sess_dev *d = sess_find_dev(s, dev_id);
        if (d && d->dev && o->handle) vk.DestroyDescriptorSetLayout(d->dev, o->handle, NULL);
        sess_free_dsl_meta(o);
        memset(&s->dsl_meta[o - s->dsls], 0, sizeof(s->dsl_meta[0]));
        memset(o, 0, sizeof(*o));
    }
}

static void sess_pipe_layout_unref(struct vgpu_vk_session *s, uint64_t dev_id, uint64_t layout_id) {
    struct vgpu_sess_obj *o = sess_find_obj_any(s->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, dev_id, layout_id);
    if (!o) return;
    if (o->refcnt > 0) o->refcnt--;
    if (o->refcnt == 0 && !o->alive) {
        struct vgpu_sess_dev *d = sess_find_dev(s, dev_id);
        if (d && d->dev && o->handle) vk.DestroyPipelineLayout(d->dev, o->handle, NULL);
        struct vgpu_pipe_layout_meta *plm = (struct vgpu_pipe_layout_meta *)o->meta;
        if (plm) {
            for (uint32_t i = 0; i < plm->set_layout_count; i++) {
                sess_dsl_unref(s, dev_id, plm->set_layout_ids[i]);
            }
        }
        sess_free_pipe_layout_meta(o);
        memset(&s->pl_meta[o - s->pipe_layouts], 0, sizeof(s->pl_meta[0]));
        memset(o, 0, sizeof(*o));
    }
}

static struct vgpu_sess_dev *sess_find_dev(struct vgpu_vk_session *s, uint64_t dev_id) {
    for (int i = 0; i < VGPU_SESS_MAX_DEVS; i++) {
        if (s->devs[i].in_use && s->devs[i].id == dev_id) return &s->devs[i];
    }
    return NULL;
}

static struct vgpu_sess_buf *sess_find_buf(struct vgpu_vk_session *s, uint64_t dev_id, uint64_t buf_id) {
    for (int i = 0; i < VGPU_SESS_MAX_BUFS; i++) {
        if (s->bufs[i].in_use && s->bufs[i].id == buf_id && s->bufs[i].dev_id == dev_id) return &s->bufs[i];
    }
    return NULL;
}

static struct vgpu_sess_mem *sess_find_mem(struct vgpu_vk_session *s, uint64_t dev_id, uint64_t mem_id) {
    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) {
        if (s->mems[i].in_use && s->mems[i].id == mem_id && s->mems[i].dev_id == dev_id) return &s->mems[i];
    }
    return NULL;
}

// Conservative SPIR-V descriptor binding access analyzer (READ / WRITE / RW).
// Any unsupported capability, multi-entrypoint, pointer-indirection, or unknown opcode
// using a buffer-derived ID fails safe to VGPU_ACCESS_RW.
static void vgpu_spv_analyze_access(const uint32_t *words, size_t nwords, struct vgpu_pipe_access_map *out) {
    if (!out) return;
    out->conservative = 1;
    out->count = 0;
    if (!words || nwords < 5 || words[0] != 0x07230203U) return;
    uint32_t bound = words[3];
    if (bound == 0 || bound > 65536U) return;

    struct spv_id_info {
        int32_t  origin;
        uint32_t set_val;
        uint32_t bind_val;
        uint8_t  has_set;
        uint8_t  has_bind;
    };
    struct spv_id_info *info = calloc(bound, sizeof(*info));
    if (!info) return;
    for (uint32_t i = 0; i < bound; i++) info[i].origin = -1;

    uint32_t ep_count = 0;
    size_t pc = 5;
    while (pc < nwords) {
        uint32_t w0 = words[pc];
        uint32_t op = w0 & 0xFFFFU;
        uint32_t wc = w0 >> 16;
        if (wc == 0 || pc + wc > nwords) { free(info); return; }
        if (op == 17U /* OpCapability */ && wc >= 2) {
            uint32_t cap = words[pc + 1];
            if (cap == 6U || cap == 4441U || cap == 4442U || cap == 5347U) {
                free(info);
                return;
            }
        } else if (op == 15U /* OpEntryPoint */) {
            ep_count++;
            if (ep_count > 1U) { free(info); return; }
        } else if (op == 73U || op == 75U /* DecorationGroup / GroupDecorate */) {
            free(info);
            return;
        } else if (op == 71U /* OpDecorate */ && wc >= 3) {
            uint32_t tid = words[pc + 1];
            uint32_t dec = words[pc + 2];
            if (tid < bound) {
                if (dec == 34U && wc >= 4) { info[tid].set_val = words[pc + 3]; info[tid].has_set = 1; }
                else if (dec == 33U && wc >= 4) { info[tid].bind_val = words[pc + 3]; info[tid].has_bind = 1; }
            }
        } else if (op == 59U /* OpVariable */ && wc >= 4) {
            uint32_t res_id = words[pc + 2];
            uint32_t sc = words[pc + 3];
            if (res_id < bound && info[res_id].has_bind && (sc == 2U || sc == 12U)) {
                if (out->count >= VGPU_SPV_MAX_ACCESS_ENTS) { free(info); return; }
                uint32_t idx = out->count++;
                out->ents[idx].set = info[res_id].has_set ? info[res_id].set_val : 0U;
                out->ents[idx].binding = info[res_id].bind_val;
                out->ents[idx].access = 0;
                info[res_id].origin = (int32_t)idx;
            }
        }
        pc += wc;
    }

    for (int pass = 0; pass < 2; pass++) {
        pc = 5;
        while (pc < nwords) {
            uint32_t w0 = words[pc];
            uint32_t op = w0 & 0xFFFFU;
            uint32_t wc = w0 >> 16;
            if (wc == 0 || pc + wc > nwords) { out->count = 0; free(info); return; }
            if ((op >= 5U && op <= 11U) || (op >= 14U && op <= 17U) ||
                (op >= 19U && op <= 52U) || op == 59U || (op >= 71U && op <= 75U)) {
                pc += wc;
                continue;
            }
            if (op == 65U || op == 66U || op == 67U || op == 70U || op == 83U) {
                if (wc >= 4) {
                    uint32_t res_id = words[pc + 2];
                    uint32_t base_id = words[pc + 3];
                    if (res_id < bound && base_id < bound && info[base_id].origin >= 0) {
                        info[res_id].origin = info[base_id].origin;
                    }
                    for (uint32_t k = 4; k < wc; k++) {
                        uint32_t idx_id = words[pc + k];
                        if (idx_id < bound && info[idx_id].origin >= 0) {
                            out->ents[info[idx_id].origin].access |= VGPU_ACCESS_RW;
                        }
                    }
                }
            } else if (op == 61U /* OpLoad */) {
                if (wc >= 4) {
                    uint32_t ptr_id = words[pc + 3];
                    if (ptr_id < bound && info[ptr_id].origin >= 0) {
                        out->ents[info[ptr_id].origin].access |= VGPU_ACCESS_READ;
                    }
                }
            } else if (op == 62U /* OpStore */) {
                if (wc >= 3) {
                    uint32_t ptr_id = words[pc + 1];
                    uint32_t val_id = words[pc + 2];
                    if (ptr_id < bound && info[ptr_id].origin >= 0) {
                        out->ents[info[ptr_id].origin].access |= VGPU_ACCESS_WRITE;
                    }
                    if (val_id < bound && info[val_id].origin >= 0) {
                        out->ents[info[val_id].origin].access |= VGPU_ACCESS_RW;
                    }
                }
            } else if (op == 63U || op == 64U /* OpCopyMemory[Sized] */) {
                if (wc >= 3) {
                    uint32_t dst_id = words[pc + 1];
                    uint32_t src_id = words[pc + 2];
                    if (dst_id < bound && info[dst_id].origin >= 0) {
                        out->ents[info[dst_id].origin].access |= VGPU_ACCESS_WRITE;
                    }
                    if (src_id < bound && info[src_id].origin >= 0) {
                        out->ents[info[src_id].origin].access |= VGPU_ACCESS_READ;
                    }
                }
            } else if (op == 227U /* OpAtomicLoad */) {
                if (wc >= 4) {
                    uint32_t ptr_id = words[pc + 3];
                    if (ptr_id < bound && info[ptr_id].origin >= 0) {
                        out->ents[info[ptr_id].origin].access |= VGPU_ACCESS_READ;
                    }
                }
            } else if (op == 228U /* OpAtomicStore */) {
                if (wc >= 2) {
                    uint32_t ptr_id = words[pc + 1];
                    if (ptr_id < bound && info[ptr_id].origin >= 0) {
                        out->ents[info[ptr_id].origin].access |= VGPU_ACCESS_WRITE;
                    }
                }
            } else if (op == 268U /* OpArrayLength */) {
                /* Metadata length query only */
            } else {
                for (uint32_t k = 1; k < wc; k++) {
                    uint32_t w = words[pc + k];
                    if (w < bound && info[w].origin >= 0) {
                        out->ents[info[w].origin].access |= VGPU_ACCESS_RW;
                    }
                }
            }
            pc += wc;
        }
    }

    uint32_t merged = 0;
    for (uint32_t i = 0; i < out->count; i++) {
        uint32_t f = 0;
        for (; f < merged; f++) {
            if (out->ents[f].set == out->ents[i].set &&
                out->ents[f].binding == out->ents[i].binding) {
                out->ents[f].access |= out->ents[i].access;
                break;
            }
        }
        if (f == merged) out->ents[merged++] = out->ents[i];
    }
    out->count = merged;
    out->conservative = 0;
    free(info);
}

static uint8_t vgpu_pipe_lookup_access(const struct vgpu_pipe_access_map *map,
                                       uint32_t set, uint32_t binding, uint8_t desc_type) {
    if (desc_type == 6U || desc_type == 8U) return VGPU_ACCESS_READ;
    if (!map || map->conservative) return VGPU_ACCESS_RW;
    for (uint32_t i = 0; i < map->count; i++) {
        if (map->ents[i].set == set && map->ents[i].binding == binding) {
            return map->ents[i].access;
        }
    }
    return 0;
}

static void sess_mem_mark_dirty_range(uint8_t *flag, uint64_t *doff, uint64_t *dend,
                                      uint64_t alloc_sz, uint64_t off, uint64_t sz) {
    if (!alloc_sz || off >= alloc_sz || sz == 0) return;
    uint64_t avail = alloc_sz - off;
    uint64_t n = (sz > avail) ? avail : sz;
    uint64_t end = off + n;
    if (!*flag) {
        *flag = 1;
        *doff = off;
        *dend = end;
    } else {
        if (off < *doff) *doff = off;
        if (end > *dend) *dend = end;
    }
}

static void sess_mem_clear_dirty_if_covered(uint8_t *flag, uint64_t *doff, uint64_t *dend,
                                            uint64_t off, uint64_t sz) {
    if (!*flag || sz == 0) return;
    uint64_t end = (sz > UINT64_MAX - off) ? UINT64_MAX : (off + sz);
    if (off <= *doff && end >= *dend) {
        *flag = 0;
        *doff = 0;
        *dend = 0;
    }
}

static void sess_dmabuf_sync_trace(struct vgpu_sess_mem *m, uint64_t ioctl_flags) {
    if (!m || !m->is_dmabuf || m->shm_fd < 0) return;
    uint64_t t_sync = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
    struct dma_buf_sync_data sd = { .flags = ioctl_flags };
    (void)ioctl(m->shm_fd, DMA_BUF_IOCTL_SYNC, &sd);
    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
        tls_trace_rec->sync_us += (vgpu_now_ns() - t_sync) / 1000ULL;
        tls_trace_rec->sync_ops += 1U;
    }
}

// Auto-sync HOST_COHERENT DMA-BUF cache (0 bytes memcpy!) or staged memfd <-> host GPU VRAM!
static void sess_sync_all_mems(struct vgpu_vk_session *s, struct vgpu_sess_dev *d, int to_gpu, int skip_staged_copy) {
    if (!s || !d || !d->dev) return;
    uint64_t t_sync = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
    uint64_t bytes_synced = 0;
    uint32_t ops_synced = 0;
    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) {
        struct vgpu_sess_mem *m = &s->mems[i];
        if (!m->in_use || m->dev_id != d->id) continue;
        if (m->is_dmabuf && m->shm_fd >= 0) {
            if (to_gpu) {
                if (!s->sync_v2 || (m->guest_mapped && m->is_coherent) ||
                    m->host_dirty || (m->dmabuf_cpu_synced && m->guest_mapped)) {
                    struct dma_buf_sync_data sd = { .flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW };
                    (void)ioctl(m->shm_fd, DMA_BUF_IOCTL_SYNC, &sd);
                    m->dmabuf_cpu_synced = 0;
                    m->host_dirty = 0;
                    m->host_dirty_off = 0;
                    m->host_dirty_end = 0;
                    ops_synced++;
                }
            } else {
                if (!s->sync_v2 || (m->guest_mapped && m->is_coherent)) {
                    struct dma_buf_sync_data sd = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };
                    (void)ioctl(m->shm_fd, DMA_BUF_IOCTL_SYNC, &sd);
                    m->dmabuf_cpu_synced = 1;
                    m->gpu_dirty = 0;
                    m->gpu_dirty_off = 0;
                    m->gpu_dirty_end = 0;
                    ops_synced++;
                } else {
                    m->dmabuf_cpu_synced = 0;
                    sess_mem_mark_dirty_range(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                              m->alloc_sz, 0, m->alloc_sz);
                }
            }
            continue;
        }
        if (skip_staged_copy) continue;
        if ((m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) || !m->host_shm_ptr || !m->gpu_mapped_ptr || !m->alloc_sz) continue;
        uint32_t pf = g_memprops.memoryTypes[m->mem_type_idx].propertyFlags;
        struct { uint32_t sType; const void *pNext; VkDeviceMemory mem; VkDeviceSize off; VkDeviceSize sz; } mr = {
            6 /* VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE */, NULL, m->mem, 0, UINT64_MAX
        };
        if (to_gpu) {
            if (s->sync_v2 && !m->is_coherent && !m->host_dirty) continue;
            if (s->sync_v2 && !m->guest_mapped && !m->host_dirty) continue;
            memcpy(m->gpu_mapped_ptr, m->host_shm_ptr, (size_t)m->alloc_sz);
            if (!(pf & 0x4U /* HOST_COHERENT */) && vk.FlushMappedMemoryRanges) {
                (void)vk.FlushMappedMemoryRanges(d->dev, 1, &mr);
            }
            m->host_dirty = 0;
            m->host_dirty_off = 0;
            m->host_dirty_end = 0;
        } else {
            if (s->sync_v2 && (!m->guest_mapped || !m->is_coherent)) {
                sess_mem_mark_dirty_range(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                          m->alloc_sz, 0, m->alloc_sz);
                continue;
            }
            if (!(pf & 0x4U /* HOST_COHERENT */) && vk.InvalidateMappedMemoryRanges) {
                (void)vk.InvalidateMappedMemoryRanges(d->dev, 1, &mr);
            }
            memcpy(m->host_shm_ptr, m->gpu_mapped_ptr, (size_t)m->alloc_sz);
            m->gpu_dirty = 0;
            m->gpu_dirty_off = 0;
            m->gpu_dirty_end = 0;
        }
        bytes_synced += m->alloc_sz;
        ops_synced++;
    }
    if (__builtin_expect(tls_trace_rec != NULL, 0) && ops_synced > 0) {
        tls_trace_rec->sync_us += (vgpu_now_ns() - t_sync) / 1000ULL;
        tls_trace_rec->sync_bytes += bytes_synced;
        tls_trace_rec->sync_ops += ops_synced;
    }
}

static void sess_sync_mem_slice(struct vgpu_sess_dev *d, struct vgpu_sess_mem *m,
                                uint64_t offset, uint64_t size, int to_gpu) {
    if (!d || !d->dev || !m || !m->in_use) return;
    if (m->is_dmabuf || (m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) ||
        !m->host_shm_ptr || !m->gpu_mapped_ptr || offset >= m->alloc_sz || size == 0) {
        return;
    }
    uint64_t avail = m->alloc_sz - offset;
    uint64_t n = (size > avail) ? avail : size;
    if (n == 0) return;
    uint64_t t_sync = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
    uint32_t pf = g_memprops.memoryTypes[m->mem_type_idx].propertyFlags;
    struct { uint32_t sType; const void *pNext; VkDeviceMemory mem; VkDeviceSize off; VkDeviceSize sz; } mr = {
        6 /* VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE */, NULL, m->mem, 0, UINT64_MAX
    };
    if (to_gpu) {
        memcpy((uint8_t *)m->gpu_mapped_ptr + offset, (const uint8_t *)m->host_shm_ptr + offset, (size_t)n);
        if (!(pf & 0x4U /* HOST_COHERENT */) && vk.FlushMappedMemoryRanges) {
            (void)vk.FlushMappedMemoryRanges(d->dev, 1, &mr);
        }
    } else {
        if (!(pf & 0x4U /* HOST_COHERENT */) && vk.InvalidateMappedMemoryRanges) {
            (void)vk.InvalidateMappedMemoryRanges(d->dev, 1, &mr);
        }
        memcpy((uint8_t *)m->host_shm_ptr + offset, (const uint8_t *)m->gpu_mapped_ptr + offset, (size_t)n);
    }
    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
        tls_trace_rec->sync_us += (vgpu_now_ns() - t_sync) / 1000ULL;
        tls_trace_rec->sync_bytes += n;
        tls_trace_rec->sync_ops += 1U;
    }
}

static int sess_ranges_overlap(const struct vgpu_mem_range *a, const struct vgpu_mem_range *b) {
    if (a->mem_id != b->mem_id || a->size == 0 || b->size == 0) return 0;
    uint64_t a_end = (a->size > UINT64_MAX - a->offset) ? UINT64_MAX : (a->offset + a->size);
    uint64_t b_end = (b->size > UINT64_MAX - b->offset) ? UINT64_MAX : (b->offset + b->size);
    return (a->offset < b_end && b->offset < a_end);
}

static void sess_add_cb_range(struct vgpu_mem_range *arr, uint32_t *cnt, uint8_t *overflow,
                              uint64_t mem_id, uint64_t off, uint64_t sz, uint8_t access) {
    if (!mem_id || sz == 0 || *overflow) return;
    uint64_t end = (sz > UINT64_MAX - off) ? UINT64_MAX : (off + sz);
    for (uint32_t i = 0; i < *cnt; i++) {
        if (arr[i].mem_id == mem_id) {
            uint64_t iend = (arr[i].size > UINT64_MAX - arr[i].offset) ? UINT64_MAX : (arr[i].offset + arr[i].size);
            int strict_overlap = (off < iend && arr[i].offset < end);
            int adj_same_acc = ((off == iend || arr[i].offset == end) && arr[i].access == access);
            if (strict_overlap || adj_same_acc) {
                uint64_t noff = (off < arr[i].offset) ? off : arr[i].offset;
                uint64_t nend = (end > iend) ? end : iend;
                arr[i].offset = noff;
                arr[i].size = nend - noff;
                arr[i].access |= access;
                return;
            }
        }
    }
    if (*cnt >= VGPU_CB_TRACK_RANGES) {
        *overflow = 1;
        return;
    }
    arr[*cnt].mem_id = mem_id;
    arr[*cnt].offset = off;
    arr[*cnt].size = sz;
    arr[*cnt].access = access;
    (*cnt)++;
}

static void sess_reclaim_pending_cbs(struct vgpu_vk_session *s, struct vgpu_sess_dev *d,
                                     uint64_t completed_fence_id, int reclaim_all) {
    if (!d || !d->dev || !d->replay_pool || d->pending_cb_count == 0) return;

    int highest_null_limit = -1;
    if (!reclaim_all) {
        if (!completed_fence_id) return;
        for (uint32_t i = 0; i < d->pending_cb_count; i++) {
            if (d->pending_fence_ids[i] == completed_fence_id) highest_null_limit = (int)i;
        }
        if (highest_null_limit < 0) return;
    }

    int any_overflow = 0;
    struct vgpu_mem_range done_ranges[VGPU_CB_TRACK_RANGES * 2];
    uint32_t done_cnt = 0;
    uint8_t done_ovf = 0;

    uint32_t keep = 0;
    for (uint32_t i = 0; i < d->pending_cb_count; i++) {
        int reclaim_this = reclaim_all ||
                           (d->pending_fence_ids[i] == completed_fence_id) ||
                           ((int)i < highest_null_limit && d->pending_fence_ids[i] == 0);
        if (reclaim_this) {
            if (d->pending_fence_ids[i] != 0) {
                struct vgpu_sess_obj *fo = sess_find_obj(s->fences, VGPU_SESS_MAX_FENCES, d->id, d->pending_fence_ids[i]);
                if (fo && fo->parent_id == 1U) fo->parent_id = 2U;
            }
            if (d->pending_range_overflow[i]) any_overflow = 1;
            for (uint32_t r = 0; r < d->pending_range_counts[i]; r++) {
                sess_add_cb_range(done_ranges, &done_cnt, &done_ovf,
                                  d->pending_ranges[i][r].mem_id,
                                  d->pending_ranges[i][r].offset,
                                  d->pending_ranges[i][r].size,
                                  d->pending_ranges[i][r].access);
            }
            vk.FreeCommandBuffers(d->dev, d->replay_pool, 1, &d->pending_cbs[i]);
        } else {
            if (keep != i) {
                d->pending_cbs[keep] = d->pending_cbs[i];
                d->pending_fence_ids[keep] = d->pending_fence_ids[i];
                d->pending_range_counts[keep] = d->pending_range_counts[i];
                d->pending_range_overflow[keep] = d->pending_range_overflow[i];
                if (d->pending_range_counts[i] > 0) {
                    memcpy(d->pending_ranges[keep], d->pending_ranges[i],
                           (size_t)d->pending_range_counts[i] * sizeof(struct vgpu_mem_range));
                }
            }
            keep++;
        }
    }
    d->pending_cb_count = keep;

    if (s) {
        if (any_overflow || done_ovf) {
            if (d->pending_cb_count == 0) {
                sess_sync_all_mems(s, d, 0, 0);
            }
        } else {
            uint64_t synced_dmabufs[VGPU_CB_TRACK_RANGES * 2];
            uint32_t synced_dmabuf_cnt = 0;
            for (uint32_t r = 0; r < done_cnt; r++) {
                if ((done_ranges[r].access & VGPU_ACCESS_WRITE) == 0) continue;
                int still_busy = 0;
                for (uint32_t p = 0; p < d->pending_cb_count && !still_busy; p++) {
                    if (d->pending_range_overflow[p]) { still_busy = 1; break; }
                    for (uint32_t pr = 0; pr < d->pending_range_counts[p]; pr++) {
                        if (sess_ranges_overlap(&done_ranges[r], &d->pending_ranges[p][pr])) {
                            still_busy = 1;
                            break;
                        }
                    }
                }
                struct vgpu_sess_mem *m = sess_find_mem(s, d->id, done_ranges[r].mem_id);
                if (!m) continue;
                if (still_busy) {
                    sess_mem_mark_dirty_range(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                              m->alloc_sz, done_ranges[r].offset, done_ranges[r].size);
                    if (m->is_dmabuf) m->dmabuf_cpu_synced = 0;
                    continue;
                }
                if (m->is_dmabuf && m->shm_fd >= 0) {
                    if (!s->sync_v2 || (m->guest_mapped && m->is_coherent)) {
                        int seen = 0;
                        for (uint32_t k = 0; k < synced_dmabuf_cnt; k++) {
                            if (synced_dmabufs[k] == m->id) { seen = 1; break; }
                        }
                        if (!seen && synced_dmabuf_cnt < VGPU_CB_TRACK_RANGES * 2) {
                            synced_dmabufs[synced_dmabuf_cnt++] = m->id;
                            sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
                        }
                        m->dmabuf_cpu_synced = 1;
                        sess_mem_clear_dirty_if_covered(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                        done_ranges[r].offset, done_ranges[r].size);
                    } else {
                        m->dmabuf_cpu_synced = 0;
                        sess_mem_mark_dirty_range(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                  m->alloc_sz, done_ranges[r].offset, done_ranges[r].size);
                    }
                } else {
                    if (!s->sync_v2 || (m->guest_mapped && m->is_coherent)) {
                        uint64_t roff = done_ranges[r].offset;
                        uint64_t rsz = done_ranges[r].size;
                        uint64_t rend = (rsz > UINT64_MAX - roff) ? UINT64_MAX : (roff + rsz);
                        if (s->sync_v2 && m->map_size > 0 &&
                            (m->map_offset > roff || m->map_offset + m->map_size < rend)) {
                            uint64_t ioff = (roff > m->map_offset) ? roff : m->map_offset;
                            uint64_t mend = m->map_offset + m->map_size;
                            uint64_t iend = (rend < mend) ? rend : mend;
                            if (ioff < iend) {
                                sess_sync_mem_slice(d, m, ioff, iend - ioff, 0);
                            }
                            sess_mem_mark_dirty_range(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                      m->alloc_sz, roff, rsz);
                        } else {
                            sess_sync_mem_slice(d, m, roff, rsz, 0);
                            sess_mem_clear_dirty_if_covered(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                            roff, rsz);
                        }
                    } else {
                        sess_mem_mark_dirty_range(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                  m->alloc_sz, done_ranges[r].offset, done_ranges[r].size);
                    }
                }
            }
            if (d->pending_cb_count == 0) {
                for (int mi = 0; mi < VGPU_SESS_MAX_MEMS; mi++) {
                    struct vgpu_sess_mem *m = &s->mems[mi];
                    if (!m->in_use || m->dev_id != d->id || !m->gpu_dirty) continue;
                    if (!s->sync_v2 || (m->guest_mapped && m->is_coherent)) {
                        if (m->is_dmabuf && m->shm_fd >= 0) {
                            int seen = 0;
                            for (uint32_t k = 0; k < synced_dmabuf_cnt; k++) {
                                if (synced_dmabufs[k] == m->id) { seen = 1; break; }
                            }
                            if (!seen && synced_dmabuf_cnt < VGPU_CB_TRACK_RANGES * 2) {
                                synced_dmabufs[synced_dmabuf_cnt++] = m->id;
                                sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
                            }
                            m->dmabuf_cpu_synced = 1;
                            m->gpu_dirty = 0;
                            m->gpu_dirty_off = 0;
                            m->gpu_dirty_end = 0;
                        } else if (!(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && m->gpu_dirty_end > m->gpu_dirty_off) {
                            sess_sync_mem_slice(d, m, m->gpu_dirty_off, m->gpu_dirty_end - m->gpu_dirty_off, 0);
                            m->gpu_dirty = 0;
                            m->gpu_dirty_off = 0;
                            m->gpu_dirty_end = 0;
                        }
                    }
                }
            }
        }
    }
}

static void sess_mark_inflight_fences_signaled(struct vgpu_vk_session *s, uint64_t dev_id) {
    if (!s) return;
    for (int i = 0; i < VGPU_SESS_MAX_FENCES; i++) {
        if (s->fences[i].in_use && s->fences[i].dev_id == dev_id && s->fences[i].parent_id == 1U) {
            s->fences[i].parent_id = 2U;
        }
    }
}

static void sess_wait_idle_if_pending(struct vgpu_vk_session *s, struct vgpu_sess_dev *d) {
    // H3.3: Never free/destroy Vulkan resources while command buffers are still in-flight!
    if (d && d->dev && d->pending_cb_count > 0) {
        (void)vk.DeviceWaitIdle(d->dev);
        sess_reclaim_pending_cbs(s, d, 0, 1);
    }
}

static void sess_invalidate_buf_in_desc_sets(struct vgpu_vk_session *s, uint64_t dev_id, uint64_t dead_bid) {
    if (!s || dead_bid == 0 || dead_bid == UINT64_MAX) return;
    for (int si = 0; si < VGPU_SESS_MAX_DESC_SETS; si++) {
        if (s->desc_sets[si].in_use && s->desc_sets[si].dev_id == dev_id) {
            struct vgpu_sess_ds_meta *dm = &s->ds_meta[si];
            for (uint32_t bj = 0; bj < dm->count; bj++) {
                if (dm->ents[bj].buf_id == dead_bid) {
                    dm->ents[bj].buf_id = UINT64_MAX;
                }
            }
            struct vgpu_desc_set_meta *dsm = (struct vgpu_desc_set_meta *)s->desc_sets[si].meta;
            if (dsm) {
                for (uint32_t bj = 0; bj < dsm->write_count; bj++) {
                    if (dsm->writes[bj].buf_id == dead_bid) {
                        dsm->writes[bj].buf_id = UINT64_MAX;
                    }
                }
            }
        }
    }
}

static void sess_free_mem_slot(struct vgpu_vk_session *s, struct vgpu_sess_mem *m) {
    if (!m || !m->in_use) return;
    struct vgpu_sess_dev *d = sess_find_dev(s, m->dev_id);
    sess_wait_idle_if_pending(s, d);
    // Audit Item 1: Invalidate any buffers bound to this VkDeviceMemory and mark referencing
    // descriptor set entries stale so replay cannot trigger host driver UAF after FreeMemory!
    uint64_t dead_mid = m->id;
    uint64_t m_dev_id = m->dev_id;
    if (dead_mid != 0) {
        for (int bi = 0; bi < VGPU_SESS_MAX_BUFS; bi++) {
            if (s->bufs[bi].in_use && s->bufs[bi].dev_id == m_dev_id &&
                s->bufs[bi].mem_id == dead_mid) {
                s->bufs[bi].mem_id = 0;
                s->bufs[bi].mem_offset = 0;
                sess_invalidate_buf_in_desc_sets(s, m_dev_id, s->bufs[bi].id);
            }
        }
    }
    if (d && d->dev && !d->destroying &&
        !m->is_dmabuf && !(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) &&
        m->pool_fd_held && m->shm_fd >= 0 && m->host_shm_ptr &&
        m->gpu_mapped_ptr && m->mem && m->mapped_sz <= VGPU_SLAB_POOL_MAX_SLAB_BYTES) {
        uint64_t pool_cap = (g_max_vram_bytes > 0) ? (g_max_vram_bytes / 2ULL) : VGPU_SLAB_POOL_MAX_BYTES;
        if (pool_cap > VGPU_SLAB_POOL_MAX_BYTES) pool_cap = VGPU_SLAB_POOL_MAX_BYTES;
        if (m->charged_bytes <= pool_cap) {
            while (d->slab_pool_count >= VGPU_SLAB_POOL_MAX_PER_DEV) {
                if (!sess_slab_pool_evict_lru_dev(d)) break;
            }
            while (d->slab_pool_count > 0 &&
                   __atomic_load_n(&g_slab_pool_bytes, __ATOMIC_RELAXED) + m->charged_bytes > pool_cap) {
                if (!sess_slab_pool_evict_lru_dev(d)) break;
            }
            int slot_idx = -1;
            if (__atomic_load_n(&g_slab_pool_bytes, __ATOMIC_RELAXED) + m->charged_bytes <= pool_cap) {
                for (int pi = 0; pi < VGPU_SLAB_POOL_MAX_PER_DEV; pi++) {
                    if (!d->slab_pool[pi].in_use) { slot_idx = pi; break; }
                }
            }
            if (slot_idx >= 0) {
                memset(m->host_shm_ptr, 0, m->mapped_sz);
                struct vgpu_slab_pool_ent *e = &d->slab_pool[slot_idx];
                e->in_use = 1;
                e->last_used_seq = __atomic_add_fetch(&g_slab_pool_lru_seq, 1ULL, __ATOMIC_RELAXED);
                e->mem = m->mem;
                e->vk_alloc_sz = m->vk_alloc_sz ? m->vk_alloc_sz : m->alloc_sz;
                e->mapped_sz = m->mapped_sz;
                e->charged_bytes = m->charged_bytes;
                e->shm_fd = m->shm_fd;
                e->host_shm_ptr = m->host_shm_ptr;
                e->gpu_mapped_ptr = m->gpu_mapped_ptr;
                e->mem_type_idx = m->mem_type_idx;
                e->mem_flags = m->mem_flags;
                e->is_coherent = m->is_coherent;
                d->slab_pool_count++;
                pthread_mutex_lock(&g_vram_mu);
                g_slab_pool_bytes += m->charged_bytes;
                pthread_mutex_unlock(&g_vram_mu);
                if (s->allocated_bytes >= m->charged_bytes) s->allocated_bytes -= m->charged_bytes;
                else s->allocated_bytes = 0;
                memset(m, 0, sizeof(*m));
                m->shm_fd = -1;
                return;
            }
        }
    }
    if (d && d->dev && m->mem) {
        if (m->gpu_mapped_ptr) vk.UnmapMemory(d->dev, m->mem);
        vk.FreeMemory(d->dev, m->mem, NULL);
    }
    if (m->host_shm_ptr && m->mapped_sz > 0) munmap(m->host_shm_ptr, m->mapped_sz);
    if (m->shm_fd >= 0) close(m->shm_fd);
    if (m->pool_fd_held) vgpu_pool_fd_release();
    vram_release(m->charged_bytes);
    if (s->allocated_bytes >= m->charged_bytes) s->allocated_bytes -= m->charged_bytes;
    else s->allocated_bytes = 0;
    memset(m, 0, sizeof(*m));
    m->shm_fd = -1;
}

static void sess_destroy_dev_slot(struct vgpu_vk_session *s, struct vgpu_sess_dev *d) {
    if (!d || !d->in_use) return;
    uint64_t did = d->id;
    d->destroying = 1;
    if (d->dev) (void)vk.DeviceWaitIdle(d->dev);
    sess_reclaim_pending_cbs(s, d, 0, 1);
    if (d->dev && d->replay_pool) {
        vk.DestroyCommandPool(d->dev, d->replay_pool, NULL);
        d->replay_pool = 0;
    }
    for (int i = 0; i < VGPU_SESS_MAX_FENCES; i++) {
        if (s->fences[i].in_use && s->fences[i].dev_id == did) {
            if (d->dev && s->fences[i].handle) vk.DestroyFence(d->dev, s->fences[i].handle, NULL);
            memset(&s->fences[i], 0, sizeof(s->fences[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_DESC_SETS; i++) {
        if (s->desc_sets[i].in_use && s->desc_sets[i].dev_id == did) {
            sess_free_desc_set_meta(&s->desc_sets[i]);
            memset(&s->desc_sets[i], 0, sizeof(s->desc_sets[i]));
            memset(&s->ds_meta[i], 0, sizeof(s->ds_meta[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_DESC_POOLS; i++) {
        if (s->desc_pools[i].in_use && s->desc_pools[i].dev_id == did) {
            if (d->dev && s->desc_pools[i].handle) vk.DestroyDescriptorPool(d->dev, s->desc_pools[i].handle, NULL);
            sess_free_desc_pool_meta(&s->desc_pools[i]);
            memset(&s->desc_pools[i], 0, sizeof(s->desc_pools[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_PIPES; i++) {
        if (s->pipelines[i].in_use && s->pipelines[i].dev_id == did) {
            if (d->dev && s->pipelines[i].handle) vk.DestroyPipeline(d->dev, s->pipelines[i].handle, NULL);
            sess_free_pipeline_meta(&s->pipelines[i]);
            memset(&s->pipelines[i], 0, sizeof(s->pipelines[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_PIPE_LAY; i++) {
        if (s->pipe_layouts[i].in_use && s->pipe_layouts[i].dev_id == did) {
            if (d->dev && s->pipe_layouts[i].handle) vk.DestroyPipelineLayout(d->dev, s->pipe_layouts[i].handle, NULL);
            sess_free_pipe_layout_meta(&s->pipe_layouts[i]);
            memset(&s->pipe_layouts[i], 0, sizeof(s->pipe_layouts[i]));
            memset(&s->pl_meta[i], 0, sizeof(s->pl_meta[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_DSLS; i++) {
        if (s->dsls[i].in_use && s->dsls[i].dev_id == did) {
            if (d->dev && s->dsls[i].handle) vk.DestroyDescriptorSetLayout(d->dev, s->dsls[i].handle, NULL);
            sess_free_dsl_meta(&s->dsls[i]);
            memset(&s->dsls[i], 0, sizeof(s->dsls[i]));
            memset(&s->dsl_meta[i], 0, sizeof(s->dsl_meta[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_SHADERS; i++) {
        if (s->shaders[i].in_use && s->shaders[i].dev_id == did) {
            if (d->dev && s->shaders[i].handle) vk.DestroyShaderModule(d->dev, s->shaders[i].handle, NULL);
            if (s->shaders[i].parent_id > 0) { vram_release(s->shaders[i].parent_id); s->shaders[i].parent_id = 0; }
            sess_free_shader_meta(&s->shaders[i]);
            memset(&s->shaders[i], 0, sizeof(s->shaders[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_BUFS; i++) {
        if (s->bufs[i].in_use && s->bufs[i].dev_id == did) {
            if (d->dev && s->bufs[i].buf) vk.DestroyBuffer(d->dev, s->bufs[i].buf, NULL);
            memset(&s->bufs[i], 0, sizeof(s->bufs[i]));
        }
    }
    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) {
        if (s->mems[i].in_use && s->mems[i].dev_id == did) {
            sess_free_mem_slot(s, &s->mems[i]);
        }
    }
    sess_slab_pool_destroy_all(d);
    if (d->dev) vk.DestroyDevice(d->dev, NULL);
    free(d->ext_blob);
    memset(d, 0, sizeof(*d));
}

static void sess_cleanup(struct vgpu_vk_session *s) {
    if (!s) return;
    for (int i = 0; i < VGPU_SESS_MAX_DEVS; i++) {
        if (s->devs[i].in_use) sess_destroy_dev_slot(s, &s->devs[i]);
    }
    free(s);
}

static uint32_t vgpu_vk_map_guest_qfam(uint32_t guest_idx) {
    uint32_t qcnt = 0;
    vk.GetPhysicalDeviceQueueFamilyProperties(g_phys, &qcnt, NULL);
    if (qcnt > VGPU_VK_MAX_QFAMS) qcnt = VGPU_VK_MAX_QFAMS;
    VkQueueFamilyProperties hq[VGPU_VK_MAX_QFAMS];
    memset(hq, 0, sizeof(hq));
    if (qcnt > 0) vk.GetPhysicalDeviceQueueFamilyProperties(g_phys, &qcnt, hq);
    uint32_t gidx = 0;
    for (uint32_t i = 0; i < qcnt; i++) {
        if ((hq[i].queueFlags & (VGPU_VK_QUEUE_COMPUTE_BIT | VGPU_VK_QUEUE_TRANSFER_BIT)) == 0) continue;
        if (gidx == guest_idx) return i;
        gidx++;
    }
    return g_qfam;
}

// --- Modular Vulkan RPC v2 Domain Handlers (Stage 2B-2) ---
static __attribute__((noinline)) int vgpu_vk_handle_discovery(
    int cfd, struct vgpu_vk_session *sess, const struct vgpu_vk_hdr *hdrp,
    const uint8_t *pbuf, uint64_t *next_inst_id, size_t host_ps,
    int *s_rc_out, int *session_fatal_out
) {
    (void)host_ps;
    struct vgpu_vk_hdr hdr = *hdrp;
    int s_rc = 0;
    int session_fatal = 0;
    switch (hdr.opcode) {
        case VGPU_VK_OP_HELLO: {
            uint32_t client_flags = 0;
            if (g_require_auth) {
                if (hdr.payload_len < sizeof(struct vgpu_vk_hello_auth_req)) {
                    (void)vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                    session_fatal = 1;
                    break;
                }
                struct vgpu_vk_hello_auth_req aq;
                memcpy(&aq, pbuf, sizeof(aq));
                if ((aq.client_flags & VGPU_HELLO_FLAG_HAS_TOKEN) == 0 ||
                    !ct_memeq32(aq.auth_token, g_auth_token)) {
                    (void)vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                    session_fatal = 1;
                    break;
                }
                client_flags = aq.client_flags;
                sess->authenticated = 1;
            } else if (hdr.payload_len >= sizeof(struct vgpu_vk_hello_req)) {
                struct vgpu_vk_hello_req hq;
                memcpy(&hq, pbuf, sizeof(hq));
                client_flags = hq.client_flags;
            }
            sess->sync_v2 = (client_flags & VGPU_HELLO_FLAG_SYNC_V2) ? 1 : 0;
            struct vgpu_vk_hello_resp r;
            memset(&r, 0, sizeof(r));
            r.proto_ver = VGPU_VK_PROTO_VER;
            r.host_api_version = g_api_ver;
            r.caps_flags = ((g_has_dmabuf_ext && g_has_dma_heap) ? 1U : 0U) |
                           (vk.GetPhysicalDeviceProperties2 ? 2U : 0U) |
                           (vk.GetPhysicalDeviceFeatures2 ? 4U : 0U) |
                           8U | VGPU_HELLO_CAPS_SYNC_V2;
            r.session_id = sess->session_id;
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_CREATE_INSTANCE: {
            struct vgpu_vk_create_inst_resp r = { .inst_id = (*next_inst_id)++ };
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
            return 0;
    }
    *s_rc_out = s_rc;
    *session_fatal_out = session_fatal;
    return 1;
}

static __attribute__((noinline)) int vgpu_vk_handle_device_mem(
    int cfd, struct vgpu_vk_session *sess, const struct vgpu_vk_hdr *hdrp,
    const uint8_t *pbuf, uint64_t *next_inst_id, size_t host_ps,
    int *s_rc_out, int *session_fatal_out
) {
    (void)next_inst_id;
    struct vgpu_vk_hdr hdr = *hdrp;
    int s_rc = 0;
    int session_fatal = 0;
    switch (hdr.opcode) {
        case VGPU_VK_OP_CREATE_DEVICE: {
            struct vgpu_vk_create_dev_resp r = {0};
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_dev_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_dev_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *slot = NULL;
            for (int i = 0; i < VGPU_SESS_MAX_DEVS; i++) {
                if (!sess->devs[i].in_use) { slot = &sess->devs[i]; break; }
            }
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            // Parse optional null-terminated enabled extension names after fixed req struct
            const char *exts[64];
            uint32_t ext_cnt = 0;
            size_t off = sizeof(q);
            for (uint32_t e = 0; e < q.enabled_ext_count && ext_cnt < 58 && off < hdr.payload_len; e++) {
                const char *nm = (const char *)(pbuf + off);
                size_t rem = hdr.payload_len - off;
                size_t nl = strnlen(nm, rem);
                if (nl >= rem) break;
                if (nl > 0 && vgpu_vk_ext_allowed(nm)) exts[ext_cnt++] = nm;
                off += nl + 1;
            }
            // Auto-enable host zero-copy external memory extensions (DMA-BUF on Adreno / external_memory_host on Mesa)
            const char *zc_exts[4];
            uint32_t zc_cnt = 0;
            if (g_has_dmabuf_ext && g_has_dma_heap) {
                zc_exts[zc_cnt++] = "VK_KHR_external_memory";
                zc_exts[zc_cnt++] = "VK_KHR_external_memory_fd";
                zc_exts[zc_cnt++] = "VK_EXT_external_memory_dma_buf";
            } else if (g_has_ext_mem_host) {
                zc_exts[zc_cnt++] = "VK_KHR_external_memory";
                zc_exts[zc_cnt++] = "VK_EXT_external_memory_host";
            }
            for (uint32_t z = 0; z < zc_cnt && ext_cnt < 64; z++) {
                int dup_e = 0;
                for (uint32_t k = 0; k < ext_cnt; k++) {
                    if (strcmp(exts[k], zc_exts[z]) == 0) { dup_e = 1; break; }
                }
                if (!dup_e) exts[ext_cnt++] = zc_exts[z];
            }
            uint32_t hqfam = vgpu_vk_map_guest_qfam(q.queue_family_index);
            float prio = 1.0f;
            VkDeviceQueueCreateInfo dqci = { .sType = 2, .queueFamilyIndex = hqfam, .queueCount = 1, .pQueuePriorities = &prio };
            // Enable host-supported compute features (16bit/8bit storage, fp16/int8, subgroup control, shaderInt16/64)
            struct vgpu_vk_phys_feats_resp hf;
            vgpu_vk_fill_phys_feats(&hf);
            struct { uint32_t sType; void *pNext; uint32_t sb16, u16, pc16, io16; } df16 = {
                VGPU_STYPE_PHYS_DEV_16BIT_STORAGE_FEATURES, NULL,
                hf.storage_buf_16bit, hf.uniform_storage_16bit, hf.push_const_16bit, hf.io_16bit
            };
            struct { uint32_t sType; void *pNext; uint32_t sb8, u8, pc8; } df8 = {
                VGPU_STYPE_PHYS_DEV_8BIT_STORAGE_FEATURES, NULL,
                hf.storage_buf_8bit, hf.uniform_storage_8bit, hf.push_const_8bit
            };
            struct { uint32_t sType; void *pNext; uint32_t fp16, i8; } dffi = {
                VGPU_STYPE_PHYS_DEV_FLOAT16_INT8_FEATURES, NULL,
                hf.shader_float16, hf.shader_int8
            };
            struct { uint32_t sType; void *pNext; uint32_t ctrl, full; } dfsg = {
                VGPU_STYPE_PHYS_DEV_SUBGROUP_SIZE_CTRL_FEAT, NULL,
                hf.subgroup_size_control, hf.compute_full_subgroups
            };
            void *dchain = NULL;
            if (hf.has_16bit_storage && (hf.storage_buf_16bit || hf.uniform_storage_16bit || hf.push_const_16bit)) {
                df16.pNext = dchain; dchain = &df16;
            }
            if (hf.has_8bit_storage && (hf.storage_buf_8bit || hf.uniform_storage_8bit || hf.push_const_8bit)) {
                df8.pNext = dchain; dchain = &df8;
            }
            if (hf.has_fp16_int8 && (hf.shader_float16 || hf.shader_int8)) {
                dffi.pNext = dchain; dchain = &dffi;
            }
            if (hf.has_subgroup_size_ctrl && (hf.subgroup_size_control || hf.compute_full_subgroups)) {
                dfsg.pNext = dchain; dchain = &dfsg;
            }
            VkDeviceCreateInfo dci = {
                .sType = 3, .pNext = dchain, .queueCreateInfoCount = 1, .pQueueCreateInfos = &dqci,
                .enabledExtensionCount = ext_cnt, .ppEnabledExtensionNames = ext_cnt ? exts : NULL,
                .pEnabledFeatures = hf.raw_features,
            };
            VkDevice hdev = NULL;
            VkResult vr = vk.CreateDevice(g_phys, &dci, NULL, &hdev);
            if (vr != 0 || !hdev) {
                // Retry without optional pNext feature chain if a vendor driver rejects an extension struct
                dci.pNext = NULL;
                dci.pEnabledFeatures = NULL;
                vr = vk.CreateDevice(g_phys, &dci, NULL, &hdev);
            }
            if (vr != 0 || !hdev) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkQueue hq = NULL;
            vk.GetDeviceQueue(hdev, hqfam, 0, &hq);
            VkCommandPool rpool = 0;
            VkCommandPoolCreateInfo cpci = {
                .sType = 39, .pNext = NULL,
                .flags = 2 /* VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT */,
                .queueFamilyIndex = hqfam,
            };
            if (vk.CreateCommandPool(hdev, &cpci, NULL, &rpool) != 0 || !rpool) {
                vk.DestroyDevice(hdev, NULL);
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            slot->in_use = 1;
            slot->id = sess->next_id++;
            slot->dev = hdev;
            slot->queue = hq;
            slot->replay_pool = rpool;
            slot->host_qfam = hqfam;
            slot->guest_qfam = q.queue_family_index;
            slot->queue_count = q.queue_count ? q.queue_count : 1U;
            slot->dev_flags = q.flags;
            slot->ext_count = 0;
            slot->ext_bytes = 0;
            slot->ext_blob = NULL;
            {
                // Persist guest-requested allowed extensions for faithful RESTORE_REPLAY
                size_t tot_eb = 0;
                uint32_t g_ec = 0;
                size_t scan_off = sizeof(q);
                for (uint32_t e = 0; e < q.enabled_ext_count && g_ec < 58 && scan_off < hdr.payload_len; e++) {
                    const char *nm = (const char *)(pbuf + scan_off);
                    size_t rem = hdr.payload_len - scan_off;
                    size_t nl = strnlen(nm, rem);
                    if (nl >= rem) break;
                    if (nl > 0 && vgpu_vk_ext_allowed(nm) && tot_eb + nl + 1 <= VGPU_CKPT_MAX_EXTS_BYTES) {
                        tot_eb += nl + 1;
                        g_ec++;
                    }
                    scan_off += nl + 1;
                }
                if (tot_eb > 0) {
                    char *eb = malloc(tot_eb);
                    if (eb) {
                        size_t wp = 0;
                        uint32_t wec = 0;
                        scan_off = sizeof(q);
                        for (uint32_t e = 0; e < q.enabled_ext_count && wec < g_ec && scan_off < hdr.payload_len; e++) {
                            const char *nm = (const char *)(pbuf + scan_off);
                            size_t rem = hdr.payload_len - scan_off;
                            size_t nl = strnlen(nm, rem);
                            if (nl >= rem) break;
                            if (nl > 0 && vgpu_vk_ext_allowed(nm) && wp + nl + 1 <= tot_eb) {
                                memcpy(eb + wp, nm, nl + 1);
                                wp += nl + 1;
                                wec++;
                            }
                            scan_off += nl + 1;
                        }
                        slot->ext_blob = eb;
                        slot->ext_bytes = (uint32_t)wp;
                        slot->ext_count = wec;
                    }
                }
            }
            slot->pending_cb_count = 0;
            r.device_id = slot->id;
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_DEVICE: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_id_req)) {
                struct vgpu_vk_id_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.id);
                if (d) sess_destroy_dev_slot(sess, d);
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_GET_DEVICE_QUEUE: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_get_queue_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_get_queue_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->queue) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            struct vgpu_vk_get_queue_resp r = { .queue_id = d->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_CREATE_BUFFER:
        case VGPU_VK_OP_CREATE_BUFFER_EX: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_buf_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_buf_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            struct vgpu_sess_buf *bs = NULL;
            for (int i = 0; i < VGPU_SESS_MAX_BUFS; i++) {
                if (!sess->bufs[i].in_use) { bs = &sess->bufs[i]; break; }
            }
            if (!bs) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            uint32_t ext_htypes = 0;
            if (g_has_dmabuf_ext && g_has_dma_heap) ext_htypes |= VK_EXT_MEM_HANDLE_DMABUF_BIT;
            else if (g_has_ext_mem_host) ext_htypes |= VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT;
            VkExternalMemoryBufferCreateInfo embi = {
                .sType = VK_STYPE_EXTERNAL_MEMORY_BUFFER_CI, .pNext = NULL, .handleTypes = ext_htypes,
            };
            VkBufferCreateInfo bci = {
                .sType = 12, .pNext = ext_htypes ? &embi : NULL, .flags = q.flags,
                .size = q.size,
                .usage = q.usage | 0x3U /* TRANSFER_SRC | TRANSFER_DST for DEVICE_LOCAL ckpt */,
                .sharingMode = q.sharing_mode,
                .queueFamilyIndexCount = 0, .pQueueFamilyIndices = NULL,
            };
            if (q.size == 0 || q.usage == 0 || q.sharing_mode != 0 || q.flags != 0) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkBuffer hbuf = 0;
            VkResult vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf);
            if (vr != 0 && ext_htypes) {
                bci.pNext = NULL;
                vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf);
            }
            if (vr != 0) {
                bci.usage = q.usage;
                bci.pNext = ext_htypes ? &embi : NULL;
                vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf);
                if (vr != 0 && ext_htypes) {
                    bci.pNext = NULL;
                    vr = vk.CreateBuffer(d->dev, &bci, NULL, &hbuf);
                }
            }
            if (vr != 0) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
                break;
            }
            bs->in_use = 1;
            bs->id = sess->next_id++;
            bs->dev_id = d->id;
            bs->buf = hbuf;
            bs->size = q.size;
            bs->usage = q.usage;
            bs->sharing_mode = q.sharing_mode;
            bs->flags = q.flags;
            if (hdr.opcode == VGPU_VK_OP_CREATE_BUFFER_EX) {
                VkMemoryRequirements mr;
                memset(&mr, 0, sizeof(mr));
                vk.GetBufferMemoryRequirements(d->dev, hbuf, &mr);
                struct vgpu_vk_create_buf_ex_resp r = {
                    .buffer_id = bs->id,
                    .mem_req_size = mr.size,
                    .mem_req_alignment = mr.alignment,
                    .mem_req_type_bits = mr.memoryTypeBits,
                    ._pad = 0,
                };
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            } else {
                struct vgpu_vk_create_buf_resp r = { .buffer_id = bs->id };
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            }
            break;
        }
        case VGPU_VK_OP_DESTROY_BUFFER: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_buf *b = sess_find_buf(sess, q.device_id, q.handle_id);
                if (d && d->dev && b) {
                    sess_wait_idle_if_pending(sess, d);
                    // C-15: Mark any descriptor set bindings referencing this buffer as stale
                    // so subsequent CmdBindDescriptorSets cannot trigger host Vulkan driver UAF!
                    sess_invalidate_buf_in_desc_sets(sess, d->id, b->id);
                    if (b->buf) vk.DestroyBuffer(d->dev, b->buf, NULL);
                    memset(b, 0, sizeof(*b));
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_GET_BUFFER_MEM_REQ: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_handle_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_handle_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_buf *b = sess_find_buf(sess, q.device_id, q.handle_id);
            if (!d || !d->dev || !b || !b->buf) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            VkMemoryRequirements mr;
            memset(&mr, 0, sizeof(mr));
            vk.GetBufferMemoryRequirements(d->dev, b->buf, &mr);
            struct vgpu_vk_mem_req_resp r = {
                .size = mr.size, .alignment = mr.alignment,
                .memory_type_bits = mr.memoryTypeBits, ._pad = 0,
            };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_ALLOCATE_MEMORY: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_alloc_mem_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_alloc_mem_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || q.allocation_size == 0 ||
                q.memory_type_index >= g_memprops.memoryTypeCount) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                break;
            }
            struct vgpu_sess_mem *ms = NULL;
            for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) {
                if (!sess->mems[i].in_use) { ms = &sess->mems[i]; break; }
            }
            if (!ms) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            uint32_t mflags = 0;
            size_t mapped_sz = 0;
            VkDeviceSize vk_alloc_sz = q.allocation_size;
            int shm_fd = -1;
            void *host_shm_ptr = NULL;
            void *gpu_mapped_ptr = NULL;
            VkDeviceMemory hmem = 0;
            VkResult vr = VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY;
            int is_dmabuf = 0;
            uint8_t pool_fd_held = 0;
            uint8_t pool_hit = 0;
            uint32_t prop_flags = g_memprops.memoryTypes[q.memory_type_index].propertyFlags;
            uint64_t charge = q.allocation_size;
            if (prop_flags & 0x2U /* VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT */) {
                if (q.allocation_size > (uint64_t)SIZE_MAX - host_ps) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                    break;
                }
                mapped_sz = ((size_t)q.allocation_size + host_ps - 1) & ~(host_ps - 1);
                charge = (uint64_t)mapped_sz;
            }

            uint64_t reserved_bytes = 0;
            uint64_t t_alloc = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
            uint8_t alloc_path_kind = 0;

            if (prop_flags & 0x2U /* VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT */) {
                const char *force_staged_env = getenv("VGPU_FORCE_STAGED");
                int force_staged = (force_staged_env && force_staged_env[0] == '1');
                int can_zero_copy = !force_staged &&
                                    ((g_has_dmabuf_ext && g_has_dma_heap && vk.GetMemoryFdPropertiesKHR) ||
                                     g_has_ext_mem_host);

                if (!can_zero_copy && d->slab_pool_count > 0 && mapped_sz <= VGPU_SLAB_POOL_MAX_SLAB_BYTES) {
                    int best_idx = -1;
                    size_t best_sz = SIZE_MAX;
                    for (int pi = 0; pi < VGPU_SLAB_POOL_MAX_PER_DEV; pi++) {
                        struct vgpu_slab_pool_ent *e = &d->slab_pool[pi];
                        if (!e->in_use || e->mem_type_idx != q.memory_type_index) continue;
                        if (e->mapped_sz < mapped_sz || e->vk_alloc_sz < q.allocation_size) continue;
                        if (mapped_sz <= (SIZE_MAX / 2U) && e->mapped_sz > mapped_sz * 2U) continue;
                        if (e->mapped_sz < best_sz) {
                            best_sz = e->mapped_sz;
                            best_idx = pi;
                        }
                    }
                    if (best_idx >= 0) {
                        struct vgpu_slab_pool_ent ent = d->slab_pool[best_idx];
                        memset(&d->slab_pool[best_idx], 0, sizeof(d->slab_pool[best_idx]));
                        d->slab_pool[best_idx].shm_fd = -1;
                        if (d->slab_pool_count > 0) d->slab_pool_count--;
                        pthread_mutex_lock(&g_vram_mu);
                        if (g_slab_pool_bytes >= ent.charged_bytes) g_slab_pool_bytes -= ent.charged_bytes;
                        else g_slab_pool_bytes = 0;
                        pthread_mutex_unlock(&g_vram_mu);
                        hmem = ent.mem;
                        vk_alloc_sz = ent.vk_alloc_sz;
                        mapped_sz = ent.mapped_sz;
                        reserved_bytes = ent.charged_bytes;
                        shm_fd = ent.shm_fd;
                        host_shm_ptr = ent.host_shm_ptr;
                        gpu_mapped_ptr = ent.gpu_mapped_ptr;
                        mflags = ent.mem_flags;
                        pool_fd_held = 1;
                        pool_hit = 1;
                        alloc_path_kind = 3;
                    }
                }

                if (!pool_hit) {
                    if (!vram_try_reserve_or_evict(sess, charge)) {
                        if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                            tls_trace_rec->alloc_bytes = q.allocation_size;
                        }
                        fprintf(stderr, "[vgpud] global VRAM quota exceeded (req=%llu limit=%llu)\n",
                                (unsigned long long)charge,
                                (unsigned long long)g_max_vram_bytes);
                        s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                        break;
                    }
                    reserved_bytes = charge;
                }

                // Path 1: TRUE ZERO-COPY kernel DMA-BUF (Adreno Turnip / /dev/dma_heap/system)!
                if (!pool_hit && !force_staged && g_has_dmabuf_ext && g_has_dma_heap && vk.GetMemoryFdPropertiesKHR) {
                    int dfd = alloc_dma_buf(mapped_sz);
                    if (dfd >= 0) {
                        VkMemoryFdPropertiesKHR fdp = { .sType = VK_STYPE_MEMORY_FD_PROPS_KHR, .pNext = NULL, .memoryTypeBits = 0 };
                        int imp_ok = 0;
                        if (vk.GetMemoryFdPropertiesKHR(d->dev, VK_EXT_MEM_HANDLE_DMABUF_BIT, dfd, &fdp) == 0 &&
                            (fdp.memoryTypeBits & (1U << q.memory_type_index))) {
                            int dup_fd = dup(dfd);
                            if (dup_fd >= 0) {
                                VkImportMemoryFdInfoKHR imp = {
                                    .sType = VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR, .pNext = NULL,
                                    .handleType = VK_EXT_MEM_HANDLE_DMABUF_BIT, .fd = dup_fd,
                                };
                                VkMemoryAllocateInfo ai = {
                                    .sType = 5, .pNext = &imp,
                                    .allocationSize = mapped_sz, .memoryTypeIndex = q.memory_type_index,
                                };
                                vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
                                if (vr == 0 && hmem) {
                                    shm_fd = dfd;
                                    vk_alloc_sz = mapped_sz;
                                    is_dmabuf = 1;
                                    mflags = VGPU_MEM_FLAG_HAS_FD | VGPU_MEM_FLAG_ZERO_COPY;
                                    struct dma_buf_sync_data sd = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };
                                    (void)ioctl(dfd, DMA_BUF_IOCTL_SYNC, &sd);
                                    imp_ok = 1;
                                    alloc_path_kind = 1;
                                } else {
                                    close(dup_fd);
                                }
                            }
                        }
                        if (!imp_ok) close(dfd);
                    }
                }
                // Path 2: TRUE ZERO-COPY VK_EXT_external_memory_host over memfd (Mesa llvmpipe / desktop Vulkan)!
                if (!pool_hit && !force_staged && !hmem && g_has_ext_mem_host) {
                    int mfd = vgpu_create_shm_fd(mapped_sz);
                    void *mptr = (mfd >= 0) ? mmap(NULL, mapped_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0) : MAP_FAILED;
                    if (mfd >= 0 && mptr != MAP_FAILED) {
                        VkImportMemoryHostPointerInfoEXT ihp = {
                            .sType = VK_STYPE_IMPORT_MEMORY_HOST_PTR_EXT, .pNext = NULL,
                            .handleType = VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT, .pHostPointer = mptr,
                        };
                        VkMemoryAllocateInfo ai = {
                            .sType = 5, .pNext = &ihp,
                            .allocationSize = mapped_sz, .memoryTypeIndex = q.memory_type_index,
                        };
                        vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
                        if (vr == 0 && hmem) {
                            shm_fd = mfd;
                            vk_alloc_sz = mapped_sz;
                            host_shm_ptr = mptr;
                            mflags = VGPU_MEM_FLAG_HAS_FD | VGPU_MEM_FLAG_ZERO_COPY;
                            alloc_path_kind = 2;
                        } else {
                            munmap(mptr, mapped_sz);
                            close(mfd);
                        }
                    } else {
                        if (mptr != MAP_FAILED) munmap(mptr, mapped_sz);
                        if (mfd >= 0) close(mfd);
                    }
                }
                // Path 3 fallback: check slab pool if Path 1/2 failed at runtime
                if (!pool_hit && !hmem && d->slab_pool_count > 0 && mapped_sz <= VGPU_SLAB_POOL_MAX_SLAB_BYTES) {
                    int best_idx = -1;
                    size_t best_sz = SIZE_MAX;
                    for (int pi = 0; pi < VGPU_SLAB_POOL_MAX_PER_DEV; pi++) {
                        struct vgpu_slab_pool_ent *e = &d->slab_pool[pi];
                        if (!e->in_use || e->mem_type_idx != q.memory_type_index) continue;
                        if (e->mapped_sz < mapped_sz || e->vk_alloc_sz < q.allocation_size) continue;
                        if (mapped_sz <= (SIZE_MAX / 2U) && e->mapped_sz > mapped_sz * 2U) continue;
                        if (e->mapped_sz < best_sz) {
                            best_sz = e->mapped_sz;
                            best_idx = pi;
                        }
                    }
                    if (best_idx >= 0) {
                        vram_release(reserved_bytes);
                        struct vgpu_slab_pool_ent ent = d->slab_pool[best_idx];
                        memset(&d->slab_pool[best_idx], 0, sizeof(d->slab_pool[best_idx]));
                        d->slab_pool[best_idx].shm_fd = -1;
                        if (d->slab_pool_count > 0) d->slab_pool_count--;
                        pthread_mutex_lock(&g_vram_mu);
                        if (g_slab_pool_bytes >= ent.charged_bytes) g_slab_pool_bytes -= ent.charged_bytes;
                        else g_slab_pool_bytes = 0;
                        pthread_mutex_unlock(&g_vram_mu);
                        hmem = ent.mem;
                        vk_alloc_sz = ent.vk_alloc_sz;
                        mapped_sz = ent.mapped_sz;
                        reserved_bytes = ent.charged_bytes;
                        shm_fd = ent.shm_fd;
                        host_shm_ptr = ent.host_shm_ptr;
                        gpu_mapped_ptr = ent.gpu_mapped_ptr;
                        mflags = ent.mem_flags;
                        pool_fd_held = 1;
                        pool_hit = 1;
                        alloc_path_kind = 3;
                    }
                }
                // Path 3: Universal staged memfd fallback (vendor drivers without DMA-BUF / external_memory_host)
                // H3.4: Path 3 allocates BOTH GPU VRAM and host staging memfd -> reserve the extra staging charge!
                if (!pool_hit && !hmem) {
                    alloc_path_kind = 3;
                    int want_pool = (mapped_sz <= VGPU_SLAB_POOL_MAX_SLAB_BYTES) ? vgpu_pool_fd_try_acquire() : 0;
                    VkDeviceSize path3_vk_sz = want_pool ? (VkDeviceSize)mapped_sz : q.allocation_size;
                    if (!vram_try_reserve_or_evict(sess, (uint64_t)path3_vk_sz)) {
                        if (want_pool) vgpu_pool_fd_release();
                        if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                            tls_trace_rec->alloc_bytes = q.allocation_size;
                            tls_trace_rec->alloc_path = 3;
                        }
                        vram_release(reserved_bytes);
                        s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                        break;
                    }
                    reserved_bytes += (uint64_t)path3_vk_sz;
                    vk_alloc_sz = path3_vk_sz;
                    VkMemoryAllocateInfo ai = {
                        .sType = 5, .pNext = NULL,
                        .allocationSize = path3_vk_sz, .memoryTypeIndex = q.memory_type_index,
                    };
                    vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
                    if (vr != 0 || !hmem) {
                        if (want_pool) vgpu_pool_fd_release();
                        if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                            tls_trace_rec->slab_alloc_us += (vgpu_now_ns() - t_alloc) / 1000ULL;
                            tls_trace_rec->alloc_bytes = q.allocation_size;
                            tls_trace_rec->alloc_path = 3;
                        }
                        vram_release(reserved_bytes);
                        s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                        break;
                    }
                    shm_fd = vgpu_create_shm_fd(mapped_sz);
                    if (shm_fd >= 0) {
                        host_shm_ptr = mmap(NULL, mapped_sz, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
                        if (host_shm_ptr == MAP_FAILED) host_shm_ptr = NULL;
                    }
                    if (shm_fd < 0 || !host_shm_ptr ||
                        vk.MapMemory(d->dev, hmem, 0, path3_vk_sz, 0, &gpu_mapped_ptr) != 0 ||
                        !gpu_mapped_ptr) {
                        if (want_pool) vgpu_pool_fd_release();
                        if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                            tls_trace_rec->slab_alloc_us += (vgpu_now_ns() - t_alloc) / 1000ULL;
                            tls_trace_rec->alloc_bytes = q.allocation_size;
                            tls_trace_rec->alloc_path = 3;
                        }
                        if (gpu_mapped_ptr) vk.UnmapMemory(d->dev, hmem);
                        if (host_shm_ptr) munmap(host_shm_ptr, mapped_sz);
                        if (shm_fd >= 0) close(shm_fd);
                        vk.FreeMemory(d->dev, hmem, NULL);
                        vram_release(reserved_bytes);
                        s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                        break;
                    }
                    pool_fd_held = (uint8_t)want_pool;
                    mflags |= VGPU_MEM_FLAG_HAS_FD;
                }
            } else {
                // Pure DEVICE_LOCAL allocation (e.g. LLM model weights): 0 memfd, 0 host staging!
                alloc_path_kind = 4;
                if (!vram_try_reserve_or_evict(sess, charge)) {
                    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                        tls_trace_rec->alloc_bytes = q.allocation_size;
                        tls_trace_rec->alloc_path = 4;
                    }
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                    break;
                }
                reserved_bytes = charge;
                VkMemoryAllocateInfo ai = {
                    .sType = 5, .pNext = NULL,
                    .allocationSize = q.allocation_size, .memoryTypeIndex = q.memory_type_index,
                };
                vr = vk.AllocateMemory(d->dev, &ai, NULL, &hmem);
                if (vr != 0 || !hmem) {
                    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                        tls_trace_rec->slab_alloc_us += (vgpu_now_ns() - t_alloc) / 1000ULL;
                        tls_trace_rec->alloc_bytes = q.allocation_size;
                        tls_trace_rec->alloc_path = 4;
                    }
                    vram_release(reserved_bytes);
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_OUT_OF_DEVICE_MEMORY, NULL, 0);
                    break;
                }
            }
            if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                tls_trace_rec->slab_alloc_us += (vgpu_now_ns() - t_alloc) / 1000ULL;
                tls_trace_rec->alloc_bytes = q.allocation_size;
                tls_trace_rec->alloc_path = alloc_path_kind;
                tls_trace_rec->alloc_reused = pool_hit;
            }

            ms->in_use = 1;
            ms->id = sess->next_id++;
            ms->dev_id = d->id;
            ms->mem = hmem;
            ms->alloc_sz = q.allocation_size;
            ms->vk_alloc_sz = vk_alloc_sz;
            ms->charged_bytes = reserved_bytes;
            ms->mapped_sz = mapped_sz;
            ms->shm_fd = shm_fd;
            ms->host_shm_ptr = host_shm_ptr;
            ms->gpu_mapped_ptr = gpu_mapped_ptr;
            ms->mem_flags = mflags;
            ms->mem_type_idx = q.memory_type_index;
            ms->is_dmabuf = is_dmabuf;
            ms->map_offset = 0;
            ms->map_size = 0;
            ms->host_dirty_off = 0;
            ms->host_dirty_end = 0;
            ms->gpu_dirty_off = 0;
            ms->gpu_dirty_end = 0;
            ms->is_coherent = (prop_flags & 0x4U) ? 1U : 0U;
            ms->guest_mapped = sess->sync_v2 ? 0U : 1U;
            ms->host_dirty = pool_hit ? 1U : 0U;
            if (pool_hit) {
                ms->host_dirty_off = 0;
                ms->host_dirty_end = q.allocation_size;
            }
            ms->gpu_dirty = 0U;
            ms->dmabuf_cpu_synced = is_dmabuf ? 1U : 0U;
            ms->pool_fd_held = pool_fd_held;
            sess->allocated_bytes += reserved_bytes;

            struct vgpu_vk_alloc_mem_resp r = {
                .mem_id = ms->id, .mapped_size = mapped_sz,
                .mem_flags = mflags, ._pad = 0,
            };
            s_rc = vgpu_vk_send_fd(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r), shm_fd);
            // Non-DMA-BUF paths without pool retention already mmap'd host_shm_ptr;
            // close our FD copy immediately to prevent host RLIMIT_NOFILE exhaustion.
            if (!is_dmabuf && !ms->pool_fd_held && ms->shm_fd >= 0) {
                close(ms->shm_fd);
                ms->shm_fd = -1;
            }
            break;
        }
        case VGPU_VK_OP_FREE_MEMORY: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_mem *m = sess_find_mem(sess, q.device_id, q.handle_id);
                if (m) sess_free_mem_slot(sess, m);
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_BIND_BUFFER_MEMORY: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_bind_buf_mem_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_bind_buf_mem_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_buf *b = sess_find_buf(sess, q.device_id, q.buffer_id);
            struct vgpu_sess_mem *m = sess_find_mem(sess, q.device_id, q.mem_id);
            if (!d || !d->dev || !b || !b->buf || !m || !m->mem) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            if (b->mem_id != 0 || b->ever_bound) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkMemoryRequirements mr;
            memset(&mr, 0, sizeof(mr));
            vk.GetBufferMemoryRequirements(d->dev, b->buf, &mr);
            if (q.memory_offset >= m->alloc_sz ||
                b->size > m->alloc_sz - q.memory_offset ||
                mr.size > m->alloc_sz - q.memory_offset ||
                (mr.alignment > 0 && (q.memory_offset % mr.alignment) != 0) ||
                (m->mem_type_idx < 32U && (mr.memoryTypeBits & (1U << m->mem_type_idx)) == 0)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkResult vr = vk.BindBufferMemory(d->dev, b->buf, m->mem, q.memory_offset);
            if (vr == 0) {
                b->mem_id = m->id;
                b->mem_offset = q.memory_offset;
                b->ever_bound = 1;
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        case VGPU_VK_OP_FLUSH_MEMORY:
        case VGPU_VK_OP_INVALIDATE_MEMORY: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_mem_range_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_mem_range_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_mem *m = sess_find_mem(sess, q.device_id, q.mem_id);
            if (!d || !d->dev || !m || !m->mem) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            if (m->is_dmabuf && m->shm_fd >= 0) {
                if (hdr.opcode == VGPU_VK_OP_FLUSH_MEMORY) {
                    if (!m->is_coherent) {
                        sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
                        m->dmabuf_cpu_synced = 0;
                    }
                    sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end,
                                                    q.offset, q.size);
                } else {
                    sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
                    m->dmabuf_cpu_synced = 1;
                    sess_mem_clear_dirty_if_covered(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                    q.offset, q.size);
                }
            } else if (!(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && m->host_shm_ptr && m->gpu_mapped_ptr &&
                       q.offset < m->alloc_sz) {
                uint64_t t_sync = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                uint64_t avail = m->alloc_sz - q.offset;
                uint64_t sz = (q.size == UINT64_MAX || q.size > avail) ? avail : q.size;
                uint32_t pf = g_memprops.memoryTypes[m->mem_type_idx].propertyFlags;
                struct { uint32_t sType; const void *pNext; VkDeviceMemory mem; VkDeviceSize off; VkDeviceSize sz; } mr = {
                    6 /* VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE */, NULL, m->mem, 0, UINT64_MAX
                };
                if (hdr.opcode == VGPU_VK_OP_FLUSH_MEMORY) {
                    memcpy((uint8_t *)m->gpu_mapped_ptr + q.offset, (const uint8_t *)m->host_shm_ptr + q.offset, (size_t)sz);
                    if (!(pf & 0x4U /* HOST_COHERENT */) && vk.FlushMappedMemoryRanges) {
                        (void)vk.FlushMappedMemoryRanges(d->dev, 1, &mr);
                    }
                    sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end,
                                                    q.offset, sz);
                } else {
                    if (!(pf & 0x4U /* HOST_COHERENT */) && vk.InvalidateMappedMemoryRanges) {
                        (void)vk.InvalidateMappedMemoryRanges(d->dev, 1, &mr);
                    }
                    memcpy((uint8_t *)m->host_shm_ptr + q.offset, (const uint8_t *)m->gpu_mapped_ptr + q.offset, (size_t)sz);
                    sess_mem_clear_dirty_if_covered(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end,
                                                    q.offset, sz);
                }
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->sync_us += (vgpu_now_ns() - t_sync) / 1000ULL;
                    tls_trace_rec->sync_bytes += sz;
                    tls_trace_rec->sync_ops += 1U;
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_MEM_SYNC_CTRL: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_mem_sync_ctrl_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_mem_sync_ctrl_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_mem *m = sess_find_mem(sess, q.device_id, q.mem_id);
            if (!d || !d->dev || !m || !m->mem) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            uint64_t off = (q.offset < m->alloc_sz) ? q.offset : m->alloc_sz;
            uint64_t avail = m->alloc_sz - off;
            uint64_t sz = (q.size == UINT64_MAX || q.size > avail) ? avail : q.size;
            if (q.flags & VGPU_MEM_SYNC_FLAG_MAP_READBACK) {
                m->guest_mapped = 1;
                m->map_offset = off;
                m->map_size = sz;
                if (m->gpu_dirty) {
                    if (m->is_dmabuf && m->shm_fd >= 0) {
                        if (!m->dmabuf_cpu_synced) {
                            sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
                            m->dmabuf_cpu_synced = 1;
                        }
                        sess_mem_clear_dirty_if_covered(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end, off, sz);
                    } else if (!(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && sz > 0) {
                        uint64_t mend = off + sz;
                        uint64_t ioff = (off > m->gpu_dirty_off) ? off : m->gpu_dirty_off;
                        uint64_t iend = (mend < m->gpu_dirty_end) ? mend : m->gpu_dirty_end;
                        if (ioff < iend) {
                            sess_sync_mem_slice(d, m, ioff, iend - ioff, 0);
                        }
                        sess_mem_clear_dirty_if_covered(&m->gpu_dirty, &m->gpu_dirty_off, &m->gpu_dirty_end, off, sz);
                    }
                }
            } else if (q.flags & VGPU_MEM_SYNC_FLAG_UNMAP_FLUSH) {
                if (m->is_dmabuf && m->shm_fd >= 0) {
                    if (m->dmabuf_cpu_synced) {
                        sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
                        m->dmabuf_cpu_synced = 0;
                    }
                    sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end, off, sz);
                } else if (!(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY) && sz > 0) {
                    sess_sync_mem_slice(d, m, off, sz, 1);
                    sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end, off, sz);
                }
                m->guest_mapped = 0;
                m->map_offset = 0;
                m->map_size = 0;
            } else if (q.flags & VGPU_MEM_SYNC_FLAG_SET_STATE) {
                m->guest_mapped = q.is_mapped ? 1U : 0U;
                m->map_offset = m->guest_mapped ? off : 0;
                m->map_size = m->guest_mapped ? sz : 0;
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_DEVICE_WAIT_IDLE: {
            VkResult vr = VGPU_VK_SUCCESS;
            if (hdr.payload_len >= sizeof(struct vgpu_vk_id_req)) {
                struct vgpu_vk_id_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.id);
                if (d && d->dev) {
                    uint64_t t_fw = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                    vr = vk.DeviceWaitIdle(d->dev);
                    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                        tls_trace_rec->fence_wait_us += (vgpu_now_ns() - t_fw) / 1000ULL;
                    }
                    if (vr == VGPU_VK_SUCCESS) {
                        sess_reclaim_pending_cbs(sess, d, 0, 1);
                        sess_mark_inflight_fences_signaled(sess, d->id);
                    } else if (vr == VGPU_VK_ERROR_DEVICE_LOST) {
                        fprintf(stderr, "[vgpud] VK_ERROR_DEVICE_LOST in DeviceWaitIdle — tearing down session\n");
                        session_fatal = 1;
                    }
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        case VGPU_VK_OP_REBIND_MEM_FD: {
            if (g_require_auth && !sess->authenticated) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                session_fatal = 1;
                break;
            }
            if (hdr.payload_len < sizeof(struct vgpu_vk_handle_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_handle_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_mem *m = sess_find_mem(sess, q.device_id, q.handle_id);
            if (!m || !m->mem) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            struct vgpu_vk_rebind_mem_resp r = {
                .mem_id = m->id,
                .mapped_size = m->mapped_sz,
                .mem_flags = m->mem_flags,
                ._pad = 0,
            };
            s_rc = vgpu_vk_send_fd(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r), m->shm_fd);
            break;
        }
        case VGPU_VK_OP_QUEUE_WAIT_IDLE: {
            VkResult vr = VGPU_VK_SUCCESS;
            if (hdr.payload_len >= sizeof(struct vgpu_vk_id_req)) {
                struct vgpu_vk_id_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.id);
                if (d && d->queue) {
                    uint64_t t_fw = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                    vr = vk.QueueWaitIdle(d->queue);
                    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                        tls_trace_rec->fence_wait_us += (vgpu_now_ns() - t_fw) / 1000ULL;
                    }
                    if (vr == VGPU_VK_SUCCESS) {
                        sess_reclaim_pending_cbs(sess, d, 0, 1);
                        sess_mark_inflight_fences_signaled(sess, d->id);
                    } else if (vr == VGPU_VK_ERROR_DEVICE_LOST) {
                        fprintf(stderr, "[vgpud] VK_ERROR_DEVICE_LOST in QueueWaitIdle — tearing down session\n");
                        session_fatal = 1;
                    }
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        // --- M2b: Shaders, Descriptors, Pipelines, Fences & Batched QueueSubmit ---
        default:
            return 0;
    }
    *s_rc_out = s_rc;
    *session_fatal_out = session_fatal;
    return 1;
}

static __attribute__((noinline)) int vgpu_vk_handle_pipeline_exec(
    int cfd, struct vgpu_vk_session *sess, const struct vgpu_vk_hdr *hdrp,
    const uint8_t *pbuf, uint64_t *next_inst_id, size_t host_ps,
    int *s_rc_out, int *session_fatal_out
) {
    (void)next_inst_id;
    (void)host_ps;
    struct vgpu_vk_hdr hdr = *hdrp;
    int s_rc = 0;
    int session_fatal = 0;
    switch (hdr.opcode) {
        case VGPU_VK_OP_CREATE_SHADER_MODULE: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_shader_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_shader_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || q.code_size == 0 || (q.code_size & 3U) != 0 ||
                sizeof(q) + (size_t)q.code_size > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_sess_obj *slot = sess_alloc_obj(sess->shaders, VGPU_SESS_MAX_SHADERS);
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            uint32_t *aligned_spv = NULL;
            if (q.code_size < 20U || (q.code_size & 3U) != 0 || q.code_size > (4U * 1024U * 1024U)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            uint32_t spv_magic = 0;
            memcpy(&spv_magic, pbuf + sizeof(q), sizeof(spv_magic));
            if (spv_magic != 0x07230203U) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            if (!vram_try_reserve(q.code_size)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            aligned_spv = malloc(q.code_size);
            if (!aligned_spv) {
                vram_release(q.code_size);
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            memcpy(aligned_spv, pbuf + sizeof(q), q.code_size);
            VkShaderModuleCreateInfo ci = {
                .sType = 16, .pNext = NULL, .flags = q.flags,
                .codeSize = q.code_size, .pCode = aligned_spv,
            };
            VkShaderModule sm = 0;
            uint64_t t_vk = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
            VkResult vr = vk.CreateShaderModule(d->dev, &ci, NULL, &sm);
            if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_vk) / 1000ULL;
            }
            if (vr != 0 || !sm) {
                vram_release(q.code_size);
                free(aligned_spv);
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_shader_meta *smeta = calloc(1, sizeof(*smeta));
            if (smeta) {
                smeta->flags = q.flags;
                smeta->code_size = q.code_size;
                smeta->code = aligned_spv;
                vgpu_spv_analyze_access(aligned_spv, (size_t)q.code_size / 4U, &smeta->access_map);
            } else {
                free(aligned_spv);
            }
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = sess->next_id++; slot->dev_id = d->id;
            slot->parent_id = q.code_size; slot->handle = sm;
            slot->meta = smeta;
            struct vgpu_vk_id_resp r = { .id = slot->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_SHADER_MODULE: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *o = sess_find_obj(sess->shaders, VGPU_SESS_MAX_SHADERS, q.device_id, q.handle_id);
                if (d && d->dev && o) {
                    sess_wait_idle_if_pending(sess, d);
                    if (o->handle) vk.DestroyShaderModule(d->dev, o->handle, NULL);
                    o->handle = 0;
                    o->alive = 0;
                    sess_shader_unref(sess, d->id, o->id);
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_CREATE_DESC_SET_LAYOUT: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_dsl_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_dsl_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || q.binding_count > VGPU_DSL_MAX_BINDINGS ||
                sizeof(q) + (size_t)q.binding_count * sizeof(struct vgpu_vk_dsl_binding) > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_sess_obj *slot = sess_alloc_obj(sess->dsls, VGPU_SESS_MAX_DSLS);
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkDescriptorSetLayoutBinding bds[VGPU_DSL_MAX_BINDINGS];
            struct vgpu_sess_dsl_meta dmeta;
            memset(&dmeta, 0, sizeof(dmeta));
            const uint8_t *bp = pbuf + sizeof(q);
            int bad_dsl = 0;
            uint64_t seen_bindings = 0;
            for (uint32_t i = 0; i < q.binding_count; i++) {
                struct vgpu_vk_dsl_binding gb;
                memcpy(&gb, bp + (size_t)i * sizeof(gb), sizeof(gb));
                if (gb.binding >= VGPU_DSL_MAX_BINDINGS ||
                    (seen_bindings & (1ULL << gb.binding)) != 0 ||
                    gb.descriptor_count == 0 || gb.descriptor_count > 64U ||
                    (gb.descriptor_type != 6U && gb.descriptor_type != 7U &&
                     gb.descriptor_type != 8U && gb.descriptor_type != 9U)) {
                    bad_dsl = 1;
                    break;
                }
                seen_bindings |= (1ULL << gb.binding);
                bds[i] = (VkDescriptorSetLayoutBinding){
                    .binding = gb.binding, .descriptorType = gb.descriptor_type,
                    .descriptorCount = gb.descriptor_count, .stageFlags = gb.stage_flags,
                    .pImmutableSamplers = NULL,
                };
                dmeta.ents[i].binding = gb.binding;
                dmeta.ents[i].descriptor_type = gb.descriptor_type;
                dmeta.ents[i].descriptor_count = gb.descriptor_count;
            }
            if (bad_dsl) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            dmeta.count = q.binding_count;
            for (uint32_t i = 1; i < dmeta.count; i++) {
                struct vgpu_dsl_schema_ent key = dmeta.ents[i];
                uint32_t j = i;
                while (j > 0 && dmeta.ents[j - 1].binding > key.binding) {
                    dmeta.ents[j] = dmeta.ents[j - 1];
                    j--;
                }
                dmeta.ents[j] = key;
            }
            VkDescriptorSetLayoutCreateInfo ci = {
                .sType = 32, .pNext = NULL, .flags = q.flags,
                .bindingCount = q.binding_count, .pBindings = q.binding_count ? bds : NULL,
            };
            VkDescriptorSetLayout dsl = 0;
            VkResult vr = vk.CreateDescriptorSetLayout(d->dev, &ci, NULL, &dsl);
            if (vr != 0 || !dsl) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_dsl_meta *ckpt_dmeta = calloc(1, sizeof(*ckpt_dmeta));
            if (ckpt_dmeta) {
                ckpt_dmeta->flags = q.flags;
                ckpt_dmeta->binding_count = q.binding_count;
                if (q.binding_count > 0) {
                    ckpt_dmeta->bindings = malloc((size_t)q.binding_count * sizeof(struct vgpu_vk_dsl_binding));
                    if (ckpt_dmeta->bindings) {
                        memcpy(ckpt_dmeta->bindings, bp, (size_t)q.binding_count * sizeof(struct vgpu_vk_dsl_binding));
                    } else {
                        ckpt_dmeta->binding_count = 0;
                    }
                }
            }
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = sess->next_id++; slot->dev_id = d->id; slot->handle = dsl;
            slot->meta = ckpt_dmeta;
            sess->dsl_meta[slot - sess->dsls] = dmeta;
            struct vgpu_vk_id_resp r = { .id = slot->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_DESC_SET_LAYOUT: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *o = sess_find_obj(sess->dsls, VGPU_SESS_MAX_DSLS, q.device_id, q.handle_id);
                if (d && d->dev && o) {
                    sess_wait_idle_if_pending(sess, d);
                    if (o->handle) vk.DestroyDescriptorSetLayout(d->dev, o->handle, NULL);
                    o->handle = 0;
                    o->alive = 0;
                    sess_dsl_unref(sess, d->id, o->id);
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_CREATE_PIPELINE_LAYOUT: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_pipe_layout_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_pipe_layout_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            size_t need = sizeof(q) + (size_t)q.set_layout_count * sizeof(uint64_t) +
                          (size_t)q.push_const_range_count * sizeof(struct vgpu_vk_push_const_range);
            if (!d || !d->dev || q.set_layout_count > g_max_bound_sets || q.push_const_range_count > VGPU_PL_MAX_PCRS ||
                need > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_sess_obj *slot = sess_alloc_obj(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY);
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkDescriptorSetLayout hdsls[32];
            uint64_t gdsl_ids[32];
            struct vgpu_sess_obj *dsl_objs[32];
            struct vgpu_sess_pl_meta pmeta;
            memset(&pmeta, 0, sizeof(pmeta));
            const uint8_t *cur = pbuf + sizeof(q);
            int bad = 0;
            for (uint32_t i = 0; i < q.set_layout_count; i++) {
                uint64_t did_l = 0;
                memcpy(&did_l, cur, sizeof(did_l));
                cur += sizeof(did_l);
                struct vgpu_sess_obj *lo = sess_find_obj(sess->dsls, VGPU_SESS_MAX_DSLS, d->id, did_l);
                if (!lo) { bad = 1; break; }
                hdsls[i] = lo->handle;
                pmeta.dsl_ids[i] = did_l;
                gdsl_ids[i] = did_l;
                dsl_objs[i] = lo;
            }
            if (bad) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkPushConstantRange pcrs[VGPU_PL_MAX_PCRS];
            struct vgpu_vk_push_const_range gpcrs[32];
            for (uint32_t i = 0; i < q.push_const_range_count; i++) {
                struct vgpu_vk_push_const_range gp;
                memcpy(&gp, cur, sizeof(gp));
                cur += sizeof(gp);
                if (gp.size == 0 || (gp.offset & 3U) != 0 || (gp.size & 3U) != 0 ||
                    gp.size > g_max_push_const_sz || gp.offset > g_max_push_const_sz - gp.size) {
                    bad = 1;
                    break;
                }
                gpcrs[i] = gp;
                pcrs[i] = (VkPushConstantRange){ .stageFlags = gp.stage_flags, .offset = gp.offset, .size = gp.size };
                pmeta.pcrs[i].stage_flags = gp.stage_flags;
                pmeta.pcrs[i].offset = gp.offset;
                pmeta.pcrs[i].size = gp.size;
            }
            if (bad) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            pmeta.set_count = q.set_layout_count;
            pmeta.pcr_count = q.push_const_range_count;
            VkPipelineLayoutCreateInfo ci = {
                .sType = 30, .pNext = NULL, .flags = q.flags,
                .setLayoutCount = q.set_layout_count, .pSetLayouts = q.set_layout_count ? hdsls : NULL,
                .pushConstantRangeCount = q.push_const_range_count,
                .pPushConstantRanges = q.push_const_range_count ? pcrs : NULL,
            };
            VkPipelineLayout pl = 0;
            VkResult vr = vk.CreatePipelineLayout(d->dev, &ci, NULL, &pl);
            if (vr != 0 || !pl) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_pipe_layout_meta *plm = calloc(1, sizeof(*plm));
            if (plm) {
                plm->flags = q.flags;
                plm->set_layout_count = q.set_layout_count;
                for (uint32_t i = 0; i < q.set_layout_count; i++) {
                    plm->set_layout_ids[i] = gdsl_ids[i];
                    dsl_objs[i]->refcnt++;
                }
                plm->push_const_range_count = q.push_const_range_count;
                for (uint32_t i = 0; i < q.push_const_range_count; i++) {
                    plm->push_ranges[i] = gpcrs[i];
                }
            }
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = sess->next_id++; slot->dev_id = d->id;
            slot->parent_id = (uint64_t)q.set_layout_count; slot->handle = pl;
            slot->meta = plm;
            sess->pl_meta[slot - sess->pipe_layouts] = pmeta;
            struct vgpu_vk_id_resp r = { .id = slot->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_PIPELINE_LAYOUT: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *o = sess_find_obj(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, q.device_id, q.handle_id);
                if (d && d->dev && o) {
                    sess_wait_idle_if_pending(sess, d);
                    // Keep host VkPipelineLayout handle alive while refcnt > 1 (pipeline/cmdbuf users)
                    // because Vulkan allows destroying VkPipelineLayout after recording cmdbufs!
                    o->alive = 0;
                    sess_pipe_layout_unref(sess, d->id, o->id);
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_CREATE_COMPUTE_PIPELINE: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_compute_pipe_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_compute_pipe_req q;
            memcpy(&q, pbuf, sizeof(q));
            q.entry_name[sizeof(q.entry_name) - 1] = '\0';
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_obj *sm = sess_find_obj(sess->shaders, VGPU_SESS_MAX_SHADERS, q.device_id, q.shader_module_id);
            struct vgpu_sess_obj *pl = sess_find_obj(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, q.device_id, q.layout_id);
            size_t need = sizeof(q) + (size_t)q.spec_map_count * sizeof(struct vgpu_vk_spec_map_entry) +
                          (size_t)q.spec_data_size;
            if (!d || !d->dev || !sm || !pl || q.spec_map_count > 64U || need > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_sess_obj *slot = sess_alloc_obj(sess->pipelines, VGPU_SESS_MAX_PIPES);
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkSpecializationMapEntry smap[64];
            VkSpecializationInfo sinfo;
            const void *pspec = NULL;
            if (q.spec_map_count > 0 && q.spec_data_size > 0) {
                const uint8_t *cur = pbuf + sizeof(q);
                int spec_bad = 0;
                for (uint32_t i = 0; i < q.spec_map_count; i++) {
                    struct vgpu_vk_spec_map_entry ge;
                    memcpy(&ge, cur, sizeof(ge));
                    cur += sizeof(ge);
                    // H3.2: Validate specialization entry offset+size within spec_data_size!
                    if (ge.offset > q.spec_data_size || ge.size > q.spec_data_size - ge.offset) {
                        spec_bad = 1;
                        break;
                    }
                    smap[i] = (VkSpecializationMapEntry){
                        .constantID = ge.constant_id, .offset = ge.offset, .size = (size_t)ge.size,
                    };
                }
                if (spec_bad) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                    break;
                }
                sinfo = (VkSpecializationInfo){
                    .mapEntryCount = q.spec_map_count, .pMapEntries = smap,
                    .dataSize = q.spec_data_size, .pData = cur,
                };
                pspec = &sinfo;
            }
            VkComputePipelineCreateInfo ci = {
                .sType = 29, .pNext = NULL, .flags = q.flags,
                .stage = {
                    .sType = 18, .pNext = NULL, .flags = q.stage_flags,
                    .stage = 0x20 /* VK_SHADER_STAGE_COMPUTE_BIT */,
                    .module = sm->handle,
                    .pName = q.entry_name[0] ? q.entry_name : "main",
                    .pSpecializationInfo = pspec,
                },
                .layout = pl->handle,
                .basePipelineHandle = 0, .basePipelineIndex = -1,
            };
            VkPipeline hp = 0;
            uint64_t t_vk = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
            VkResult vr = vk.CreateComputePipelines(d->dev, 0, 1, &ci, NULL, &hp);
            if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_vk) / 1000ULL;
            }
            if (vr != 0 || !hp) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_pipeline_meta *pm = calloc(1, sizeof(*pm));
            if (pm) {
                pm->shader_id = sm->id;
                pm->layout_id = pl->id;
                pm->flags = q.flags;
                pm->stage_flags = q.stage_flags;
                memcpy(pm->entry_name, q.entry_name, sizeof(pm->entry_name));
                pm->entry_name[sizeof(pm->entry_name) - 1] = '\0';
                if (q.spec_map_count > 0 && q.spec_data_size > 0 && q.spec_data_size <= VGPU_CKPT_MAX_SPEC_DATA) {
                    pm->spec_map = malloc((size_t)q.spec_map_count * sizeof(struct vgpu_vk_spec_map_entry));
                    pm->spec_data = malloc(q.spec_data_size);
                    if (pm->spec_map && pm->spec_data) {
                        pm->spec_map_count = q.spec_map_count;
                        pm->spec_data_size = q.spec_data_size;
                        memcpy(pm->spec_map, pbuf + sizeof(q),
                               (size_t)q.spec_map_count * sizeof(struct vgpu_vk_spec_map_entry));
                        memcpy(pm->spec_data,
                               pbuf + sizeof(q) + (size_t)q.spec_map_count * sizeof(struct vgpu_vk_spec_map_entry),
                               q.spec_data_size);
                    } else {
                        free(pm->spec_map); free(pm->spec_data);
                        pm->spec_map = NULL; pm->spec_data = NULL;
                    }
                }
                sm->refcnt++;
                pl->refcnt++;
                if (sm->meta) {
                    pm->access_map = ((const struct vgpu_shader_meta *)sm->meta)->access_map;
                } else {
                    pm->access_map.conservative = 1;
                }
            }
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = sess->next_id++; slot->dev_id = d->id;
            slot->parent_id = pl->parent_id; slot->handle = hp;
            slot->meta = pm;
            struct vgpu_vk_id_resp r = { .id = slot->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_PIPELINE: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *o = sess_find_obj(sess->pipelines, VGPU_SESS_MAX_PIPES, q.device_id, q.handle_id);
                if (d && d->dev && o) {
                    sess_wait_idle_if_pending(sess, d);
                    if (o->handle) vk.DestroyPipeline(d->dev, o->handle, NULL);
                    struct vgpu_pipeline_meta *pm = (struct vgpu_pipeline_meta *)o->meta;
                    if (pm) {
                        sess_shader_unref(sess, d->id, pm->shader_id);
                        sess_pipe_layout_unref(sess, d->id, pm->layout_id);
                    }
                    sess_free_pipeline_meta(o);
                    memset(o, 0, sizeof(*o));
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_CREATE_DESC_POOL: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_desc_pool_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_desc_pool_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || q.max_sets == 0 || q.max_sets > 4096U || q.pool_size_count > 32U ||
                sizeof(q) + (size_t)q.pool_size_count * sizeof(struct vgpu_vk_desc_pool_size) > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_sess_obj *slot = sess_alloc_obj(sess->desc_pools, VGPU_SESS_MAX_DESC_POOLS);
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkDescriptorPoolSize ps[32];
            const uint8_t *cur = pbuf + sizeof(q);
            int bad_pool = (q.pool_size_count == 0);
            for (uint32_t i = 0; i < q.pool_size_count; i++) {
                struct vgpu_vk_desc_pool_size gp;
                memcpy(&gp, cur + (size_t)i * sizeof(gp), sizeof(gp));
                if (gp.descriptor_count == 0 || gp.descriptor_count > 16384U) { bad_pool = 1; break; }
                ps[i] = (VkDescriptorPoolSize){ .type = gp.type, .descriptorCount = gp.descriptor_count };
            }
            if (bad_pool) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkDescriptorPoolCreateInfo ci = {
                .sType = 33, .pNext = NULL, .flags = q.flags,
                .maxSets = q.max_sets, .poolSizeCount = q.pool_size_count,
                .pPoolSizes = q.pool_size_count ? ps : NULL,
            };
            VkDescriptorPool dp = 0;
            VkResult vr = vk.CreateDescriptorPool(d->dev, &ci, NULL, &dp);
            if (vr != 0 || !dp) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = sess->next_id++; slot->dev_id = d->id;
            slot->parent_id = (uint64_t)q.flags; slot->handle = dp;
            struct vgpu_desc_pool_meta *dpm = calloc(1, sizeof(*dpm));
            if (dpm) {
                dpm->flags = q.flags;
                dpm->max_sets = q.max_sets;
                dpm->pool_size_count = q.pool_size_count;
                for (uint32_t i = 0; i < q.pool_size_count; i++) {
                    memcpy(&dpm->pool_sizes[i], cur + (size_t)i * sizeof(struct vgpu_vk_desc_pool_size),
                           sizeof(struct vgpu_vk_desc_pool_size));
                }
            }
            slot->meta = dpm;
            struct vgpu_vk_id_resp r = { .id = slot->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_DESC_POOL:
        case VGPU_VK_OP_RESET_DESC_POOL: {
            VkResult vr = VGPU_VK_SUCCESS;
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *po = sess_find_obj(sess->desc_pools, VGPU_SESS_MAX_DESC_POOLS, q.device_id, q.handle_id);
                if (d && d->dev && po) {
                    sess_wait_idle_if_pending(sess, d);
                    for (int i = 0; i < VGPU_SESS_MAX_DESC_SETS; i++) {
                        if (sess->desc_sets[i].in_use && sess->desc_sets[i].dev_id == d->id &&
                            sess->desc_sets[i].parent_id == po->id) {
                            struct vgpu_desc_set_meta *dsm = (struct vgpu_desc_set_meta *)sess->desc_sets[i].meta;
                            if (dsm && dsm->dsl_id) sess_dsl_unref(sess, d->id, dsm->dsl_id);
                            sess_free_desc_set_meta(&sess->desc_sets[i]);
                            memset(&sess->desc_sets[i], 0, sizeof(sess->desc_sets[i]));
                            memset(&sess->ds_meta[i], 0, sizeof(sess->ds_meta[i]));
                        }
                    }
                    if (hdr.opcode == VGPU_VK_OP_DESTROY_DESC_POOL) {
                        if (po->handle) vk.DestroyDescriptorPool(d->dev, po->handle, NULL);
                        sess_free_desc_pool_meta(po);
                        memset(po, 0, sizeof(*po));
                    } else if (po->handle) {
                        vr = vk.ResetDescriptorPool(d->dev, po->handle, 0);
                    }
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        case VGPU_VK_OP_ALLOC_DESC_SETS: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_alloc_desc_sets_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_alloc_desc_sets_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_obj *po = sess_find_obj(sess->desc_pools, VGPU_SESS_MAX_DESC_POOLS, q.device_id, q.pool_id);
            if (!d || !d->dev || !po || q.set_count == 0 || q.set_count > 64U ||
                sizeof(q) + (size_t)q.set_count * sizeof(uint64_t) > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkDescriptorSetLayout hdsls[64];
            uint64_t dsl_ids[64];
            uint64_t gdsl_ids[64];
            struct vgpu_sess_obj *dsl_objs[64];
            VkDescriptorSet hsets[64];
            struct vgpu_sess_obj *slots[64];
            const uint8_t *cur = pbuf + sizeof(q);
            int bad = 0;
            for (uint32_t i = 0; i < q.set_count; i++) {
                uint64_t lid = 0;
                memcpy(&lid, cur + (size_t)i * sizeof(uint64_t), sizeof(lid));
                struct vgpu_sess_obj *lo = sess_find_obj(sess->dsls, VGPU_SESS_MAX_DSLS, d->id, lid);
                if (!lo) { bad = 1; break; }
                hdsls[i] = lo->handle;
                dsl_ids[i] = lid;
                gdsl_ids[i] = lid;
                dsl_objs[i] = lo;
            }
            if (bad) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            // Reserve guest slots up front
            uint32_t reserved = 0;
            for (int i = 0; i < VGPU_SESS_MAX_DESC_SETS && reserved < q.set_count; i++) {
                if (!sess->desc_sets[i].in_use) slots[reserved++] = &sess->desc_sets[i];
            }
            if (reserved < q.set_count) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkDescriptorSetAllocateInfo ai = {
                .sType = 34, .pNext = NULL, .descriptorPool = po->handle,
                .descriptorSetCount = q.set_count, .pSetLayouts = hdsls,
            };
            VkResult vr = vk.AllocateDescriptorSets(d->dev, &ai, hsets);
            if (vr != 0) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
                break;
            }
            uint64_t out_ids[64];
            for (uint32_t i = 0; i < q.set_count; i++) {
                struct vgpu_desc_set_meta *dsm = calloc(1, sizeof(*dsm));
                if (dsm) {
                    dsm->dsl_id = gdsl_ids[i];
                    dsl_objs[i]->refcnt++;
                }
                slots[i]->in_use = 1;
                slots[i]->alive = 1;
                slots[i]->refcnt = 1;
                slots[i]->id = sess->next_id++;
                slots[i]->dev_id = d->id;
                slots[i]->parent_id = po->id;
                slots[i]->handle = hsets[i];
                slots[i]->meta = dsm;
                ptrdiff_t sidx = slots[i] - sess->desc_sets;
                if (sidx >= 0 && sidx < VGPU_SESS_MAX_DESC_SETS) {
                    memset(&sess->ds_meta[sidx], 0, sizeof(sess->ds_meta[sidx]));
                    sess->ds_meta[sidx].dsl_id = dsl_ids[i];
                }
                out_ids[i] = slots[i]->id;
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, out_ids, q.set_count * (uint32_t)sizeof(uint64_t));
            break;
        }
        case VGPU_VK_OP_FREE_DESC_SETS: {
            VkResult vr = VGPU_VK_SUCCESS;
            if (hdr.payload_len >= sizeof(struct vgpu_vk_free_desc_sets_req)) {
                struct vgpu_vk_free_desc_sets_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *po = sess_find_obj(sess->desc_pools, VGPU_SESS_MAX_DESC_POOLS, q.device_id, q.pool_id);
                if (d && d->dev && po && (po->parent_id & 0x1U) && q.set_count <= 64U &&
                    sizeof(q) + (size_t)q.set_count * sizeof(uint64_t) <= hdr.payload_len) {
                    VkDescriptorSet hsets[64];
                    uint32_t n = 0;
                    const uint8_t *cur = pbuf + sizeof(q);
                    sess_wait_idle_if_pending(sess, d);
                    for (uint32_t i = 0; i < q.set_count; i++) {
                        uint64_t sid = 0;
                        memcpy(&sid, cur + (size_t)i * sizeof(uint64_t), sizeof(sid));
                        struct vgpu_sess_obj *so = sess_find_obj(sess->desc_sets, VGPU_SESS_MAX_DESC_SETS, d->id, sid);
                        // H3.3: Verify descriptor set actually belongs to this pool before freeing!
                        if (so && so->parent_id == po->id) {
                            ptrdiff_t sidx = so - sess->desc_sets;
                            if (sidx >= 0 && sidx < VGPU_SESS_MAX_DESC_SETS) {
                                memset(&sess->ds_meta[sidx], 0, sizeof(sess->ds_meta[sidx]));
                            }
                            struct vgpu_desc_set_meta *dsm = (struct vgpu_desc_set_meta *)so->meta;
                            if (dsm && dsm->dsl_id) sess_dsl_unref(sess, d->id, dsm->dsl_id);
                            sess_free_desc_set_meta(so);
                            hsets[n++] = so->handle;
                            memset(so, 0, sizeof(*so));
                        }
                    }
                    if (n > 0) vr = vk.FreeDescriptorSets(d->dev, po->handle, n, hsets);
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        case VGPU_VK_OP_UPDATE_DESC_SETS: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_update_desc_sets_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_update_desc_sets_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || q.write_count > 128U ||
                sizeof(q) + (size_t)q.write_count * sizeof(struct vgpu_vk_write_desc_buf) > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkWriteDescriptorSet writes[128];
            VkDescriptorBufferInfo binfos[128];
            struct {
                ptrdiff_t sidx;
                uint64_t buf_id;
                uint64_t offset;
                uint64_t rsz;
                uint64_t raw_range;
                uint32_t binding;
                uint32_t elem;
                uint8_t  whole_size;
            } track_ops[128];
            uint32_t nw = 0;
            int ds_overflow_reject = 0;
            const uint8_t *cur = pbuf + sizeof(q);
            // Audit Item 2: Pass 1 validates ALL writes and enforces VGPU_DS_TRACK_MAX fail-closed
            // BEFORE mutating ds_meta or calling host vk.UpdateDescriptorSets (zero untracked host bindings!).
            for (uint32_t i = 0; i < q.write_count; i++) {
                struct vgpu_vk_write_desc_buf gw;
                memcpy(&gw, cur + (size_t)i * sizeof(gw), sizeof(gw));
                struct vgpu_sess_obj *so = sess_find_obj(sess->desc_sets, VGPU_SESS_MAX_DESC_SETS, d->id, gw.dst_set_id);
                struct vgpu_sess_buf *bo = sess_find_buf(sess, d->id, gw.buffer_id);
                if (!so || !bo || !bo->buf || bo->mem_id == 0) {
                    ds_overflow_reject = 1;
                    break;
                }
                // Only allow buffer descriptor types (UNIFORM/STORAGE_BUFFER[_DYNAMIC])
                // because pImageInfo & pTexelBufferView are NULL.
                if (gw.descriptor_type != 6U && gw.descriptor_type != 7U &&
                    gw.descriptor_type != 8U && gw.descriptor_type != 9U) {
                    ds_overflow_reject = 1;
                    break;
                }
                // Validate descriptor buffer offset & range against buffer size.
                if (gw.offset > bo->size ||
                    (gw.range != UINT64_MAX && (gw.range == 0 || gw.range > bo->size - gw.offset))) {
                    ds_overflow_reject = 1;
                    break;
                }
                ptrdiff_t sidx = so - sess->desc_sets;
                if (sidx < 0 || sidx >= VGPU_SESS_MAX_DESC_SETS) {
                    ds_overflow_reject = 1;
                    break;
                }
                const struct vgpu_sess_ds_meta *dm = &sess->ds_meta[sidx];
                // Validate binding index, array element, and descriptor type against the set's DSL schema.
                struct vgpu_sess_obj *dslo = sess_find_obj_any(sess->dsls, VGPU_SESS_MAX_DSLS, d->id, dm->dsl_id);
                if (!dslo) { ds_overflow_reject = 1; break; }
                const struct vgpu_sess_dsl_meta *dsm = &sess->dsl_meta[dslo - sess->dsls];
                int dsl_match = 0;
                for (uint32_t bi = 0; bi < dsm->count; bi++) {
                    if (dsm->ents[bi].binding == gw.dst_binding) {
                        if (gw.dst_array_elem < dsm->ents[bi].descriptor_count &&
                            gw.descriptor_type == dsm->ents[bi].descriptor_type) {
                            dsl_match = 1;
                        }
                        break;
                    }
                }
                if (!dsl_match) { ds_overflow_reject = 1; break; }
                if (dm->overflow) { ds_overflow_reject = 1; break; }
                int exists = 0;
                for (uint32_t j = 0; j < dm->count; j++) {
                    if (dm->ents[j].binding == gw.dst_binding && dm->ents[j].elem == gw.dst_array_elem) {
                        exists = 1;
                        break;
                    }
                }
                uint32_t pending_new = 0;
                if (!exists) {
                    for (uint32_t t = 0; t < nw; t++) {
                        if (track_ops[t].sidx != sidx) continue;
                        if (track_ops[t].binding == gw.dst_binding && track_ops[t].elem == gw.dst_array_elem) {
                            exists = 1;
                            break;
                        }
                        int already_in_dm = 0;
                        for (uint32_t j = 0; j < dm->count; j++) {
                            if (dm->ents[j].binding == track_ops[t].binding && dm->ents[j].elem == track_ops[t].elem) {
                                already_in_dm = 1;
                                break;
                            }
                        }
                        if (!already_in_dm) {
                            int dup_prev = 0;
                            for (uint32_t p = 0; p < t; p++) {
                                if (track_ops[p].sidx == sidx &&
                                    track_ops[p].binding == track_ops[t].binding &&
                                    track_ops[p].elem == track_ops[t].elem) {
                                    dup_prev = 1;
                                    break;
                                }
                            }
                            if (!dup_prev) pending_new++;
                        }
                    }
                    if (!exists && dm->count + pending_new >= VGPU_DS_TRACK_MAX) {
                        ds_overflow_reject = 1;
                        break;
                    }
                }
                binfos[nw] = (VkDescriptorBufferInfo){
                    .buffer = bo->buf, .offset = gw.offset, .range = gw.range,
                };
                writes[nw] = (VkWriteDescriptorSet){
                    .sType = 35, .pNext = NULL, .dstSet = so->handle,
                    .dstBinding = gw.dst_binding, .dstArrayElement = gw.dst_array_elem,
                    .descriptorCount = 1, .descriptorType = gw.descriptor_type,
                    .pImageInfo = NULL, .pBufferInfo = &binfos[nw], .pTexelBufferView = NULL,
                };
                track_ops[nw].sidx = sidx;
                track_ops[nw].buf_id = gw.buffer_id;
                track_ops[nw].offset = gw.offset;
                track_ops[nw].rsz = (gw.range == UINT64_MAX) ? (bo->size - gw.offset) : gw.range;
                track_ops[nw].raw_range = gw.range;
                track_ops[nw].binding = gw.dst_binding;
                track_ops[nw].elem = gw.dst_array_elem;
                track_ops[nw].whole_size = (gw.range == UINT64_MAX) ? 1U : 0U;
                nw++;
            }
            if (ds_overflow_reject) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            if (nw > 0) {
                sess_wait_idle_if_pending(sess, d);
                uint64_t t_vk = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                vk.UpdateDescriptorSets(d->dev, nw, writes, 0, NULL);
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_vk) / 1000ULL;
                }
                for (uint32_t t = 0; t < nw; t++) {
                    struct vgpu_sess_ds_meta *dm = &sess->ds_meta[track_ops[t].sidx];
                    int replaced = 0;
                    for (uint32_t j = 0; j < dm->count; j++) {
                        if (dm->ents[j].binding == track_ops[t].binding && dm->ents[j].elem == track_ops[t].elem) {
                            dm->ents[j].buf_id = track_ops[t].buf_id;
                            dm->ents[j].offset = track_ops[t].offset;
                            dm->ents[j].range = track_ops[t].rsz;
                            dm->ents[j].whole_size = track_ops[t].whole_size;
                            replaced = 1;
                            break;
                        }
                    }
                    if (replaced && dm->count > 0) {
                        for (uint32_t j = 0; j < dm->count; j++) {
                            if (dm->ents[j].binding == track_ops[t].binding && dm->ents[j].elem == track_ops[t].elem) {
                                dm->ents[j].descriptor_type = (uint8_t)writes[t].descriptorType;
                                break;
                            }
                        }
                    }
                    if (!replaced && dm->count < VGPU_DS_TRACK_MAX) {
                        struct vgpu_ds_binding *be = &dm->ents[dm->count++];
                        be->buf_id = track_ops[t].buf_id;
                        be->offset = track_ops[t].offset;
                        be->range = track_ops[t].rsz;
                        be->binding = track_ops[t].binding;
                        be->elem = track_ops[t].elem;
                        be->whole_size = track_ops[t].whole_size;
                        be->descriptor_type = (uint8_t)writes[t].descriptorType;
                    }
                    struct vgpu_desc_set_meta *dsm = (struct vgpu_desc_set_meta *)sess->desc_sets[track_ops[t].sidx].meta;
                    if (dsm) {
                        int wrep = 0;
                        for (uint32_t j = 0; j < dsm->write_count; j++) {
                            if (dsm->writes[j].binding == track_ops[t].binding &&
                                dsm->writes[j].elem == track_ops[t].elem) {
                                dsm->writes[j].buf_id = track_ops[t].buf_id;
                                dsm->writes[j].offset = track_ops[t].offset;
                                dsm->writes[j].range = track_ops[t].raw_range;
                                dsm->writes[j].descriptor_type = (uint32_t)writes[t].descriptorType;
                                wrep = 1;
                                break;
                            }
                        }
                        if (!wrep && dsm->write_count < VGPU_CKPT_MAX_DS_WRITES) {
                            if (dsm->write_count >= dsm->write_cap) {
                                uint32_t ncap = dsm->write_cap ? (dsm->write_cap * 2U) : 8U;
                                if (ncap > VGPU_CKPT_MAX_DS_WRITES) ncap = VGPU_CKPT_MAX_DS_WRITES;
                                struct vgpu_ckpt_desc_write_rec *nw_arr =
                                    realloc(dsm->writes, (size_t)ncap * sizeof(*nw_arr));
                                if (nw_arr) {
                                    dsm->writes = nw_arr;
                                    dsm->write_cap = ncap;
                                }
                            }
                            if (dsm->write_count < dsm->write_cap) {
                                struct vgpu_ckpt_desc_write_rec *we = &dsm->writes[dsm->write_count++];
                                memset(we, 0, sizeof(*we));
                                we->buf_id = track_ops[t].buf_id;
                                we->offset = track_ops[t].offset;
                                we->range = track_ops[t].raw_range;
                                we->binding = track_ops[t].binding;
                                we->elem = track_ops[t].elem;
                                we->descriptor_type = (uint32_t)writes[t].descriptorType;
                            }
                        }
                    }
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_CREATE_FENCE: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_create_fence_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_create_fence_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            struct vgpu_sess_obj *slot = sess_alloc_obj(sess->fences, VGPU_SESS_MAX_FENCES);
            if (!slot) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkFenceCreateInfo ci = { .sType = 8, .pNext = NULL, .flags = q.flags };
            VkFence hf = 0;
            VkResult vr = vk.CreateFence(d->dev, &ci, NULL, &hf);
            if (vr != 0 || !hf) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            slot->in_use = 1; slot->alive = 1; slot->refcnt = 1;
            slot->id = sess->next_id++; slot->dev_id = d->id;
            slot->parent_id = (q.flags & 1U) ? 2U : 0U; slot->handle = hf;
            slot->meta = NULL;
            struct vgpu_vk_id_resp r = { .id = slot->id };
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r));
            break;
        }
        case VGPU_VK_OP_DESTROY_FENCE: {
            if (hdr.payload_len >= sizeof(struct vgpu_vk_handle_req)) {
                struct vgpu_vk_handle_req q;
                memcpy(&q, pbuf, sizeof(q));
                struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
                struct vgpu_sess_obj *o = sess_find_obj(sess->fences, VGPU_SESS_MAX_FENCES, q.device_id, q.handle_id);
                if (d && d->dev && o) {
                    if (o->parent_id == 1U) {
                        (void)vk.DeviceWaitIdle(d->dev);
                        sess_mark_inflight_fences_signaled(sess, d->id);
                    }
                    sess_wait_idle_if_pending(sess, d);
                    if (o->handle) vk.DestroyFence(d->dev, o->handle, NULL);
                    memset(o, 0, sizeof(*o));
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        case VGPU_VK_OP_RESET_FENCES:
        case VGPU_VK_OP_WAIT_FOR_FENCES: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_fences_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_fences_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || q.fence_count == 0 || q.fence_count > 64U ||
                sizeof(q) + (size_t)q.fence_count * sizeof(uint64_t) > hdr.payload_len) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            VkFence hfences[64];
            uint64_t fids[64];
            const uint8_t *cur = pbuf + sizeof(q);
            int bad = 0;
            for (uint32_t i = 0; i < q.fence_count; i++) {
                memcpy(&fids[i], cur + (size_t)i * sizeof(uint64_t), sizeof(uint64_t));
                struct vgpu_sess_obj *fo = sess_find_obj(sess->fences, VGPU_SESS_MAX_FENCES, d->id, fids[i]);
                if (!fo) { bad = 1; break; }
                if (hdr.opcode == VGPU_VK_OP_RESET_FENCES) {
                    if (fo->parent_id == 1U) { bad = 1; break; }
                    for (uint32_t pi = 0; pi < d->pending_cb_count; pi++) {
                        if (d->pending_fence_ids[pi] == fids[i]) { bad = 1; break; }
                    }
                    if (bad) break;
                }
                hfences[i] = fo->handle;
            }
            if (bad) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            VkResult vr;
            if (hdr.opcode == VGPU_VK_OP_RESET_FENCES) {
                vr = vk.ResetFences(d->dev, q.fence_count, hfences);
                if (vr == VGPU_VK_SUCCESS) {
                    for (uint32_t i = 0; i < q.fence_count; i++) {
                        struct vgpu_sess_obj *fo = sess_find_obj(sess->fences, VGPU_SESS_MAX_FENCES, d->id, fids[i]);
                        if (fo) fo->parent_id = 0U;
                    }
                }
            } else {
                uint64_t eff_timeout = q.timeout_ns;
                if (g_max_fence_ns > 0 && eff_timeout > g_max_fence_ns) {
                    eff_timeout = g_max_fence_ns;
                }
                uint64_t t_fw = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                vr = vk.WaitForFences(d->dev, q.fence_count, hfences, q.wait_all ? 1U : 0U, eff_timeout);
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->fence_wait_us += (vgpu_now_ns() - t_fw) / 1000ULL;
                }
                if (vr == VGPU_VK_SUCCESS) {
                    for (uint32_t i = 0; i < q.fence_count; i++) {
                        if (q.wait_all || vk.GetFenceStatus(d->dev, hfences[i]) == VGPU_VK_SUCCESS) {
                            struct vgpu_sess_obj *fo = sess_find_obj(sess->fences, VGPU_SESS_MAX_FENCES, d->id, fids[i]);
                            if (fo) fo->parent_id = 2U;
                            sess_reclaim_pending_cbs(sess, d, fids[i], 0);
                        }
                    }
                } else if (vr == VGPU_VK_ERROR_DEVICE_LOST) {
                    fprintf(stderr, "[vgpud] VK_ERROR_DEVICE_LOST in WaitForFences — tearing down session\n");
                    session_fatal = 1;
                }
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        case VGPU_VK_OP_GET_FENCE_STATUS: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_handle_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_handle_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            struct vgpu_sess_obj *fo = sess_find_obj(sess->fences, VGPU_SESS_MAX_FENCES, q.device_id, q.handle_id);
            if (!d || !d->dev || !fo) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            VkResult vr = vk.GetFenceStatus(d->dev, fo->handle);
            if (vr == VGPU_VK_SUCCESS) {
                fo->parent_id = 2U;
                sess_reclaim_pending_cbs(sess, d, fo->id, 0);
            } else if (vr == VGPU_VK_ERROR_DEVICE_LOST) {
                fprintf(stderr, "[vgpud] VK_ERROR_DEVICE_LOST in GetFenceStatus — tearing down session\n");
                session_fatal = 1;
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
            break;
        }
        case VGPU_VK_OP_QUEUE_SUBMIT: {
            if (hdr.payload_len < sizeof(struct vgpu_vk_queue_submit_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                break;
            }
            struct vgpu_vk_queue_submit_req q;
            memcpy(&q, pbuf, sizeof(q));
            struct vgpu_sess_dev *d = sess_find_dev(sess, q.device_id);
            if (!d || !d->dev || !d->queue || !d->replay_pool ||
                q.stream_bytes > hdr.payload_len ||
                sizeof(q) + (size_t)q.stream_bytes > hdr.payload_len ||
                (q.flags & ~(VGPU_SUBMIT_FLAG_RESET_FENCE | VGPU_SUBMIT_FLAG_HAS_MAP_UPDATES)) != 0) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            if (q.flags & VGPU_SUBMIT_FLAG_HAS_MAP_UPDATES) {
                size_t tail_off = sizeof(q) + (size_t)q.stream_bytes;
                if (!sess->sync_v2 || hdr.payload_len - tail_off < sizeof(struct vgpu_vk_submit_map_hdr)) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                    break;
                }
                struct vgpu_vk_submit_map_hdr mh;
                memcpy(&mh, pbuf + tail_off, sizeof(mh));
                tail_off += sizeof(mh);
                if (mh.count > VGPU_SUBMIT_MAX_MAP_UPDATES ||
                    (hdr.payload_len - tail_off) / sizeof(struct vgpu_vk_mem_map_entry) < mh.count) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                    break;
                }
                for (uint32_t mi = 0; mi < mh.count; mi++) {
                    struct vgpu_vk_mem_map_entry me;
                    memcpy(&me, pbuf + tail_off + (size_t)mi * sizeof(me), sizeof(me));
                    struct vgpu_sess_mem *mm = sess_find_mem(sess, d->id, me.mem_id);
                    if (!mm) continue;
                    mm->guest_mapped = me.is_mapped ? 1U : 0U;
                    if (mm->guest_mapped) {
                        uint64_t off = (me.map_offset < mm->alloc_sz) ? me.map_offset : mm->alloc_sz;
                        uint64_t avail = mm->alloc_sz - off;
                        mm->map_offset = off;
                        mm->map_size = (me.map_size == UINT64_MAX || me.map_size > avail) ? avail : me.map_size;
                    } else {
                        mm->map_offset = 0;
                        mm->map_size = 0;
                    }
                    if (me.flags & 1U) {
                        sess_mem_mark_dirty_range(&mm->host_dirty, &mm->host_dirty_off, &mm->host_dirty_end,
                                                  mm->alloc_sz, 0, mm->alloc_sz);
                    }
                }
            }
            VkFence hfence = 0;
            struct vgpu_sess_obj *sub_fo = NULL;
            if (q.fence_id != 0) {
                struct vgpu_sess_obj *fo = sess_find_obj(sess->fences, VGPU_SESS_MAX_FENCES, d->id, q.fence_id);
                if (!fo) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                    break;
                }
                if (q.flags & VGPU_SUBMIT_FLAG_RESET_FENCE) {
                    int inflight = (fo->parent_id == 1U);
                    for (uint32_t pi = 0; !inflight && pi < d->pending_cb_count; pi++) {
                        if (d->pending_fence_ids[pi] == q.fence_id) { inflight = 1; break; }
                    }
                    if (inflight) {
                        s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                        break;
                    }
                    VkResult rvr = vk.ResetFences(d->dev, 1, &fo->handle);
                    if (rvr != VGPU_VK_SUCCESS) {
                        s_rc = vgpu_vk_send(cfd, hdr.opcode, rvr, NULL, 0);
                        break;
                    }
                    fo->parent_id = 0U;
                }
                // Reject submitting a fence that is already in-flight or already signaled.
                int fence_busy = (fo->parent_id != 0U);
                for (uint32_t pi = 0; !fence_busy && pi < d->pending_cb_count; pi++) {
                    if (d->pending_fence_ids[pi] == q.fence_id) { fence_busy = 1; break; }
                }
                if (fence_busy || vk.GetFenceStatus(d->dev, fo->handle) != 1 /* VK_NOT_READY */) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                    break;
                }
                hfence = fo->handle;
                sub_fo = fo;
            }
            if (q.stream_bytes == 0) {
                sess_sync_all_mems(sess, d, 1, 1);
                VkSubmitInfo si = { .sType = 4, .pNext = NULL };
                uint64_t t_vk = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                VkResult vr = vk.QueueSubmit(d->queue, 0, &si, hfence);
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_vk) / 1000ULL;
                }
                if (vr == 0 && sub_fo) sub_fo->parent_id = 1U;
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
                break;
            }
            if (d->pending_cb_count >= VGPU_SESS_MAX_PENDING_CBS) {
                uint64_t t_fw = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                (void)vk.QueueWaitIdle(d->queue);
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->fence_wait_us += (vgpu_now_ns() - t_fw) / 1000ULL;
                }
                sess_reclaim_pending_cbs(sess, d, 0, 1);
            }
            uint64_t t_cb = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
            uint32_t replay_cmds = 0;
            VkCommandBuffer hcb = NULL;
            VkCommandBufferAllocateInfo cbai = {
                .sType = 40, .pNext = NULL, .commandPool = d->replay_pool,
                .level = 0, .commandBufferCount = 1,
            };
            VkResult vr = vk.AllocateCommandBuffers(d->dev, &cbai, &hcb);
            if (vr != 0 || !hcb) {
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_cb) / 1000ULL;
                }
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr != 0 ? vr : VGPU_VK_ERROR_OUT_OF_HOST_MEMORY, NULL, 0);
                break;
            }
            VkCommandBufferBeginInfo cbbi = { .sType = 42, .pNext = NULL, .flags = 1 /* ONE_TIME_SUBMIT */ };
            vr = vk.BeginCommandBuffer(hcb, &cbbi);
            if (vr != 0) {
                vk.FreeCommandBuffers(d->dev, d->replay_pool, 1, &hcb);
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_cb) / 1000ULL;
                }
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
                break;
            }

            // Replay recorded linear guest command stream and collect referenced host memory ranges
            struct vgpu_mem_range cb_ranges[VGPU_CB_TRACK_RANGES];
            uint32_t cb_rcnt = 0;
            uint8_t cb_overflow = 0;
            int has_mem_ops = 0;
            int cb_pipe_bound = 0;
            uint64_t cb_pipe_need_sets = 0;
            uint32_t cb_ds_bound_mask = 0;
            struct { ptrdiff_t sidx; uint8_t has_dyn; } cb_bound_sets[VGPU_PL_MAX_SETS];
            for (uint32_t si_i = 0; si_i < VGPU_PL_MAX_SETS; si_i++) {
                cb_bound_sets[si_i].sidx = -1;
                cb_bound_sets[si_i].has_dyn = 0;
            }
            const struct vgpu_pipe_access_map *cb_pipe_access = NULL;
            const uint8_t *stream = pbuf + sizeof(q);
            size_t off = 0;
            int replay_ok = 1;
            while (off + sizeof(struct vgpu_cmd_hdr) <= q.stream_bytes) {
                struct vgpu_cmd_hdr ch;
                memcpy(&ch, stream + off, sizeof(ch));
                if (ch.byte_size < sizeof(ch) || (ch.byte_size & 7U) != 0 ||
                    off + ch.byte_size > q.stream_bytes) {
                    replay_ok = 0;
                    break;
                }
                replay_cmds++;
                const uint8_t *pkt = stream + off;
                switch (ch.op) {
                case VGPU_CMD_BIND_PIPELINE: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_bind_pipeline)) { replay_ok = 0; break; }
                    struct vgpu_cmd_bind_pipeline c;
                    memcpy(&c, pkt, sizeof(c));
                    if (c.bind_point != 1U /* VK_PIPELINE_BIND_POINT_COMPUTE */) { replay_ok = 0; break; }
                    struct vgpu_sess_obj *po = sess_find_obj(sess->pipelines, VGPU_SESS_MAX_PIPES, d->id, c.pipeline_id);
                    if (!po) { replay_ok = 0; break; }
                    vk.CmdBindPipeline(hcb, c.bind_point, po->handle);
                    cb_pipe_bound = 1;
                    cb_pipe_need_sets = po->parent_id;
                    struct vgpu_pipeline_meta *pm = (struct vgpu_pipeline_meta *)po->meta;
                    cb_pipe_access = pm ? &pm->access_map : NULL;
                    break;
                }
                case VGPU_CMD_BIND_DESC_SETS: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_bind_desc_sets)) { replay_ok = 0; break; }
                    struct vgpu_cmd_bind_desc_sets c;
                    memcpy(&c, pkt, sizeof(c));
                    if (c.bind_point != 1U /* VK_PIPELINE_BIND_POINT_COMPUTE */) { replay_ok = 0; break; }
                    size_t need = sizeof(c) + (size_t)c.set_count * sizeof(uint64_t) +
                                  (size_t)c.dyn_offset_count * sizeof(uint32_t);
                    if (c.set_count > 32U || c.dyn_offset_count > 64U || need > ch.byte_size) { replay_ok = 0; break; }
                    struct vgpu_sess_obj *lo = sess_find_obj_any(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, d->id, c.layout_id);
                    if (!lo || !lo->handle) { replay_ok = 0; break; }
                    const struct vgpu_sess_pl_meta *pmeta = &sess->pl_meta[lo - sess->pipe_layouts];
                    if (c.set_count == 0 || c.first_set > pmeta->set_count ||
                        c.set_count > pmeta->set_count - c.first_set ||
                        c.first_set + c.set_count > g_max_bound_sets) {
                        replay_ok = 0;
                        break;
                    }
                    VkDescriptorSet hds[VGPU_PL_MAX_SETS];
                    ptrdiff_t set_idxs[VGPU_PL_MAX_SETS];
                    ptrdiff_t set_dsl_idxs[VGPU_PL_MAX_SETS];
                    uint32_t doffs[64];
                    uint32_t expected_dyn = 0;
                    const uint8_t *cur = pkt + sizeof(c);
                    for (uint32_t i = 0; i < c.set_count; i++) {
                        uint64_t sid = 0;
                        memcpy(&sid, cur, sizeof(sid));
                        cur += sizeof(sid);
                        struct vgpu_sess_obj *so = sess_find_obj(sess->desc_sets, VGPU_SESS_MAX_DESC_SETS, d->id, sid);
                        if (!so) { replay_ok = 0; break; }
                        ptrdiff_t sidx = so - sess->desc_sets;
                        if (sidx < 0 || sidx >= VGPU_SESS_MAX_DESC_SETS) { replay_ok = 0; break; }
                        const struct vgpu_sess_ds_meta *dm = &sess->ds_meta[sidx];
                        if (dm->dsl_id != pmeta->dsl_ids[c.first_set + i]) { replay_ok = 0; break; }
                        struct vgpu_sess_obj *dslo = sess_find_obj_any(sess->dsls, VGPU_SESS_MAX_DSLS, d->id, dm->dsl_id);
                        if (!dslo) { replay_ok = 0; break; }
                        const struct vgpu_sess_dsl_meta *dsm = &sess->dsl_meta[dslo - sess->dsls];
                        for (uint32_t bi = 0; bi < dsm->count; bi++) {
                            if (dsm->ents[bi].descriptor_type == 8U || dsm->ents[bi].descriptor_type == 9U) {
                                expected_dyn += dsm->ents[bi].descriptor_count;
                            }
                        }
                        hds[i] = so->handle;
                        set_idxs[i] = sidx;
                        set_dsl_idxs[i] = dslo - sess->dsls;
                        if (dm->overflow) { replay_ok = 0; break; }
                        for (uint32_t j = 0; j < dm->count; j++) {
                            if (dm->ents[j].buf_id == UINT64_MAX) {
                                replay_ok = 0;
                                break;
                            }
                            struct vgpu_sess_buf *bo = sess_find_buf(sess, d->id, dm->ents[j].buf_id);
                            if (!bo || !bo->buf || bo->mem_id == 0) {
                                replay_ok = 0;
                                break;
                            }
                        }
                        if (!replay_ok) break;
                    }
                    if (!replay_ok || c.dyn_offset_count != expected_dyn) { replay_ok = 0; break; }
                    if (c.dyn_offset_count > 0) {
                        memcpy(doffs, cur, (size_t)c.dyn_offset_count * sizeof(uint32_t));
                        uint32_t dyn_idx = 0;
                        for (uint32_t i = 0; i < c.set_count && replay_ok; i++) {
                            const struct vgpu_sess_ds_meta *dm = &sess->ds_meta[set_idxs[i]];
                            const struct vgpu_sess_dsl_meta *dsm = &sess->dsl_meta[set_dsl_idxs[i]];
                            for (uint32_t bi = 0; bi < dsm->count && replay_ok; bi++) {
                                if (dsm->ents[bi].descriptor_type != 8U && dsm->ents[bi].descriptor_type != 9U) {
                                    continue;
                                }
                                for (uint32_t ae = 0; ae < dsm->ents[bi].descriptor_count; ae++) {
                                    if (dyn_idx >= c.dyn_offset_count) { replay_ok = 0; break; }
                                    uint32_t dyn_off = doffs[dyn_idx++];
                                    const struct vgpu_ds_binding *be = NULL;
                                    for (uint32_t j = 0; j < dm->count; j++) {
                                        if (dm->ents[j].binding == dsm->ents[bi].binding && dm->ents[j].elem == ae) {
                                            be = &dm->ents[j];
                                            break;
                                        }
                                    }
                                    if (!be || be->buf_id == UINT64_MAX) { replay_ok = 0; break; }
                                    struct vgpu_sess_buf *bo = sess_find_buf(sess, d->id, be->buf_id);
                                    if (!bo || !bo->buf || bo->mem_id == 0 ||
                                        be->offset > bo->size || (uint64_t)dyn_off > bo->size - be->offset) {
                                        replay_ok = 0;
                                        break;
                                    }
                                    uint64_t eff_off = be->offset + (uint64_t)dyn_off;
                                    if (be->whole_size) {
                                        if (eff_off >= bo->size) { replay_ok = 0; break; }
                                    } else if (be->range == 0 || be->range > bo->size - eff_off) {
                                        replay_ok = 0;
                                        break;
                                    }
                                }
                            }
                        }
                        if (!replay_ok) break;
                    }
                    vk.CmdBindDescriptorSets(hcb, c.bind_point, lo->handle, c.first_set,
                                             c.set_count, hds, c.dyn_offset_count,
                                             c.dyn_offset_count ? doffs : NULL);
                    for (uint32_t i = 0; i < c.set_count; i++) {
                        uint32_t sslot = c.first_set + i;
                        cb_ds_bound_mask |= (1U << sslot);
                        if (sslot < VGPU_PL_MAX_SETS) {
                            cb_bound_sets[sslot].sidx = set_idxs[i];
                            cb_bound_sets[sslot].has_dyn = (c.dyn_offset_count > 0) ? 1U : 0U;
                        }
                    }
                    break;
                }
                case VGPU_CMD_PUSH_CONSTANTS: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_push_constants)) { replay_ok = 0; break; }
                    struct vgpu_cmd_push_constants c;
                    memcpy(&c, pkt, sizeof(c));
                    if (c.size == 0 || (c.offset & 3U) != 0 || (c.size & 3U) != 0 ||
                        c.size > g_max_push_const_sz || c.offset > g_max_push_const_sz - c.size ||
                        sizeof(c) + (size_t)c.size > ch.byte_size) { replay_ok = 0; break; }
                    struct vgpu_sess_obj *lo = sess_find_obj_any(sess->pipe_layouts, VGPU_SESS_MAX_PIPE_LAY, d->id, c.layout_id);
                    if (!lo || !lo->handle) { replay_ok = 0; break; }
                    const struct vgpu_sess_pl_meta *pmeta = &sess->pl_meta[lo - sess->pipe_layouts];
                    int pcr_ok = 0;
                    for (uint32_t pi = 0; pi < pmeta->pcr_count; pi++) {
                        uint32_t po = pmeta->pcrs[pi].offset;
                        uint32_t ps = pmeta->pcrs[pi].size;
                        if ((pmeta->pcrs[pi].stage_flags & c.stage_flags) == c.stage_flags &&
                            c.offset >= po && c.size <= ps && c.offset - po <= ps - c.size) {
                            pcr_ok = 1;
                            break;
                        }
                    }
                    if (!pcr_ok) { replay_ok = 0; break; }
                    vk.CmdPushConstants(hcb, lo->handle, c.stage_flags, c.offset, c.size, pkt + sizeof(c));
                    break;
                }
                case VGPU_CMD_DISPATCH: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_dispatch)) { replay_ok = 0; break; }
                    struct vgpu_cmd_dispatch c;
                    memcpy(&c, pkt, sizeof(c));
                    uint32_t req_mask = (cb_pipe_need_sets >= 32U) ? 0xFFFFFFFFU :
                                        (cb_pipe_need_sets > 0 ? ((1U << cb_pipe_need_sets) - 1U) : 0U);
                    if (!cb_pipe_bound || (cb_ds_bound_mask & req_mask) != req_mask) {
                        replay_ok = 0;
                        break;
                    }
                    // C-15: Bound compute dispatch workgroup counts to spec-safe limits!
                    if (c.group_x > 65535U || c.group_y > 65535U || c.group_z > 65535U) {
                        replay_ok = 0;
                        break;
                    }
                    for (uint32_t s_i = 0; s_i < VGPU_PL_MAX_SETS; s_i++) {
                        if (cb_bound_sets[s_i].sidx < 0 || !(cb_ds_bound_mask & (1U << s_i))) continue;
                        const struct vgpu_sess_ds_meta *dm = &sess->ds_meta[cb_bound_sets[s_i].sidx];
                        for (uint32_t j = 0; j < dm->count; j++) {
                            if (dm->ents[j].buf_id == UINT64_MAX) continue;
                            struct vgpu_sess_buf *bo = sess_find_buf(sess, d->id, dm->ents[j].buf_id);
                            if (!bo || bo->mem_id == 0) continue;
                            uint8_t acc = vgpu_pipe_lookup_access(cb_pipe_access, s_i, dm->ents[j].binding,
                                                                  dm->ents[j].descriptor_type);
                            if (acc == 0) continue;
                            has_mem_ops = 1;
                            if (cb_bound_sets[s_i].has_dyn) {
                                sess_add_cb_range(cb_ranges, &cb_rcnt, &cb_overflow,
                                                  bo->mem_id, bo->mem_offset, bo->size, acc);
                            } else {
                                sess_add_cb_range(cb_ranges, &cb_rcnt, &cb_overflow,
                                                  bo->mem_id, bo->mem_offset + dm->ents[j].offset,
                                                  dm->ents[j].range, acc);
                            }
                        }
                    }
                    vk.CmdDispatch(hcb, c.group_x, c.group_y, c.group_z);
                    break;
                }
                case VGPU_CMD_PIPELINE_BARRIER: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_pipeline_barrier)) { replay_ok = 0; break; }
                    struct vgpu_cmd_pipeline_barrier c;
                    memcpy(&c, pkt, sizeof(c));
                    size_t need = sizeof(c) + (size_t)c.mem_barrier_count * sizeof(struct vgpu_cmd_mem_barrier) +
                                  (size_t)c.buf_barrier_count * sizeof(struct vgpu_cmd_buf_barrier);
                    if (c.mem_barrier_count > 32U || c.buf_barrier_count > 64U || need > ch.byte_size) { replay_ok = 0; break; }
                    VkMemoryBarrier mb[32];
                    VkBufferMemoryBarrier bb[64];
                    const uint8_t *cur = pkt + sizeof(c);
                    for (uint32_t i = 0; i < c.mem_barrier_count; i++) {
                        struct vgpu_cmd_mem_barrier gm;
                        memcpy(&gm, cur, sizeof(gm));
                        cur += sizeof(gm);
                        mb[i] = (VkMemoryBarrier){
                            .sType = 46, .pNext = NULL,
                            .srcAccessMask = gm.src_access_mask, .dstAccessMask = gm.dst_access_mask,
                        };
                    }
                    uint32_t nb = 0;
                    for (uint32_t i = 0; i < c.buf_barrier_count; i++) {
                        struct vgpu_cmd_buf_barrier gb;
                        memcpy(&gb, cur, sizeof(gb));
                        cur += sizeof(gb);
                        struct vgpu_sess_buf *bo = sess_find_buf(sess, d->id, gb.buffer_id);
                        if (!bo || !bo->buf || bo->mem_id == 0 || gb.offset > bo->size ||
                            (gb.size != UINT64_MAX && (gb.size == 0 || gb.size > bo->size - gb.offset))) {
                            replay_ok = 0;
                            break;
                        }
                        bb[nb++] = (VkBufferMemoryBarrier){
                            .sType = 44, .pNext = NULL,
                            .srcAccessMask = gb.src_access_mask, .dstAccessMask = gb.dst_access_mask,
                            .srcQueueFamilyIndex = 0xFFFFFFFFU /* VK_QUEUE_FAMILY_IGNORED */,
                            .dstQueueFamilyIndex = 0xFFFFFFFFU,
                            .buffer = bo->buf, .offset = gb.offset, .size = gb.size,
                        };
                    }
                    if (!replay_ok) break;
                    vk.CmdPipelineBarrier(hcb, c.src_stage_mask, c.dst_stage_mask, c.dep_flags,
                                          c.mem_barrier_count, c.mem_barrier_count ? mb : NULL,
                                          nb, nb ? bb : NULL, 0, NULL);
                    break;
                }
                case VGPU_CMD_COPY_BUFFER: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_copy_buffer)) { replay_ok = 0; break; }
                    struct vgpu_cmd_copy_buffer c;
                    memcpy(&c, pkt, sizeof(c));
                    if (c.region_count == 0 || c.region_count > 64U ||
                        sizeof(c) + (size_t)c.region_count * sizeof(struct vgpu_cmd_copy_region) > ch.byte_size) {
                        replay_ok = 0; break;
                    }
                    struct vgpu_sess_buf *sb = sess_find_buf(sess, d->id, c.src_buffer_id);
                    struct vgpu_sess_buf *db = sess_find_buf(sess, d->id, c.dst_buffer_id);
                    if (!sb || !db || !sb->buf || !db->buf || sb->mem_id == 0 || db->mem_id == 0) {
                        replay_ok = 0; break;
                    }
                    VkBufferCopy regs[64];
                    const uint8_t *cur = pkt + sizeof(c);
                    for (uint32_t i = 0; i < c.region_count; i++) {
                        struct vgpu_cmd_copy_region gr;
                        memcpy(&gr, cur + (size_t)i * sizeof(gr), sizeof(gr));
                        if (gr.size == 0 || gr.src_offset > sb->size || gr.size > sb->size - gr.src_offset ||
                            gr.dst_offset > db->size || gr.size > db->size - gr.dst_offset) {
                            replay_ok = 0;
                            break;
                        }
                        regs[i] = (VkBufferCopy){ .srcOffset = gr.src_offset, .dstOffset = gr.dst_offset, .size = gr.size };
                    }
                    if (!replay_ok) break;
                    vk.CmdCopyBuffer(hcb, sb->buf, db->buf, c.region_count, regs);
                    has_mem_ops = 1;
                    for (uint32_t i = 0; i < c.region_count; i++) {
                        if (sb->mem_id) {
                            sess_add_cb_range(cb_ranges, &cb_rcnt, &cb_overflow,
                                              sb->mem_id, sb->mem_offset + regs[i].srcOffset, regs[i].size,
                                              VGPU_ACCESS_READ);
                        }
                        if (db->mem_id) {
                            sess_add_cb_range(cb_ranges, &cb_rcnt, &cb_overflow,
                                              db->mem_id, db->mem_offset + regs[i].dstOffset, regs[i].size,
                                              VGPU_ACCESS_WRITE | VGPU_ACCESS_OVERWRITE);
                        }
                    }
                    break;
                }
                case VGPU_CMD_FILL_BUFFER: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_fill_buffer)) { replay_ok = 0; break; }
                    struct vgpu_cmd_fill_buffer c;
                    memcpy(&c, pkt, sizeof(c));
                    struct vgpu_sess_buf *db = sess_find_buf(sess, d->id, c.dst_buffer_id);
                    if (!db || !db->buf || db->mem_id == 0) { replay_ok = 0; break; }
                    if ((c.dst_offset & 3ULL) != 0 || c.dst_offset >= db->size ||
                        (c.size != UINT64_MAX && (c.size == 0 || (c.size & 3ULL) != 0 || c.size > db->size - c.dst_offset))) {
                        replay_ok = 0; break;
                    }
                    vk.CmdFillBuffer(hcb, db->buf, c.dst_offset, c.size, c.data);
                    has_mem_ops = 1;
                    if (db->mem_id) {
                        uint64_t fsz = (c.size == UINT64_MAX) ? (db->size - c.dst_offset) : c.size;
                        sess_add_cb_range(cb_ranges, &cb_rcnt, &cb_overflow,
                                          db->mem_id, db->mem_offset + c.dst_offset, fsz,
                                          VGPU_ACCESS_WRITE | VGPU_ACCESS_OVERWRITE);
                    }
                    break;
                }
                case VGPU_CMD_UPDATE_BUFFER: {
                    if (ch.byte_size < sizeof(struct vgpu_cmd_update_buffer)) { replay_ok = 0; break; }
                    struct vgpu_cmd_update_buffer c;
                    memcpy(&c, pkt, sizeof(c));
                    if (c.data_size == 0 || c.data_size > 65536U || (c.data_size & 3U) != 0 ||
                        (c.dst_offset & 3ULL) != 0 || sizeof(c) + (size_t)c.data_size > ch.byte_size) {
                        replay_ok = 0; break;
                    }
                    struct vgpu_sess_buf *db = sess_find_buf(sess, d->id, c.dst_buffer_id);
                    if (!db || !db->buf || db->mem_id == 0 || c.dst_offset > db->size || c.data_size > db->size - c.dst_offset) {
                        replay_ok = 0; break;
                    }
                    vk.CmdUpdateBuffer(hcb, db->buf, c.dst_offset, c.data_size, pkt + sizeof(c));
                    has_mem_ops = 1;
                    if (db->mem_id) {
                        sess_add_cb_range(cb_ranges, &cb_rcnt, &cb_overflow,
                                          db->mem_id, db->mem_offset + c.dst_offset, c.data_size,
                                          VGPU_ACCESS_WRITE | VGPU_ACCESS_OVERWRITE);
                    }
                    break;
                }
                default:
                    replay_ok = 0;
                    break;
                }
                if (!replay_ok) break;
                off += ch.byte_size;
            }

            if (off != q.stream_bytes) replay_ok = 0;
            if (!replay_ok || vk.EndCommandBuffer(hcb) != 0) {
                vk.FreeCommandBuffers(d->dev, d->replay_pool, 1, &hcb);
                if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                    tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_cb) / 1000ULL;
                    tls_trace_rec->cmd_cnt = replay_cmds;
                }
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_DEVICE_LOST, NULL, 0);
                break;
            }
            if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_cb) / 1000ULL;
                tls_trace_rec->cmd_cnt = replay_cmds;
            }
            if (has_mem_ops && cb_rcnt == 0) cb_overflow = 1;
            int pending_has_ovf = 0;
            for (uint32_t p = 0; p < d->pending_cb_count; p++) {
                if (d->pending_range_overflow[p]) { pending_has_ovf = 1; break; }
            }
            if (cb_overflow || pending_has_ovf) {
                if (d->pending_cb_count > 0) {
                    uint64_t t_fw = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
                    (void)vk.QueueWaitIdle(d->queue);
                    if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                        tls_trace_rec->fence_wait_us += (vgpu_now_ns() - t_fw) / 1000ULL;
                    }
                    sess_reclaim_pending_cbs(sess, d, 0, 1);
                }
                sess_sync_all_mems(sess, d, 1, 0);
            } else {
                uint64_t synced_dmabufs[VGPU_CB_TRACK_RANGES];
                uint32_t synced_dmabuf_cnt = 0;
                for (uint32_t r = 0; r < cb_rcnt; r++) {
                    int busy = 0;
                    for (uint32_t p = 0; p < d->pending_cb_count && !busy; p++) {
                        for (uint32_t pr = 0; pr < d->pending_range_counts[p]; pr++) {
                            if (sess_ranges_overlap(&cb_ranges[r], &d->pending_ranges[p][pr])) {
                                busy = 1;
                                break;
                            }
                        }
                    }
                    if (!busy) {
                        struct vgpu_sess_mem *m = sess_find_mem(sess, d->id, cb_ranges[r].mem_id);
                        if (!m) continue;
                        if (m->is_dmabuf && m->shm_fd >= 0) {
                            int seen = 0;
                            for (uint32_t k = 0; k < synced_dmabuf_cnt; k++) {
                                if (synced_dmabufs[k] == m->id) { seen = 1; break; }
                            }
                            if (seen) continue;
                            if (synced_dmabuf_cnt < VGPU_CB_TRACK_RANGES) {
                                synced_dmabufs[synced_dmabuf_cnt++] = m->id;
                            }
                            if (!sess->sync_v2 || (m->guest_mapped && m->is_coherent) ||
                                m->host_dirty || (m->dmabuf_cpu_synced && m->guest_mapped)) {
                                sess_dmabuf_sync_trace(m, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
                                m->dmabuf_cpu_synced = 0;
                                m->host_dirty = 0;
                                m->host_dirty_off = 0;
                                m->host_dirty_end = 0;
                            }
                        } else if (!(m->mem_flags & VGPU_MEM_FLAG_ZERO_COPY)) {
                            uint64_t roff = cb_ranges[r].offset;
                            uint64_t rsz = cb_ranges[r].size;
                            uint8_t acc = cb_ranges[r].access;
                            if ((acc & VGPU_ACCESS_OVERWRITE) && !(acc & VGPU_ACCESS_READ)) {
                                sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end,
                                                                roff, rsz);
                            } else if (sess->sync_v2 && !m->is_coherent) {
                                if (m->host_dirty) {
                                    uint64_t rend = (rsz > UINT64_MAX - roff) ? UINT64_MAX : (roff + rsz);
                                    uint64_t ioff = (roff > m->host_dirty_off) ? roff : m->host_dirty_off;
                                    uint64_t iend = (rend < m->host_dirty_end) ? rend : m->host_dirty_end;
                                    if (ioff < iend) {
                                        sess_sync_mem_slice(d, m, ioff, iend - ioff, 1);
                                        sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end,
                                                                        ioff, iend - ioff);
                                    }
                                }
                            } else if (!sess->sync_v2 || m->guest_mapped) {
                                uint64_t uoff = roff;
                                uint64_t usz = rsz;
                                if (sess->sync_v2 && m->map_size > 0 && !m->host_dirty) {
                                    uint64_t rend = (rsz > UINT64_MAX - roff) ? UINT64_MAX : (roff + rsz);
                                    uint64_t mend = m->map_offset + m->map_size;
                                    uint64_t ioff = (roff > m->map_offset) ? roff : m->map_offset;
                                    uint64_t iend = (rend < mend) ? rend : mend;
                                    if (ioff < iend) { uoff = ioff; usz = iend - ioff; }
                                    else usz = 0;
                                }
                                if (usz > 0) {
                                    sess_sync_mem_slice(d, m, uoff, usz, 1);
                                    sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end,
                                                                    uoff, usz);
                                }
                            } else if (m->host_dirty) {
                                uint64_t rend = (rsz > UINT64_MAX - roff) ? UINT64_MAX : (roff + rsz);
                                uint64_t ioff = (roff > m->host_dirty_off) ? roff : m->host_dirty_off;
                                uint64_t iend = (rend < m->host_dirty_end) ? rend : m->host_dirty_end;
                                if (ioff < iend) {
                                    sess_sync_mem_slice(d, m, ioff, iend - ioff, 1);
                                    sess_mem_clear_dirty_if_covered(&m->host_dirty, &m->host_dirty_off, &m->host_dirty_end,
                                                                    ioff, iend - ioff);
                                }
                            }
                        }
                    }
                }
            }

            VkSubmitInfo si = {
                .sType = 4, .pNext = NULL,
                .commandBufferCount = 1, .pCommandBuffers = &hcb,
            };
            uint64_t t_sub = __builtin_expect(tls_trace_rec != NULL, 0) ? vgpu_now_ns() : 0;
            vr = vk.QueueSubmit(d->queue, 1, &si, hfence);
            if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                tls_trace_rec->vk_exec_us += (vgpu_now_ns() - t_sub) / 1000ULL;
            }
            if (vr != 0) {
                vk.FreeCommandBuffers(d->dev, d->replay_pool, 1, &hcb);
                if (vr == VGPU_VK_ERROR_DEVICE_LOST) {
                    fprintf(stderr, "[vgpud] VK_ERROR_DEVICE_LOST in QueueSubmit — tearing down session\n");
                    session_fatal = 1;
                }
                s_rc = vgpu_vk_send(cfd, hdr.opcode, vr, NULL, 0);
                break;
            }
            uint32_t pidx = d->pending_cb_count++;
            if (sub_fo) sub_fo->parent_id = 1U;
            d->pending_cbs[pidx] = hcb;
            d->pending_fence_ids[pidx] = q.fence_id;
            d->pending_range_counts[pidx] = cb_rcnt;
            d->pending_range_overflow[pidx] = cb_overflow;
            if (cb_rcnt > 0) {
                memcpy(d->pending_ranges[pidx], cb_ranges, (size_t)cb_rcnt * sizeof(cb_ranges[0]));
            }
            s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, NULL, 0);
            break;
        }
        default:
            return 0;
    }
    *s_rc_out = s_rc;
    *session_fatal_out = session_fatal;
    return 1;
}

#include "vgpud_ckpt_engine.inc"

static void vgpu_handle_vk_session(int cfd, const struct vgpu_vk_hdr *first_hdr) {
    if (first_hdr->magic != VGPU_VK_MAGIC || first_hdr->payload_len > VGPU_VK_MAX_PAYLOAD) return;

    struct vgpu_vk_hdr hdr = *first_hdr;
    int pre_authed = 0;
    int pre_sync_v2 = 0;
    uint32_t assigned_sid = 0;

    // C-15: Authenticate HELLO on the stack BEFORE allocating the ~3.5 MB vgpu_vk_session
    // so unauthenticated clients cannot trigger OOM DoS!
    if (g_require_auth) {
        if (hdr.opcode != VGPU_VK_OP_HELLO ||
            hdr.payload_len < sizeof(struct vgpu_vk_hello_auth_req) ||
            hdr.payload_len > 4096U) {
            (void)vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
            return;
        }
        uint8_t abuf[4096];
        if (read_exact(cfd, abuf, hdr.payload_len) != 0) return;
        struct vgpu_vk_hello_auth_req aq;
        memcpy(&aq, abuf, sizeof(aq));
        if ((aq.client_flags & VGPU_HELLO_FLAG_HAS_TOKEN) == 0 ||
            !ct_memeq32(aq.auth_token, g_auth_token)) {
            (void)vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
            return;
        }
        pre_sync_v2 = (aq.client_flags & VGPU_HELLO_FLAG_SYNC_V2) ? 1 : 0;
        assigned_sid = vgpu_alloc_session_id();
        struct vgpu_vk_hello_resp r;
        memset(&r, 0, sizeof(r));
        r.proto_ver = VGPU_VK_PROTO_VER;
        r.host_api_version = g_api_ver;
        r.caps_flags = ((g_has_dmabuf_ext && g_has_dma_heap) ? 1U : 0U) |
                       (vk.GetPhysicalDeviceProperties2 ? 2U : 0U) |
                       (vk.GetPhysicalDeviceFeatures2 ? 4U : 0U) |
                       8U | VGPU_HELLO_CAPS_SYNC_V2;
        r.session_id = assigned_sid;
        if (vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &r, sizeof(r)) != 0) return;
        pre_authed = 1;
        // Clear pre-auth 10s receive timeout now that the peer is authenticated!
        struct timeval tv0 = { .tv_sec = 0, .tv_usec = 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv0, sizeof(tv0));
        if (read_exact(cfd, &hdr, sizeof(hdr)) != 0) return;
    } else {
        struct timeval tv0 = { .tv_sec = 0, .tv_usec = 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv0, sizeof(tv0));
    }

    struct vgpu_vk_session *sess = calloc(1, sizeof(*sess));
    if (!sess) return;
    pthread_mutex_init(&sess->mu, NULL);
    sess->session_id = assigned_sid ? assigned_sid : vgpu_alloc_session_id();
    sess->state = VGPU_SESS_STATE_ACTIVE;
    sess->next_id = 1;
    sess->authenticated = pre_authed;
    sess->sync_v2 = pre_sync_v2;
    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) sess->mems[i].shm_fd = -1;

    pthread_mutex_lock(&g_sessions_mu);
    int reg_rc = vgpu_reg_session_locked(sess);
    pthread_mutex_unlock(&g_sessions_mu);
    if (reg_rc != 0) {
        pthread_mutex_destroy(&sess->mu);
        free(sess);
        return;
    }

    uint64_t next_inst_id = 1;
    uint8_t *pbuf = NULL;
    size_t pbuf_cap = 0;
    size_t host_ps = (size_t)sysconf(_SC_PAGESIZE);
    if (host_ps < 4096) host_ps = 4096;
    const char *tr_env = getenv("VGPU_TRACE_RPC");
    int trace_rpc = (tr_env && tr_env[0] == '1');

    for (;;) {
        if (hdr.magic != VGPU_VK_MAGIC || hdr.payload_len > VGPU_VK_MAX_PAYLOAD) break;
        // M7: Cap pre-authentication frame payload to 4 KiB to stop unauthenticated 16 MiB RAM DoS!
        if (g_require_auth && !sess->authenticated && hdr.payload_len > 4096U) break;
        if (trace_rpc) fprintf(stderr, "[vgpud-rpc] op=0x%04x len=%u\n", hdr.opcode, hdr.payload_len);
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
        int session_fatal = 0;
        struct vgpu_trace_rec tr;
        if (__builtin_expect(g_trace_enabled, 0)) {
            memset(&tr, 0, sizeof(tr));
            tr.ts_ns = vgpu_now_ns();
            tr.opcode = hdr.opcode;
            tr.req_bytes = (uint32_t)sizeof(hdr) + hdr.payload_len;
            tr.session_id = sess->session_id;
            tls_trace_rec = &tr;
        }
        if (g_require_auth && !sess->authenticated && hdr.opcode != VGPU_VK_OP_HELLO) {
            (void)vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
            if (__builtin_expect(tls_trace_rec != NULL, 0)) {
                tr.dur_us = (vgpu_now_ns() - tr.ts_ns) / 1000ULL;
                tls_trace_rec = NULL;
                vgpu_trace_emit(&tr);
            }
            break;
        }
        if (hdr.opcode == VGPU_VK_OP_ATTACH_SESSION) {
            if (hdr.payload_len < sizeof(struct vgpu_vk_attach_sess_req)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
            } else {
                struct vgpu_vk_attach_sess_req aq;
                memcpy(&aq, pbuf, sizeof(aq));
                int cur_busy = 0;
                for (int di = 0; di < VGPU_SESS_MAX_DEVS; di++) {
                    if (sess->devs[di].in_use) { cur_busy = 1; break; }
                }
                struct vgpu_vk_session *target = NULL;
                if (!cur_busy && aq.session_id != 0) {
                    pthread_mutex_lock(&g_sessions_mu);
                    for (uint32_t k = 0; k < VGPU_CKPT_MAX_SESSIONS; k++) {
                        struct vgpu_vk_session *cand = g_sessions[k];
                        if (cand && cand->session_id == aq.session_id &&
                            cand->state == VGPU_SESS_STATE_STAGED_REPLAY) {
                            target = cand;
                            target->state = VGPU_SESS_STATE_ACTIVE;
                            target->authenticated = sess->authenticated;
                            target->sync_v2 = sess->sync_v2;
                            vgpu_unreg_session_locked(sess);
                            break;
                        }
                    }
                    pthread_mutex_unlock(&g_sessions_mu);
                }
                if (!target) {
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
                } else {
                    pthread_mutex_destroy(&sess->mu);
                    sess_cleanup(sess);
                    sess = target;
                    struct vgpu_vk_attach_sess_resp ar;
                    memset(&ar, 0, sizeof(ar));
                    ar.session_id = sess->session_id;
                    for (int i = 0; i < VGPU_SESS_MAX_DEVS; i++) if (sess->devs[i].in_use) ar.dev_count++;
                    for (int i = 0; i < VGPU_SESS_MAX_MEMS; i++) if (sess->mems[i].in_use) ar.mem_count++;
                    s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_SUCCESS, &ar, sizeof(ar));
                }
            }
        } else {
            pthread_mutex_lock(&sess->mu);
            if (!vgpu_vk_handle_discovery(cfd, sess, &hdr, pbuf, &next_inst_id, host_ps, &s_rc, &session_fatal) &&
                !vgpu_vk_handle_device_mem(cfd, sess, &hdr, pbuf, &next_inst_id, host_ps, &s_rc, &session_fatal) &&
                !vgpu_vk_handle_pipeline_exec(cfd, sess, &hdr, pbuf, &next_inst_id, host_ps, &s_rc, &session_fatal)) {
                s_rc = vgpu_vk_send(cfd, hdr.opcode, VGPU_VK_ERROR_INITIALIZATION_FAILED, NULL, 0);
            }
            pthread_mutex_unlock(&sess->mu);
        }

        if (__builtin_expect(tls_trace_rec != NULL, 0)) {
            tr.session_id = sess->session_id;
            tr.dur_us = (vgpu_now_ns() - tr.ts_ns) / 1000ULL;
            tls_trace_rec = NULL;
            vgpu_trace_emit(&tr);
        }
        if (s_rc != 0 || session_fatal) break;
        if (pbuf_cap > 65536U) {
            uint8_t *sb = realloc(pbuf, 65536U);
            if (sb) { pbuf = sb; pbuf_cap = 65536U; }
            else { free(pbuf); pbuf = NULL; pbuf_cap = 0; }
        }
        if (read_exact(cfd, &hdr, sizeof(hdr)) != 0) break;
    }

    free(pbuf);
    pthread_mutex_lock(&g_sessions_mu);
    vgpu_unreg_session_locked(sess);
    pthread_mutex_unlock(&g_sessions_mu);
    pthread_mutex_destroy(&sess->mu);
    sess_cleanup(sess);
}

static void handle_v1_client(int cfd, const struct vgpu_req *reqp, int rx_fd) {
    struct vgpu_req req = *reqp;
    struct vgpu_resp resp = { 0, 0, 0.0, 0.0 };

    if (req.op == VGPU_OP_INFO) {
        if (rx_fd >= 0) close(rx_fd);
        // L3: JSON-escape g_gpu_name and clamp snprintf return length to buffer capacity!
        char safe_name[256];
        size_t sp = 0;
        for (size_t i = 0; g_gpu_name[i] && sp + 2 < sizeof(safe_name); i++) {
            unsigned char ch = (unsigned char)g_gpu_name[i];
            if (ch == '"' || ch == '\\') { safe_name[sp++] = '\\'; safe_name[sp++] = (char)ch; }
            else if (ch >= 0x20 && ch < 0x7f) safe_name[sp++] = (char)ch;
        }
        safe_name[sp] = '\0';
        char json[512];
        int len = snprintf(json, sizeof(json),
            "{\"gpu\":\"%s\",\"vulkan\":\"%u.%u.%u\",\"vendor\":\"0x%x\",\"device\":\"0x%x\","
            "\"kgsl_gmem_kb\":%u,\"dmabuf_ext\":%d,\"dma_heap\":%d,\"dmabuf_zero_copy\":%d}\n",
            safe_name, (g_api_ver >> 22), (g_api_ver >> 12) & 0x3ff, g_api_ver & 0xfff,
            g_vendor_id, g_dev_id, g_gmem_kb, g_has_dmabuf_ext, g_has_dma_heap,
            (g_has_dmabuf_ext && g_has_dma_heap) ? 1 : 0);
        if (len < 0) len = 0;
        if ((size_t)len >= sizeof(json)) len = (int)(sizeof(json) - 1);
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

#define VGPU_MAX_CLIENTS 64
static volatile int g_active_clients = 0;

static void handle_client(int cfd) {
    // C-15: Bound pre-auth read wait to 10s so slowloris peers cannot exhaust worker slots!
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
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
    if (req.magic != VGPU_MAGIC || g_require_auth) {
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
    __atomic_sub_fetch(&g_active_clients, 1, __ATOMIC_RELEASE);
    return NULL;
}

static volatile int g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static int parse_nonneg_u64_cap(const char *s, uint64_t max_val, uint64_t *out) {
    if (!s || !s[0] || s[0] == '-' || s[0] == '+') return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end != '\0' || v > (unsigned long long)max_val) return -1;
    *out = (uint64_t)v;
    return 0;
}

int main(int argc, char **argv) {
    const char *sock_path = NULL;
    const char *ctl_sock_path = NULL;
    const char *token_file = NULL;
    const char *trace_path = NULL;
    int self_test = 0;
    int cleanup_dir = 0;
    pid_t watch_pid = 0;
    int has_vram_mb = 0;
    uint64_t vram_mb_val = 0;
    int has_fence_ms = 0;
    uint64_t fence_ms_val = 0;
    int has_trace_max = 0;
    uint64_t trace_max_bytes = VGPU_TRACE_DEFAULT_MAX_BYTES;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: vgpud [--socket PATH] [--ctl-socket PATH] [--max-vram-mb MB] [--max-fence-ms MS] [--trace PATH] [--trace-max-bytes B] [--token-file PATH] [--watch-pid PID] [--self-test]\n"
                   "Host Vulkan Compute Bridge for vroot containers (Adreno/Mali).\n"
                   "  --socket PATH           Guest Unix socket path (default: $TMPDIR/vroot-vgpu.sock or /tmp/vroot-vgpu.sock)\n"
                   "  --ctl-socket PATH       Host-only checkpoint control socket (mode 0600, never bind into container)\n"
                   "  --max-vram-mb MB        Global GPU memory quota in MiB (default: min(2048, 25%% host RAM); 0=unlimited; env VGPU_MAX_VRAM_MB)\n"
                   "  --max-fence-ms MS       Max vkWaitForFences timeout cap in ms (default: 10000; 0=unlimited; env VGPU_MAX_FENCE_MS)\n"
                   "  --trace PATH            Opt-in Wire/Flight Recorder NDJSON output (or env VROOT_VGPUD_TRACE)\n"
                   "  --trace-max-bytes B     Max Flight Recorder trace bytes (default: 16777216, max: 268435456; env VROOT_VGPUD_TRACE_MAX_BYTES)\n"
                   "  --token-file PATH       Require 32-byte random session auth token from PATH on HELLO handshake\n"
                   "  --watch-pid PID         Exit automatically and clean up socket when PID terminates\n"
                   "  --cleanup-dir           Also remove token file and parent dir on exit (used with per-container sockets)\n"
                   "  --self-test             Run standalone Vulkan SAXPY_1M & SGEMM_512 verification and exit\n"
                   "  -h, --help              Show this help message and exit\n");
            return 0;
        }
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) sock_path = argv[++i];
        else if (strcmp(argv[i], "--ctl-socket") == 0 && i + 1 < argc) ctl_sock_path = argv[++i];
        else if (strcmp(argv[i], "--max-vram-mb") == 0 && i + 1 < argc) {
            if (parse_nonneg_u64_cap(argv[++i], 1048576ULL, &vram_mb_val) != 0) {
                fprintf(stderr, "vgpud: invalid --max-vram-mb value (must be 0..1048576)\n");
                return 2;
            }
            has_vram_mb = 1;
        } else if (strcmp(argv[i], "--max-fence-ms") == 0 && i + 1 < argc) {
            if (parse_nonneg_u64_cap(argv[++i], 86400000ULL, &fence_ms_val) != 0) {
                fprintf(stderr, "vgpud: invalid --max-fence-ms value (must be 0..86400000)\n");
                return 2;
            }
            has_fence_ms = 1;
        } else if (strcmp(argv[i], "--trace") == 0 && i + 1 < argc) {
            trace_path = argv[++i];
        } else if (strcmp(argv[i], "--trace-max-bytes") == 0 && i + 1 < argc) {
            if (parse_nonneg_u64_cap(argv[++i], VGPU_TRACE_HARD_MAX_BYTES, &trace_max_bytes) != 0 ||
                trace_max_bytes == 0) {
                fprintf(stderr, "vgpud: invalid --trace-max-bytes value (must be 1..%llu)\n",
                        (unsigned long long)VGPU_TRACE_HARD_MAX_BYTES);
                return 2;
            }
            has_trace_max = 1;
        }
        else if (strcmp(argv[i], "--token-file") == 0 && i + 1 < argc) token_file = argv[++i];
        else if (strcmp(argv[i], "--watch-pid") == 0 && i + 1 < argc) watch_pid = (pid_t)strtol(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--cleanup-dir") == 0) cleanup_dir = 1;
        else if (strcmp(argv[i], "--self-test") == 0) self_test = 1;
    }

    if (!has_vram_mb) {
        const char *ev = getenv("VGPU_MAX_VRAM_MB");
        if (ev && ev[0] && parse_nonneg_u64_cap(ev, 1048576ULL, &vram_mb_val) == 0) has_vram_mb = 1;
    }
    if (has_vram_mb) {
        g_max_vram_bytes = vram_mb_val * 1024ULL * 1024ULL;
    } else {
        g_max_vram_bytes = default_vram_quota_bytes();
    }

    if (!has_fence_ms) {
        const char *ev = getenv("VGPU_MAX_FENCE_MS");
        if (ev && ev[0] && parse_nonneg_u64_cap(ev, 86400000ULL, &fence_ms_val) == 0) has_fence_ms = 1;
    }
    if (has_fence_ms) {
        g_max_fence_ns = fence_ms_val * 1000000ULL;
    } else {
        g_max_fence_ns = 10000ULL * 1000000ULL;
    }

    if (token_file) {
        int tfd = open(token_file, O_RDONLY | O_CLOEXEC);
        if (tfd < 0) {
            perror("vgpud --token-file");
            return 1;
        }
        size_t got = 0;
        while (got < VGPU_AUTH_TOKEN_LEN) {
            ssize_t r = read(tfd, g_auth_token + got, VGPU_AUTH_TOKEN_LEN - got);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(tfd);
        if (got != VGPU_AUTH_TOKEN_LEN) {
            fprintf(stderr, "vgpud: token file %s must contain exactly %u bytes\n",
                    token_file, VGPU_AUTH_TOKEN_LEN);
            return 1;
        }
        g_require_auth = 1;
    }
    if (init_vulkan_adreno() != 0) {
        fprintf(stderr, "vgpud: failed to initialize Vulkan 1.1+ compute device!\n");
        return 1;
    }
    fprintf(stderr, "[vgpud] Initialized %s (Vulkan %u.%u.%u, GMEM=%u KB, Compute QueueFamily=%u)\n",
            g_gpu_name, (g_api_ver >> 22), (g_api_ver >> 12) & 0x3ff, g_api_ver & 0xfff, g_gmem_kb, g_qfam);

    if (!self_test) {
        if (!trace_path) {
            const char *tv = getenv("VROOT_VGPUD_TRACE");
            if (tv && tv[0]) trace_path = tv;
        }
        if (!has_trace_max) {
            const char *tm = getenv("VROOT_VGPUD_TRACE_MAX_BYTES");
            uint64_t ev_max = 0;
            if (tm && tm[0] && parse_nonneg_u64_cap(tm, VGPU_TRACE_HARD_MAX_BYTES, &ev_max) == 0 && ev_max > 0) {
                trace_max_bytes = ev_max;
            }
        }
        if (trace_path && vgpu_trace_open(trace_path, trace_max_bytes) != 0) {
            perror("vgpud --trace");
            return 1;
        }
    }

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
    mode_t old_um = umask(0077);
    int brc = bind(sfd, (struct sockaddr *)&su, sizeof(su));
    umask(old_um);
    if (brc != 0 || listen(sfd, 16) != 0) {
        perror("vgpud bind/listen");
        return 1;
    }
    (void)chmod(sock_path, 0600);
    int ctl_sfd = -1;
    if (ctl_sock_path && ctl_sock_path[0]) {
        unlink(ctl_sock_path);
        ctl_sfd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un csu;
        memset(&csu, 0, sizeof(csu));
        csu.sun_family = AF_UNIX;
        snprintf(csu.sun_path, sizeof(csu.sun_path), "%s", ctl_sock_path);
        mode_t old_cum = umask(0077);
        int cbrc = (ctl_sfd >= 0) ? bind(ctl_sfd, (struct sockaddr *)&csu, sizeof(csu)) : -1;
        umask(old_cum);
        if (ctl_sfd < 0 || cbrc != 0 || listen(ctl_sfd, 8) != 0) {
            perror("vgpud --ctl-socket bind/listen");
            if (ctl_sfd >= 0) close(ctl_sfd);
            close(sfd);
            unlink(sock_path);
            return 1;
        }
        (void)chmod(ctl_sock_path, 0600);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    fprintf(stderr, "[vgpud] Listening on %s (ctl=%s, max_vram=%llu MiB, max_fence=%llu ms, auth=%s)\n",
            sock_path,
            ctl_sock_path ? ctl_sock_path : "none",
            (unsigned long long)(g_max_vram_bytes / (1024ULL * 1024ULL)),
            (unsigned long long)(g_max_fence_ns / 1000000ULL),
            g_require_auth ? "token" : "none");
    while (!g_stop) {
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = sfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (ctl_sfd >= 0) {
            pfds[1].fd = ctl_sfd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }
        int pr = poll(pfds, nfds, (watch_pid > 0) ? 500 : -1);
        if (pr == 0) {
            if (watch_pid > 0 && kill(watch_pid, 0) != 0 && errno == ESRCH) break;
            continue;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ctl_sfd >= 0 && (pfds[1].revents & POLLIN)) {
            int ctl_cfd = accept(ctl_sfd, NULL, NULL);
            if (ctl_cfd >= 0) {
                vgpu_ctl_handle_client(ctl_cfd);
                close(ctl_cfd);
            } else if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                usleep(5000);
            }
        }
        if (!(pfds[0].revents & POLLIN)) continue;
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED) {
                continue;
            }
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                usleep(5000);
                continue;
            }
            break;
        }
        // C-15: Enforce concurrent client cap so an unauthenticated flood cannot spawn unbounded threads!
        if (__atomic_add_fetch(&g_active_clients, 1, __ATOMIC_ACQ_REL) > VGPU_MAX_CLIENTS) {
            __atomic_sub_fetch(&g_active_clients, 1, __ATOMIC_RELEASE);
            close(cfd);
            continue;
        }
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, client_thread_fn, (void *)(intptr_t)cfd) != 0) {
            __atomic_sub_fetch(&g_active_clients, 1, __ATOMIC_RELEASE);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }
    (void)vgpu_ckpt_drop_staged_sessions();
    vgpu_trace_close();
    if (ctl_sfd >= 0) {
        close(ctl_sfd);
        unlink(ctl_sock_path);
    }
    close(sfd);
    unlink(sock_path);
    if (cleanup_dir) {
        if (token_file) unlink(token_file);
        char dir_buf[256];
        snprintf(dir_buf, sizeof(dir_buf), "%s", sock_path);
        char *sl = strrchr(dir_buf, '/');
        if (sl && sl != dir_buf) {
            *sl = '\0';
            (void)rmdir(dir_buf);
        }
    }
    return 0;
}
