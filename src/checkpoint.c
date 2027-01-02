// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"
#include "vgpu_proto.h"
#if defined(__GLIBC__) || defined(__ANDROID__)
#include <asm/sigcontext.h>
#endif
#include <sys/epoll.h>
#include <netinet/tcp.h>

// --- Rootless Live Process Checkpoint & Restore Engine (Mini-CRIU v7) ---
// Captures and restores a live running ARM64 Linux container completely in userspace
// (zero root, zero CAP_SYS_ADMIN, zero kernel CONFIG_CHECKPOINT_RESTORE):
//   - Full ARM64 CPU context: x0..x30, sp, pc, pstate, TPIDR_EL0 (TLS), NEON v0..v31, fpsr, fpcr
//   - Complete guest virtual address space (up to 2048 VMAs: ELF, .so, heap, stack, .bss, + Zero-SIGSYS islands)
//   - Open FDs (up to 512 FDs < 512): regular/dir/chrdev (lseek offsets), anonymous pipes (in-flight tee/FIONREAD),
//     listening/bound sockets (TCP_LISTEN/UDP/AF_UNIX replay), eventfd, timerfd, unlinked/memfd, and epoll (fdinfo)
//   - Guest rt_sigaction dispositions (signals 1..64, excluding internal vroot signals)
//   - Process metadata (cwd, /proc/self/exe, PR_SET_NAME, virtual UID/GID, hostname)

#define VROOT_CKPT_MAGIC      0x3154504B435256ULL // "VRCKPT01"
#define VROOT_CKPT_VERSION    7U
#define CKPT_VMA_NORMAL       0U
#define CKPT_VMA_ISLAND       1U
#define CKPT_VMA_SHMANON      2U // Wave 2b (Exp #4)
#define CKPT_VMA_VGPU_MEM     3U // Reserved Wave 4 (Exp #2)
#define CKPT_VMA_SHARED_FILE  4U // v4.3.2 Batch 2: backed regular MAP_SHARED
#define MAX_CKPT_SPAIRS       64
#define MAX_CKPT_SHMA         64
#define MAX_CKPT_SHFILES      32
#define CKPT_TCP_HOLD_DESC_SZ 104U
#define CKPT_GPU_TABLE_SZ     8U
#define CKPT_V7_HAS_GPU_TABLE (1U << 0)
#define CKPT_V7_HAS_FD_OFD    (1U << 1)
#define CKPT_V7_HAS_ALTSTACK  (1U << 2)
#define CKPT_V7_HAS_SHFILES   (1U << 3)
#define CKPT_V7_KNOWN_FLAGS   (CKPT_V7_HAS_GPU_TABLE | CKPT_V7_HAS_FD_OFD | CKPT_V7_HAS_ALTSTACK | CKPT_V7_HAS_SHFILES)

#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

struct ckpt_altstack_desc {
    uint64_t ss_sp;
    uint64_t ss_size;
    int32_t  ss_flags;
    uint32_t _pad;
};
_Static_assert(sizeof(struct ckpt_altstack_desc) == 24, "ckpt_altstack_desc must be 24 bytes");

// Standard reflected CRC-32 (poly 0xEDB88320). 'crc' is the RUNNING value:
// start each stream at 0xFFFFFFFF and finish with crc ^ 0xFFFFFFFF. Used as a
// whole-file integrity stamp so truncated/tampered checkpoint images are
// rejected before any memory is restored!
static uint32_t ckpt_crc32_update(uint32_t crc, const uint8_t *buf, size_t n) {
    static const uint32_t tbl[256] = {
        0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
        0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
        0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
        0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
        0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
        0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
        0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
        0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
        0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
        0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
        0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
        0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
        0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
        0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
        0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
        0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
        0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
        0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
        0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
        0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
        0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
        0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
        0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
        0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
        0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
        0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
        0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
        0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
        0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
        0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
        0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
        0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
    };
    for (size_t i = 0; i < n; i++) crc = tbl[(crc ^ buf[i]) & 0xFFu] ^ (crc >> 8);
    return crc;
}
#define VROOT_CKPT_CRC_OFF (__builtin_offsetof(struct ckpt_header, crc32))
#define MAX_HOST_VMAS        1024
#define MAX_CKPT_VMAS        2048
#define MAX_CKPT_FDS         512
#define MAX_CKPT_PIPES       32
#define MAX_CKPT_SOCKS       32
#define MAX_CKPT_EPOLLS      16
#define MAX_EPOLL_ITEMS      64
#define MAX_CKPT_SIGACTIONS  64
#define MAX_CKPT_TIMERS      32
#define MAX_CKPT_MEMFDS      32
#define MAX_CKPT_MEMFD_BYTES (4U * 1024U * 1024U)
#define MAX_CKPT_MEMFD_TOTAL (16U * 1024U * 1024U)
#define MAX_CKPT_SHMANON_LEN (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define MAX_VWAKE_REPLAY_RX  65536U
#define VWAKE_REATTACH_MAGIC 0x31485756U /* "VWH1" */
#define CKPT_HOLD_FLAG_NONBLOCK  (1u << 0)
#define CKPT_HOLD_FLAG_CLOEXEC   (1u << 1)
#define CKPT_HOLD_FLAG_NODELAY   (1u << 2)
#define CKPT_HOLD_FLAG_KEEPALIVE (1u << 3)
#define CKPT_HOLD_FLAG_OOBINLINE (1u << 4)
#define CKPT_HOLD_FLAG_RCVBUF    (1u << 5)
#define CKPT_HOLD_FLAG_SNDBUF    (1u << 6)
#define CKPT_HOLD_FLAG_KEEPIDLE  (1u << 7)
#define CKPT_HOLD_FLAG_KEEPINTVL (1u << 8)
#define CKPT_HOLD_FLAG_KEEPCNT   (1u << 9)
#define CKPT_HOLD_FLAG_RCVTIMEO  (1u << 10)
#define CKPT_HOLD_FLAG_SNDTIMEO  (1u << 11)
#define MAX_TREE_PIPES       64
#define MAX_TREE_SPAIRS      64
#define MAX_TREE_SHMA        64
#define MAX_PIPE_BUF         65536
#define MAX_CKPT_THREADS     64
#define RESTORE_TSTACK_SZ    16384
#define CKPT_COORD_STACK_SZ  65536U
#define VROOT_MTREE_MAGIC    0x314552544D5256ULL
#define CKPT_MTREE_CRC_OFF   offsetof(struct ckpt_mtree_header, crc32)

#ifndef RLIMIT_NOFILE
#define RLIMIT_NOFILE 7
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif
#ifndef MSG_PEEK
#define MSG_PEEK 2
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0x40
#endif
#ifndef FIONREAD
#define FIONREAD 0x541B
#endif

#ifndef __NR_pread64
#define __NR_pread64 67
#endif
#ifndef __NR_pwrite64
#define __NR_pwrite64 68
#endif
#ifndef __NR_timerfd_create
#define __NR_timerfd_create 85
#endif
#ifndef __NR_timerfd_settime
#define __NR_timerfd_settime 86
#endif
#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef __NR_rt_sigtimedwait
#define __NR_rt_sigtimedwait 137
#endif
#ifndef __NR_clock_gettime
#define __NR_clock_gettime 113
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif
#ifndef __NR_recvmsg
#define __NR_recvmsg 212
#endif
#ifndef __NR_futex
#define __NR_futex 98
#endif
#ifndef FUTEX_WAIT
#define FUTEX_WAIT 0
#endif
#ifndef FUTEX_WAKE
#define FUTEX_WAKE 1
#endif
#ifndef FUTEX_PRIVATE_FLAG
#define FUTEX_PRIVATE_FLAG 128
#endif
#ifndef FUTEX_WAIT_PRIVATE
#define FUTEX_WAIT_PRIVATE (FUTEX_WAIT | FUTEX_PRIVATE_FLAG)
#endif
#ifndef FUTEX_WAKE_PRIVATE
#define FUTEX_WAKE_PRIVATE (FUTEX_WAKE | FUTEX_PRIVATE_FLAG)
#endif
#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif
#define CKPT_GPU_HOLD_TIMEOUT_SEC 45L
#ifndef TFD_CLOEXEC
#define TFD_CLOEXEC 02000000
#endif
#ifndef TFD_NONBLOCK
#define TFD_NONBLOCK 04000
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1U
#endif
#ifndef __O_TMPFILE
#define __O_TMPFILE 020000000
#endif
#ifndef O_TMPFILE
#define O_TMPFILE (__O_TMPFILE | O_DIRECTORY)
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MAP_SHARED
#define MAP_SHARED 0x01
#endif

#ifndef O_NOCTTY
#define O_NOCTTY 0400
#endif

struct ckpt_shfile_desc {
    uint64_t vma_start;
    uint64_t vma_len;
    uint64_t pgoff;
    uint32_t prot;
    uint32_t _pad;
    char     guest_path[CKPT_MAX_PATH];
};
_Static_assert(sizeof(struct ckpt_shfile_desc) == 1056, "ckpt_shfile_desc must be 1056 bytes");
#ifndef FIONREAD
#define FIONREAD 0x541B
#endif
#ifndef F_DUPFD_CLOEXEC
#define F_DUPFD_CLOEXEC 1030
#endif
#ifndef SPLICE_F_NONBLOCK
#define SPLICE_F_NONBLOCK 2
#endif
#ifndef SO_ACCEPTCONN
#define SO_ACCEPTCONN 30
#endif
#ifndef SO_PROTOCOL
#define SO_PROTOCOL 38
#endif
#ifndef SO_DOMAIN
#define SO_DOMAIN 39
#endif
#ifndef SO_REUSEPORT
#define SO_REUSEPORT 15
#endif
#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 26
#endif
#ifndef EFD_SEMAPHORE
#define EFD_SEMAPHORE 1
#endif
#ifndef EFD_CLOEXEC
#define EFD_CLOEXEC 02000000
#endif
#ifndef EFD_NONBLOCK
#define EFD_NONBLOCK 04000
#endif

enum {
    CKPT_FD_FILE     = 0,
    CKPT_FD_PIPE_RD  = 1,
    CKPT_FD_PIPE_WR  = 2,
    CKPT_FD_SOCKET   = 3,
    CKPT_FD_EPOLL    = 4,
    CKPT_FD_EVENTFD  = 5,
    CKPT_FD_TIMERFD  = 6,
    CKPT_FD_MEMFD    = 7,
    CKPT_FD_TCP_HOLD = 8, // Reserved Wave 3 (Exp #3/12)
    CKPT_FD_SOCKPAIR = 9, // Wave 2b (Exp #4)
};

#ifndef CLONE_VM
#define CLONE_VM      0x00000100
#define CLONE_FS      0x00000200
#define CLONE_FILES   0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD  0x00010000
#endif

#ifndef SI_TKILL
#define SI_TKILL (-6)
#endif

struct vma_range {
    uintptr_t start;
    uintptr_t end;
};

struct ckpt_thread_desc {
    uint64_t orig_tid;
    uint32_t is_main;
    uint32_t has_fpsimd;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint64_t tpidr_el0;
    uint64_t sigmask;
    uint32_t fpsr;
    uint32_t fpcr;
    uint8_t  vregs[32 * 16];
};

struct ckpt_header {
    uint64_t magic;
    uint32_t version;
    uint32_t thread_count;
    uint32_t vma_count;
    uint32_t island_count;
    uint32_t fd_count;
    uint32_t pipe_count;
    uint32_t sock_count;
    uint32_t epoll_count;
    uid_t    virt_uid, virt_euid, virt_suid;
    gid_t    virt_gid, virt_egid, virt_sgid;
    char     current_exe[CKPT_MAX_PATH];
    char     cwd_guest[CKPT_MAX_PATH];
    char     hostname[65];
    char     _pad1[3];
    uint32_t crc32;
};

struct ckpt_pipe_desc {
    uint64_t pipe_ino;
    uint32_t data_bytes;
    uint32_t _pad;
};

struct ckpt_sock_desc {
    uint64_t sock_ino;
    int32_t  domain;
    int32_t  type;
    int32_t  protocol;
    int32_t  listening;
    int32_t  reuseaddr;
    int32_t  reuseport;
    int32_t  v6only;
    uint32_t addr_len;
    uint8_t  addr[128];
};

struct ckpt_epoll_item {
    int32_t  tfd;
    uint32_t events;
    uint64_t data;
};

struct ckpt_epoll_desc {
    uint32_t item_count;
    uint32_t _pad;
    struct ckpt_epoll_item items[MAX_EPOLL_ITEMS];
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
    uint32_t kind;
    int32_t  pipe_idx;
    int64_t  offset;
    char     guest_path[CKPT_MAX_PATH];
};

// Mini-CRIU v6 extension header (16 bytes, legacy read compat when hdr.version == 6)
struct ckpt_v6_ext {
    uint32_t sigact_count;
    uint32_t timerfd_count;
    uint32_t memfd_count;
    uint32_t vtid_count;
};
_Static_assert(sizeof(struct ckpt_v6_ext) == 16, "ckpt_v6_ext must be 16 bytes");

// Mini-CRIU v7 unified extension header (immediately follows ckpt_header when hdr.version == 7)
struct ckpt_v7_ext {
    uint32_t sigact_count;
    uint32_t timerfd_count;
    uint32_t memfd_count;
    uint32_t vtid_count;    // Wave 2a (Exp #1): ckpt_vtid_desc[vtid_count] (16 B each)
    uint32_t hold_count;    // Reserved Wave 3 (Exp #3/12): 104 B each
    uint16_t spair_count;   // Wave 2b (Exp #4): 32 B each
    uint16_t shmanon_count; // Wave 2b (Exp #4): 32 B each
    uint32_t flags;         // CKPT_V7_HAS_GPU_TABLE (Wave 4 Exp #2); unknown bits rejected
    uint32_t _reserved;     // Must be 0 in v7
};
_Static_assert(sizeof(struct ckpt_v7_ext) == 32, "ckpt_v7_ext must be 32 bytes");

struct ckpt_vtid_desc {
    int32_t  vtid;
    uint32_t is_main;
    uint64_t clear_child_tid;
};

struct ckpt_spair_desc {
    uint64_t pair_id;
    uint64_t sock_ino;
    int32_t  type;
    int32_t  protocol;
    uint32_t end_idx;
    uint32_t data_bytes;
};

struct ckpt_shmanon_desc {
    uint64_t shma_ino;
    uint64_t pgoff;
    uint64_t vma_start;
    uint64_t vma_len;
};

struct ckpt_tcp_hold_desc {
    uint64_t sock_ino;
    uint64_t conn_id;
    uint64_t hold_token;
    int32_t  domain;
    int32_t  type;
    int32_t  protocol;
    uint16_t reattach_port;
    uint16_t peer_port;
    uint32_t sock_flags;
    int32_t  so_rcvbuf;
    int32_t  so_sndbuf;
    int32_t  tcp_keepidle;
    int32_t  tcp_keepintvl;
    int32_t  tcp_keepcnt;
    uint32_t replay_rx_len;
    uint32_t _pad_hold;
    int64_t  rcvtimeo_sec;
    int64_t  rcvtimeo_usec;
    int64_t  sndtimeo_sec;
    int64_t  sndtimeo_usec;
};

struct vwake_reattach_hdr {
    uint32_t magic;
    uint32_t flags;
    uint64_t conn_id;
    uint64_t hold_token;
    uint32_t replay_rx_len;
    uint32_t _reserved;
};

_Static_assert(sizeof(struct ckpt_tcp_hold_desc) == 104, "ckpt_tcp_hold_desc must be 104 bytes");
_Static_assert(sizeof(struct vwake_reattach_hdr) == 32, "vwake_reattach_hdr must be 32 bytes");

struct ckpt_mtree_header {
    uint64_t magic;
    uint32_t version;
    uint32_t proc_count;
    int32_t  next_vpid;
    uint32_t flags;
    uint32_t crc32;
    uint32_t _pad;
    uint64_t _rsv[4];
};

struct ckpt_mtree_proc_entry {
    int32_t  vpid;
    int32_t  parent_vpid;
    int32_t  pgid_vpid;
    int32_t  sid_vpid;
    uint32_t flags;
    uint32_t _pad;
    uint64_t img_off;
    uint64_t img_size;
};

_Static_assert(sizeof(struct ckpt_spair_desc) == 32, "ckpt_spair_desc must be 32 bytes");
_Static_assert(sizeof(struct ckpt_shmanon_desc) == 32, "ckpt_shmanon_desc must be 32 bytes");
_Static_assert(sizeof(struct ckpt_mtree_header) == 64, "ckpt_mtree_header must be 64 bytes");
_Static_assert(sizeof(struct ckpt_mtree_proc_entry) == 40, "ckpt_mtree_proc_entry must be 40 bytes");

struct ckpt_k_sigaction {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
};

struct ckpt_sigaction_desc {
    int32_t  signum;
    uint32_t _pad;
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
};

struct ckpt_timerfd_desc {
    int32_t  clockid;
    uint32_t pending_ticks;
    int64_t  val_sec;
    int64_t  val_nsec;
    int64_t  int_sec;
    int64_t  int_nsec;
};

struct ckpt_memfd_desc {
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    uint32_t data_bytes;
    uint32_t is_memfd;
};

struct ckpt_itimerspec {
    struct {
        long tv_sec;
        long tv_nsec;
    } it_interval, it_value;
};

struct ckpt_rlimit {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

static uint8_t g_pipe_scratch[MAX_PIPE_BUF];
static uint8_t __attribute__((aligned(16))) g_ckpt_coord_stack[CKPT_COORD_STACK_SZ];
static volatile int g_ctl_done_lock = 0;

static struct vma_range g_host_vmas[MAX_HOST_VMAS];
static int g_host_vma_count = 0;
static int g_host_vma_overflow = 0;
static unsigned int g_ckpt_mfd_seq = 0;

static int ckpt_is_ro_guest(const char *gpath) {
    if (!gpath || !gpath[0]) return 0;
    if (ovl_is_dedup_gpath(gpath)) return 1;
    if (!g_vstate) return 0;
    int best_len = 0;
    int best_ro = 0;
    for (int i = 0; i < g_vstate->bind_count; i++) {
        size_t bl = g_vstate->binds[i].guest_len;
        if (bl > (size_t)best_len &&
            k_strncmp(gpath, g_vstate->binds[i].guest_prefix, bl) == 0 &&
            (gpath[bl] == '\0' || gpath[bl] == '/')) {
            best_len = (int)bl;
            best_ro = g_vstate->binds[i].read_only;
        }
    }
    if (best_len > 0) return best_ro;
    return (g_vstate->read_only && is_rootfs_guest_path(gpath));
}

static int ckpt_is_ovl_internal_fd(int fd) {
    if (fd < 0) return 0;
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        if (__atomic_load_n(&g_ovl_dirs[i].in_use, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&g_ovl_dirs[i].lower_fd, __ATOMIC_RELAXED) == fd) {
            return 1;
        }
    }
    return 0;
}

char g_ckpt_ctl_path[MAX_PATH];
char g_restore_img_path[MAX_PATH];
int g_restore_fd = -1;
uintptr_t g_vgpu_icd_table = 0;

// Restore & live multi-thread quiesce staging (.bss is snapshot-excluded from guest VMAs)
enum {
    MT_IDLE = 0,
    MT_PREPARE = 1,
    MT_CAPTURE = 2,
    MT_RELEASE = 3,
    MT_ABORT = 4,
    MT_DRAINING = 5,
};

struct mt_ckpt_state {
    volatile int32_t  phase;
    volatile int32_t  dirty_retry;
    volatile int32_t  coord_tid;
    volatile int32_t  next_slot;
    volatile int32_t  captured_siblings;
    volatile int32_t  parked_siblings;
    volatile uint64_t epoch;
    volatile int32_t  captured_tids[MAX_CKPT_THREADS];
};

struct ckpt_timespec {
    long tv_sec;
    long tv_nsec;
};

static struct mt_ckpt_state g_mt_ckpt;
static struct ckpt_thread_desc g_ckpt_threads[MAX_CKPT_THREADS];

static struct ckpt_header g_restore_hdr;
static struct ckpt_thread_desc g_restore_threads[MAX_CKPT_THREADS];
static struct ckpt_vtid_desc g_restore_vtids[MAX_CKPT_THREADS];
static struct ckpt_altstack_desc g_ckpt_altstacks[MAX_CKPT_THREADS];
static struct ckpt_altstack_desc g_restore_altstacks[MAX_CKPT_THREADS];
static uintptr_t g_restore_boot_ss[MAX_CKPT_THREADS];
static uint32_t g_restore_vtid_count = 0;
static uint8_t __attribute__((aligned(16))) g_restore_stacks[MAX_CKPT_THREADS][RESTORE_TSTACK_SZ];
static volatile int32_t g_restore_slot_armed[MAX_CKPT_THREADS];
static volatile int32_t g_restore_pending = 0;
static volatile int32_t g_restore_ready_cnt = 0;
static volatile uint32_t g_restore_go = 0;
static uint64_t g_last_tree_epoch = 0;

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
    if (!p[0] || !p[1] || !p[2]) return 0;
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

static __attribute__((noinline)) int parse_maps_line_ext(
    const char *line, uint64_t *lo, uint64_t *hi, uint32_t *prot,
    int *is_shared_out, uint64_t *pgoff_out, uint64_t *ino_out, const char **path_out) {
    const char *p = line;
    *is_shared_out = 0;
    *pgoff_out = 0;
    *ino_out = 0;
    if (!parse_hex_u64(&p, lo) || *p != '-') return 0;
    p++;
    if (!parse_hex_u64(&p, hi) || *p != ' ') return 0;
    p++;
    uint32_t pr = 0;
    if (!p[0] || !p[1] || !p[2] || !p[3]) return 0;
    if (p[0] == 'r') pr |= PROT_READ;
    if (p[1] == 'w') pr |= PROT_WRITE;
    if (p[2] == 'x') pr |= PROT_EXEC;
    if (p[3] == 's') *is_shared_out = 1;
    *prot = pr;
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    (void)parse_hex_u64(&p, pgoff_out);
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    // Skip dev_maj:dev_min
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    if (*p >= '0' && *p <= '9') {
        *ino_out = (uint64_t)k_atou(p);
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
    if (start >= end) return;
    for (int i = 0; i < g_host_vma_count; i++) {
        if (g_host_vmas[i].start == start && g_host_vmas[i].end == end) return;
    }
    if (g_host_vma_count >= MAX_HOST_VMAS) {
        g_host_vma_overflow = 1;
        return;
    }
    g_host_vmas[g_host_vma_count].start = start;
    g_host_vmas[g_host_vma_count].end = end;
    g_host_vma_count++;
}

static int is_host_or_internal_vma(uintptr_t start, uintptr_t end, const char *path) {
    if (g_host_vma_overflow) return 1;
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
        uintptr_t hi = lo + (size_t)k_page_up(sizeof(struct vkernel_state));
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
    if (g_self_lo && g_self_hi && start < g_self_hi && end > g_self_lo) return 1;
    if (g_pt_scratch_lo && g_pt_scratch_hi && start < g_pt_scratch_hi && end > g_pt_scratch_lo) return 1;
    if (g_vk_stack_arena) {
        // Include both PROT_NONE guard pages surrounding g_vk_stack_arena!
        size_t stride = g_vk_stack_stride ? g_vk_stack_stride : ((size_t)RW_VK_STACK_USABLE + g_page_size);
        uintptr_t lo = (g_vk_stack_arena >= g_page_size) ? (g_vk_stack_arena - g_page_size) : 0;
        uintptr_t hi = g_vk_stack_arena + ((uintptr_t)RW_VK_STACK_SLOTS * (uintptr_t)stride) + g_page_size;
        if (start < hi && end > lo) return 1;
    }
    if (g_ovl_shm) {
        uintptr_t lo = (uintptr_t)g_ovl_shm;
        if (start < lo + g_page_size && end > lo) return 1;
    }
    if (vmeta_is_internal_vma(start, end)) return 1;
    if (vtid_is_boot_altstack_vma(start, end)) return 1;
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        uintptr_t hi = __atomic_load_n(&g_ovl_dirs[i].seen_ext_hi, __ATOMIC_ACQUIRE);
        uintptr_t lo = __atomic_load_n(&g_ovl_dirs[i].seen_ext_lo, __ATOMIC_ACQUIRE);
        if (lo && hi > lo && start < hi && end > lo) return 1;
    }
    // Check baseline host VMAs snapshotted before guest ELF load
    for (int i = 0; i < g_host_vma_count; i++) {
        if (start < g_host_vmas[i].end && end > g_host_vmas[i].start) return 1;
    }
    return 0;
}

int vroot_vma_overlaps_protected(uintptr_t start, uintptr_t end) {
    if (is_host_or_internal_vma(start, end, NULL)) return 1;
    if (g_exec_stage_buf && g_exec_stage_sz > 0) {
        uintptr_t lo = (uintptr_t)g_exec_stage_buf;
        if (start < lo + g_exec_stage_sz && end > lo) return 1;
    }
    int n_isl = vroot_rw_island_count();
    uint32_t isz = vroot_rw_island_size();
    for (int i = 0; i < n_isl; i++) {
        uintptr_t lo = vroot_rw_island_base(i);
        if (lo && start < lo + isz && end > lo) return 1;
    }
    return 0;
}

void vroot_snapshot_host_vmas(void) {
    // Called once in main() AFTER vroot_rewriter_init() & close_inherited_host_fds() and BEFORE
    // stage_execve() / install_vroot_seccomp() / guest ELF load!
    // CRITICAL: Must use raw svc openat/read/close with stack buffers ONLY (NEVER fopen/malloc!),
    // otherwise stdio's transient 4 KiB read buffer gets recorded in g_host_vmas[], munmap'd by
    // fclose(), reused by guest mmap() (e.g. musl mallocng meta_area), and then silently dropped
    // from checkpoints causing SEGV_MAPERR on restore!
    g_host_vma_count = 0;
    g_host_vma_overflow = 0;
    int mfd = (int)svc_maps_open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (mfd < 0) {
        k_write_str(2, "vroot: cannot open /proc/self/maps for host VMA snapshot\n");
        svc1(__NR_exit_group, 125);
    }
    char rbuf[4096];
    char line[1024];
    size_t lpos = 0;
    int eof = 0;
    while (!eof) {
        long r = svc3(__NR_read, mfd, (long)rbuf, (long)sizeof(rbuf));
        if (r < 0) {
            if (r == -EINTR) continue;
            svc1(__NR_close, mfd);
            k_write_str(2, "vroot: failed reading /proc/self/maps for host VMA snapshot\n");
            svc1(__NR_exit_group, 125);
        }
        if (r == 0) {
            eof = 1;
        }
        for (long i = 0; i <= r; i++) {
            int flush = (i == r) ? (eof && lpos > 0) : (rbuf[i] == '\n');
            if (!flush) {
                if (i < r && lpos + 1 < sizeof(line)) line[lpos++] = rbuf[i];
                continue;
            }
            line[lpos] = '\0';
            lpos = 0;
            uint64_t lo = 0, hi = 0;
            uint32_t pr = 0;
            const char *path = NULL;
            if (parse_maps_line(line, &lo, &hi, &pr, &path) && hi > lo) {
                // Never record transient g_exec_stage_buf (munmap'd once guest ELF stack is built).
                if (g_exec_stage_buf && g_exec_stage_sz > 0) {
                    uintptr_t slo = (uintptr_t)g_exec_stage_buf;
                    uintptr_t shi = slo + g_exec_stage_sz;
                    if ((uintptr_t)lo == slo && (uintptr_t)hi == shi) continue;
                }
                record_host_vma((uintptr_t)lo, (uintptr_t)hi);
            }
        }
    }
    svc1(__NR_close, mfd);
    if (g_host_vma_overflow) {
        k_write_str(2, "vroot: host VMA table overflow (> MAX_HOST_VMAS)\n");
        svc1(__NR_exit_group, 125);
    }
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
    if (!k_trylock(&g_ctl_done_lock)) return;
    static char done_path[MAX_PATH];
    k_strlcpy(done_path, g_ckpt_ctl_path, sizeof(done_path));
    size_t l = k_strlen(done_path);
    k_strlcpy(done_path + l, ".done", sizeof(done_path) - l);
    int fd = (int)svc_ckpt_open(done_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        write_all_svc(fd, status, k_strlen(status));
        svc1(__NR_close, fd);
    }
    k_unlock(&g_ctl_done_lock);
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

static int emit_guest_vma_subtracted(uint64_t lo, uint64_t hi, uint32_t pr, const char *mpath,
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
            return 0;
        }
    }
    // Subtract any overlapping host/vroot intervals so Linux vma_merge() of adjacent rw-p
    // anonymous mappings NEVER drops guest stack or guest heap pages!
    struct vma_range segs[32];
    int nsegs = 1;
    segs[0].start = (uintptr_t)lo;
    segs[0].end = (uintptr_t)hi;

    for (int h = 0; h < g_host_vma_count + 2 + MAX_OVL_DIRS && nsegs > 0; h++) {
        uintptr_t hlo = 0, hhi = 0;
        if (h < g_host_vma_count) {
            hlo = g_host_vmas[h].start;
            hhi = g_host_vmas[h].end;
        } else if (h == g_host_vma_count) {
            if (!g_pt_scratch_lo || g_pt_scratch_hi <= g_pt_scratch_lo) continue;
            hlo = g_pt_scratch_lo;
            hhi = g_pt_scratch_hi;
        } else if (h == g_host_vma_count + 1) {
            if (!vtid_boot_altstack_bounds(&hlo, &hhi) || hhi <= hlo) continue;
        } else {
            int oi = h - (g_host_vma_count + 2);
            hhi = __atomic_load_n(&g_ovl_dirs[oi].seen_ext_hi, __ATOMIC_ACQUIRE);
            hlo = __atomic_load_n(&g_ovl_dirs[oi].seen_ext_lo, __ATOMIC_ACQUIRE);
            if (!hlo || hhi <= hlo) continue;
        }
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

    for (int s = 0; s < nsegs; s++) {
        if (segs[s].end <= segs[s].start) continue;
        if (is_host_or_internal_vma(segs[s].start, segs[s].end, mpath)) continue;
        if (*vma_cnt >= MAX_CKPT_VMAS) return -ENOSPC;
        struct ckpt_vma_desc *d = &vmas[(*vma_cnt)++];
        d->start = (uint64_t)segs[s].start;
        d->end = (uint64_t)segs[s].end;
        d->prot = pr;
        d->is_island = 0;
        d->data_bytes = (pr & PROT_READ) ? (d->end - d->start) : 0;
    }
    return 0;
}

static int emit_vma_with_islands(uint64_t lo, uint64_t hi, uint32_t pr, const char *mpath,
                                 struct ckpt_vma_desc *vmas, uint32_t *vma_cnt,
                                 uint32_t *isl_cnt, int n_isl, uint32_t isz) {
    if (n_isl <= 0 || isz == 0) {
        return emit_guest_vma_subtracted(lo, hi, pr, mpath, vmas, vma_cnt);
    }
    struct vma_range segs[32];
    int nsegs = 1;
    segs[0].start = (uintptr_t)lo;
    segs[0].end = (uintptr_t)hi;

    for (int k = 0; k < n_isl && nsegs > 0; k++) {
        uintptr_t ilo = vroot_rw_island_base(k);
        if (!ilo) continue;
        uintptr_t ihi = ilo + isz;
        struct vma_range next[32];
        int nnext = 0;
        for (int s = 0; s < nsegs; s++) {
            uintptr_t slo = segs[s].start, shi = segs[s].end;
            if (shi <= ilo || slo >= ihi) {
                if (nnext < 32) next[nnext++] = segs[s];
            } else {
                uintptr_t ov_lo = (slo > ilo) ? slo : ilo;
                uintptr_t ov_hi = (shi < ihi) ? shi : ihi;
                if (ov_lo == ilo && ov_hi == ihi && pr == (PROT_READ | PROT_EXEC)) {
                    if (slo < ilo && nnext < 32) {
                        next[nnext].start = slo; next[nnext].end = ilo; nnext++;
                    }
                    if (shi > ihi && nnext < 32) {
                        next[nnext].start = ihi; next[nnext].end = shi; nnext++;
                    }
                    if (*vma_cnt >= MAX_CKPT_VMAS) return -ENOSPC;
                    struct ckpt_vma_desc *d = &vmas[(*vma_cnt)++];
                    d->start = (uint64_t)ov_lo;
                    d->end = (uint64_t)ov_hi;
                    d->prot = pr;
                    d->is_island = 1;
                    d->data_bytes = (uint64_t)(ov_hi - ov_lo);
                    (*isl_cnt)++;
                } else {
                    if (nnext < 32) next[nnext++] = segs[s];
                }
            }
        }
        nsegs = nnext;
        for (int s = 0; s < nsegs; s++) segs[s] = next[s];
    }

    for (int s = 0; s < nsegs; s++) {
        if (emit_guest_vma_subtracted((uint64_t)segs[s].start, (uint64_t)segs[s].end,
                                      pr, mpath, vmas, vma_cnt) < 0) {
            return -ENOSPC;
        }
    }
    return 0;
}

static void ckpt_pause_us(long us) {
    struct ckpt_timespec ts = { .tv_sec = 0, .tv_nsec = us * 1000L };
    svc2(__NR_nanosleep, (long)&ts, 0);
}

static __attribute__((noinline)) void ckpt_wait_hold_release(int hold_fd) {
    // Keep coordinator and parked sibling threads/procs quiesced while host vrun.py
    // copies OverlayFS upper/, meta/, and rw/ with zero FS/memory skew.
    // Host releases by truncating and unlinking ckpt.ctl; 15s cap prevents deadlock.
    for (int i = 0; i < 7500; i++) {
        struct stat hst;
        if (svc2(__NR_fstat, hold_fd, (long)&hst) < 0 || hst.st_nlink == 0 || hst.st_size == 0) {
            break;
        }
        ckpt_pause_us(2000);
    }
}

static int scan_proc_tasks(int my_tid, int *sib_tids, int max_sibs, int *total_out) {
    int tfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (tfd < 0) return -1;
    int total = 0, n_sib = 0;
    static char dbuf[4096];
    for (;;) {
        long n = svc3(__NR_getdents64, tfd, (long)dbuf, sizeof(dbuf));
        if (n <= 0) break;
        long pos = 0;
        while (pos < n) {
            struct v_dirent64 *d = (struct v_dirent64 *)(dbuf + pos);
            if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                int tid = (int)k_atou(d->d_name);
                if (tid > 0) {
                    total++;
                    if (tid != my_tid && sib_tids && n_sib < max_sibs) {
                        sib_tids[n_sib++] = tid;
                    }
                }
            }
            pos += d->d_reclen;
        }
    }
    svc1(__NR_close, tfd);
    if (total_out) *total_out = total;
    return n_sib;
}

static void capture_ucontext_to_desc(ucontext_t *uc, uint64_t clean_pc,
                                     struct ckpt_thread_desc *td, int is_main) {
    k_memset(td, 0, sizeof(*td));
    td->orig_tid = (uint64_t)svc1(__NR_gettid, 0);
    td->is_main = is_main ? 1U : 0U;
    for (int i = 0; i < 31; i++) td->regs[i] = uc->uc_mcontext.regs[i];
    td->sp = uc->uc_mcontext.sp;
    td->pc = clean_pc;
    td->pstate = uc->uc_mcontext.pstate;
    uint64_t tpidr = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tpidr));
    td->tpidr_el0 = tpidr;
    uint64_t sm = 0;
    k_memcpy(&sm, &uc->uc_sigmask, 8);
    td->sigmask = sm;
    struct fpsimd_context *fp = find_fpsimd_ctx(uc);
    if (fp) {
        td->has_fpsimd = 1;
        td->fpsr = fp->fpsr;
        td->fpcr = fp->fpcr;
        k_memcpy(td->vregs, fp->vregs, sizeof(td->vregs));
    }
    ptrdiff_t slot = td - g_ckpt_threads;
    if (slot >= 0 && slot < MAX_CKPT_THREADS) {
        struct ckpt_altstack_desc *ad = &g_ckpt_altstacks[slot];
        k_memset(ad, 0, sizeof(*ad));
        ad->ss_flags = SS_DISABLE;
        if (!(uc->uc_stack.ss_flags & SS_DISABLE) && uc->uc_stack.ss_sp != NULL &&
            !vtid_is_boot_altstack((uintptr_t)uc->uc_stack.ss_sp) &&
            uc->uc_stack.ss_sp != (void *)g_altstack_mem) {
            ad->ss_sp = (uint64_t)(uintptr_t)uc->uc_stack.ss_sp;
            ad->ss_size = (uint64_t)uc->uc_stack.ss_size;
            ad->ss_flags = (int32_t)(uc->uc_stack.ss_flags & ~(int)SS_ONSTACK);
        } else {
            uint64_t vsp = 0, vsz = 0;
            int32_t vfl = SS_DISABLE;
            if (vtid_get_guest_altstack_by_host((int32_t)td->orig_tid, &vsp, &vsz, &vfl) == 0 &&
                !(vfl & SS_DISABLE) && vsp != 0) {
                ad->ss_sp = vsp;
                ad->ss_size = vsz;
                ad->ss_flags = vfl & ~(int32_t)SS_ONSTACK;
            }
        }
    }
}

static void apply_desc_to_ucontext(const struct ckpt_thread_desc *td, ucontext_t *uc) {
    for (int i = 0; i < 31; i++) uc->uc_mcontext.regs[i] = td->regs[i];
    uc->uc_mcontext.sp = td->sp;
    uc->uc_mcontext.pc = td->pc;
    uc->uc_mcontext.pstate = td->pstate;
    if (td->has_fpsimd) {
        struct fpsimd_context *fp = find_fpsimd_ctx(uc);
        if (fp) {
            fp->fpsr = td->fpsr;
            fp->fpcr = td->fpcr;
            k_memcpy(fp->vregs, td->vregs, sizeof(td->vregs));
        }
    }
    uint64_t sm = td->sigmask;
    sm &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) |
            (1ULL << (SIGSYS - 1))  | (1ULL << (VROOT_CKPT_SIG - 1)) |
            (1ULL << (VROOT_KILL_THREAD_SIG - 1)));
    k_memcpy(&uc->uc_sigmask, &sm, 8);
    uint64_t tpidr = td->tpidr_el0;
    __asm__ volatile("msr tpidr_el0, %0" :: "r"(tpidr));
    ptrdiff_t slot = td - g_restore_threads;
    if (slot >= 0 && slot < MAX_CKPT_THREADS) {
        const struct ckpt_altstack_desc *ad = &g_restore_altstacks[slot];
        if (!(ad->ss_flags & SS_DISABLE) && ad->ss_sp != 0) {
            uc->uc_stack.ss_sp = (void *)(uintptr_t)ad->ss_sp;
            uc->uc_stack.ss_size = (size_t)ad->ss_size;
            uc->uc_stack.ss_flags = (int)(ad->ss_flags & ~(int32_t)SS_ONSTACK);
        } else if (g_restore_boot_ss[slot] != 0) {
            uc->uc_stack.ss_sp = (void *)g_restore_boot_ss[slot];
            uc->uc_stack.ss_size = (size_t)VTID_BOOT_ALTSTACK_SLOT_SZ;
            uc->uc_stack.ss_flags = 0;
        } else {
            uc->uc_stack.ss_sp = NULL;
            uc->uc_stack.ss_size = 0;
            uc->uc_stack.ss_flags = SS_DISABLE;
        }
    }
}

static int resolve_restore_slot(uintptr_t stack_addr) {
    uintptr_t lbase = (uintptr_t)g_loader_stack_mem;
    if (stack_addr >= lbase && stack_addr < lbase + LOADER_STACK_SZ) return 0;
    for (int i = 1; i < MAX_CKPT_THREADS; i++) {
        uintptr_t sbase = (uintptr_t)g_restore_stacks[i];
        if (stack_addr >= sbase && stack_addr < sbase + RESTORE_TSTACK_SZ) return i;
    }
    return -1;
}

static void mt_try_drain_to_idle(void) {
    if (__atomic_load_n(&g_mt_ckpt.parked_siblings, __ATOMIC_ACQUIRE) == 0) {
        int32_t dr = MT_DRAINING;
        __atomic_compare_exchange_n(&g_mt_ckpt.phase, &dr, MT_IDLE,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
}

static void mt_release_and_reset(int phase_out) {
    __atomic_store_n(&g_mt_ckpt.phase, phase_out, __ATOMIC_RELEASE);
    // H4.1: Wait cleanly for all parked siblings to leave handle_sibling_capture()
    // before resetting phase to MT_IDLE (up to ~5s; hold MT_DRAINING if any sibling is still parked!).
    for (int w = 0; w < 50000 && __atomic_load_n(&g_mt_ckpt.parked_siblings, __ATOMIC_ACQUIRE) > 0; w++) {
        svc1(__NR_sched_yield, 0);
        if ((w & 63) == 63) ckpt_pause_us(100);
    }
    if (__atomic_load_n(&g_mt_ckpt.parked_siblings, __ATOMIC_ACQUIRE) == 0) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&g_mt_ckpt.phase, MT_DRAINING, __ATOMIC_RELEASE);
        mt_try_drain_to_idle();
    }
}

struct ckpt_wait_uc_slot {
    volatile int32_t tid;
    ucontext_t *volatile uc;
};

static struct ckpt_wait_uc_slot g_wait_guest_uc[MAX_CKPT_THREADS];

void __attribute__((noinline)) ckpt_wait_uc_push(ucontext_t *uc) {
    if (!uc) return;
    int32_t tid = (int32_t)svc1(__NR_gettid, 0);
    for (int i = 0; i < MAX_CKPT_THREADS; i++) {
        if (__atomic_load_n(&g_wait_guest_uc[i].tid, __ATOMIC_ACQUIRE) == tid) {
            __atomic_store_n(&g_wait_guest_uc[i].uc, uc, __ATOMIC_RELEASE);
            return;
        }
    }
    for (int i = 0; i < MAX_CKPT_THREADS; i++) {
        int32_t exp0 = 0;
        if (__atomic_compare_exchange_n(&g_wait_guest_uc[i].tid, &exp0, tid,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&g_wait_guest_uc[i].uc, uc, __ATOMIC_RELEASE);
            return;
        }
    }
}

void __attribute__((noinline)) ckpt_wait_uc_pop(void) {
    int32_t tid = (int32_t)svc1(__NR_gettid, 0);
    for (int i = 0; i < MAX_CKPT_THREADS; i++) {
        if (__atomic_load_n(&g_wait_guest_uc[i].tid, __ATOMIC_ACQUIRE) == tid) {
            __atomic_store_n(&g_wait_guest_uc[i].uc, NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_wait_guest_uc[i].tid, 0, __ATOMIC_RELEASE);
            return;
        }
    }
}

void __attribute__((noinline)) ckpt_wait_uc_reset_all(void) {
    for (int i = 0; i < MAX_CKPT_THREADS; i++) {
        g_wait_guest_uc[i].uc = NULL;
        g_wait_guest_uc[i].tid = 0;
    }
}

static ucontext_t *ckpt_lookup_wait_guest_uc(int32_t tid) {
    for (int i = 0; i < MAX_CKPT_THREADS; i++) {
        if (__atomic_load_n(&g_wait_guest_uc[i].tid, __ATOMIC_ACQUIRE) == tid) {
            return __atomic_load_n(&g_wait_guest_uc[i].uc, __ATOMIC_ACQUIRE);
        }
    }
    return NULL;
}

static void handle_sibling_capture(ucontext_t *uc) {
    uint64_t ep = __atomic_load_n(&g_mt_ckpt.epoch, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&g_mt_ckpt.phase, __ATOMIC_ACQUIRE) != MT_CAPTURE) return;

    int32_t my_tid = (int32_t)svc1(__NR_gettid, 0);
    for (int i = 1; i < MAX_CKPT_THREADS; i++) {
        if (__atomic_load_n(&g_mt_ckpt.captured_tids[i], __ATOMIC_ACQUIRE) == my_tid) {
            return; // Ignore duplicate/late SI_TKILL in the same epoch!
        }
    }

    __atomic_fetch_add(&g_mt_ckpt.parked_siblings, 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&g_mt_ckpt.phase, __ATOMIC_ACQUIRE) != MT_CAPTURE ||
        __atomic_load_n(&g_mt_ckpt.epoch, __ATOMIC_ACQUIRE) != ep) {
        if (__atomic_sub_fetch(&g_mt_ckpt.parked_siblings, 1, __ATOMIC_ACQ_REL) == 0) {
            mt_try_drain_to_idle();
        }
        return;
    }

    uint64_t clean_pc = 0;
    ucontext_t *cap_uc = uc;
    if (resolve_dump_pc(uc->uc_mcontext.pc, &clean_pc) != 0) {
        ucontext_t *wuc = ckpt_lookup_wait_guest_uc(my_tid);
        if (!wuc || resolve_dump_pc(wuc->uc_mcontext.pc - 4, &clean_pc) != 0) {
            __atomic_store_n(&g_mt_ckpt.dirty_retry, 1, __ATOMIC_RELEASE);
            if (__atomic_sub_fetch(&g_mt_ckpt.parked_siblings, 1, __ATOMIC_ACQ_REL) == 0) {
                mt_try_drain_to_idle();
            }
            return;
        }
        cap_uc = wuc;
    }
    int slot = __atomic_fetch_add(&g_mt_ckpt.next_slot, 1, __ATOMIC_ACQ_REL);
    if (slot <= 0 || slot >= MAX_CKPT_THREADS) {
        __atomic_store_n(&g_mt_ckpt.dirty_retry, 1, __ATOMIC_RELEASE);
        if (__atomic_sub_fetch(&g_mt_ckpt.parked_siblings, 1, __ATOMIC_ACQ_REL) == 0) {
            mt_try_drain_to_idle();
        }
        return;
    }
    __atomic_store_n(&g_mt_ckpt.captured_tids[slot], my_tid, __ATOMIC_RELEASE);
    capture_ucontext_to_desc(cap_uc, clean_pc, &g_ckpt_threads[slot], 0);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_fetch_add(&g_mt_ckpt.captured_siblings, 1, __ATOMIC_ACQ_REL);

    while (__atomic_load_n(&g_mt_ckpt.phase, __ATOMIC_ACQUIRE) == MT_CAPTURE &&
           __atomic_load_n(&g_mt_ckpt.epoch, __ATOMIC_ACQUIRE) == ep) {
        svc1(__NR_sched_yield, 0);
    }
    if (__atomic_sub_fetch(&g_mt_ckpt.parked_siblings, 1, __ATOMIC_ACQ_REL) == 0) {
        mt_try_drain_to_idle();
    }
}

static size_t drain_pipe_nonblock(int rfd, uint8_t *buf, size_t want) {
    long old_fl = svc2(__NR_fcntl, rfd, F_GETFL);
    int changed = 0;
    if (old_fl >= 0 && !(old_fl & O_NONBLOCK)) {
        svc3(__NR_fcntl, rfd, F_SETFL, old_fl | O_NONBLOCK);
        changed = 1;
    }
    size_t got = 0;
    while (got < want) {
        long r = svc3(__NR_read, rfd, (long)(buf + got), (long)(want - got));
        if (r > 0) {
            got += (size_t)r;
        } else if (r == -EINTR) {
            continue;
        } else {
            break;
        }
    }
    if (changed) svc3(__NR_fcntl, rfd, F_SETFL, old_fl);
    return got;
}

static size_t reinject_pipe_nonblock(int wfd, const uint8_t *buf, size_t n) {
    long old_fl = svc2(__NR_fcntl, wfd, F_GETFL);
    int changed = 0;
    if (old_fl >= 0 && !(old_fl & O_NONBLOCK)) {
        svc3(__NR_fcntl, wfd, F_SETFL, old_fl | O_NONBLOCK);
        changed = 1;
    }
    size_t sent = 0;
    while (sent < n) {
        long w = svc3(__NR_write, wfd, (long)(buf + sent), (long)(n - sent));
        if (w > 0) {
            sent += (size_t)w;
        } else if (w == -EINTR) {
            continue;
        } else {
            break;
        }
    }
    if (changed) svc3(__NR_fcntl, wfd, F_SETFL, old_fl);
    return sent;
}

// Non-destructive zero-copy pipe peek via Linux tee(2): duplicates unread bytes
// into a scratch pipe WITHOUT consuming them from rfd — works even when the
// pipe's write-end is already closed (half-closed EOF pipes under --leave-running
// or atomic-rollback live migration)! Falls back strictly if tee is unsupported,
// refusing partial drain+reinject so pipe byte order is never scrambled.
static size_t peek_pipe_nondestructive(int rfd, int wfd, uint8_t *buf, size_t want) {
    if (want == 0 || want > MAX_PIPE_BUF) return 0;
    int sp[2] = { -1, -1 };
    long tee_err = -ENOSYS;
    if (svc2(__NR_pipe2, (long)sp, O_CLOEXEC | O_NONBLOCK) == 0) {
        long rsz = svc2(__NR_fcntl, rfd, 1032 /* F_GETPIPE_SZ */);
        if (rsz > 0) {
            (void)svc3(__NR_fcntl, sp[1], 1031 /* F_SETPIPE_SZ */, rsz);
        }
        long copied;
        do {
            copied = svc4(__NR_tee, rfd, sp[1], (long)want, SPLICE_F_NONBLOCK);
        } while (copied == -EINTR);
        if (copied >= 0) {
            size_t target = ((size_t)copied < want) ? (size_t)copied : want;
            size_t got = 0;
            while (got < target) {
                long r = svc3(__NR_read, sp[0], (long)(buf + got), (long)(target - got));
                if (r > 0) got += (size_t)r;
                else if (r == -EINTR) continue;
                else break;
            }
            svc1(__NR_close, sp[0]);
            svc1(__NR_close, sp[1]);
            return got;
        }
        tee_err = copied;
        svc1(__NR_close, sp[0]);
        svc1(__NR_close, sp[1]);
        if (tee_err != -ENOSYS && tee_err != -EPERM && tee_err != -EINVAL) {
            return 0;
        }
    }
    if (wfd < 0) return 0;
    int cur_avail = 0;
    if (svc3(__NR_ioctl, rfd, FIONREAD, (long)&cur_avail) < 0 || (size_t)cur_avail != want) {
        return 0;
    }
    size_t got = drain_pipe_nonblock(rfd, buf, want);
    int rem_after = 0;
    int rem_ok = (svc3(__NR_ioctl, rfd, FIONREAD, (long)&rem_after) == 0 && rem_after == 0);
    size_t sent = (got > 0) ? reinject_pipe_nonblock(wfd, buf, got) : 0;
    if (!rem_ok || got != want || sent != got) return 0;
    return got;
}

static const char *ckpt_find_substr(const char *hay, const char *needle) {
    size_t nlen = k_strlen(needle);
    if (nlen == 0) return hay;
    for (const char *p = hay; *p; p++) {
        if (*p == needle[0] && k_strncmp(p, needle, nlen) == 0) return p;
    }
    return NULL;
}

static int parse_dec_i64(const char **pp, int64_t *out) {
    const char *p = *pp;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    const uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (limit - d) / 10ULL) return 0;
        v = v * 10ULL + d;
        p++;
    }
    *pp = p;
    if (neg) {
        *out = (v == ((uint64_t)INT64_MAX + 1ULL)) ? INT64_MIN : -(int64_t)v;
    } else {
        *out = (int64_t)v;
    }
    return 1;
}

static int parse_epoll_fdinfo_line(const char *line, struct ckpt_epoll_desc *ed) {
    if (k_strncmp(line, "tfd:", 4) != 0) return 0;
    const char *p = line + 4;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return -EINVAL;
    uint64_t tfd_u = 0;
    while (*p >= '0' && *p <= '9') {
        tfd_u = tfd_u * 10ULL + (uint64_t)(*p - '0');
        if (tfd_u > 0x7fffffffULL) return -EINVAL;
        p++;
    }
    const char *ep = ckpt_find_substr(p, "events:");
    const char *dp = ckpt_find_substr(p, "data:");
    if (!ep || !dp) return -EINVAL;
    ep += 7;
    while (*ep == ' ' || *ep == '\t') ep++;
    uint64_t ev = 0, dat = 0;
    if (!parse_hex_u64(&ep, &ev)) return -EINVAL;
    dp += 5;
    while (*dp == ' ' || *dp == '\t') dp++;
    if (!parse_hex_u64(&dp, &dat)) return -EINVAL;
    if (ed->item_count >= MAX_EPOLL_ITEMS) return -ENOSPC;
    struct ckpt_epoll_item *it = &ed->items[ed->item_count++];
    it->tfd = (int32_t)tfd_u;
    it->events = (uint32_t)ev;
    it->data = dat;
    return 0;
}

static int parse_epoll_fdinfo_fd(int ifd, struct ckpt_epoll_desc *ed) {
    k_memset(ed, 0, sizeof(*ed));
    char rbuf[1024];
    char line[512];
    size_t lpos = 0;
    int line_trunc = 0;
    int eof = 0;
    while (!eof) {
        long r = svc3(__NR_read, ifd, (long)rbuf, (long)sizeof(rbuf));
        if (r < 0) {
            if (r == -EINTR) continue;
            return -EIO;
        }
        if (r == 0) eof = 1;
        for (long i = 0; i <= r; i++) {
            int flush = (i == r) ? (eof && (lpos > 0 || line_trunc)) : (rbuf[i] == '\n');
            if (!flush) {
                if (i < r) {
                    if (lpos + 1 < sizeof(line)) line[lpos++] = rbuf[i];
                    else line_trunc = 1;
                }
                continue;
            }
            line[lpos] = '\0';
            int was_trunc = line_trunc;
            lpos = 0;
            line_trunc = 0;
            if (was_trunc && k_strncmp(line, "tfd:", 4) == 0) {
                return -EINVAL;
            }
            int rc = parse_epoll_fdinfo_line(line, ed);
            if (rc < 0) return rc;
        }
    }
    return 0;
}

static int parse_epoll_fdinfo(const char *fd_name, struct ckpt_epoll_desc *ed) {
    char path[64];
    k_strlcpy(path, "/proc/self/fdinfo/", sizeof(path));
    k_strlcpy(path + 18, fd_name, sizeof(path) - 18);
    int ifd = (int)svc4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (ifd < 0) return -1;
    int rc = parse_epoll_fdinfo_fd(ifd, ed);
    svc1(__NR_close, ifd);
    return rc;
}

static int parse_eventfd_fdinfo_buf(const char *ibuf, uint64_t *count_out, int *sem_out) {
    *count_out = 0;
    *sem_out = 0;
    const char *cp = ckpt_find_substr(ibuf, "eventfd-count:");
    if (!cp) return -EINVAL;
    cp += 14;
    while (*cp == ' ' || *cp == '\t') cp++;
    if (!parse_hex_u64(&cp, count_out)) return -EINVAL;
    const char *sp = ckpt_find_substr(ibuf, "eventfd-semaphore:");
    if (sp) {
        sp += 18;
        while (*sp == ' ' || *sp == '\t') sp++;
        if (*sp == '1') *sem_out = 1;
    }
    return 0;
}

static int parse_eventfd_fdinfo(const char *fd_name, uint64_t *count_out, int *sem_out) {
    *count_out = 0;
    *sem_out = 0;
    char path[64];
    k_strlcpy(path, "/proc/self/fdinfo/", sizeof(path));
    k_strlcpy(path + 18, fd_name, sizeof(path) - 18);
    int ifd = (int)svc4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (ifd < 0) return -1;
    static char ibuf[512];
    long r = svc3(__NR_read, ifd, (long)ibuf, sizeof(ibuf) - 1);
    svc1(__NR_close, ifd);
    if (r <= 0) return -1;
    ibuf[r] = '\0';
    return parse_eventfd_fdinfo_buf(ibuf, count_out, sem_out);
}

static int ckpt_ends_with(const char *s, const char *suf) {
    size_t sl = k_strlen(s), fl = k_strlen(suf);
    if (fl > sl) return 0;
    return k_strncmp(s + sl - fl, suf, fl) == 0;
}

static int parse_timerfd_pair(const char *p, int64_t *sec_out, int64_t *nsec_out) {
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '(') return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (!parse_dec_i64(&p, sec_out)) return -1;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ',') return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (!parse_dec_i64(&p, nsec_out)) return -1;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ')') return -1;
    return 0;
}

static int parse_timerfd_fdinfo_buf(const char *ibuf, struct ckpt_timerfd_desc *td) {
    k_memset(td, 0, sizeof(*td));
    td->clockid = 1; // CLOCK_MONOTONIC default
    const char *cp = ckpt_find_substr(ibuf, "clockid:");
    if (!cp) return -EINVAL;
    cp += 8;
    while (*cp == ' ' || *cp == '\t') cp++;
    int64_t cid = 1;
    if (!parse_dec_i64(&cp, &cid) || cid < 0 || cid > 0x7fffffffLL) return -EINVAL;
    td->clockid = (int32_t)cid;
    const char *tp = ckpt_find_substr(ibuf, "ticks:");
    if (tp) {
        tp += 6;
        while (*tp == ' ' || *tp == '\t') tp++;
        int64_t tk = 0;
        if (!parse_dec_i64(&tp, &tk) || tk < 0) return -EINVAL;
        if (tk > 0) {
            td->pending_ticks = (tk > 0xFFFFFFFFLL) ? 0xFFFFFFFFU : (uint32_t)tk;
        }
    }
    const char *vp = ckpt_find_substr(ibuf, "it_value:");
    if (vp && parse_timerfd_pair(vp + 9, &td->val_sec, &td->val_nsec) != 0) return -EINVAL;
    const char *ip = ckpt_find_substr(ibuf, "it_interval:");
    if (ip && parse_timerfd_pair(ip + 12, &td->int_sec, &td->int_nsec) != 0) return -EINVAL;
    return 0;
}

static int parse_timerfd_fdinfo(const char *fd_name, struct ckpt_timerfd_desc *td) {
    k_memset(td, 0, sizeof(*td));
    td->clockid = 1;
    char path[64];
    k_strlcpy(path, "/proc/self/fdinfo/", sizeof(path));
    k_strlcpy(path + 18, fd_name, sizeof(path) - 18);
    int ifd = (int)svc4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (ifd < 0) return -1;
    static char ibuf[1024];
    long r = svc3(__NR_read, ifd, (long)ibuf, sizeof(ibuf) - 1);
    svc1(__NR_close, ifd);
    if (r <= 0) return -1;
    ibuf[r] = '\0';
    return parse_timerfd_fdinfo_buf(ibuf, td);
}

static int ckpt_sig_is_internal(int sig) {
    return (sig == SIGKILL || sig == SIGSTOP || sig == SIGSYS ||
            sig == VROOT_CKPT_SIG || sig == VROOT_KILL_THREAD_SIG);
}

static __attribute__((noinline)) int parse_ckpt_ctl_with_holds(
    char *out_path, size_t out_sz,
    struct vwake_hold_hint *hints, uint32_t max_hints, uint32_t *hint_cnt_out,
    int *stay_frozen_out, int *hold_after_dump_out, int *hold_fd_out,
    int *want_gpu_hold_out) {
    *hint_cnt_out = 0;
    if (stay_frozen_out) *stay_frozen_out = 0;
    if (hold_after_dump_out) *hold_after_dump_out = 0;
    if (hold_fd_out) *hold_fd_out = -1;
    if (want_gpu_hold_out) *want_gpu_hold_out = 0;
    if (!out_path || out_sz < 2) return -2;
    k_memset(out_path, 0, out_sz);

    static char ctl_buf[8192];
    k_memset(ctl_buf, 0, sizeof(ctl_buf));
    int cfd = (int)svc_ckpt_open(g_ckpt_ctl_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (cfd < 0) return -1;

    size_t total = 0;
    while (total < sizeof(ctl_buf) - 1) {
        long r = svc3(__NR_read, cfd, (long)(ctl_buf + total), (long)(sizeof(ctl_buf) - 1 - total));
        if (r == -EINTR) continue;
        if (r <= 0) break;
        total += (size_t)r;
    }
    if (total == 0) {
        svc1(__NR_close, cfd);
        return -2;
    }
    ctl_buf[total] = '\0';

    const char *p = ctl_buf;
    const char *nl = p;
    while (*nl && *nl != '\n') nl++;
    size_t l1 = (size_t)(nl - p);
    while (l1 > 0 && (p[l1 - 1] == '\r' || p[l1 - 1] == ' ')) l1--;
    if (l1 == 0) {
        svc1(__NR_close, cfd);
        return -2;
    }
    if (l1 >= out_sz) l1 = out_sz - 1;
    k_memcpy(out_path, p, l1);
    out_path[l1] = '\0';
    if (k_strcmp(out_path, "GPU_RESUME") == 0) {
        svc1(__NR_close, cfd);
        return -3;
    }

    p = (*nl == '\n') ? (nl + 1) : nl;
    while (*p) {
        while (*p == '\n' || *p == '\r' || *p == ' ') p++;
        if (!*p) break;
        const char *le = p;
        while (*le && *le != '\n') le++;
        if (hold_after_dump_out && k_strncmp(p, "HOLD", 4) == 0) {
            const char *q = p + 4;
            while (*q == ' ' || *q == '\r') q++;
            if (*q == '\0' || *q == '\n') *hold_after_dump_out = 1;
        } else if (want_gpu_hold_out && k_strncmp(p, "GPU_HOLD", 8) == 0) {
            const char *q = p + 8;
            while (*q == ' ' || *q == '\r') q++;
            if (*q == '\0' || *q == '\n') *want_gpu_hold_out = 1;
        } else if (stay_frozen_out && k_strncmp(p, "STAY_FROZEN", 11) == 0) {
            const char *q = p + 11;
            while (*q == ' ' || *q == '\r') q++;
            if (*q == '\0' || *q == '\n') *stay_frozen_out = 1;
        } else if (k_strncmp(p, "VW_HOLD ", 8) == 0 && *hint_cnt_out < max_hints) {
            const char *q = p + 8;
            int64_t rport = 0, lport = 0, pport = 0;
            uint64_t cid = 0, tok = 0;
            while (*q == ' ') q++;
            if (parse_dec_i64(&q, &rport) && rport > 0 && rport <= 65535 && *q == ' ') {
                while (*q == ' ') q++;
                if (parse_dec_i64(&q, &lport) && lport > 0 && lport <= 65535 && *q == ' ') {
                    while (*q == ' ') q++;
                    if (parse_dec_i64(&q, &pport) && pport > 0 && pport <= 65535 && *q == ' ') {
                        while (*q == ' ') q++;
                        if (parse_hex_u64(&q, &cid) && cid != 0 && *q == ' ') {
                            while (*q == ' ') q++;
                            if (parse_hex_u64(&q, &tok) && tok != 0) {
                                while (*q == ' ' || *q == '\r') q++;
                                if (*q == '\0' || *q == '\n') {
                                    struct vwake_hold_hint *h = &hints[(*hint_cnt_out)++];
                                    h->reattach_port = (uint16_t)rport;
                                    h->local_port = (uint16_t)lport;
                                    h->peer_port = (uint16_t)pport;
                                    h->_pad = 0;
                                    h->conn_id = cid;
                                    h->hold_token = tok;
                                }
                            }
                        }
                    }
                }
            }
        }
        p = (*le == '\n') ? (le + 1) : le;
    }
    if (hold_after_dump_out && *hold_after_dump_out && hold_fd_out) {
        *hold_fd_out = cfd;
    } else {
        svc1(__NR_close, cfd);
    }
    return 0;
}

static int is_loopback_sockaddr_raw(const struct sockaddr_storage *ss, socklen_t alen, uint16_t *port_out) {
    *port_out = 0;
    if (ss->ss_family == AF_INET && alen >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        const uint8_t *ip = (const uint8_t *)&s4->sin_addr.s_addr;
        const uint8_t *pp = (const uint8_t *)&s4->sin_port;
        *port_out = (uint16_t)(((uint16_t)pp[0] << 8) | pp[1]);
        return (ip[0] == 127U);
    }
    if (ss->ss_family == AF_INET6 && alen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        const uint8_t *b = s6->sin6_addr.s6_addr;
        const uint8_t *pp = (const uint8_t *)&s6->sin6_port;
        *port_out = (uint16_t)(((uint16_t)pp[0] << 8) | pp[1]);
        int z15 = 1;
        for (int i = 0; i < 15; i++) {
            if (b[i] != 0) { z15 = 0; break; }
        }
        if (z15 && b[15] == 1U) return 1;
        int v4m = 1;
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) { v4m = 0; break; }
        }
        if (v4m && b[10] == 0xffU && b[11] == 0xffU && b[12] == 127U) return 1;
    }
    return 0;
}

static __attribute__((noinline)) int capture_tcp_hold_desc(
    int gfd, uint64_t sock_ino,
    const struct vwake_hold_hint *hints, uint32_t hint_cnt,
    struct ckpt_tcp_hold_desc *hd) {
    if (!hints || hint_cnt == 0 || !hd) return 0;

    int domain = 0, type = 0, proto = 0, listening = 0;
    socklen_t vlen = sizeof(int);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_DOMAIN, (long)&domain, (long)&vlen) < 0) return 0;
    if (domain != AF_INET && domain != AF_INET6) return 0;
    vlen = sizeof(int);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_TYPE, (long)&type, (long)&vlen) < 0) return 0;
    if (type != SOCK_STREAM) return 0;
    vlen = sizeof(int);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_PROTOCOL, (long)&proto, (long)&vlen) == 0) {
        if (proto != 0 && proto != IPPROTO_TCP) return 0;
    }
    vlen = sizeof(int);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_ACCEPTCONN, (long)&listening, (long)&vlen) == 0 && listening) {
        return 0;
    }

    struct sockaddr_storage lss, pss;
    socklen_t llen = sizeof(lss), plen = sizeof(pss);
    k_memset(&lss, 0, sizeof(lss));
    k_memset(&pss, 0, sizeof(pss));
    if (svc3(__NR_getsockname, gfd, (long)&lss, (long)&llen) < 0) return 0;
    if (svc3(__NR_getpeername, gfd, (long)&pss, (long)&plen) < 0) return 0;

    uint16_t lport = 0, pport = 0;
    if (!is_loopback_sockaddr_raw(&lss, llen, &lport)) return 0;
    if (!is_loopback_sockaddr_raw(&pss, plen, &pport)) return 0;

    const struct vwake_hold_hint *match = NULL;
    for (uint32_t h = 0; h < hint_cnt; h++) {
        if (hints[h].local_port == lport && hints[h].peer_port == pport) {
            match = &hints[h];
            break;
        }
    }
    if (!match) return 0;

    k_memset(hd, 0, sizeof(*hd));
    hd->sock_ino = sock_ino;
    hd->conn_id = match->conn_id;
    hd->hold_token = match->hold_token;
    hd->domain = domain;
    hd->type = type;
    hd->protocol = proto;
    hd->reattach_port = match->reattach_port;
    hd->peer_port = pport;

    int val = 0;
    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
    if (fl >= 0 && (fl & O_NONBLOCK)) hd->sock_flags |= CKPT_HOLD_FLAG_NONBLOCK;
    if (fdfl >= 0 && (fdfl & FD_CLOEXEC)) hd->sock_flags |= CKPT_HOLD_FLAG_CLOEXEC;

    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, IPPROTO_TCP, TCP_NODELAY, (long)&val, (long)&vlen) == 0 && val)
        hd->sock_flags |= CKPT_HOLD_FLAG_NODELAY;
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_KEEPALIVE, (long)&val, (long)&vlen) == 0 && val)
        hd->sock_flags |= CKPT_HOLD_FLAG_KEEPALIVE;
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_OOBINLINE, (long)&val, (long)&vlen) == 0 && val)
        hd->sock_flags |= CKPT_HOLD_FLAG_OOBINLINE;
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_RCVBUF, (long)&val, (long)&vlen) == 0 && val > 0) {
        hd->so_rcvbuf = val;
        hd->sock_flags |= CKPT_HOLD_FLAG_RCVBUF;
    }
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_SNDBUF, (long)&val, (long)&vlen) == 0 && val > 0) {
        hd->so_sndbuf = val;
        hd->sock_flags |= CKPT_HOLD_FLAG_SNDBUF;
    }
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, IPPROTO_TCP, TCP_KEEPIDLE, (long)&val, (long)&vlen) == 0 && val > 0) {
        hd->tcp_keepidle = val;
        hd->sock_flags |= CKPT_HOLD_FLAG_KEEPIDLE;
    }
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, IPPROTO_TCP, TCP_KEEPINTVL, (long)&val, (long)&vlen) == 0 && val > 0) {
        hd->tcp_keepintvl = val;
        hd->sock_flags |= CKPT_HOLD_FLAG_KEEPINTVL;
    }
    vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, IPPROTO_TCP, TCP_KEEPCNT, (long)&val, (long)&vlen) == 0 && val > 0) {
        hd->tcp_keepcnt = val;
        hd->sock_flags |= CKPT_HOLD_FLAG_KEEPCNT;
    }
    struct timeval tv;
    vlen = sizeof(tv);
    k_memset(&tv, 0, sizeof(tv));
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_RCVTIMEO, (long)&tv, (long)&vlen) == 0 &&
        (tv.tv_sec > 0 || tv.tv_usec > 0)) {
        hd->rcvtimeo_sec = (int64_t)tv.tv_sec;
        hd->rcvtimeo_usec = (int64_t)tv.tv_usec;
        hd->sock_flags |= CKPT_HOLD_FLAG_RCVTIMEO;
    }
    vlen = sizeof(tv);
    k_memset(&tv, 0, sizeof(tv));
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_SNDTIMEO, (long)&tv, (long)&vlen) == 0 &&
        (tv.tv_sec > 0 || tv.tv_usec > 0)) {
        hd->sndtimeo_sec = (int64_t)tv.tv_sec;
        hd->sndtimeo_usec = (int64_t)tv.tv_usec;
        hd->sock_flags |= CKPT_HOLD_FLAG_SNDTIMEO;
    }
    return 1;
}

static long send_all_svc(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        long w = svc6(__NR_sendto, fd, (long)(p + sent), (long)(len - sent), MSG_NOSIGNAL, 0, 0);
        if (w == -EINTR) continue;
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return (long)sent;
}

static long recv_all_svc(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        long r = svc6(__NR_recvfrom, fd, (long)(p + got), (long)(len - got), 0, 0, 0);
        if (r == -EINTR) continue;
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return (long)got;
}

static __attribute__((noinline)) int ckpt_restore_one_tcp_hold(
    const struct ckpt_tcp_hold_desc *hd, int hold_rx_mfd, uint64_t rx_off) {
    if (!hd || (hd->domain != AF_INET && hd->domain != AF_INET6) || hd->type != SOCK_STREAM) {
        k_write_str(2, "vroot-restore: rejected invalid tcp hold socket desc\n");
        return -1;
    }
    if (hd->protocol != 0 && hd->protocol != IPPROTO_TCP) {
        k_write_str(2, "vroot-restore: rejected non-TCP hold protocol\n");
        return -1;
    }
    if (hd->replay_rx_len > MAX_VWAKE_REPLAY_RX) {
        k_write_str(2, "vroot-restore: rejected oversized tcp hold rx\n");
        return -1;
    }
    if (g_vstate && g_vstate->no_net) {
        k_write_str(2, "vroot-restore: rejected tcp hold under --no-net\n");
        return -1;
    }
    uint16_t target_port = g_vwake_reattach_port;
    if (target_port == 0) {
        k_write_str(2, "vroot-restore: rejected tcp hold without --vwake-reattach\n");
        return -1;
    }

    int ns = (int)svc3(__NR_socket, hd->domain, hd->type | SOCK_CLOEXEC, hd->protocol);
    if (ns < 0) return -1;
    if (hd->domain == AF_INET6) {
        int v6 = 0;
        svc5(__NR_setsockopt, ns, IPPROTO_IPV6, IPV6_V6ONLY, (long)&v6, sizeof(v6));
    }

    struct timeval htv;
    htv.tv_sec = 5;
    htv.tv_usec = 0;
    svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_RCVTIMEO, (long)&htv, sizeof(htv));
    svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_SNDTIMEO, (long)&htv, sizeof(htv));

    long crc = -1;
    if (hd->domain == AF_INET) {
        struct sockaddr_in sin;
        k_memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        ((uint8_t *)&sin.sin_port)[0] = (uint8_t)(target_port >> 8);
        ((uint8_t *)&sin.sin_port)[1] = (uint8_t)(target_port & 0xffu);
        uint8_t *ip = (uint8_t *)&sin.sin_addr.s_addr;
        ip[0] = 127; ip[1] = 0; ip[2] = 0; ip[3] = 1;
        do {
            crc = svc3(__NR_connect, ns, (long)&sin, sizeof(sin));
        } while (crc == -EINTR);
    } else {
        struct sockaddr_in6 sin6;
        k_memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        ((uint8_t *)&sin6.sin6_port)[0] = (uint8_t)(target_port >> 8);
        ((uint8_t *)&sin6.sin6_port)[1] = (uint8_t)(target_port & 0xffu);
        sin6.sin6_addr.s6_addr[10] = 0xff;
        sin6.sin6_addr.s6_addr[11] = 0xff;
        sin6.sin6_addr.s6_addr[12] = 127;
        sin6.sin6_addr.s6_addr[13] = 0;
        sin6.sin6_addr.s6_addr[14] = 0;
        sin6.sin6_addr.s6_addr[15] = 1;
        do {
            crc = svc3(__NR_connect, ns, (long)&sin6, sizeof(sin6));
        } while (crc == -EINTR);
    }
    if (crc < 0) {
        k_write_str(2, "vroot-restore: warning: tcp hold reattach connect failed\n");
        svc1(__NR_close, ns);
        return -1;
    }

    struct vwake_reattach_hdr rh;
    k_memset(&rh, 0, sizeof(rh));
    rh.magic = VWAKE_REATTACH_MAGIC;
    rh.flags = 0;
    rh.conn_id = hd->conn_id;
    rh.hold_token = hd->hold_token;
    rh.replay_rx_len = hd->replay_rx_len;
    if (send_all_svc(ns, &rh, sizeof(rh)) < 0) {
        svc1(__NR_close, ns);
        return -1;
    }

    uint32_t rem = hd->replay_rx_len;
    uint64_t pos = rx_off;
    while (rem > 0) {
        size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
        long r = svc4(__NR_pread64, hold_rx_mfd, (long)g_pipe_scratch, (long)chunk, (long)pos);
        if (r <= 0) {
            svc1(__NR_close, ns);
            return -1;
        }
        if (send_all_svc(ns, g_pipe_scratch, (size_t)r) < 0) {
            svc1(__NR_close, ns);
            return -1;
        }
        rem -= (uint32_t)r;
        pos += (uint64_t)r;
    }

    char ack[4];
    if (recv_all_svc(ns, ack, 4) != 4 ||
        ack[0] != 'V' || ack[1] != 'W' || ack[2] != 'O' || ack[3] != 'K') {
        k_write_str(2, "vroot-restore: warning: vwake reattach rejected\n");
        svc1(__NR_close, ns);
        return -1;
    }

    htv.tv_sec = 0;
    htv.tv_usec = 0;
    svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_RCVTIMEO, (long)&htv, sizeof(htv));
    svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_SNDTIMEO, (long)&htv, sizeof(htv));

    int one = 1;
    if (hd->sock_flags & CKPT_HOLD_FLAG_NODELAY) {
        svc5(__NR_setsockopt, ns, IPPROTO_TCP, TCP_NODELAY, (long)&one, sizeof(one));
    }
    if (hd->sock_flags & CKPT_HOLD_FLAG_KEEPALIVE) {
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_KEEPALIVE, (long)&one, sizeof(one));
    }
    if (hd->sock_flags & CKPT_HOLD_FLAG_OOBINLINE) {
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_OOBINLINE, (long)&one, sizeof(one));
    }
    if ((hd->sock_flags & CKPT_HOLD_FLAG_RCVBUF) && hd->so_rcvbuf > 0) {
        int rb = hd->so_rcvbuf / 2;
        if (rb < 2048) rb = 2048;
        if (rb > 16 * 1024 * 1024) rb = 16 * 1024 * 1024;
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_RCVBUF, (long)&rb, sizeof(rb));
    }
    if ((hd->sock_flags & CKPT_HOLD_FLAG_SNDBUF) && hd->so_sndbuf > 0) {
        int sb = hd->so_sndbuf / 2;
        if (sb < 2048) sb = 2048;
        if (sb > 16 * 1024 * 1024) sb = 16 * 1024 * 1024;
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_SNDBUF, (long)&sb, sizeof(sb));
    }
    if ((hd->sock_flags & CKPT_HOLD_FLAG_KEEPIDLE) && hd->tcp_keepidle > 0) {
        int kv = hd->tcp_keepidle;
        svc5(__NR_setsockopt, ns, IPPROTO_TCP, TCP_KEEPIDLE, (long)&kv, sizeof(kv));
    }
    if ((hd->sock_flags & CKPT_HOLD_FLAG_KEEPINTVL) && hd->tcp_keepintvl > 0) {
        int kv = hd->tcp_keepintvl;
        svc5(__NR_setsockopt, ns, IPPROTO_TCP, TCP_KEEPINTVL, (long)&kv, sizeof(kv));
    }
    if ((hd->sock_flags & CKPT_HOLD_FLAG_KEEPCNT) && hd->tcp_keepcnt > 0) {
        int kv = hd->tcp_keepcnt;
        svc5(__NR_setsockopt, ns, IPPROTO_TCP, TCP_KEEPCNT, (long)&kv, sizeof(kv));
    }
    if (hd->sock_flags & CKPT_HOLD_FLAG_RCVTIMEO) {
        struct timeval tv;
        tv.tv_sec = (time_t)hd->rcvtimeo_sec;
        tv.tv_usec = (suseconds_t)hd->rcvtimeo_usec;
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_RCVTIMEO, (long)&tv, sizeof(tv));
    }
    if (hd->sock_flags & CKPT_HOLD_FLAG_SNDTIMEO) {
        struct timeval tv;
        tv.tv_sec = (time_t)hd->sndtimeo_sec;
        tv.tv_usec = (suseconds_t)hd->sndtimeo_usec;
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_SNDTIMEO, (long)&tv, sizeof(tv));
    }

    int hi = (int)svc3(__NR_fcntl, ns, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
    if (hi >= 0) {
        svc1(__NR_close, ns);
        return hi;
    }
    return ns;
}

// Store reverse-mapped guest port in unused tail of sd->addr[120..127] (preserving ckpt=v6 ABI!)
#define CKPT_SOCK_GP_OFF 120
#define CKPT_SOCK_FLAG_PUBLISHED 0x01u

static uint16_t ckpt_be16_get(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void ckpt_be16_put(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static void ckpt_tag_sock_guest_port(struct ckpt_sock_desc *sd) {
    uint16_t hport = 0;
    uint32_t bound_ip4 = 0;
    int is_v4 = 0;
    if (sd->domain == AF_INET && sd->addr_len >= sizeof(struct sockaddr_in) && sd->addr_len <= CKPT_SOCK_GP_OFF) {
        struct sockaddr_in sin;
        k_memcpy(&sin, sd->addr, sizeof(sin));
        hport = ckpt_be16_get((const uint8_t *)&sin.sin_port);
        bound_ip4 = sin.sin_addr.s_addr;
        is_v4 = 1;
    } else if (sd->domain == AF_INET6 && sd->addr_len >= sizeof(struct sockaddr_in6) && sd->addr_len <= CKPT_SOCK_GP_OFF) {
        struct sockaddr_in6 sin6;
        k_memcpy(&sin6, sd->addr, sizeof(sin6));
        hport = ckpt_be16_get((const uint8_t *)&sin6.sin6_port);
    } else {
        return;
    }
    if (hport == 0) return;
    uint16_t gport = hport;
    uint8_t flags = 0;
    if (g_vstate) {
        int match = -1;
        for (int i = 0; i < g_vstate->port_map_count; i++) {
            if (g_vstate->port_maps[i].host_port == hport) {
                if (match < 0) match = i;
                if (is_v4 && g_vstate->port_maps[i].bind_ip == bound_ip4) {
                    match = i;
                    break;
                }
            }
        }
        if (match >= 0) {
            gport = g_vstate->port_maps[match].guest_port;
            flags |= CKPT_SOCK_FLAG_PUBLISHED;
        } else if (hport > DEFAULT_PORT_OFFSET && hport < DEFAULT_PORT_OFFSET + 1024) {
            gport = (uint16_t)(hport - DEFAULT_PORT_OFFSET);
        }
    } else if (hport > DEFAULT_PORT_OFFSET && hport < DEFAULT_PORT_OFFSET + 1024) {
        gport = (uint16_t)(hport - DEFAULT_PORT_OFFSET);
    }
    sd->addr[CKPT_SOCK_GP_OFF + 0] = 'V';
    sd->addr[CKPT_SOCK_GP_OFF + 1] = 'R';
    sd->addr[CKPT_SOCK_GP_OFF + 2] = 'G';
    sd->addr[CKPT_SOCK_GP_OFF + 3] = 'P';
    sd->addr[CKPT_SOCK_GP_OFF + 4] = (uint8_t)(gport & 0xffu);
    sd->addr[CKPT_SOCK_GP_OFF + 5] = (uint8_t)((gport >> 8) & 0xffu);
    sd->addr[CKPT_SOCK_GP_OFF + 6] = flags;
    sd->addr[CKPT_SOCK_GP_OFF + 7] = 0;
}

static void ckpt_apply_sock_port_remap(const struct ckpt_sock_desc *sd, uint8_t bind_addr[128]) {
    k_memcpy(bind_addr, sd->addr, sizeof(sd->addr));
    if (sd->addr_len > CKPT_SOCK_GP_OFF) return;
    if (sd->addr[CKPT_SOCK_GP_OFF + 0] != 'V' || sd->addr[CKPT_SOCK_GP_OFF + 1] != 'R' ||
        sd->addr[CKPT_SOCK_GP_OFF + 2] != 'G' || sd->addr[CKPT_SOCK_GP_OFF + 3] != 'P') {
        return;
    }
    uint16_t gport = (uint16_t)((uint16_t)sd->addr[CKPT_SOCK_GP_OFF + 4] |
                                ((uint16_t)sd->addr[CKPT_SOCK_GP_OFF + 5] << 8));
    uint8_t flags = sd->addr[CKPT_SOCK_GP_OFF + 6];
    if (gport == 0) return;

    int pub_idx = -1;
    uint16_t new_hport = gport;
    if (g_vstate) {
        for (int i = 0; i < g_vstate->port_map_count; i++) {
            if (g_vstate->port_maps[i].guest_port == gport) {
                pub_idx = i;
                new_hport = g_vstate->port_maps[i].host_port;
                break;
            }
        }
    }
    if (pub_idx < 0 && gport < 1024) {
        new_hport = (uint16_t)(gport + DEFAULT_PORT_OFFSET);
    }

    if (sd->domain == AF_INET && sd->addr_len >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin;
        k_memcpy(&sin, bind_addr, sizeof(sin));
        ckpt_be16_put((uint8_t *)&sin.sin_port, new_hport);
        if (pub_idx >= 0 && (flags & CKPT_SOCK_FLAG_PUBLISHED)) {
            sin.sin_addr.s_addr = g_vstate->port_maps[pub_idx].bind_ip;
        }
        k_memcpy(bind_addr, &sin, sizeof(sin));
    } else if (sd->domain == AF_INET6 && sd->addr_len >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        k_memcpy(&sin6, bind_addr, sizeof(sin6));
        ckpt_be16_put((uint8_t *)&sin6.sin6_port, new_hport);
        if (pub_idx >= 0 && (flags & CKPT_SOCK_FLAG_PUBLISHED)) {
            uint32_t bip = g_vstate->port_maps[pub_idx].bind_ip;
            uint8_t *a = sin6.sin6_addr.s6_addr;
            k_memset(a, 0, 16);
            if (bip != 0) {
                if (sd->v6only) {
                    a[15] = 1;
                } else {
                    a[10] = 0xff;
                    a[11] = 0xff;
                    k_memcpy(a + 12, &bip, 4);
                }
            }
        }
        k_memcpy(bind_addr, &sin6, sizeof(sin6));
    }
}

static int ckpt_sock_proto_ok(int domain, int type, int protocol) {
    if (domain != AF_INET && domain != AF_INET6 && domain != AF_UNIX) return 0;
    if (type != SOCK_STREAM && type != SOCK_DGRAM) return 0;
    if (domain == AF_UNIX) return (protocol == 0);
    if (protocol == 0) return 1;
    if (type == SOCK_STREAM && protocol == IPPROTO_TCP) return 1;
    if (type == SOCK_DGRAM && protocol == IPPROTO_UDP) return 1;
    return 0;
}

static int ckpt_sock_addr_valid(const struct ckpt_sock_desc *sd) {
    if (sd->addr_len < 2 || sd->addr_len > sizeof(sd->addr)) return 0;
    uint16_t fam = 0;
    k_memcpy(&fam, sd->addr, sizeof(fam));
    if ((int)fam != sd->domain) return 0;
    if (sd->domain == AF_INET) return (sd->addr_len >= sizeof(struct sockaddr_in));
    if (sd->domain == AF_INET6) return (sd->addr_len >= sizeof(struct sockaddr_in6));
    if (sd->domain == AF_UNIX) return (sd->addr_len > 2 && sd->addr_len <= sizeof(struct sockaddr_un));
    return 0;
}

static int ckpt_open_parent_dirfd_nofollow(const char *root_base, size_t root_len,
                                          const char *full_path, char *leaf_out, size_t leaf_sz) {
    if (!root_base || root_len == 0 || !full_path || !leaf_out || leaf_sz == 0) return -1;
    if (k_strncmp(full_path, root_base, root_len) != 0 || full_path[root_len] != '/') return -1;
    const char *p = full_path + root_len + 1;
    if (!*p) return -1;

    int cur_fd = (int)svc4(__NR_openat, AT_FDCWD, (long)root_base, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (cur_fd < 0) return -1;

    char comp[256];
    for (;;) {
        const char *slash = p;
        while (*slash && *slash != '/') slash++;
        size_t clen = (size_t)(slash - p);
        if (clen == 0 || clen >= sizeof(comp) ||
            (clen == 1 && p[0] == '.') ||
            (clen == 2 && p[0] == '.' && p[1] == '.')) {
            svc1(__NR_close, cur_fd);
            return -1;
        }
        if (*slash == '\0') {
            if (clen >= leaf_sz) {
                svc1(__NR_close, cur_fd);
                return -1;
            }
            k_memcpy(leaf_out, p, clen);
            leaf_out[clen] = '\0';
            return cur_fd;
        }
        k_memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next_fd = (int)svc4(__NR_openat, cur_fd, (long)comp,
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
        svc1(__NR_close, cur_fd);
        if (next_fd < 0) return -1;
        cur_fd = next_fd;
        p = slash + 1;
        if (!*p) {
            svc1(__NR_close, cur_fd);
            return -1;
        }
    }
}

static int ckpt_restore_one_sock(const struct ckpt_sock_desc *sd) {
    if (!ckpt_sock_proto_ok(sd->domain, sd->type, sd->protocol)) {
        k_write_str(2, "vroot-restore: rejected disallowed socket tuple\n");
        return -1;
    }
    if (g_vstate && g_vstate->no_net && (sd->domain == AF_INET || sd->domain == AF_INET6)) {
        k_write_str(2, "vroot-restore: rejected AF_INET/6 socket under --no-net\n");
        return -2;
    }
    if (!ckpt_sock_addr_valid(sd)) {
        k_write_str(2, "vroot-restore: rejected invalid socket address\n");
        return -1;
    }

    static struct sockaddr_un clean_su;
    static uint8_t remapped_addr[128];
    const void *bind_addr = NULL;
    uint32_t bind_len = sd->addr_len;
    int parent_fd = -1;
    int have_existing = 0;
    static char leaf[256];
    leaf[0] = '\0';

    if (sd->domain == AF_UNIX) {
        if (sd->addr[2] == '\0') {
            k_write_str(2, "vroot-restore: rejected abstract AF_UNIX socket\n");
            return -1;
        }
        static char upath[128];
        k_memset(upath, 0, sizeof(upath));
        size_t raw_len = (size_t)(sd->addr_len - 2);
        if (raw_len >= sizeof(upath)) {
            k_write_str(2, "vroot-restore: rejected oversized AF_UNIX socket path\n");
            return -1;
        }
        size_t ulen = raw_len;
        for (size_t k = 0; k < raw_len; k++) {
            if (sd->addr[2 + k] == '\0') {
                ulen = k;
                for (size_t t = k + 1; t < raw_len; t++) {
                    if (sd->addr[2 + t] != '\0') {
                        k_write_str(2, "vroot-restore: rejected malformed AF_UNIX socket path\n");
                        return -1;
                    }
                }
                break;
            }
            upath[k] = (char)sd->addr[2 + k];
        }
        upath[ulen] = '\0';
        if (ulen == 0) {
            k_write_str(2, "vroot-restore: rejected empty AF_UNIX socket path\n");
            return -1;
        }
        // H4.1 + H-13 + Item 5: Never unlinkat/bind arbitrary host paths, symlinks, nested /vr-* paths,
        // lower rootfs when OverlayFS is active, or --read-only rootfs!
        int safe_u = 0;
        size_t sdl = k_strlen(g_sock_dir);
        int is_sock_dir = 0;
        if (sdl > 0 && k_strncmp(upath, g_sock_dir, sdl) == 0 &&
            k_strncmp(upath + sdl, "/vr-", 4) == 0) {
            const char *tail = upath + sdl + 4;
            int tail_ok = (tail[0] != '\0' && tail[0] != '.');
            for (const char *q = tail; tail_ok && *q; q++) {
                char c = *q;
                int ok_c = ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                            (c >= 'A' && c <= 'Z') || c == '.' || c == '_' || c == '-');
                if (!ok_c) tail_ok = 0;
                if (c == '.' && q[1] == '.') tail_ok = 0;
            }
            if (tail_ok) {
                safe_u = 1;
                is_sock_dir = 1;
            }
        } else if (!(g_vstate && g_vstate->read_only) &&
                   g_upper_len > 0 && k_strncmp(upath, g_upper, g_upper_len) == 0 &&
                   upath[g_upper_len] == '/') {
            safe_u = 1;
        } else if (!(g_vstate && g_vstate->read_only) &&
                   g_upper_len == 0 &&
                   g_rootfs_len > 0 && k_strncmp(upath, g_rootfs, g_rootfs_len) == 0 &&
                   upath[g_rootfs_len] == '/') {
            safe_u = 1;
        }
        for (const char *p = upath; safe_u && *p; ) {
            while (*p == '/') p++;
            const char *e = p;
            while (*e && *e != '/') e++;
            if ((e - p) == 2 && p[0] == '.' && p[1] == '.') safe_u = 0;
            p = e;
        }
        if (safe_u && !is_sock_dir) {
            const char *root_base = (g_upper_len > 0 && k_strncmp(upath, g_upper, g_upper_len) == 0)
                                        ? g_upper : g_rootfs;
            size_t root_pref = (root_base == g_upper) ? g_upper_len : g_rootfs_len;
            parent_fd = ckpt_open_parent_dirfd_nofollow(root_base, root_pref, upath, leaf, sizeof(leaf));
            if (parent_fd < 0) {
                safe_u = 0;
            } else {
                struct stat ust;
                long sr = svc4(__NR_newfstatat, parent_fd, (long)leaf, (long)&ust, AT_SYMLINK_NOFOLLOW);
                if (sr == 0) {
                    if (!S_ISSOCK(ust.st_mode)) safe_u = 0;
                    else have_existing = 1;
                } else if (sr != -ENOENT) {
                    safe_u = 0;
                }
            }
        } else if (safe_u && is_sock_dir) {
            k_strlcpy(leaf, upath + sdl + 1, sizeof(leaf));
            int pfd = (int)svc4(__NR_openat, AT_FDCWD, (long)g_sock_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
            if (pfd >= 0) {
                parent_fd = pfd;
                struct stat ust;
                long sr = svc4(__NR_newfstatat, parent_fd, (long)leaf, (long)&ust, AT_SYMLINK_NOFOLLOW);
                if (sr == 0) {
                    if (!S_ISSOCK(ust.st_mode)) safe_u = 0;
                    else have_existing = 1;
                } else if (sr != -ENOENT) {
                    safe_u = 0;
                }
            } else if (pfd == -EACCES) {
                struct stat ust;
                long sr = svc4(__NR_newfstatat, AT_FDCWD, (long)upath, (long)&ust, AT_SYMLINK_NOFOLLOW);
                if (sr == 0) {
                    if (!S_ISSOCK(ust.st_mode)) safe_u = 0;
                    else have_existing = 1;
                } else if (sr != -ENOENT) {
                    safe_u = 0;
                }
            } else {
                safe_u = 0;
            }
        }
        if (!safe_u) {
            if (parent_fd >= 0) svc1(__NR_close, parent_fd);
            k_write_str(2, "vroot-restore: rejected unsafe AF_UNIX socket path\n");
            return -1;
        }
        if (ulen >= sizeof(clean_su.sun_path)) {
            if (parent_fd >= 0) svc1(__NR_close, parent_fd);
            return -1;
        }
        k_memset(&clean_su, 0, sizeof(clean_su));
        clean_su.sun_family = AF_UNIX;
        k_memcpy(clean_su.sun_path, upath, ulen + 1);
        bind_addr = &clean_su;
        bind_len = (uint32_t)(2 + ulen + 1);
    } else {
        ckpt_apply_sock_port_remap(sd, remapped_addr);
        bind_addr = remapped_addr;
    }

    int ns = (int)svc3(__NR_socket, sd->domain, sd->type | SOCK_CLOEXEC, sd->protocol);
    if (ns < 0) {
        if (parent_fd >= 0) svc1(__NR_close, parent_fd);
        return -1;
    }
    int one = 1;
    svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_REUSEADDR, (long)&one, sizeof(one));
    if (sd->reuseport) {
        svc5(__NR_setsockopt, ns, SOL_SOCKET, SO_REUSEPORT, (long)&one, sizeof(one));
    }
    if (sd->domain == AF_INET6) {
        int v6 = sd->v6only ? 1 : 0;
        svc5(__NR_setsockopt, ns, IPPROTO_IPV6, IPV6_V6ONLY, (long)&v6, sizeof(v6));
    }
    if (sd->domain == AF_UNIX) {
        if (parent_fd >= 0) {
            if (have_existing) svc3(__NR_unlinkat, parent_fd, (long)leaf, 0);
            svc1(__NR_close, parent_fd);
            parent_fd = -1;
        } else if (have_existing) {
            svc3(__NR_unlinkat, AT_FDCWD, (long)clean_su.sun_path, 0);
        }
    }
    if (svc3(__NR_bind, ns, (long)bind_addr, (long)bind_len) < 0) {
        k_write_str(2, "vroot-restore: warning: socket replay bind failed\n");
        svc1(__NR_close, ns);
        return -1;
    }
    if (sd->listening) {
        if (svc2(__NR_listen, ns, 128) < 0) {
            k_write_str(2, "vroot-restore: warning: socket replay listen failed\n");
            svc1(__NR_close, ns);
            return -1;
        }
    }
    int hi = (int)svc3(__NR_fcntl, ns, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
    if (hi < 0) {
        k_write_str(2, "vroot-restore: failed to stage socket fd >= 512\n");
        svc1(__NR_close, ns);
        svc1(__NR_exit_group, 125);
    }
    svc1(__NR_close, ns);
    return hi;
}

static uint64_t ckpt_page_up_u64(uint64_t sz) {
    uint64_t ps = (uint64_t)g_page_size;
    if (ps == 0) ps = 4096ULL;
    if (sz > UINT64_MAX - (ps - 1ULL)) return 0;
    return (sz + ps - 1ULL) & ~(ps - 1ULL);
}

static __attribute__((noinline)) int vma_range_is_guest_rw(const struct ckpt_vma_desc *vmas,
                                                           uint32_t vma_cnt,
                                                           uint64_t addr, uint64_t sz) {
    if (!vmas || sz == 0 || addr < (uint64_t)g_page_size || addr >= (1ULL << 52) ||
        sz > (1ULL << 32) || addr + sz < addr || addr + sz >= (1ULL << 52)) {
        return 0;
    }
    uint64_t cur = addr;
    uint64_t end = addr + sz;
    for (uint32_t i = 0; i < vma_cnt; i++) {
        if (vmas[i].end <= cur) continue;
        if (vmas[i].start > cur) return 0;
        if ((vmas[i].prot & (PROT_READ | PROT_WRITE)) != (PROT_READ | PROT_WRITE)) return 0;
        if (vmas[i].is_island != 0) return 0;
        cur = vmas[i].end;
        if (cur >= end) return 1;
    }
    return 0;
}

static __attribute__((noinline)) const struct vgpu_icd_ckpt_table *ckpt_validate_vgpu_table(
    const struct ckpt_vma_desc *vmas, uint32_t vma_cnt, uint64_t tbl_addr) {
    if (tbl_addr == 0) return NULL;
    if ((tbl_addr & ((uint64_t)_Alignof(struct vgpu_icd_ckpt_table) - 1ULL)) != 0) return NULL;
    uint64_t tbl_sz = (uint64_t)sizeof(struct vgpu_icd_ckpt_table);
    if (!vma_range_is_guest_rw(vmas, vma_cnt, tbl_addr, tbl_sz)) return NULL;
    if (vroot_vma_overlaps_protected((uintptr_t)tbl_addr, (uintptr_t)(tbl_addr + tbl_sz))) return NULL;
    const struct vgpu_icd_ckpt_table *tbl = (const struct vgpu_icd_ckpt_table *)(uintptr_t)tbl_addr;
    if (tbl->magic != VGPU_ICD_CKPT_MAGIC ||
        tbl->version != VGPU_ICD_CKPT_VERSION ||
        tbl->struct_bytes != (uint32_t)sizeof(struct vgpu_icd_ckpt_table)) {
        return NULL;
    }
    return tbl;
}

static int ckpt_is_vgpu_fd(const struct vgpu_icd_ckpt_table *tbl, int gfd) {
    if (!tbl || gfd < 3) return 0;
    for (uint32_t i = 0; i < VGPU_ICD_MAX_SOCK_SLOTS; i++) {
        if (tbl->socks[i].in_use && tbl->socks[i].sock_fd == gfd) return 1;
    }
    for (uint32_t i = 0; i < VGPU_ICD_MAX_MEM_SLOTS; i++) {
        if (tbl->mems[i].in_use && tbl->mems[i].fd == gfd) return 1;
    }
    return 0;
}

static __attribute__((noinline)) void ckpt_wait_gpu_hold_release(void) {
    uint64_t hold_mask = (1ULL << (VROOT_CKPT_SIG - 1));
    struct ckpt_timespec ts_start, ts_now, ts_rem;
    k_memset(&ts_start, 0, sizeof(ts_start));
    (void)svc2(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&ts_start);
    long deadline_ns = CKPT_GPU_HOLD_TIMEOUT_SEC * 1000000000L;
    for (;;) {
        k_memset(&ts_now, 0, sizeof(ts_now));
        (void)svc2(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&ts_now);
        long elapsed_ns = (ts_now.tv_sec - ts_start.tv_sec) * 1000000000L +
                          (ts_now.tv_nsec - ts_start.tv_nsec);
        if (elapsed_ns < 0) elapsed_ns = 0;
        long rem_ns = deadline_ns - elapsed_ns;
        if (rem_ns <= 0) break;
        ts_rem.tv_sec = rem_ns / 1000000000L;
        ts_rem.tv_nsec = rem_ns % 1000000000L;
        long sr = svc4(__NR_rt_sigtimedwait, (long)&hold_mask, 0, (long)&ts_rem, 8);
        if (sr == VROOT_CKPT_SIG) break;
        if (sr == -EINTR) continue;
        break;
    }
}

static int capture_socket_desc(int gfd, uint64_t ino, struct ckpt_sock_desc *sd) {
    k_memset(sd, 0, sizeof(*sd));
    sd->sock_ino = ino;
    int val = 0;
    socklen_t vlen = sizeof(val);
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_DOMAIN, (long)&val, (long)&vlen) < 0) return -1;
    sd->domain = val;
    if (sd->domain != AF_INET && sd->domain != AF_INET6 && sd->domain != AF_UNIX) return -1;

    vlen = sizeof(val); val = 0;
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_TYPE, (long)&val, (long)&vlen) < 0) return -1;
    sd->type = val;

    vlen = sizeof(val); val = 0;
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_PROTOCOL, (long)&val, (long)&vlen) == 0) sd->protocol = val;
    if (!ckpt_sock_proto_ok(sd->domain, sd->type, sd->protocol)) return -1;

    vlen = sizeof(val); val = 0;
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_ACCEPTCONN, (long)&val, (long)&vlen) == 0) sd->listening = val ? 1 : 0;

    socklen_t alen = (socklen_t)sizeof(sd->addr);
    if (svc3(__NR_getsockname, gfd, (long)sd->addr, (long)&alen) < 0 || alen < 2 || alen > sizeof(sd->addr)) {
        return -1;
    }
    sd->addr_len = (uint32_t)alen;

    if (sd->domain == AF_INET) {
        if (!sd->listening) {
            if (sd->type != SOCK_DGRAM || alen < sizeof(struct sockaddr_in)) return -1;
            struct sockaddr_in sin;
            k_memcpy(&sin, sd->addr, sizeof(sin));
            if (sin.sin_port == 0) return -1;
        }
    } else if (sd->domain == AF_INET6) {
        if (!sd->listening) {
            if (sd->type != SOCK_DGRAM || alen < sizeof(struct sockaddr_in6)) return -1;
            struct sockaddr_in6 sin6;
            k_memcpy(&sin6, sd->addr, sizeof(sin6));
            if (sin6.sin6_port == 0) return -1;
        }
        vlen = sizeof(val); val = 0;
        if (svc5(__NR_getsockopt, gfd, IPPROTO_IPV6, IPV6_V6ONLY, (long)&val, (long)&vlen) == 0) sd->v6only = val ? 1 : 0;
    } else if (sd->domain == AF_UNIX) {
        if (!sd->listening || alen <= 2) return -1;
    }

    vlen = sizeof(val); val = 0;
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_REUSEADDR, (long)&val, (long)&vlen) == 0) sd->reuseaddr = val ? 1 : 0;
    vlen = sizeof(val); val = 0;
    if (svc5(__NR_getsockopt, gfd, SOL_SOCKET, SO_REUSEPORT, (long)&val, (long)&vlen) == 0) sd->reuseport = val ? 1 : 0;
    ckpt_tag_sock_guest_port(sd);
    return 0;
}

static int ckpt_is_std_pseudo_dev(const char *path) {
    if (!path) return 0;
    return (k_strcmp(path, "/dev/null") == 0 ||
            k_strcmp(path, "/dev/zero") == 0 ||
            k_strcmp(path, "/dev/full") == 0 ||
            k_strcmp(path, "/dev/urandom") == 0 ||
            k_strcmp(path, "/dev/random") == 0);
}

static const char *ckpt_match_stdio_alias(const struct stat *fst, long fl,
                                          const struct stat std_st[3],
                                          const int std_ok[3],
                                          const long std_fl[3]) {
    static const char *const std_names[3] = { "/dev/stdin", "/dev/stdout", "/dev/stderr" };
    int acc = (fl >= 0) ? (int)(fl & O_ACCMODE) : O_RDONLY;
    int want_wr = (acc == O_WRONLY || acc == O_RDWR);
    const int order_wr[3] = { 1, 2, 0 };
    const int order_rd[3] = { 0, 1, 2 };
    const int *ord = want_wr ? order_wr : order_rd;
    for (int k = 0; k < 3; k++) {
        int s = ord[k];
        if (!std_ok[s]) continue;
        if (std_st[s].st_dev == fst->st_dev && std_st[s].st_ino == fst->st_ino) {
            if (S_ISFIFO(fst->st_mode)) {
                int sacc = (std_fl[s] >= 0) ? (int)(std_fl[s] & O_ACCMODE) : O_RDONLY;
                if (acc != sacc) continue;
            }
            return std_names[s];
        }
    }
    return NULL;
}

struct tree_pipe_slot {
    uint64_t pipe_ino;
    int32_t  rfd;
    int32_t  wfd;
    int32_t  injected;
};

struct tree_spair_slot {
    uint64_t pair_id;
    int32_t  sv[2];
    uint32_t injected_mask;
    int32_t  type;
    int32_t  protocol;
};

struct tree_shma_slot {
    uint64_t shma_ino;
    uint64_t max_len;
    int32_t  mfd;
    int32_t  _pad;
};

struct tree_sock_slot {
    uint64_t sock_ino;
    int32_t  fd;
    int32_t  _pad;
};

struct tree_ofd_slot {
    uint64_t ofd_id;
    uint32_t kind;
    int32_t  fd;
    uint8_t  injected;
    uint8_t  _pad[3];
    uint32_t epoll_idx;
};

struct tree_shared_fds {
    uint32_t pipe_cnt;
    uint32_t spair_cnt;
    uint32_t shma_cnt;
    uint32_t sock_cnt;
    uint32_t ofd_cnt;
    struct tree_pipe_slot  pipes[MAX_TREE_PIPES];
    struct tree_spair_slot spairs[MAX_TREE_SPAIRS];
    struct tree_shma_slot  shma[MAX_TREE_SHMA];
    struct tree_sock_slot  socks[MAX_TREE_SOCKS];
    struct tree_ofd_slot   ofds[MAX_TREE_OFDS];
};

static struct tree_shared_fds g_tree_shared;

struct ckpt_dump_stats {
    uint32_t vma_cnt;
    uint32_t isl_cnt;
    uint32_t fd_cnt;
    uint32_t pipe_cnt;
    uint32_t sock_cnt;
    uint32_t epoll_cnt;
    uint32_t sigact_cnt;
    uint32_t timerfd_cnt;
    uint32_t memfd_cnt;
    uint32_t spair_cnt;
    uint32_t shma_cnt;
    uint32_t hold_cnt;
    uint32_t thread_cnt;
};

static __attribute__((noinline)) long tree_xfer_write_all(const void *buf, size_t len) {
    if (!g_vstate) return -EINVAL;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > TREE_XFER_BUF_SZ) chunk = TREE_XFER_BUF_SZ;
        for (int w = 0; w < 100000; w++) {
            uint32_t st = __atomic_load_n(&g_vstate->tree.xfer_state, __ATOMIC_ACQUIRE);
            if (st == XFER_EMPTY) break;
            if (__atomic_load_n(&g_vstate->tree.phase, __ATOMIC_ACQUIRE) != PTREE_FREEZE) return -EPIPE;
            if (g_vstate->init_pid > 0 && svc2(__NR_kill, (long)g_vstate->init_pid, 0) == -ESRCH) return -EPIPE;
            if (w >= 99999) return -ETIMEDOUT;
            svc1(__NR_sched_yield, 0);
            if ((w & 15) == 15) ckpt_pause_us(50);
        }
        k_memcpy((void *)g_vstate->tree.xfer_buf, p + off, chunk);
        g_vstate->tree.xfer_len = (uint32_t)chunk;
        __atomic_store_n(&g_vstate->tree.xfer_state, XFER_FULL, __ATOMIC_RELEASE);
        off += chunk;
    }
    return (long)len;
}

static __attribute__((noinline)) long sink_write_all(int out_fd, int via_xfer, const void *buf, size_t len, uint64_t *written_out) {
    long r = via_xfer ? tree_xfer_write_all(buf, len) : write_all_svc(out_fd, buf, len);
    if (r >= 0 && written_out) *written_out += (uint64_t)len;
    return r;
}

static __attribute__((noinline)) int ckpt_sendto_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    int retries = 0;
    while (sent < len) {
        long w = svc6(__NR_sendto, fd, (long)(buf + sent), (long)(len - sent),
                      MSG_NOSIGNAL | MSG_DONTWAIT, 0, 0);
        if (w > 0) {
            sent += (size_t)w;
            retries = 0;
            continue;
        }
        if (w == -EINTR) continue;
        if ((w == -EAGAIN || w == -EWOULDBLOCK) && retries < 200) {
            retries++;
            svc1(__NR_sched_yield, 0);
            ckpt_pause_us(50);
            continue;
        }
        return -1;
    }
    return 0;
}

static __attribute__((noinline)) int tree_register_unique_pipe(uint64_t pipe_ino) {
    if (!g_vstate || pipe_ino == 0) return 0;
    uint32_t n = g_vstate->tree.seen_uniq_pipe_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_SHARED; i++) {
        if (g_vstate->tree.seen_uniq_pipes[i] == pipe_ino) return 0;
    }
    if (n >= MAX_TREE_SHARED) return -1;
    g_vstate->tree.seen_uniq_pipes[g_vstate->tree.seen_uniq_pipe_cnt++] = pipe_ino;
    return 0;
}

static __attribute__((noinline)) int tree_register_unique_spair(uint64_t pair_id) {
    if (!g_vstate || pair_id == 0) return 0;
    uint32_t n = g_vstate->tree.seen_uniq_spair_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_SHARED; i++) {
        if (g_vstate->tree.seen_uniq_spairs[i] == pair_id) return 0;
    }
    if (n >= MAX_TREE_SHARED) return -1;
    g_vstate->tree.seen_uniq_spairs[g_vstate->tree.seen_uniq_spair_cnt++] = pair_id;
    return 0;
}

static __attribute__((noinline)) int tree_register_unique_shma(uint64_t shma_ino) {
    if (!g_vstate || shma_ino == 0) return 0;
    uint32_t n = g_vstate->tree.seen_uniq_shma_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_SHARED; i++) {
        if (g_vstate->tree.seen_uniq_shma[i] == shma_ino) return 0;
    }
    if (n >= MAX_TREE_SHARED) return -1;
    g_vstate->tree.seen_uniq_shma[g_vstate->tree.seen_uniq_shma_cnt++] = shma_ino;
    return 0;
}

static __attribute__((noinline)) int tree_register_unique_sock(uint64_t sock_ino) {
    if (!g_vstate || sock_ino == 0) return 0;
    uint32_t n = g_vstate->tree.seen_uniq_sock_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_SOCKS; i++) {
        if (g_vstate->tree.seen_uniq_socks[i] == sock_ino) return 0;
    }
    if (n >= MAX_TREE_SOCKS) return -1;
    g_vstate->tree.seen_uniq_socks[g_vstate->tree.seen_uniq_sock_cnt++] = sock_ino;
    return 0;
}

static __attribute__((noinline)) int tree_register_ofd(uint64_t ofd_id, uint8_t proc_seq) {
    if (!g_vstate || ofd_id == 0) return 0;
    uint32_t n = g_vstate->tree.seen_ofd_track_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_OFD_TRACK; i++) {
        if (g_vstate->tree.seen_ofd_ids[i] == ofd_id) {
            uint8_t prev = g_vstate->tree.seen_ofd_procs[i];
            if ((prev & 0x7FU) != (proc_seq & 0x7FU) && !(prev & 0x80U)) {
                if (g_vstate->tree.seen_shared_ofd_cnt >= MAX_TREE_OFDS) return -1;
                g_vstate->tree.seen_shared_ofd_cnt++;
                g_vstate->tree.seen_ofd_procs[i] = (uint8_t)(prev | 0x80U);
            }
            return 0;
        }
    }
    if (n < MAX_TREE_OFD_TRACK) {
        g_vstate->tree.seen_ofd_ids[n] = ofd_id;
        g_vstate->tree.seen_ofd_procs[n] = (uint8_t)(proc_seq & 0x7FU);
        g_vstate->tree.seen_ofd_track_cnt = n + 1U;
    }
    return 0;
}

// Probe whether two FDs within the frozen process refer to the same kernel Open File Description
// WITHOUT __NR_kcmp (which Android seccomp kills with SIGSYS): toggle O_NONBLOCK via F_SETFL.
// Returns 1 = shared, 0 = distinct, -1 = ambiguous/error. Always restores original flags on fd_a.
static __attribute__((noinline)) int ckpt_fds_share_ofd(int fd_a, int fd_b) {
    if (fd_a == fd_b) return 1;
    long fl_a = svc2(__NR_fcntl, fd_a, F_GETFL);
    long fl_b = svc2(__NR_fcntl, fd_b, F_GETFL);
    if (fl_a < 0 || fl_b < 0) return -1;
    if ((fl_a & O_PATH) || (fl_b & O_PATH)) return 0;
    const long fl_mask = O_ACCMODE | O_NONBLOCK | O_APPEND;
    if ((fl_a & fl_mask) != (fl_b & fl_mask)) return 0;
    long toggled = fl_a ^ O_NONBLOCK;
    if (svc3(__NR_fcntl, fd_a, F_SETFL, toggled) < 0) return -1;
    long na = svc2(__NR_fcntl, fd_a, F_GETFL);
    long nb = svc2(__NR_fcntl, fd_b, F_GETFL);
    (void)svc3(__NR_fcntl, fd_a, F_SETFL, fl_a);
    if (na < 0 || nb < 0 || ((na ^ fl_a) & O_NONBLOCK) == 0) return -1;
    return ((nb ^ fl_b) & O_NONBLOCK) ? 1 : 0;
}

static __attribute__((noinline)) int ckpt_find_dup_ofd_slot(
    const struct ckpt_fd_desc *fds, const uint64_t *fd_dev, const uint64_t *fd_ino,
    const uint8_t *fd_alias, uint32_t fd_cnt, uint32_t kind, uint64_t dev, uint64_t ino,
    int gfd, int *ambiguous_out)
{
    *ambiguous_out = 0;
    for (uint32_t j = 0; j < fd_cnt; j++) {
        if (fds[j].kind != kind || fd_alias[j]) continue;
        if ((kind == CKPT_FD_FILE || kind == CKPT_FD_MEMFD) &&
            (fd_dev[j] != dev || fd_ino[j] != ino)) continue;
        int sh = ckpt_fds_share_ofd(fds[j].fd, gfd);
        if (sh == 1) return (int)j;
        if (sh < 0) {
            uint64_t o1 = vofd_get(fds[j].fd);
            uint64_t o2 = vofd_get(gfd);
            if (o1 != 0ULL && o2 != 0ULL) {
                if (o1 == o2) return (int)j;
                continue;
            }
            *ambiguous_out = 1;
            return -1;
        }
    }
    return -1;
}

static int tree_claim_pipe_owner(uint64_t pipe_ino) {
    if (!g_vstate || pipe_ino == 0) return 1;
    uint32_t n = g_vstate->tree.seen_pipe_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_SHARED; i++) {
        if (g_vstate->tree.seen_pipes[i] == pipe_ino) return 0;
    }
    if (n >= MAX_TREE_SHARED) return -1;
    g_vstate->tree.seen_pipes[g_vstate->tree.seen_pipe_cnt++] = pipe_ino;
    return 1;
}

static int tree_claim_spair_owner(uint64_t pair_id, uint32_t end_idx) {
    if (!g_vstate || pair_id == 0) return 1;
    uint64_t tag = (pair_id << 1) | (uint64_t)(end_idx & 1U);
    uint32_t n = g_vstate->tree.seen_spair_cnt;
    for (uint32_t i = 0; i < n && i < (MAX_TREE_SHARED * 2U); i++) {
        if (g_vstate->tree.seen_spairs[i] == tag) return 0;
    }
    if (n >= (MAX_TREE_SHARED * 2U)) return -1;
    g_vstate->tree.seen_spairs[g_vstate->tree.seen_spair_cnt++] = tag;
    return 1;
}

static int tree_claim_shma_owner(uint64_t shma_ino, uint64_t pgoff) {
    if (!g_vstate || shma_ino == 0) return 1;
    uint64_t tag = shma_ino ^ (pgoff * 0x9e3779b97f4a7c15ULL);
    if (tag == 0) tag = 1;
    uint32_t n = g_vstate->tree.seen_shma_cnt;
    for (uint32_t i = 0; i < n && i < MAX_TREE_SHARED; i++) {
        if (g_vstate->tree.seen_shma[i] == tag) return 0;
    }
    if (n >= MAX_TREE_SHARED) return -1;
    g_vstate->tree.seen_shma[g_vstate->tree.seen_shma_cnt++] = tag;
    return 1;
}

static __attribute__((noinline)) int mt_quiesce_own_threads(ucontext_t *uc, int32_t *total_out) {
    uint64_t clean_pc = 0;
    ucontext_t *cap_uc = uc;
    int32_t my_tid = (int32_t)svc1(__NR_gettid, 0);
    int32_t my_pid = (int32_t)svc1(__NR_getpid, 0);
    if (resolve_dump_pc(uc->uc_mcontext.pc, &clean_pc) != 0) {
        ucontext_t *wuc = ckpt_lookup_wait_guest_uc(my_tid);
        if (!wuc || resolve_dump_pc(wuc->uc_mcontext.pc - 4, &clean_pc) != 0) return -EAGAIN;
        cap_uc = wuc;
    }
    capture_ucontext_to_desc(cap_uc, clean_pc, &g_ckpt_threads[0], (my_tid == my_pid));

    int sib_tids[MAX_CKPT_THREADS];
    int total_tasks = 0;
    int n_sib = scan_proc_tasks(my_tid, sib_tids, MAX_CKPT_THREADS, &total_tasks);
    if (n_sib < 0 || total_tasks > MAX_CKPT_THREADS) return -ENOMEM;

    __atomic_add_fetch(&g_mt_ckpt.epoch, 1ULL, __ATOMIC_ACQ_REL);
    __atomic_store_n(&g_mt_ckpt.dirty_retry, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mt_ckpt.coord_tid, my_tid, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mt_ckpt.next_slot, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mt_ckpt.captured_siblings, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < MAX_CKPT_THREADS; i++) {
        __atomic_store_n(&g_mt_ckpt.captured_tids[i], 0, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_mt_ckpt.phase, MT_CAPTURE, __ATOMIC_RELEASE);

    if (n_sib > 0) {
        for (int i = 0; i < n_sib; i++) {
            if (svc3(__NR_tgkill, my_pid, sib_tids[i], VROOT_CKPT_SIG) < 0) {
                __atomic_store_n(&g_mt_ckpt.dirty_retry, 1, __ATOMIC_RELEASE);
                break;
            }
        }
        for (int w = 0; w < 1000; w++) {
            if (__atomic_load_n(&g_mt_ckpt.dirty_retry, __ATOMIC_ACQUIRE)) break;
            if (__atomic_load_n(&g_mt_ckpt.captured_siblings, __ATOMIC_ACQUIRE) >= n_sib) break;
            svc1(__NR_sched_yield, 0);
            if (w >= 250) ckpt_pause_us(200);
        }
        if (__atomic_load_n(&g_mt_ckpt.dirty_retry, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&g_mt_ckpt.captured_siblings, __ATOMIC_ACQUIRE) < n_sib) {
            mt_release_and_reset(MT_ABORT);
            return -EAGAIN;
        }
        int verify_total = 0;
        if (scan_proc_tasks(my_tid, NULL, 0, &verify_total) < 0 ||
            verify_total != 1 + __atomic_load_n(&g_mt_ckpt.captured_siblings, __ATOMIC_ACQUIRE)) {
            mt_release_and_reset(MT_ABORT);
            return -EAGAIN;
        }
    }
    if (total_out) *total_out = 1 + __atomic_load_n(&g_mt_ckpt.captured_siblings, __ATOMIC_ACQUIRE);
    return 0;
}

static __attribute__((noinline)) int dump_proc_v6_to_sink(
    int out_fd, int via_xfer, int is_tree_member, uint32_t thread_cnt,
    const char *skip_path, int skip_fd,
    const struct vwake_hold_hint *hold_hints, uint32_t hold_hint_cnt,
    uint64_t *bytes_written_out,
    struct ckpt_dump_stats *st_out, const char **err_status_out) {
    (void)skip_path;
    if (bytes_written_out) *bytes_written_out = 0;
    if (err_status_out) *err_status_out = "ERR_WRITE\n";

    static struct ckpt_vma_desc vmas[MAX_CKPT_VMAS];
    static struct ckpt_shmanon_desc shmanons[MAX_CKPT_SHMA];
    static struct ckpt_shfile_desc shfiles[MAX_CKPT_SHFILES];
    static uint8_t vma_shared_unsup[MAX_CKPT_VMAS];
    static char maps_rbuf[4096];
    static char maps_line[1024];
    uint32_t vma_cnt = 0;
    uint32_t isl_cnt = 0;
    uint32_t shma_cnt = 0;
    uint32_t shfile_cnt = 0;
    k_memset(vma_shared_unsup, 0, sizeof(vma_shared_unsup));

    int mfd = (int)svc_maps_open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (mfd < 0) {
        if (err_status_out) *err_status_out = "ERR_MAPS\n";
        return -1;
    }

    int n_isl = vroot_rw_island_count();
    uint32_t isz = vroot_rw_island_size();
    size_t lpos = 0;
    int eof = 0;
    int vma_overflow = 0;
    const char *vma_err = "ERR_TOO_MANY_VMAS\n";
    while (!eof && !vma_overflow) {
        long r = svc3(__NR_read, mfd, (long)maps_rbuf, (long)sizeof(maps_rbuf));
        if (r <= 0) { eof = 1; r = 0; }
        for (long i = 0; i <= r && !vma_overflow; i++) {
            int flush = (i == r) ? (eof && lpos > 0) : (maps_rbuf[i] == '\n');
            if (!flush) {
                if (i < r && lpos + 1 < sizeof(maps_line)) maps_line[lpos++] = maps_rbuf[i];
                continue;
            }
            maps_line[lpos] = '\0';
            lpos = 0;

            uint64_t lo = 0, hi = 0, pgoff = 0, ino = 0;
            uint32_t pr = 0;
            int is_shared = 0;
            const char *mpath = NULL;
            if (parse_maps_line_ext(maps_line, &lo, &hi, &pr, &is_shared, &pgoff, &ino, &mpath) && hi > lo) {
                if (is_shared && !is_host_or_internal_vma((uintptr_t)lo, (uintptr_t)hi, mpath)) {
                    if (ino > 0 && mpath && k_strncmp(mpath, "/memfd:vroot-shma", 17) == 0) {
                        if (vma_cnt >= MAX_CKPT_VMAS || shma_cnt >= MAX_CKPT_SHMA) { vma_overflow = 1; break; }
                        if (is_tree_member && tree_register_unique_shma(ino) < 0) {
                            vma_err = "ERR_TOO_MANY_SHMA\n";
                            vma_overflow = 1;
                            break;
                        }
                        int owner = is_tree_member ? tree_claim_shma_owner(ino, pgoff) : 1;
                        if (owner < 0) {
                            vma_err = "ERR_TOO_MANY_SHMA\n";
                            vma_overflow = 1;
                            break;
                        }
                        vmas[vma_cnt].start = lo;
                        vmas[vma_cnt].end = hi;
                        vmas[vma_cnt].prot = pr;
                        vmas[vma_cnt].is_island = CKPT_VMA_SHMANON;
                        vmas[vma_cnt].data_bytes = (owner && (pr & PROT_READ)) ? (hi - lo) : 0;
                        vma_cnt++;
                        shmanons[shma_cnt].shma_ino = ino;
                        shmanons[shma_cnt].pgoff = pgoff;
                        shmanons[shma_cnt].vma_start = lo;
                        shmanons[shma_cnt].vma_len = hi - lo;
                        shma_cnt++;
                    } else {
                        static char sh_gpath[MAX_PATH];
                        struct stat sh_st;
                        uint64_t sh_hl_ino = 0;
                        if (mpath && mpath[0] == '/' &&
                            k_strncmp(mpath, "/memfd:", 7) != 0 &&
                            !ckpt_ends_with(mpath, " (deleted)") &&
                            host_to_guest(mpath, sh_gpath, sizeof(sh_gpath)) &&
                            (vmeta_parse_hl_gpath(sh_gpath, &sh_hl_ino) == 1 ||
                             ovl_is_dedup_gpath(sh_gpath) ||
                             !is_vroot_internal_sidecar(sh_gpath)) &&
                            k_strncmp(sh_gpath, "/proc/", 6) != 0 &&
                            k_strncmp(sh_gpath, "/sys/", 5) != 0 &&
                            svc4(__NR_newfstatat, AT_FDCWD, (long)mpath, (long)&sh_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                            S_ISREG(sh_st.st_mode)) {
                            if ((pr & PROT_WRITE) && ckpt_is_ro_guest(sh_gpath)) {
                                vma_err = "ERR_UNSUPPORTED_MAP_SHARED\n";
                                vma_overflow = 1;
                                break;
                            }
                            if (vma_cnt >= MAX_CKPT_VMAS || shfile_cnt >= MAX_CKPT_SHFILES) {
                                vma_err = "ERR_TOO_MANY_VMAS\n";
                                vma_overflow = 1;
                                break;
                            }
                            vmas[vma_cnt].start = lo;
                            vmas[vma_cnt].end = hi;
                            vmas[vma_cnt].prot = pr;
                            vmas[vma_cnt].is_island = CKPT_VMA_SHARED_FILE;
                            vmas[vma_cnt].data_bytes = 0;
                            vma_cnt++;
                            k_memset(&shfiles[shfile_cnt], 0, sizeof(shfiles[0]));
                            shfiles[shfile_cnt].vma_start = lo;
                            shfiles[shfile_cnt].vma_len = hi - lo;
                            shfiles[shfile_cnt].pgoff = pgoff;
                            shfiles[shfile_cnt].prot = pr;
                            k_strlcpy(shfiles[shfile_cnt].guest_path, sh_gpath,
                                      sizeof(shfiles[shfile_cnt].guest_path));
                            shfile_cnt++;
                        } else {
                            int allow_idle_aio = 0;
                            if (mpath && k_strcmp(mpath, "/[aio] (deleted)") == 0 &&
                                (pr & PROT_READ) && (hi - lo) >= 32ULL) {
                                const uint32_t *rh = (const uint32_t *)(uintptr_t)lo;
                                if (rh[4] == 0xa10a10a1U && rh[2] == rh[3]) {
                                    allow_idle_aio = 1;
                                }
                            }
                            uint32_t vma_before = vma_cnt;
                            if (emit_vma_with_islands(lo, hi, pr, mpath, vmas, &vma_cnt, &isl_cnt, n_isl, isz) < 0) {
                                vma_overflow = 1;
                                break;
                            }
                            if (!allow_idle_aio) {
                                for (uint32_t k = vma_before; k < vma_cnt; k++) {
                                    vma_shared_unsup[k] = 1;
                                }
                            }
                        }
                    }
                } else {
                    if (emit_vma_with_islands(lo, hi, pr, mpath, vmas, &vma_cnt, &isl_cnt, n_isl, isz) < 0) {
                        vma_overflow = 1;
                        break;
                    }
                }
            }
        }
    }
    svc1(__NR_close, mfd);
    if (vma_overflow || isl_cnt != (uint32_t)n_isl) {
        if (err_status_out) *err_status_out = vma_err;
        return -1;
    }

    // 3b. Inspect guest Vulkan ICD checkpoint registry (if active in .bss):
    //     - If any GPU RPC is mid-flight, abort quiesce cleanly with RETRY
    //     - Tag vkMapMemory DMA-BUF VMAs as CKPT_VMA_VGPU_MEM (data_bytes=0) so vgpud handles VRAM dump
    uint64_t raw_gpu_tbl = (uint64_t)__atomic_load_n(&g_vgpu_icd_table, __ATOMIC_ACQUIRE);
    const struct vgpu_icd_ckpt_table *gpu_tbl = ckpt_validate_vgpu_table(vmas, vma_cnt, raw_gpu_tbl);
    if (gpu_tbl) {
        if (__atomic_load_n(&gpu_tbl->rpc_inflight, __ATOMIC_ACQUIRE) > 0) {
            if (err_status_out) *err_status_out = "RETRY\n";
            return -EAGAIN;
        }
        for (uint32_t m = 0; m < VGPU_ICD_MAX_MEM_SLOTS; m++) {
            const struct vgpu_icd_mem_slot *ms = &gpu_tbl->mems[m];
            if (!ms->in_use || ms->mapped_size == 0 || ms->base_addr < (uint64_t)g_page_size) continue;
            uint64_t m_lo = ms->base_addr;
            uint64_t m_len = ckpt_page_up_u64(ms->mapped_size);
            if (m_len == 0 || m_lo + m_len <= m_lo) continue;
            uint64_t m_hi = m_lo + m_len;
            for (uint32_t k = 0; k < vma_cnt; k++) {
                if (vmas[k].is_island == 0 && vmas[k].start == m_lo && vmas[k].end == m_hi) {
                    vmas[k].is_island = CKPT_VMA_VGPU_MEM;
                    vmas[k].data_bytes = 0;
                    break;
                }
            }
        }
    }
    for (uint32_t k = 0; k < vma_cnt; k++) {
        if (vma_shared_unsup[k] && vmas[k].is_island != CKPT_VMA_VGPU_MEM) {
            if (err_status_out) *err_status_out = "ERR_UNSUPPORTED_MAP_SHARED\n";
            return -1;
        }
    }

    // Enumerate open guest FDs (>= 3, < CKPT_STAGE_FD_BASE)
    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    static uint64_t fd_ofd_ids[MAX_CKPT_FDS];
    static uint64_t fd_dev[MAX_CKPT_FDS];
    static uint64_t fd_ino[MAX_CKPT_FDS];
    static uint8_t fd_is_stdio_alias[MAX_CKPT_FDS];
    uint8_t my_proc_seq = (is_tree_member && g_vstate)
        ? (uint8_t)(g_vstate->tree.active_dump_vpid
            ? (__atomic_load_n(&g_vstate->tree.dumped_procs, __ATOMIC_RELAXED) + 2U)
            : 1U)
        : 1U;
    k_memset(fd_ofd_ids, 0, sizeof(fd_ofd_ids));
    k_memset(fd_dev, 0, sizeof(fd_dev));
    k_memset(fd_ino, 0, sizeof(fd_ino));
    k_memset(fd_is_stdio_alias, 0, sizeof(fd_is_stdio_alias));
    static struct ckpt_pipe_desc pipes[MAX_CKPT_PIPES];
    static struct ckpt_sock_desc socks[MAX_CKPT_SOCKS];
    static struct ckpt_epoll_desc epolls[MAX_CKPT_EPOLLS];
    static struct ckpt_sigaction_desc sigacts[MAX_CKPT_SIGACTIONS];
    static struct ckpt_timerfd_desc timers[MAX_CKPT_TIMERS];
    static struct ckpt_memfd_desc memfds[MAX_CKPT_MEMFDS];
    static struct ckpt_spair_desc spairs[MAX_CKPT_SPAIRS];
    static struct ckpt_tcp_hold_desc holds[MAX_CKPT_HOLDS];
    static int hold_gfds[MAX_CKPT_HOLDS];
    static int pipe_rd_fd[MAX_CKPT_PIPES];
    static int pipe_wr_fd[MAX_CKPT_PIPES];
    static int memfd_src_fd[MAX_CKPT_MEMFDS];
    static int spair_src_fd[MAX_CKPT_SPAIRS];
    uint32_t fd_cnt = 0;
    uint32_t pipe_cnt = 0;
    uint32_t sock_cnt = 0;
    uint32_t epoll_cnt = 0;
    uint32_t sigact_cnt = 0;
    uint32_t timerfd_cnt = 0;
    uint32_t memfd_cnt = 0;
    uint32_t spair_cnt = 0;
    uint32_t hold_cnt = 0;
    uint64_t memfd_total_bytes = 0;
    int memfd_overflow = 0;
    int hold_rx_overflow = 0;
    for (uint32_t h = 0; h < MAX_CKPT_HOLDS; h++) hold_gfds[h] = -1;

    for (int sig = 1; sig <= 64 && sigact_cnt < MAX_CKPT_SIGACTIONS; sig++) {
        if (ckpt_sig_is_internal(sig)) continue;
        struct ckpt_k_sigaction ka;
        k_memset(&ka, 0, sizeof(ka));
        if (vkernel_ckpt_get_sigaction(sig, &ka) == 0 && ka.handler != 0) {
            struct ckpt_sigaction_desc *sd = &sigacts[sigact_cnt++];
            k_memset(sd, 0, sizeof(*sd));
            sd->signum = sig;
            sd->handler = ka.handler;
            sd->flags = ka.flags;
            sd->restorer = ka.restorer;
            sd->mask = ka.mask;
        }
    }

    static struct stat std_st[3];
    static int std_ok[3];
    static long std_fl[3];
    for (int s = 0; s < 3; s++) {
        k_memset(&std_st[s], 0, sizeof(std_st[s]));
        std_ok[s] = (svc2(__NR_fstat, s, (long)&std_st[s]) == 0) ? 1 : 0;
        std_fl[s] = std_ok[s] ? svc2(__NR_fcntl, s, F_GETFL) : -1;
    }

    int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        if (err_status_out) *err_status_out = "ERR_OPEN_FD_DIR\n";
        return -1;
    }
    int fd_overflow = 0;
    const char *fd_err = NULL;
    {
        static char dbuf[4096];
        for (;;) {
            long n = svc3(__NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
            if (n <= 0 || fd_overflow || memfd_overflow || fd_err != NULL) break;
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(dbuf + pos);
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    int gfd = (int)k_atou(d->d_name);
                    if (gfd >= 3 && gfd != dfd && gfd != out_fd && gfd != skip_fd &&
                        gfd != vmeta_internal_fd() && !ckpt_is_ovl_internal_fd(gfd) &&
                        (!gpu_tbl || !ckpt_is_vgpu_fd(gpu_tbl, gfd))) {
                        if (fd_cnt >= MAX_CKPT_FDS || gfd >= CKPT_STAGE_FD_BASE) {
                            fd_overflow = 1;
                            break;
                        }
                        char lpath[64];
                        static char htarget[MAX_PATH];
                        k_strlcpy(lpath, "/proc/self/fd/", sizeof(lpath));
                        k_strlcpy(lpath + 14, d->d_name, sizeof(lpath) - 14);
                        long rl = svc4(__NR_readlinkat, AT_FDCWD, (long)lpath, (long)htarget, sizeof(htarget) - 1);
                        if (rl > 0) {
                            htarget[rl] = '\0';
                            struct stat fst;
                            if (svc2(__NR_fstat, gfd, (long)&fst) == 0) {
                                int is_memfd_like = S_ISREG(fst.st_mode) &&
                                    (k_strncmp(htarget, "/memfd:", 7) == 0 ||
                                     (fst.st_nlink == 0 && ckpt_ends_with(htarget, " (deleted)")));
                                if (is_memfd_like) {
                                    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                    int amb = 0;
                                    int dup_j = ckpt_find_dup_ofd_slot(fds, fd_dev, fd_ino, fd_is_stdio_alias,
                                                                       fd_cnt, CKPT_FD_MEMFD,
                                                                       (uint64_t)fst.st_dev, (uint64_t)fst.st_ino,
                                                                       gfd, &amb);
                                    if (amb) {
                                        fd_err = "ERR_SHARED_OFD_AMBIGUOUS\n";
                                        break;
                                    }
                                    int midx = -1;
                                    for (uint32_t m = 0; m < memfd_cnt; m++) {
                                        if (memfds[m].dev == (uint64_t)fst.st_dev &&
                                            memfds[m].ino == (uint64_t)fst.st_ino) {
                                            midx = (int)m;
                                            break;
                                        }
                                    }
                                    if (midx < 0) {
                                        uint64_t fsz = (fst.st_size > 0) ? (uint64_t)fst.st_size : 0;
                                        if (memfd_cnt >= MAX_CKPT_MEMFDS ||
                                            fsz > MAX_CKPT_MEMFD_BYTES ||
                                            memfd_total_bytes + fsz > MAX_CKPT_MEMFD_TOTAL) {
                                            memfd_overflow = 1;
                                            break;
                                        }
                                        midx = (int)memfd_cnt++;
                                        k_memset(&memfds[midx], 0, sizeof(memfds[midx]));
                                        memfds[midx].dev = (uint64_t)fst.st_dev;
                                        memfds[midx].ino = (uint64_t)fst.st_ino;
                                        memfds[midx].size = fsz;
                                        memfds[midx].data_bytes = (uint32_t)fsz;
                                        memfds[midx].is_memfd = (k_strncmp(htarget, "/memfd:", 7) == 0) ? 1U : 0U;
                                        memfd_src_fd[midx] = gfd;
                                        memfd_total_bytes += fsz;
                                    } else if (fl >= 0 && (fl & O_ACCMODE) != O_WRONLY) {
                                        long prev_fl = svc2(__NR_fcntl, memfd_src_fd[midx], F_GETFL);
                                        if (prev_fl < 0 || (prev_fl & O_ACCMODE) == O_WRONLY) {
                                            memfd_src_fd[midx] = gfd;
                                        }
                                    }
                                    uint64_t oid = 0ULL;
                                    if (dup_j >= 0) {
                                        oid = fd_ofd_ids[dup_j] ? fd_ofd_ids[dup_j] : vofd_alloc_id();
                                        fd_ofd_ids[dup_j] = oid;
                                    } else {
                                        oid = vofd_get(gfd);
                                    }
                                    if (is_tree_member && oid > 0ULL && tree_register_ofd(oid, my_proc_seq) < 0) {
                                        fd_err = "ERR_TOO_MANY_OFDS\n";
                                        break;
                                    }
                                    long off = svc3(__NR_lseek, gfd, 0, SEEK_CUR);
                                    if (off < 0) off = 0;
                                    uint32_t fidx = fd_cnt++;
                                    fd_ofd_ids[fidx] = oid;
                                    fd_dev[fidx] = (uint64_t)fst.st_dev;
                                    fd_ino[fidx] = (uint64_t)fst.st_ino;
                                    fd_is_stdio_alias[fidx] = 0;
                                    struct ckpt_fd_desc *ent = &fds[fidx];
                                    k_memset(ent, 0, sizeof(*ent));
                                    ent->fd = gfd;
                                    ent->open_flags = (int32_t)(fl >= 0 ? fl : O_RDWR);
                                    ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                    ent->kind = CKPT_FD_MEMFD;
                                    ent->pipe_idx = midx;
                                    ent->offset = off;
                                } else if (S_ISREG(fst.st_mode) || S_ISDIR(fst.st_mode) || S_ISCHR(fst.st_mode)) {
                                    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                    long off = S_ISREG(fst.st_mode) ? svc3(__NR_lseek, gfd, 0, SEEK_CUR) : 0;
                                    if (off < 0) off = 0;
                                    uint32_t fidx = fd_cnt++;
                                    fd_dev[fidx] = (uint64_t)fst.st_dev;
                                    fd_ino[fidx] = (uint64_t)fst.st_ino;
                                    fd_is_stdio_alias[fidx] = 0;
                                    struct ckpt_fd_desc *ent = &fds[fidx];
                                    k_memset(ent, 0, sizeof(*ent));
                                    ent->fd = gfd;
                                    ent->open_flags = (int32_t)(fl >= 0 ? fl : O_RDONLY);
                                    ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                    ent->is_dir = S_ISDIR(fst.st_mode) ? 1 : 0;
                                    ent->kind = CKPT_FD_FILE;
                                    ent->pipe_idx = -1;
                                    ent->offset = off;
                                    int is_alias = 0;
                                    if (S_ISCHR(fst.st_mode) && vkernel_is_devfull_fd(gfd)) {
                                        k_strlcpy(ent->guest_path, "/dev/full", sizeof(ent->guest_path));
                                    } else {
                                        int mapped = host_to_guest(htarget, ent->guest_path, sizeof(ent->guest_path));
                                        if (!mapped && !S_ISDIR(fst.st_mode) && !ckpt_is_std_pseudo_dev(htarget)) {
                                            const char *alias = ckpt_match_stdio_alias(&fst, fl, std_st, std_ok, std_fl);
                                            if (alias) {
                                                k_strlcpy(ent->guest_path, alias, sizeof(ent->guest_path));
                                                ent->offset = 0;
                                                is_alias = 1;
                                            }
                                        }
                                    }
                                    if (is_alias) {
                                        fd_is_stdio_alias[fidx] = 1;
                                        fd_ofd_ids[fidx] = 0ULL;
                                    } else {
                                        int amb = 0;
                                        int dup_j = -1;
                                        if (!S_ISCHR(fst.st_mode)) {
                                            dup_j = ckpt_find_dup_ofd_slot(fds, fd_dev, fd_ino, fd_is_stdio_alias,
                                                                           fidx, CKPT_FD_FILE,
                                                                           (uint64_t)fst.st_dev, (uint64_t)fst.st_ino,
                                                                           gfd, &amb);
                                        }
                                        int want_wr = (fl >= 0 && ((fl & O_ACCMODE) == O_WRONLY || (fl & O_ACCMODE) == O_RDWR));
                                        if (amb && S_ISREG(fst.st_mode) && want_wr && !(fl & O_APPEND) && !(fl & O_PATH)) {
                                            fd_err = "ERR_SHARED_OFD_AMBIGUOUS\n";
                                            break;
                                        }
                                        uint64_t oid = 0ULL;
                                        if (dup_j >= 0) {
                                            oid = fd_ofd_ids[dup_j] ? fd_ofd_ids[dup_j] : vofd_alloc_id();
                                            fd_ofd_ids[dup_j] = oid;
                                        } else {
                                            oid = vofd_get(gfd);
                                        }
                                        if (is_tree_member && S_ISREG(fst.st_mode) && want_wr &&
                                            !(fl & O_APPEND) && !(fl & O_PATH) && oid == 0ULL) {
                                            fd_err = "ERR_SHARED_OFD_AMBIGUOUS\n";
                                            break;
                                        }
                                        if (is_tree_member && oid > 0ULL && tree_register_ofd(oid, my_proc_seq) < 0) {
                                            fd_err = "ERR_TOO_MANY_OFDS\n";
                                            break;
                                        }
                                        fd_ofd_ids[fidx] = oid;
                                    }
                                } else if (S_ISFIFO(fst.st_mode) && k_strncmp(htarget, "pipe:[", 6) == 0) {
                                    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                    const char *fifo_alias = ckpt_match_stdio_alias(&fst, fl, std_st, std_ok, std_fl);
                                    if (fifo_alias) {
                                        struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                        k_memset(ent, 0, sizeof(*ent));
                                        ent->fd = gfd;
                                        ent->open_flags = (int32_t)(fl >= 0 ? fl : O_RDONLY);
                                        ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                        ent->is_dir = 0;
                                        ent->kind = CKPT_FD_FILE;
                                        ent->pipe_idx = -1;
                                        ent->offset = 0;
                                        k_strlcpy(ent->guest_path, fifo_alias, sizeof(ent->guest_path));
                                        pos += d->d_reclen;
                                        continue;
                                    }
                                    int acc = (fl >= 0) ? (int)(fl & O_ACCMODE) : O_RDONLY;
                                    int pidx = -1;
                                    for (uint32_t p = 0; p < pipe_cnt; p++) {
                                        if (pipes[p].pipe_ino == (uint64_t)fst.st_ino) { pidx = (int)p; break; }
                                    }
                                    if (pidx < 0) {
                                        if (pipe_cnt >= MAX_CKPT_PIPES ||
                                            (is_tree_member && tree_register_unique_pipe((uint64_t)fst.st_ino) < 0)) {
                                            fd_err = "ERR_TOO_MANY_PIPES\n";
                                            break;
                                        }
                                        pidx = (int)pipe_cnt++;
                                        k_memset(&pipes[pidx], 0, sizeof(pipes[pidx]));
                                        pipes[pidx].pipe_ino = (uint64_t)fst.st_ino;
                                        pipe_rd_fd[pidx] = -1;
                                        pipe_wr_fd[pidx] = -1;
                                    }
                                    uint32_t kind = (acc == O_WRONLY) ? CKPT_FD_PIPE_WR : CKPT_FD_PIPE_RD;
                                    if (acc == O_WRONLY) {
                                        if (pipe_wr_fd[pidx] < 0) pipe_wr_fd[pidx] = gfd;
                                    } else {
                                        if (pipe_rd_fd[pidx] < 0) pipe_rd_fd[pidx] = gfd;
                                        if (acc == O_RDWR && pipe_wr_fd[pidx] < 0) pipe_wr_fd[pidx] = gfd;
                                    }
                                    struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                    k_memset(ent, 0, sizeof(*ent));
                                    ent->fd = gfd;
                                    ent->open_flags = (int32_t)(fl >= 0 ? fl : O_RDONLY);
                                    ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                    ent->kind = kind;
                                    ent->pipe_idx = pidx;
                                } else if (S_ISSOCK(fst.st_mode)) {
                                    uint64_t sp_pid = 0;
                                    uint32_t sp_end = 0;
                                    int sp_type = 0, sp_proto = 0;
                                    if (vspair_lookup_ino((uint64_t)fst.st_ino, &sp_pid, &sp_end, &sp_type, &sp_proto)) {
                                        int spidx = -1;
                                        for (uint32_t s = 0; s < spair_cnt; s++) {
                                            if (spairs[s].sock_ino == (uint64_t)fst.st_ino) { spidx = (int)s; break; }
                                        }
                                        if (spidx < 0) {
                                            if (spair_cnt >= MAX_CKPT_SPAIRS ||
                                                (is_tree_member && tree_register_unique_spair(sp_pid) < 0)) {
                                                fd_err = "ERR_TOO_MANY_SOCKS\n";
                                                break;
                                            }
                                            spidx = (int)spair_cnt++;
                                            k_memset(&spairs[spidx], 0, sizeof(spairs[spidx]));
                                            spairs[spidx].pair_id = sp_pid;
                                            spairs[spidx].sock_ino = (uint64_t)fst.st_ino;
                                            spairs[spidx].type = sp_type;
                                            spairs[spidx].protocol = sp_proto;
                                            spairs[spidx].end_idx = sp_end;
                                            spair_src_fd[spidx] = gfd;
                                        }
                                        if (spidx >= 0) {
                                            long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                            long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                            struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                            k_memset(ent, 0, sizeof(*ent));
                                            ent->fd = gfd;
                                            ent->open_flags = (int32_t)(fl >= 0 ? fl : 0);
                                            ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                            ent->kind = CKPT_FD_SOCKPAIR;
                                            ent->pipe_idx = spidx;
                                        }
                                    } else {
                                        int hidx = -1;
                                        for (uint32_t h = 0; h < hold_cnt; h++) {
                                            if (holds[h].sock_ino == (uint64_t)fst.st_ino) {
                                                hidx = (int)h;
                                                break;
                                            }
                                        }
                                        if (hidx < 0 && hold_hint_cnt > 0 && hold_cnt < MAX_CKPT_HOLDS) {
                                            if (capture_tcp_hold_desc(gfd, (uint64_t)fst.st_ino,
                                                                      hold_hints, hold_hint_cnt,
                                                                      &holds[hold_cnt]) > 0) {
                                                hold_gfds[hold_cnt] = gfd;
                                                hidx = (int)hold_cnt++;
                                            }
                                        }
                                        if (hidx >= 0) {
                                            long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                            long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                            struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                            k_memset(ent, 0, sizeof(*ent));
                                            ent->fd = gfd;
                                            ent->open_flags = (int32_t)(fl >= 0 ? fl : 0);
                                            ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                            ent->kind = CKPT_FD_TCP_HOLD;
                                            ent->pipe_idx = hidx;
                                        } else {
                                            long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                            long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                            const char *sock_alias = ckpt_match_stdio_alias(&fst, fl, std_st, std_ok, std_fl);
                                            if (sock_alias) {
                                                struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                                k_memset(ent, 0, sizeof(*ent));
                                                ent->fd = gfd;
                                                ent->open_flags = (int32_t)(fl >= 0 ? fl : O_RDONLY);
                                                ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                                ent->is_dir = 0;
                                                ent->kind = CKPT_FD_FILE;
                                                ent->pipe_idx = -1;
                                                ent->offset = 0;
                                                k_strlcpy(ent->guest_path, sock_alias, sizeof(ent->guest_path));
                                                pos += d->d_reclen;
                                                continue;
                                            }
                                            int sidx = -1;
                                            for (uint32_t s = 0; s < sock_cnt; s++) {
                                                if (socks[s].sock_ino == (uint64_t)fst.st_ino) { sidx = (int)s; break; }
                                            }
                                            if (sidx < 0) {
                                                static struct ckpt_sock_desc tmp_sd;
                                                if (capture_socket_desc(gfd, (uint64_t)fst.st_ino, &tmp_sd) == 0) {
                                                    if (sock_cnt >= MAX_CKPT_SOCKS ||
                                                        (is_tree_member && tree_register_unique_sock((uint64_t)fst.st_ino) < 0)) {
                                                        fd_err = "ERR_TOO_MANY_SOCKS\n";
                                                        break;
                                                    }
                                                    k_memcpy(&socks[sock_cnt], &tmp_sd, sizeof(socks[0]));
                                                    sidx = (int)sock_cnt++;
                                                } else {
                                                    fd_err = "ERR_UNSUPPORTED_SOCK\n";
                                                    break;
                                                }
                                            }
                                            if (sidx >= 0) {
                                                struct ckpt_fd_desc *ent = &fds[fd_cnt++];
                                                k_memset(ent, 0, sizeof(*ent));
                                                ent->fd = gfd;
                                                ent->open_flags = (int32_t)(fl >= 0 ? fl : 0);
                                                ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                                ent->kind = CKPT_FD_SOCKET;
                                                ent->pipe_idx = sidx;
                                            }
                                        }
                                    }
                                } else if (k_strncmp(htarget, "anon_inode:[eventpoll]", 22) == 0) {
                                    int amb = 0;
                                    int dup_j = ckpt_find_dup_ofd_slot(fds, fd_dev, fd_ino, fd_is_stdio_alias,
                                                                       fd_cnt, CKPT_FD_EPOLL, 0, 0, gfd, &amb);
                                    if (amb) {
                                        fd_err = "ERR_SHARED_OFD_AMBIGUOUS\n";
                                        break;
                                    }
                                    int32_t ep_idx = -1;
                                    uint64_t oid = 0ULL;
                                    if (dup_j >= 0) {
                                        ep_idx = fds[dup_j].pipe_idx;
                                        oid = fd_ofd_ids[dup_j] ? fd_ofd_ids[dup_j] : vofd_alloc_id();
                                        fd_ofd_ids[dup_j] = oid;
                                    } else {
                                        if (epoll_cnt >= MAX_CKPT_EPOLLS) {
                                            fd_err = "ERR_TOO_MANY_EPOLLS\n";
                                            break;
                                        }
                                        int ep_rc = parse_epoll_fdinfo(d->d_name, &epolls[epoll_cnt]);
                                        if (ep_rc == -ENOSPC) {
                                            fd_err = "ERR_TOO_MANY_EPOLL_ITEMS\n";
                                            break;
                                        }
                                        if (ep_rc < 0) {
                                            fd_err = "ERR_EPOLL_PARSE\n";
                                            break;
                                        }
                                        ep_idx = (int32_t)epoll_cnt++;
                                        oid = vofd_get(gfd);
                                    }
                                    if (is_tree_member && oid > 0ULL && tree_register_ofd(oid, my_proc_seq) < 0) {
                                        fd_err = "ERR_TOO_MANY_OFDS\n";
                                        break;
                                    }
                                    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                    uint32_t fidx = fd_cnt++;
                                    fd_ofd_ids[fidx] = oid;
                                    struct ckpt_fd_desc *ent = &fds[fidx];
                                    k_memset(ent, 0, sizeof(*ent));
                                    ent->fd = gfd;
                                    ent->open_flags = (int32_t)(fl >= 0 ? fl : 0);
                                    ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                    ent->kind = CKPT_FD_EPOLL;
                                    ent->pipe_idx = ep_idx;
                                } else if (k_strncmp(htarget, "anon_inode:[eventfd]", 20) == 0) {
                                    uint64_t ecnt = 0;
                                    int esem = 0;
                                    if (parse_eventfd_fdinfo(d->d_name, &ecnt, &esem) < 0) {
                                        fd_err = "ERR_EVENTFD_PARSE\n";
                                        break;
                                    }
                                    int amb = 0;
                                    int dup_j = ckpt_find_dup_ofd_slot(fds, fd_dev, fd_ino, fd_is_stdio_alias,
                                                                       fd_cnt, CKPT_FD_EVENTFD, 0, 0, gfd, &amb);
                                    if (amb) {
                                        fd_err = "ERR_SHARED_OFD_AMBIGUOUS\n";
                                        break;
                                    }
                                    uint64_t oid = 0ULL;
                                    if (dup_j >= 0) {
                                        oid = fd_ofd_ids[dup_j] ? fd_ofd_ids[dup_j] : vofd_alloc_id();
                                        fd_ofd_ids[dup_j] = oid;
                                    } else {
                                        oid = vofd_get(gfd);
                                    }
                                    if (is_tree_member && oid > 0ULL && tree_register_ofd(oid, my_proc_seq) < 0) {
                                        fd_err = "ERR_TOO_MANY_OFDS\n";
                                        break;
                                    }
                                    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                    uint32_t fidx = fd_cnt++;
                                    fd_ofd_ids[fidx] = oid;
                                    struct ckpt_fd_desc *ent = &fds[fidx];
                                    k_memset(ent, 0, sizeof(*ent));
                                    ent->fd = gfd;
                                    ent->open_flags = (int32_t)(fl >= 0 ? fl : 0);
                                    ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                    ent->is_dir = esem;
                                    ent->kind = CKPT_FD_EVENTFD;
                                    ent->pipe_idx = -1;
                                    ent->offset = (int64_t)ecnt;
                                } else if (k_strncmp(htarget, "anon_inode:[timerfd]", 20) == 0) {
                                    int amb = 0;
                                    int dup_j = ckpt_find_dup_ofd_slot(fds, fd_dev, fd_ino, fd_is_stdio_alias,
                                                                       fd_cnt, CKPT_FD_TIMERFD, 0, 0, gfd, &amb);
                                    if (amb) {
                                        fd_err = "ERR_SHARED_OFD_AMBIGUOUS\n";
                                        break;
                                    }
                                    int32_t tm_idx = -1;
                                    uint64_t oid = 0ULL;
                                    if (dup_j >= 0) {
                                        tm_idx = fds[dup_j].pipe_idx;
                                        oid = fd_ofd_ids[dup_j] ? fd_ofd_ids[dup_j] : vofd_alloc_id();
                                        fd_ofd_ids[dup_j] = oid;
                                    } else {
                                        if (timerfd_cnt >= MAX_CKPT_TIMERS) {
                                            fd_err = "ERR_TOO_MANY_TIMERS\n";
                                            break;
                                        }
                                        if (parse_timerfd_fdinfo(d->d_name, &timers[timerfd_cnt]) < 0) {
                                            fd_err = "ERR_TIMERFD_PARSE\n";
                                            break;
                                        }
                                        tm_idx = (int32_t)timerfd_cnt++;
                                        oid = vofd_get(gfd);
                                    }
                                    if (is_tree_member && oid > 0ULL && tree_register_ofd(oid, my_proc_seq) < 0) {
                                        fd_err = "ERR_TOO_MANY_OFDS\n";
                                        break;
                                    }
                                    long fl = svc2(__NR_fcntl, gfd, F_GETFL);
                                    long fdfl = svc2(__NR_fcntl, gfd, F_GETFD);
                                    uint32_t fidx = fd_cnt++;
                                    fd_ofd_ids[fidx] = oid;
                                    struct ckpt_fd_desc *ent = &fds[fidx];
                                    k_memset(ent, 0, sizeof(*ent));
                                    ent->fd = gfd;
                                    ent->open_flags = (int32_t)(fl >= 0 ? fl : 0);
                                    ent->fd_flags = (int32_t)(fdfl >= 0 ? fdfl : 0);
                                    ent->kind = CKPT_FD_TIMERFD;
                                    ent->pipe_idx = tm_idx;
                                }
                            }
                        }
                    }
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, dfd);
    }
    for (uint32_t h = 0; h < hold_cnt; h++) {
        if (hold_gfds[h] >= 0) {
            int avail = 0;
            if (svc3(__NR_ioctl, hold_gfds[h], FIONREAD, (long)&avail) == 0 && avail > 0) {
                if ((uint32_t)avail > MAX_VWAKE_REPLAY_RX) {
                    hold_rx_overflow = 1;
                    break;
                }
                holds[h].replay_rx_len = (uint32_t)avail;
            }
        }
    }
    if (fd_err || fd_overflow || memfd_overflow || hold_rx_overflow) {
        if (err_status_out) {
            *err_status_out = fd_err ? fd_err
                                     : (hold_rx_overflow ? "ERR_HOLD_RX_TOO_LARGE\n"
                                                         : (memfd_overflow ? "ERR_MEMFD_TOO_LARGE\n" : "ERR_TOO_MANY_FDS\n"));
        }
        return -1;
    }

    for (uint32_t p = 0; p < pipe_cnt; p++) {
        if (!is_tree_member && pipe_rd_fd[p] < 0) {
            if (err_status_out) *err_status_out = "ERR_PIPE_READ\n";
            return -1;
        }
        if (pipe_rd_fd[p] >= 0) {
            int avail = 0;
            if (svc3(__NR_ioctl, pipe_rd_fd[p], FIONREAD, (long)&avail) < 0 || avail < 0) {
                if (err_status_out) *err_status_out = "ERR_PIPE_IO\n";
                return -1;
            }
            if (avail > MAX_PIPE_BUF) {
                if (err_status_out) *err_status_out = "ERR_PIPE_TOO_LARGE\n";
                return -1;
            }
            if (avail > 0) {
                int owner = is_tree_member ? tree_claim_pipe_owner(pipes[p].pipe_ino) : 1;
                if (owner < 0) {
                    if (err_status_out) *err_status_out = "ERR_TOO_MANY_PIPES\n";
                    return -1;
                }
                if (owner) pipes[p].data_bytes = (uint32_t)avail;
            }
        }
    }

    for (uint32_t s = 0; s < spair_cnt; s++) {
        if (spair_src_fd[s] >= 0) {
            int avail = 0;
            if (svc3(__NR_ioctl, spair_src_fd[s], FIONREAD, (long)&avail) < 0 || avail < 0) {
                if (err_status_out) {
                    *err_status_out = (spairs[s].type != SOCK_STREAM)
                        ? "ERR_SPAIR_DGRAM_QUEUED\n" : "ERR_PIPE_IO\n";
                }
                return -1;
            }
            if (spairs[s].type != SOCK_STREAM) {
                if (avail > 0) {
                    if (err_status_out) *err_status_out = "ERR_SPAIR_DGRAM_QUEUED\n";
                    return -1;
                }
                continue;
            }
            if (avail > MAX_PIPE_BUF) {
                if (err_status_out) *err_status_out = "ERR_PIPE_TOO_LARGE\n";
                return -1;
            }
            if (avail > 0) {
                int owner = is_tree_member ? tree_claim_spair_owner(spairs[s].pair_id, spairs[s].end_idx) : 1;
                if (owner < 0) {
                    if (err_status_out) *err_status_out = "ERR_TOO_MANY_SOCKS\n";
                    return -1;
                }
                if (owner) spairs[s].data_bytes = (uint32_t)avail;
            }
        }
    }

    // 6. Populate checkpoint header + v7 extension header + Lab Exp #1 vtid table
    static struct ckpt_header hdr;
    static struct ckpt_v7_ext v7_ext;
    static struct ckpt_vtid_desc vtids[MAX_CKPT_THREADS];
    k_memset(&hdr, 0, sizeof(hdr));
    k_memset(&v7_ext, 0, sizeof(v7_ext));
    for (uint32_t t = 0; t < thread_cnt; t++) {
        int32_t vt = 0;
        uint64_t ctid = 0;
        (void)vtid_lookup_by_host_for_ckpt((int32_t)g_ckpt_threads[t].orig_tid, &vt, &ctid);
        vtids[t].vtid = vt;
        vtids[t].is_main = g_ckpt_threads[t].is_main;
        vtids[t].clear_child_tid = ctid;
    }
    hdr.magic = VROOT_CKPT_MAGIC;
    hdr.version = VROOT_CKPT_VERSION;
    hdr.thread_count = thread_cnt;
    hdr.vma_count = vma_cnt;
    hdr.island_count = isl_cnt;
    hdr.fd_count = fd_cnt;
    hdr.pipe_count = pipe_cnt;
    hdr.sock_count = sock_cnt;
    hdr.epoll_count = epoll_cnt;
    v7_ext.sigact_count = sigact_cnt;
    v7_ext.timerfd_count = timerfd_cnt;
    v7_ext.memfd_count = memfd_cnt;
    v7_ext.vtid_count = thread_cnt;
    v7_ext.hold_count = hold_cnt;
    v7_ext.spair_count = (uint16_t)spair_cnt;
    v7_ext.shmanon_count = (uint16_t)shma_cnt;
    v7_ext.flags = (gpu_tbl ? CKPT_V7_HAS_GPU_TABLE : 0U) |
                   (fd_cnt > 0U ? CKPT_V7_HAS_FD_OFD : 0U) |
                   (thread_cnt > 0U ? CKPT_V7_HAS_ALTSTACK : 0U) |
                   (shfile_cnt > 0U ? CKPT_V7_HAS_SHFILES : 0U);

    hdr.virt_uid = __atomic_load_n(&g_virt_uid, __ATOMIC_RELAXED);
    hdr.virt_euid = __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    hdr.virt_suid = __atomic_load_n(&g_virt_suid, __ATOMIC_RELAXED);
    hdr.virt_gid = __atomic_load_n(&g_virt_gid, __ATOMIC_RELAXED);
    hdr.virt_egid = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    hdr.virt_sgid = __atomic_load_n(&g_virt_sgid, __ATOMIC_RELAXED);
    k_strlcpy(hdr.current_exe, g_current_exe, sizeof(hdr.current_exe));
    static char host_cwd[MAX_PATH];
    if (svc2(__NR_getcwd, (long)host_cwd, sizeof(host_cwd)) > 0) {
        host_to_guest(host_cwd, hdr.cwd_guest, sizeof(hdr.cwd_guest));
    } else {
        k_strlcpy(hdr.cwd_guest, "/", sizeof(hdr.cwd_guest));
    }
    if (g_vstate) k_strlcpy(hdr.hostname, g_vstate->hostname, sizeof(hdr.hostname));

    // 7. Write Header + v7_ext + Core Tables + v7 Extension Tables (vtids -> spairs -> shmanons -> holds -> gpu_table) +
    //    Non-VMA Payloads (pipe -> memfd -> spair -> hold RX) + Raw VMA Pages!
    int ok = 1;
    const char *write_err = "ERR_WRITE\n";
    uint64_t bw = 0;
    if (sink_write_all(out_fd, via_xfer, &hdr, sizeof(hdr), &bw) < 0) ok = 0;
    if (ok && sink_write_all(out_fd, via_xfer, &v7_ext, sizeof(v7_ext), &bw) < 0) ok = 0;
    if (ok && sink_write_all(out_fd, via_xfer, g_ckpt_threads, (size_t)thread_cnt * sizeof(g_ckpt_threads[0]), &bw) < 0) ok = 0;
    if (ok && pipe_cnt > 0 && sink_write_all(out_fd, via_xfer, pipes, pipe_cnt * sizeof(pipes[0]), &bw) < 0) ok = 0;
    if (ok && sock_cnt > 0 && sink_write_all(out_fd, via_xfer, socks, sock_cnt * sizeof(socks[0]), &bw) < 0) ok = 0;
    if (ok && epoll_cnt > 0 && sink_write_all(out_fd, via_xfer, epolls, epoll_cnt * sizeof(epolls[0]), &bw) < 0) ok = 0;
    if (ok && fd_cnt > 0 && sink_write_all(out_fd, via_xfer, fds, fd_cnt * sizeof(fds[0]), &bw) < 0) ok = 0;
    if (ok && vma_cnt > 0 && sink_write_all(out_fd, via_xfer, vmas, vma_cnt * sizeof(vmas[0]), &bw) < 0) ok = 0;
    if (ok && sigact_cnt > 0 && sink_write_all(out_fd, via_xfer, sigacts, sigact_cnt * sizeof(sigacts[0]), &bw) < 0) ok = 0;
    if (ok && timerfd_cnt > 0 && sink_write_all(out_fd, via_xfer, timers, timerfd_cnt * sizeof(timers[0]), &bw) < 0) ok = 0;
    if (ok && memfd_cnt > 0 && sink_write_all(out_fd, via_xfer, memfds, memfd_cnt * sizeof(memfds[0]), &bw) < 0) ok = 0;
    if (ok && v7_ext.vtid_count > 0 && sink_write_all(out_fd, via_xfer, vtids, (size_t)v7_ext.vtid_count * sizeof(vtids[0]), &bw) < 0) ok = 0;
    if (ok && spair_cnt > 0 && sink_write_all(out_fd, via_xfer, spairs, spair_cnt * sizeof(spairs[0]), &bw) < 0) ok = 0;
    if (ok && shma_cnt > 0 && sink_write_all(out_fd, via_xfer, shmanons, shma_cnt * sizeof(shmanons[0]), &bw) < 0) ok = 0;
    if (ok && hold_cnt > 0 && sink_write_all(out_fd, via_xfer, holds, hold_cnt * sizeof(holds[0]), &bw) < 0) ok = 0;
    if (ok && gpu_tbl) {
        uint64_t gtbl_u64 = (uint64_t)(uintptr_t)gpu_tbl;
        if (sink_write_all(out_fd, via_xfer, &gtbl_u64, sizeof(gtbl_u64), &bw) < 0) ok = 0;
    }
    if (ok && fd_cnt > 0U) {
        if (sink_write_all(out_fd, via_xfer, fd_ofd_ids, (size_t)fd_cnt * sizeof(fd_ofd_ids[0]), &bw) < 0) ok = 0;
    }
    if (ok && thread_cnt > 0U) {
        if (sink_write_all(out_fd, via_xfer, g_ckpt_altstacks, (size_t)thread_cnt * sizeof(g_ckpt_altstacks[0]), &bw) < 0) ok = 0;
    }
    if (ok && shfile_cnt > 0U) {
        if (sink_write_all(out_fd, via_xfer, &shfile_cnt, sizeof(shfile_cnt), &bw) < 0) ok = 0;
        if (ok && sink_write_all(out_fd, via_xfer, shfiles, (size_t)shfile_cnt * sizeof(shfiles[0]), &bw) < 0) ok = 0;
    }

    for (uint32_t p = 0; ok && p < pipe_cnt; p++) {
        uint32_t nb = pipes[p].data_bytes;
        if (nb == 0) continue;
        if (pipe_rd_fd[p] < 0) {
            ok = 0;
            write_err = "ERR_PIPE_READ\n";
            break;
        }
        size_t got = peek_pipe_nondestructive(pipe_rd_fd[p], pipe_wr_fd[p], g_pipe_scratch, nb);
        if (got != nb) {
            ok = 0;
            write_err = "ERR_PIPE_READ\n";
            break;
        }
        if (sink_write_all(out_fd, via_xfer, g_pipe_scratch, nb, &bw) < 0) ok = 0;
    }

    for (uint32_t m = 0; ok && m < memfd_cnt; m++) {
        uint32_t rem = memfds[m].data_bytes;
        uint64_t moff = 0;
        int sfd = memfd_src_fd[m];
        int alt_fd = -1;
        while (ok && rem > 0) {
            size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
            long r = svc4(__NR_pread64, (alt_fd >= 0 ? alt_fd : sfd), (long)g_pipe_scratch, (long)chunk, (long)moff);
            if (r == -EINTR) continue;
            if ((r == -EBADF || r == -EACCES) && alt_fd < 0) {
                char pfd[64], fnb[16];
                k_utoa((unsigned long)(unsigned int)sfd, fnb);
                k_strlcpy(pfd, "/proc/self/fd/", sizeof(pfd));
                k_strlcpy(pfd + 14, fnb, sizeof(pfd) - 14);
                alt_fd = (int)svc4(__NR_openat, AT_FDCWD, (long)pfd, O_RDONLY | O_CLOEXEC, 0);
                if (alt_fd >= 0) continue;
            }
            if (r <= 0) {
                ok = 0;
                write_err = "ERR_MEMFD_READ\n";
                break;
            }
            if (sink_write_all(out_fd, via_xfer, g_pipe_scratch, (size_t)r, &bw) < 0) { ok = 0; break; }
            moff += (uint64_t)r;
            rem -= (uint32_t)r;
        }
        if (alt_fd >= 0) svc1(__NR_close, alt_fd);
    }

    for (uint32_t s = 0; ok && s < spair_cnt; s++) {
        uint32_t nb = spairs[s].data_bytes;
        if (nb == 0) continue;
        long pk = svc6(__NR_recvfrom, spair_src_fd[s], (long)g_pipe_scratch, (long)nb,
                       MSG_PEEK | MSG_DONTWAIT, 0, 0);
        if (pk != (long)nb) {
            ok = 0;
            write_err = "ERR_SPAIR_PEEK\n";
            break;
        }
        if (sink_write_all(out_fd, via_xfer, g_pipe_scratch, nb, &bw) < 0) ok = 0;
    }

    // Peek & serialize unread guest TCP RX bytes non-destructively via recv(MSG_PEEK)
    for (uint32_t h = 0; ok && h < hold_cnt; h++) {
        uint32_t rlen = holds[h].replay_rx_len;
        if (rlen == 0) continue;
        long pk = svc6(__NR_recvfrom, hold_gfds[h], (long)g_pipe_scratch, (long)rlen,
                       MSG_PEEK | MSG_DONTWAIT, 0, 0);
        if (pk != (long)rlen) {
            ok = 0;
            break;
        }
        if (sink_write_all(out_fd, via_xfer, g_pipe_scratch, (size_t)rlen, &bw) < 0) {
            ok = 0;
            break;
        }
    }

    static uint8_t zero_page[65536];
    int probe_p[2] = { -1, -1 };
    if (via_xfer && svc2(__NR_pipe2, (long)probe_p, O_CLOEXEC | O_NONBLOCK) < 0) {
        ok = 0;
    }
    for (uint32_t i = 0; ok && i < vma_cnt; i++) {
        if (vmas[i].data_bytes == 0) continue;
        uint64_t rem = vmas[i].data_bytes;
        uintptr_t addr = (uintptr_t)vmas[i].start;
        while (rem > 0) {
            if (via_xfer) {
                size_t chunk = (rem > 32768) ? 32768 : (size_t)rem;
                long pw = svc3(__NR_write, probe_p[1], (long)addr, (long)chunk);
                if (pw > 0) {
                    long rd = svc3(__NR_read, probe_p[0], (long)g_pipe_scratch, pw);
                    if (rd != pw || tree_xfer_write_all(g_pipe_scratch, (size_t)rd) < 0) { ok = 0; break; }
                    bw += (uint64_t)rd;
                    addr += (uintptr_t)pw;
                    rem -= (uint64_t)pw;
                } else if (pw == -EINTR) {
                    continue;
                } else {
                    size_t pg = (rem > g_page_size) ? g_page_size : (size_t)rem;
                    long pw1 = svc3(__NR_write, probe_p[1], (long)addr, (long)pg);
                    if (pw1 <= 0) {
                        if (sink_write_all(out_fd, 1, zero_page, pg, &bw) < 0) { ok = 0; break; }
                    } else {
                        long rd1 = svc3(__NR_read, probe_p[0], (long)g_pipe_scratch, pw1);
                        if (rd1 != pw1 || sink_write_all(out_fd, 1, g_pipe_scratch, (size_t)rd1, &bw) < 0) {
                            ok = 0;
                            break;
                        }
                        if ((size_t)pw1 < pg) {
                            if (sink_write_all(out_fd, 1, zero_page, pg - (size_t)pw1, &bw) < 0) { ok = 0; break; }
                        }
                    }
                    addr += pg;
                    rem -= pg;
                }
            } else {
                size_t chunk = (rem > 65536) ? 65536 : (size_t)rem;
                long wr = svc3(__NR_write, out_fd, (long)addr, (long)chunk);
                if (wr > 0) {
                    addr += (uintptr_t)wr;
                    rem -= (uint64_t)wr;
                    bw += (uint64_t)wr;
                } else if (wr == -EINTR) {
                    continue;
                } else {
                    size_t pg = (rem > g_page_size) ? g_page_size : (size_t)rem;
                    long pw = svc3(__NR_write, out_fd, (long)addr, (long)pg);
                    if (pw <= 0) {
                        if (write_all_svc(out_fd, zero_page, pg) < 0) { ok = 0; break; }
                        bw += (uint64_t)pg;
                    } else {
                        bw += (uint64_t)pw;
                        if ((size_t)pw < pg) {
                            if (write_all_svc(out_fd, zero_page, pg - (size_t)pw) < 0) { ok = 0; break; }
                            bw += (uint64_t)(pg - (size_t)pw);
                        }
                    }
                    addr += pg;
                    rem -= pg;
                }
            }
        }
    }
    if (probe_p[0] >= 0) svc1(__NR_close, probe_p[0]);
    if (probe_p[1] >= 0) svc1(__NR_close, probe_p[1]);

    if (bytes_written_out) *bytes_written_out = bw;
    if (!ok && err_status_out) *err_status_out = write_err;
    if (st_out) {
        st_out->vma_cnt = vma_cnt;
        st_out->isl_cnt = isl_cnt;
        st_out->fd_cnt = fd_cnt;
        st_out->pipe_cnt = pipe_cnt;
        st_out->sock_cnt = sock_cnt;
        st_out->epoll_cnt = epoll_cnt;
        st_out->sigact_cnt = sigact_cnt;
        st_out->timerfd_cnt = timerfd_cnt;
        st_out->memfd_cnt = memfd_cnt;
        st_out->spair_cnt = spair_cnt;
        st_out->shma_cnt = shma_cnt;
        st_out->hold_cnt = hold_cnt;
        st_out->thread_cnt = thread_cnt;
    }
    return ok ? 0 : -1;
}

static __attribute__((noinline)) int stamp_file_crc32(int out_fd, uint64_t crc_off) {
    uint32_t crc = 0xFFFFFFFFu;
    static uint8_t cb[65536];
    uint64_t foff = 0;
    for (;;) {
        long r = svc4(__NR_pread64, out_fd, (long)cb, (long)sizeof(cb), (long)foff);
        if (r < 0) return -1;
        if (r == 0) break;
        size_t zs = 0, zn = 0;
        if (foff <= crc_off) {
            if (foff + (uint64_t)r > crc_off) {
                zs = (size_t)(crc_off - foff);
                uint64_t avail = (uint64_t)r - zs;
                zn = (avail < 4) ? (size_t)avail : 4;
            }
        } else if (foff < crc_off + 4ULL) {
            uint64_t avail = (crc_off + 4ULL) - foff;
            zn = (avail < (uint64_t)r) ? (size_t)avail : (size_t)r;
        }
        for (size_t z = 0; z < zn; z++) cb[zs + z] = 0;
        crc = ckpt_crc32_update(crc, cb, (size_t)r);
        foff += (uint64_t)r;
    }
    uint32_t final_crc = crc ^ 0xFFFFFFFFu;
    if (svc4(__NR_pwrite64, out_fd, (long)&final_crc, 4, (long)crc_off) != 4) return -1;
    return 0;
}

static __attribute__((noinline)) void tree_checkpoint_child(ucontext_t *uc, int32_t my_vpid, uint64_t ep) {
    g_last_tree_epoch = ep;
    if (g_host_vma_overflow || vseccomp_active()) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_vstate->tree.failed_procs, 1, __ATOMIC_ACQ_REL);
        return;
    }
    int32_t tcnt = 0;
    if (mt_quiesce_own_threads(uc, &tcnt) != 0) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_vstate->tree.failed_procs, 1, __ATOMIC_ACQ_REL);
        return;
    }
    __atomic_fetch_add(&g_vstate->tree.parked_procs, 1, __ATOMIC_ACQ_REL);

    for (;;) {
        int32_t ph = __atomic_load_n(&g_vstate->tree.phase, __ATOMIC_ACQUIRE);
        if (ph == PTREE_RELEASE || ph == PTREE_IDLE) break;
        if (__atomic_load_n(&g_vstate->tree.ckpt_epoch, __ATOMIC_ACQUIRE) != ep) break;
        if (g_vstate->init_pid > 0 && svc2(__NR_kill, (long)g_vstate->init_pid, 0) == -ESRCH) break;
        if (__atomic_load_n(&g_vstate->tree.active_dump_vpid, __ATOMIC_ACQUIRE) == my_vpid) {
            uint64_t bw = 0;
            struct ckpt_dump_stats ds;
            const char *es = NULL;
            uint32_t hc = __atomic_load_n(&g_vstate->tree.hold_hint_cnt, __ATOMIC_ACQUIRE);
            if (hc > MAX_CKPT_HOLDS) hc = MAX_CKPT_HOLDS;
            int drc = dump_proc_v6_to_sink(-1, 1, 1, (uint32_t)tcnt, NULL, -1,
                                           hc > 0 ? (const struct vwake_hold_hint *)g_vstate->tree.hold_hints : NULL,
                                           hc, &bw, &ds, &es);
            int empty_ok = 0;
            for (int w = 0; w < 50000; w++) {
                if (__atomic_load_n(&g_vstate->tree.xfer_state, __ATOMIC_ACQUIRE) == XFER_EMPTY) {
                    empty_ok = 1;
                    break;
                }
                if (__atomic_load_n(&g_vstate->tree.phase, __ATOMIC_ACQUIRE) != PTREE_FREEZE) break;
                if (__atomic_load_n(&g_vstate->tree.ckpt_epoch, __ATOMIC_ACQUIRE) != ep) break;
                svc1(__NR_sched_yield, 0);
                if ((w & 15) == 15) ckpt_pause_us(50);
            }
            if (drc == 0 && !empty_ok) drc = -EPIPE;
            g_vstate->tree.xfer_len = 0;
            if (drc == 0) {
                __atomic_store_n(&g_vstate->tree.xfer_total_bytes, bw, __ATOMIC_RELEASE);
            } else {
                const char *src_es = (es && es[0]) ? es : "ERR_WRITE\n";
                k_strlcpy((char *)g_vstate->tree.xfer_err_status, src_es,
                          sizeof(g_vstate->tree.xfer_err_status));
            }
            uint32_t xst = (drc == 0) ? XFER_EOF : ((drc == -EAGAIN) ? XFER_RETRY : XFER_ERR);
            __atomic_store_n(&g_vstate->tree.xfer_state, xst, __ATOMIC_RELEASE);
            if (drc != 0 && drc != -EAGAIN) __atomic_fetch_add(&g_vstate->tree.failed_procs, 1, __ATOMIC_ACQ_REL);
            __atomic_fetch_add(&g_vstate->tree.dumped_procs, 1, __ATOMIC_ACQ_REL);
            __atomic_store_n(&g_vstate->tree.active_dump_vpid, 0, __ATOMIC_RELEASE);
        }
        svc1(__NR_sched_yield, 0);
        ckpt_pause_us(50);
    }

    mt_release_and_reset(MT_RELEASE);
    __atomic_fetch_add(&g_vstate->tree.released_procs, 1, __ATOMIC_ACQ_REL);
}

static __attribute__((noinline)) void perform_live_checkpoint_coord(ucontext_t *uc) {
    if (!g_ckpt_ctl_path[0]) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
        return;
    }
    if (g_host_vma_overflow) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
        write_ctl_status("ERR_HOST_VMAS\n");
        return;
    }
    if (vseccomp_active()) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
        write_ctl_status("ERR_VSECCOMP\n");
        return;
    }

    int32_t tcnt = 0;
    int qrc = mt_quiesce_own_threads(uc, &tcnt);
    if (qrc != 0) {
        __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
        write_ctl_status((qrc == -EAGAIN) ? "RETRY\n" : "ERR_THREADS\n");
        return;
    }

    // 2. Read target checkpoint output file path (+ optional HOLD / GPU_HOLD / STAY_FROZEN / VW_HOLD hints) from control file
    static char out_path[MAX_PATH];
    static struct vwake_hold_hint hold_hints[MAX_CKPT_HOLDS];
    static int stay_frozen = 0;
    int hold_after_dump = 0;
    int want_gpu_hold = 0;
    int hold_fd = -1;
    uint32_t hold_hint_cnt = 0;
    stay_frozen = 0;
    int ctl_rc = parse_ckpt_ctl_with_holds(out_path, sizeof(out_path),
                                           hold_hints, MAX_CKPT_HOLDS, &hold_hint_cnt,
                                           &stay_frozen, &hold_after_dump, &hold_fd,
                                           &want_gpu_hold);
    if (ctl_rc < 0) {
        if (hold_fd >= 0) svc1(__NR_close, hold_fd);
        mt_release_and_reset(MT_RELEASE);
        if (ctl_rc == -3) return;
        write_ctl_status((ctl_rc == -1) ? "ERR_NO_CTL\n" : "ERR_EMPTY_CTL\n");
        return;
    }

    // Check if there are multiple live processes in this container tree
    static struct vpid_entry tree_procs[MAX_VPIDS];
    static struct vpid_entry tree_procs_chk[MAX_VPIDS];
    int tree_cnt = 0;
    if (g_vstate && g_vstate->init_pid > 0) {
        tree_cnt = vpid_snapshot_tree(tree_procs, MAX_VPIDS);
        if (tree_cnt >= 2) {
            __atomic_store_n(&g_vstate->tree.freeze_in_progress, 1, __ATOMIC_RELEASE);
            ckpt_pause_us(2000);
            tree_cnt = vpid_snapshot_tree(tree_procs, MAX_VPIDS);
            int stable = 0;
            for (int tries = 0; tries < 5 && tree_cnt >= 2 && !stable; tries++) {
                ckpt_pause_us(3000);
                int c2 = vpid_snapshot_tree(tree_procs_chk, MAX_VPIDS);
                int same = (c2 == tree_cnt);
                for (int si = 0; same && si < c2; si++) {
                    if (tree_procs[si].vpid != tree_procs_chk[si].vpid ||
                        tree_procs[si].host_pid != tree_procs_chk[si].host_pid) {
                        same = 0;
                    }
                }
                if (same) {
                    stable = 1;
                    break;
                }
                tree_cnt = c2;
                k_memcpy(tree_procs, tree_procs_chk, (size_t)c2 * sizeof(tree_procs[0]));
            }
            if (tree_cnt >= 2 && !stable) {
                __atomic_store_n(&g_vstate->tree.freeze_in_progress, 0, __ATOMIC_RELEASE);
                if (hold_fd >= 0) svc1(__NR_close, hold_fd);
                mt_release_and_reset(MT_ABORT);
                write_ctl_status("RETRY\n");
                return;
            }
            if (tree_cnt > MAX_CKPT_PROCS) {
                __atomic_store_n(&g_vstate->tree.freeze_in_progress, 0, __ATOMIC_RELEASE);
                if (hold_fd >= 0) svc1(__NR_close, hold_fd);
                mt_release_and_reset(MT_RELEASE);
                write_ctl_status("ERR_TOO_MANY_PROCS\n");
                return;
            }
        }
    }

    if (tree_cnt < 2) {
        if (g_vstate) __atomic_store_n(&g_vstate->tree.freeze_in_progress, 0, __ATOMIC_RELEASE);
        int out_fd = (int)svc_ckpt_open(out_path, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out_fd < 0) {
            if (hold_fd >= 0) svc1(__NR_close, hold_fd);
            mt_release_and_reset(MT_RELEASE);
            write_ctl_status("ERR_OPEN_OUT\n");
            return;
        }
        static struct ckpt_dump_stats ds;
        uint64_t bw = 0;
        const char *es = "ERR_WRITE\n";
        int drc = dump_proc_v6_to_sink(out_fd, 0, 0, (uint32_t)tcnt, out_path, hold_fd,
                                       hold_hints, hold_hint_cnt, &bw, &ds, &es);
        int ok = (drc == 0 && stamp_file_crc32(out_fd, (uint64_t)VROOT_CKPT_CRC_OFF) == 0);
        svc1(__NR_close, out_fd);
        if (ok) {
            if (want_gpu_hold) {
                uint64_t drain_mask = (1ULL << (VROOT_CKPT_SIG - 1));
                struct ckpt_timespec zts = {0, 0};
                while (svc4(__NR_rt_sigtimedwait, (long)&drain_mask, 0, (long)&zts, 8) > 0) {}
            }
            char msg[240], nb[32];
            k_strlcpy(msg, "OK vmas=", sizeof(msg));
            k_utoa(ds.vma_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " islands=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.isl_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " fds=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.fd_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " pipes=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.pipe_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " socks=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.sock_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " epolls=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.epoll_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " sigs=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.sigact_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " timers=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.timerfd_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " memfds=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.memfd_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            k_strlcpy(msg + k_strlen(msg), " threads=", sizeof(msg) - k_strlen(msg));
            k_utoa(ds.thread_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
            if (hold_after_dump && hold_fd >= 0) {
                k_strlcpy(msg + k_strlen(msg), " held=1", sizeof(msg) - k_strlen(msg));
            }
            k_strlcpy(msg + k_strlen(msg), "\n", sizeof(msg) - k_strlen(msg));
            write_ctl_status(msg);
            if (want_gpu_hold) {
                ckpt_wait_gpu_hold_release();
            }
            if (hold_after_dump && hold_fd >= 0) {
                ckpt_wait_hold_release(hold_fd);
            } else if (stay_frozen) {
                for (int sw = 0; sw < 1500; sw++) {
                    ckpt_pause_us(10000);
                }
            }
        } else {
            if (out_path[0]) (void)svc3(__NR_unlinkat, AT_FDCWD, (long)out_path, 0);
            write_ctl_status(es);
        }
        if (hold_fd >= 0) svc1(__NR_close, hold_fd);
        mt_release_and_reset((!ok && (drc == -EAGAIN || (es && k_strncmp(es, "RETRY", 5) == 0))) ? MT_ABORT : MT_RELEASE);
        return;
    }

    // --- Multi-Process Tree Freeze -> Ordered Serialization -> Atomic CRC32 ---
    (void)__atomic_add_fetch(&g_vstate->tree.ckpt_epoch, 1ULL, __ATOMIC_ACQ_REL);
    g_vstate->tree.expected_procs = (uint32_t)(tree_cnt - 1);
    g_vstate->tree.parked_procs = 0;
    g_vstate->tree.dumped_procs = 0;
    g_vstate->tree.failed_procs = 0;
    g_vstate->tree.released_procs = 0;
    g_vstate->tree.active_dump_vpid = 0;
    g_vstate->tree.seen_pipe_cnt = 0;
    g_vstate->tree.seen_spair_cnt = 0;
    g_vstate->tree.seen_shma_cnt = 0;
    g_vstate->tree.seen_uniq_pipe_cnt = 0;
    g_vstate->tree.seen_uniq_spair_cnt = 0;
    g_vstate->tree.seen_uniq_shma_cnt = 0;
    g_vstate->tree.seen_uniq_sock_cnt = 0;
    g_vstate->tree.seen_ofd_track_cnt = 0;
    g_vstate->tree.seen_shared_ofd_cnt = 0;
    g_vstate->tree.xfer_total_bytes = 0;
    g_vstate->tree.hold_hint_cnt = (hold_hint_cnt <= MAX_CKPT_HOLDS) ? hold_hint_cnt : MAX_CKPT_HOLDS;
    if (g_vstate->tree.hold_hint_cnt > 0) {
        k_memcpy(g_vstate->tree.hold_hints, hold_hints,
                 (size_t)g_vstate->tree.hold_hint_cnt * sizeof(g_vstate->tree.hold_hints[0]));
    }
    g_vstate->tree.xfer_len = 0;
    __atomic_store_n(&g_vstate->tree.xfer_state, XFER_EMPTY, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vstate->tree.phase, PTREE_FREEZE, __ATOMIC_RELEASE);

    int park_ok = 1;
    for (int k = 1; k < tree_cnt; k++) {
        if (svc2(__NR_kill, (long)tree_procs[k].host_pid, VROOT_CKPT_SIG) < 0) {
            park_ok = 0;
            break;
        }
    }
    if (park_ok) {
        int dead = 0;
        for (int w = 0; w < 60000; w++) {
            if (__atomic_load_n(&g_vstate->tree.failed_procs, __ATOMIC_ACQUIRE) > 0) { park_ok = 0; break; }
            if (__atomic_load_n(&g_vstate->tree.parked_procs, __ATOMIC_ACQUIRE) >= g_vstate->tree.expected_procs) break;
            if ((w & 255) == 255) {
                for (int k = 1; k < tree_cnt; k++) {
                    if (svc2(__NR_kill, (long)tree_procs[k].host_pid, 0) == -ESRCH ||
                        vpid_host_is_zombie(tree_procs[k].host_pid)) {
                        dead = 1;
                        break;
                    }
                }
                if (dead) { park_ok = 0; break; }
            }
            svc1(__NR_sched_yield, 0);
            ckpt_pause_us(50);
        }
        if (__atomic_load_n(&g_vstate->tree.parked_procs, __ATOMIC_ACQUIRE) < g_vstate->tree.expected_procs) park_ok = 0;
    }

    if (!park_ok) {
        __atomic_store_n(&g_vstate->tree.phase, PTREE_RELEASE, __ATOMIC_RELEASE);
        for (int w = 0; w < 20000 && __atomic_load_n(&g_vstate->tree.released_procs, __ATOMIC_ACQUIRE) <
             __atomic_load_n(&g_vstate->tree.parked_procs, __ATOMIC_ACQUIRE); w++) {
            svc1(__NR_sched_yield, 0);
            ckpt_pause_us(50);
        }
        __atomic_store_n(&g_vstate->tree.phase, PTREE_IDLE, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.freeze_in_progress, 0, __ATOMIC_RELEASE);
        if (hold_fd >= 0) svc1(__NR_close, hold_fd);
        mt_release_and_reset(MT_ABORT);
        write_ctl_status("RETRY\n");
        return;
    }

    int out_fd = (int)svc_ckpt_open(out_path, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        __atomic_store_n(&g_vstate->tree.phase, PTREE_RELEASE, __ATOMIC_RELEASE);
        for (int w = 0; w < 20000 && __atomic_load_n(&g_vstate->tree.released_procs, __ATOMIC_ACQUIRE) <
             g_vstate->tree.expected_procs; w++) {
            svc1(__NR_sched_yield, 0);
            ckpt_pause_us(50);
        }
        __atomic_store_n(&g_vstate->tree.phase, PTREE_IDLE, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.freeze_in_progress, 0, __ATOMIC_RELEASE);
        if (hold_fd >= 0) svc1(__NR_close, hold_fd);
        mt_release_and_reset(MT_RELEASE);
        write_ctl_status("ERR_OPEN_OUT\n");
        return;
    }

    static struct ckpt_mtree_header mt_hdr;
    static struct ckpt_mtree_proc_entry mt_procs[MAX_CKPT_PROCS];
    k_memset(&mt_hdr, 0, sizeof(mt_hdr));
    k_memset(mt_procs, 0, sizeof(mt_procs));
    mt_hdr.magic = VROOT_MTREE_MAGIC;
    mt_hdr.version = VROOT_CKPT_VERSION;
    mt_hdr.proc_count = (uint32_t)tree_cnt;
    mt_hdr.next_vpid = g_vstate->next_vpid;

    size_t pt_sz = (size_t)tree_cnt * sizeof(mt_procs[0]);
    int ok = (write_all_svc(out_fd, &mt_hdr, sizeof(mt_hdr)) == (long)sizeof(mt_hdr) &&
              write_all_svc(out_fd, mt_procs, pt_sz) == (long)pt_sz);
    uint64_t cur_off = (uint64_t)(sizeof(mt_hdr) + pt_sz);

    static struct ckpt_dump_stats ds0;
    k_memset(&ds0, 0, sizeof(ds0));
    const char *es = "ERR_WRITE\n";
    if (ok) {
        uint64_t bw = 0;
        mt_procs[0].vpid = tree_procs[0].vpid;
        mt_procs[0].parent_vpid = tree_procs[0].parent_vpid;
        mt_procs[0].pgid_vpid = tree_procs[0].pgid_vpid;
        mt_procs[0].sid_vpid = tree_procs[0].sid_vpid;
        mt_procs[0].flags = tree_procs[0].flags;
        mt_procs[0].img_off = cur_off;
        if (dump_proc_v6_to_sink(out_fd, 0, 1, (uint32_t)tcnt, out_path, hold_fd,
                                 hold_hints, hold_hint_cnt, &bw, &ds0, &es) != 0) ok = 0;
        mt_procs[0].img_size = bw;
        cur_off += bw;
    }

    for (int k = 1; ok && k < tree_cnt; k++) {
        mt_procs[k].vpid = tree_procs[k].vpid;
        mt_procs[k].parent_vpid = tree_procs[k].parent_vpid;
        mt_procs[k].pgid_vpid = tree_procs[k].pgid_vpid;
        mt_procs[k].sid_vpid = tree_procs[k].sid_vpid;
        mt_procs[k].flags = tree_procs[k].flags;
        mt_procs[k].img_off = cur_off;

        g_vstate->tree.xfer_len = 0;
        g_vstate->tree.xfer_err_status[0] = '\0';
        __atomic_store_n(&g_vstate->tree.xfer_total_bytes, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.xfer_state, XFER_EMPTY, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.active_dump_vpid, tree_procs[k].vpid, __ATOMIC_RELEASE);

        uint64_t cbw = 0;
        int done = 0;
        for (int w = 0; w < 100000 && !done; w++) {
            uint32_t st = __atomic_load_n(&g_vstate->tree.xfer_state, __ATOMIC_ACQUIRE);
            if (st == XFER_FULL) {
                uint32_t nb = g_vstate->tree.xfer_len;
                if (nb > TREE_XFER_BUF_SZ ||
                    write_all_svc(out_fd, (const void *)g_vstate->tree.xfer_buf, nb) < 0) {
                    ok = 0;
                    break;
                }
                cbw += nb;
                __atomic_store_n(&g_vstate->tree.xfer_state, XFER_EMPTY, __ATOMIC_RELEASE);
            } else if (st == XFER_EOF) {
                uint64_t exp_bytes = __atomic_load_n(&g_vstate->tree.xfer_total_bytes, __ATOMIC_ACQUIRE);
                if (cbw == 0 || cbw != exp_bytes) {
                    ok = 0;
                    es = "ERR_TRUNCATED_SLICE\n";
                    break;
                }
                done = 1;
            } else if (st == XFER_RETRY) {
                ok = 0;
                es = "RETRY\n";
                break;
            } else if (st == XFER_ERR) {
                if (g_vstate->tree.xfer_err_status[0]) es = (const char *)g_vstate->tree.xfer_err_status;
                ok = 0;
                break;
            } else {
                if ((w & 255) == 255 &&
                    svc2(__NR_kill, (long)tree_procs[k].host_pid, 0) == -ESRCH) {
                    ok = 0;
                    break;
                }
                svc1(__NR_sched_yield, 0);
                ckpt_pause_us(50);
            }
        }
        if (!done) ok = 0;
        mt_procs[k].img_size = cbw;
        cur_off += cbw;
    }

    if (ok) {
        if (svc4(__NR_pwrite64, out_fd, (long)&mt_hdr, sizeof(mt_hdr), 0) != (long)sizeof(mt_hdr) ||
            svc4(__NR_pwrite64, out_fd, (long)mt_procs, (long)pt_sz, (long)sizeof(mt_hdr)) != (long)pt_sz ||
            stamp_file_crc32(out_fd, (uint64_t)CKPT_MTREE_CRC_OFF) != 0) {
            ok = 0;
        }
    }
    svc1(__NR_close, out_fd);

    if (ok) {
        if (want_gpu_hold) {
            uint64_t drain_mask = (1ULL << (VROOT_CKPT_SIG - 1));
            struct ckpt_timespec zts = {0, 0};
            while (svc4(__NR_rt_sigtimedwait, (long)&drain_mask, 0, (long)&zts, 8) > 0) {}
        }
        char msg[240], nb[32];
        k_strlcpy(msg, "OK procs=", sizeof(msg));
        k_utoa((unsigned long)tree_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
        k_strlcpy(msg + k_strlen(msg), " vmas=", sizeof(msg) - k_strlen(msg));
        k_utoa(ds0.vma_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
        k_strlcpy(msg + k_strlen(msg), " threads=", sizeof(msg) - k_strlen(msg));
        k_utoa(ds0.thread_cnt, nb); k_strlcpy(msg + k_strlen(msg), nb, sizeof(msg) - k_strlen(msg));
        if (hold_after_dump && hold_fd >= 0) {
            k_strlcpy(msg + k_strlen(msg), " held=1", sizeof(msg) - k_strlen(msg));
        }
        k_strlcpy(msg + k_strlen(msg), "\n", sizeof(msg) - k_strlen(msg));
        write_ctl_status(msg);
        if (want_gpu_hold) {
            ckpt_wait_gpu_hold_release();
        }
        if (hold_after_dump && hold_fd >= 0) {
            ckpt_wait_hold_release(hold_fd);
        } else if (stay_frozen) {
            for (int sw = 0; sw < 1500; sw++) {
                ckpt_pause_us(10000);
            }
        }
    } else {
        if (out_path[0]) (void)svc3(__NR_unlinkat, AT_FDCWD, (long)out_path, 0);
        write_ctl_status(es);
    }
    if (hold_fd >= 0) svc1(__NR_close, hold_fd);

    __atomic_store_n(&g_vstate->tree.phase, PTREE_RELEASE, __ATOMIC_RELEASE);
    for (int w = 0; w < 40000 && __atomic_load_n(&g_vstate->tree.released_procs, __ATOMIC_ACQUIRE) <
         g_vstate->tree.expected_procs; w++) {
        svc1(__NR_sched_yield, 0);
        ckpt_pause_us(50);
    }
    __atomic_store_n(&g_vstate->tree.phase, PTREE_IDLE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vstate->tree.freeze_in_progress, 0, __ATOMIC_RELEASE);
    mt_release_and_reset((!ok && es && k_strncmp(es, "RETRY", 5) == 0) ? MT_ABORT : MT_RELEASE);
}

void __attribute__((noinline)) ckpt_tree_wait_freeze_at_clone(ucontext_t *uc) {
    // Rewind guest PC to `svc #0` so both live resume and post-restore cleanly re-execute clone().
    uc->uc_mcontext.pc -= 4;
    uint64_t cmask = 1ULL << (VROOT_CKPT_SIG - 1);
    uint64_t omask = 0;
    svc4(__NR_rt_sigprocmask, SIG_BLOCK, (long)&cmask, (long)&omask, 8);
    while (g_vstate && __atomic_load_n(&g_vstate->tree.freeze_in_progress, __ATOMIC_ACQUIRE)) {
        if (g_vstate->init_pid > 0 && svc2(__NR_kill, (long)g_vstate->init_pid, 0) == -ESRCH) break;
        if (g_vstate->init_pid > 0 && __atomic_load_n(&g_vstate->tree.phase, __ATOMIC_ACQUIRE) == PTREE_FREEZE) {
            pid_t my_vpid = vpid_from_host((pid_t)svc1(__NR_getpid, 0));
            uint64_t ep = __atomic_load_n(&g_vstate->tree.ckpt_epoch, __ATOMIC_ACQUIRE);
            if (my_vpid > 1 && ep != 0 && ep != g_last_tree_epoch) {
                int32_t exp0 = MT_IDLE;
                if (__atomic_compare_exchange_n(&g_mt_ckpt.phase, &exp0, MT_PREPARE,
                                                0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    tree_checkpoint_child(uc, my_vpid, ep);
                }
            }
        }
        ckpt_pause_us(500);
    }
    struct ckpt_timespec zts = { .tv_sec = 0, .tv_nsec = 0 };
    (void)svc4(__NR_rt_sigtimedwait, (long)&cmask, 0, (long)&zts, 8);
    svc4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&omask, 0, 8);
}

void vroot_ckpt_signal_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)uctx;
    volatile int stack_probe = 0;

    // Mode 1: Restore Path — per-thread EL1 rt_sigreturn atomically resurrects
    // ALL 31 GPRs, SP, PC, PSTATE, TPIDR_EL0, uc_sigmask, and 32 NEON registers!
    if (__atomic_load_n(&g_restore_pending, __ATOMIC_ACQUIRE) > 0) {
        int slot = resolve_restore_slot((uintptr_t)&stack_probe);
        if (slot >= 0 && slot < MAX_CKPT_THREADS &&
            __atomic_exchange_n(&g_restore_slot_armed[slot], 0, __ATOMIC_ACQ_REL)) {
            apply_desc_to_ucontext(&g_restore_threads[slot], uc);
            __atomic_fetch_sub(&g_restore_pending, 1, __ATOMIC_ACQ_REL);
            if (slot > 0) {
                __atomic_fetch_add(&g_restore_ready_cnt, 1, __ATOMIC_ACQ_REL);
                while (__atomic_load_n(&g_restore_go, __ATOMIC_ACQUIRE) == 0) {
                    (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
                }
                if (__atomic_load_n(&g_restore_go, __ATOMIC_ACQUIRE) != 1) {
                    svc1(__NR_exit_group, 125);
                }
            }
            return;
        }
    }

    // Mode 2: Live Checkpoint Dump Path (leader, tree child, or quiesced sibling)
    int32_t my_tid = (int32_t)svc1(__NR_gettid, 0);
    int32_t my_pid = (int32_t)svc1(__NR_getpid, 0);
    int is_self_tkill = (info && info->si_code == SI_TKILL && (int32_t)info->si_pid == my_pid);

    if (!is_self_tkill) {
        int is_child_proc = 0;
        pid_t my_vpid = 0;
        if (g_vstate && g_vstate->init_pid > 0) {
            my_vpid = vpid_from_host((pid_t)my_pid);
            if (my_pid != (int32_t)g_vstate->init_pid || my_vpid > 1) {
                is_child_proc = 1;
            }
        }
        if (is_child_proc) {
            if (my_vpid > 1 &&
                __atomic_load_n(&g_vstate->tree.phase, __ATOMIC_ACQUIRE) == PTREE_FREEZE) {
                uint64_t ep = __atomic_load_n(&g_vstate->tree.ckpt_epoch, __ATOMIC_ACQUIRE);
                if (ep != 0 && ep != g_last_tree_epoch) {
                    int32_t exp0 = MT_IDLE;
                    if (__atomic_compare_exchange_n(&g_mt_ckpt.phase, &exp0, MT_PREPARE,
                                                    0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        tree_checkpoint_child(uc, my_vpid, ep);
                    }
                }
            }
            return;
        }
        int32_t expected = MT_IDLE;
        if (__atomic_compare_exchange_n(&g_mt_ckpt.phase, &expected, MT_PREPARE,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            vroot_ckpt_call_on_stack(uc, (uintptr_t)(g_ckpt_coord_stack + CKPT_COORD_STACK_SZ - 16),
                                     perform_live_checkpoint_coord);
        } else if (expected == MT_DRAINING) {
            mt_try_drain_to_idle();
            expected = MT_IDLE;
            if (__atomic_compare_exchange_n(&g_mt_ckpt.phase, &expected, MT_PREPARE,
                                            0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                vroot_ckpt_call_on_stack(uc, (uintptr_t)(g_ckpt_coord_stack + CKPT_COORD_STACK_SZ - 16),
                                         perform_live_checkpoint_coord);
            } else {
                write_ctl_status("RETRY\n");
            }
        }
        return;
    }

    int32_t expected;
    while ((expected = __atomic_load_n(&g_mt_ckpt.phase, __ATOMIC_ACQUIRE)) == MT_PREPARE) {
        svc1(__NR_sched_yield, 0);
    }
    if (expected == MT_CAPTURE && my_tid != __atomic_load_n(&g_mt_ckpt.coord_tid, __ATOMIC_ACQUIRE)) {
        handle_sibling_capture(uc);
    }
}

static void __attribute__((noreturn, used)) restore_sibling_entry(int slot) {
    // Lab Exp #1: Register this newly cloned worker's vtid -> new_host_tid and re-arm its
    // kernel CLONE_CHILD_CLEARTID address BEFORE rt_sigreturn so pthread_join() never hangs!
    int vslot = -1;
    if (slot > 0 && (uint32_t)slot < g_restore_vtid_count) {
        int32_t new_htid = (int32_t)svc1(__NR_gettid, 0);
        vslot = vtid_restore_worker(g_restore_vtids[slot].vtid, new_htid, g_restore_vtids[slot].clear_child_tid);
        if (g_restore_vtids[slot].clear_child_tid != 0) {
            (void)svc1(__NR_set_tid_address, (long)g_restore_vtids[slot].clear_child_tid);
        }
    }
    if (vslot > 0 && slot > 0 && slot < MAX_CKPT_THREADS) {
        vtid_set_slot_altstack(vslot, g_restore_altstacks[slot].ss_sp,
                               g_restore_altstacks[slot].ss_size,
                               g_restore_altstacks[slot].ss_flags);
        g_restore_boot_ss[slot] = ((g_restore_altstacks[slot].ss_flags & SS_DISABLE) ||
                                   g_restore_altstacks[slot].ss_sp == 0)
            ? vtid_boot_altstack_for_slot(vslot) : 0;
    } else if (slot > 0 && slot < MAX_CKPT_THREADS) {
        g_restore_boot_ss[slot] = 0;
    }
    uint64_t unblock = (1ULL << (VROOT_CKPT_SIG - 1)) | (1ULL << (SIGSYS - 1));
    svc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock, 0, 8);
    stack_t dss = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
    (void)svc2(__NR_sigaltstack, (long)&dss, 0);
    long pid = svc1(__NR_getpid, 0);
    long tid = svc1(__NR_gettid, 0);
    svc3(__NR_tgkill, pid, tid, VROOT_CKPT_SIG);
    svc1(__NR_exit_group, 124);
    for (;;) {}
}

int ckpt_is_restore_stack_addr(uintptr_t addr) {
    uintptr_t lo = (uintptr_t)&g_restore_stacks[0][0];
    uintptr_t hi = lo + sizeof(g_restore_stacks);
    return (addr >= lo && addr < hi);
}

static long spawn_restore_sibling(int slot) {
    uintptr_t sp_top = (uintptr_t)(g_restore_stacks[slot] + RESTORE_TSTACK_SZ - 16);
    *(volatile uint64_t *)(sp_top + 0) = (uint64_t)(uint32_t)slot;
    *(volatile uint64_t *)(sp_top + 8) = (uint64_t)(uintptr_t)restore_sibling_entry;
    long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    register long x0 __asm__("x0") = flags;
    register long x1 __asm__("x1") = (long)sp_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = __NR_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldr w0, [sp, #0]\n"
        "ldr x16, [sp, #8]\n"
        "br  x16\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "cc", "memory"
    );
    return x0;
}

static void ckpt_ensure_stage_nofile(int img_fd) {
    const uint64_t need = (uint64_t)CKPT_STAGE_FD_BASE + 128ULL;
    struct ckpt_rlimit rl;
    k_memset(&rl, 0, sizeof(rl));
    if (svc4(__NR_prlimit64, 0, RLIMIT_NOFILE, 0, (long)&rl) == 0 && rl.rlim_cur < need) {
        if (rl.rlim_max >= need) {
            rl.rlim_cur = need;
            (void)svc4(__NR_prlimit64, 0, RLIMIT_NOFILE, (long)&rl, 0);
            k_memset(&rl, 0, sizeof(rl));
            if (svc4(__NR_prlimit64, 0, RLIMIT_NOFILE, 0, (long)&rl) == 0 && rl.rlim_cur >= need) {
                return;
            }
        }
    } else if (rl.rlim_cur >= need) {
        return;
    }
    k_write_str(2, "vroot-restore: RLIMIT_NOFILE too low for collision-free FD staging (need >= 640)\n");
    if (img_fd >= 0) svc1(__NR_close, img_fd);
    svc1(__NR_exit_group, 125);
}

static int ckpt_validate_header(const struct ckpt_header *hdr) {
    if (!hdr) return -1;
    if (hdr->magic != VROOT_CKPT_MAGIC ||
        (hdr->version != 5U && hdr->version != 6U && hdr->version != VROOT_CKPT_VERSION) ||
        hdr->thread_count == 0 || hdr->thread_count > MAX_CKPT_THREADS ||
        hdr->vma_count > MAX_CKPT_VMAS || hdr->island_count > RW_MAX_ISLANDS ||
        hdr->fd_count > MAX_CKPT_FDS ||
        hdr->pipe_count > MAX_CKPT_PIPES || hdr->sock_count > MAX_CKPT_SOCKS ||
        hdr->epoll_count > MAX_CKPT_EPOLLS) {
        return -1;
    }
    return 0;
}

static int ckpt_validate_v7_ext(const struct ckpt_header *hdr, const struct ckpt_v7_ext *ext) {
    if (!ext) return -1;
    if (ext->sigact_count > MAX_CKPT_SIGACTIONS ||
        ext->timerfd_count > MAX_CKPT_TIMERS ||
        ext->memfd_count > MAX_CKPT_MEMFDS ||
        ext->vtid_count > MAX_CKPT_THREADS ||
        ext->hold_count > MAX_CKPT_HOLDS ||
        ext->spair_count > MAX_CKPT_SPAIRS ||
        ext->shmanon_count > MAX_CKPT_SHMA ||
        (ext->flags & ~CKPT_V7_KNOWN_FLAGS) != 0 ||
        ext->_reserved != 0U) {
        return -1;
    }
    if (ext->vtid_count > 0 && hdr && ext->vtid_count != hdr->thread_count) {
        return -1;
    }
    return 0;
}

static int ckpt_clockid_valid(int32_t cid) {
    return (cid == 0 /* CLOCK_REALTIME */ ||
            cid == 1 /* CLOCK_MONOTONIC */ ||
            cid == 7 /* CLOCK_BOOTTIME */ ||
            cid == 8 /* CLOCK_REALTIME_ALARM */ ||
            cid == 9 /* CLOCK_BOOTTIME_ALARM */);
}

static int ckpt_validate_tables(
    const struct ckpt_header *hdr,
    const struct ckpt_v7_ext *v7_ext,
    uint64_t expected_isl_sz,
    size_t page_size,
    const struct ckpt_pipe_desc *pipes,
    const struct ckpt_sock_desc *socks,
    const struct ckpt_epoll_desc *epolls,
    const struct ckpt_fd_desc *fds,
    const struct ckpt_vma_desc *vmas,
    const struct ckpt_sigaction_desc *sigacts,
    const struct ckpt_timerfd_desc *timers,
    const struct ckpt_memfd_desc *memfds,
    const struct ckpt_spair_desc *spairs,
    const struct ckpt_shmanon_desc *shmanons,
    const struct ckpt_tcp_hold_desc *holds,
    const struct ckpt_altstack_desc *altstacks,
    uint32_t shfile_count,
    const struct ckpt_shfile_desc *shfiles,
    const char **err_out)
{
    if (ckpt_validate_header(hdr) != 0) {
        if (err_out) *err_out = "invalid checkpoint header";
        return -1;
    }
    if (hdr->version >= 6U && ckpt_validate_v7_ext(hdr, v7_ext) != 0) {
        if (err_out) *err_out = "invalid checkpoint extension header";
        return -1;
    }
    if (page_size < 4096 || (page_size & (page_size - 1U)) != 0) {
        if (err_out) *err_out = "invalid page size";
        return -1;
    }

    uint32_t seen_islands = 0;
    for (uint32_t i = 0; i < hdr->vma_count; i++) {
        uint64_t st = vmas[i].start;
        uint64_t en = vmas[i].end;
        uint64_t db = vmas[i].data_bytes;
        uint32_t pr = vmas[i].prot;
        if (st < (uint64_t)page_size || en <= st ||
            (st & ((uint64_t)page_size - 1ULL)) != 0 ||
            (en & ((uint64_t)page_size - 1ULL)) != 0 ||
            (db != 0 && db != (en - st)) ||
            (pr & ~(uint32_t)(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0 ||
            vmas[i].is_island > CKPT_VMA_SHARED_FILE ||
            (vmas[i].is_island == CKPT_VMA_VGPU_MEM &&
             (db != 0 || !v7_ext || (v7_ext->flags & CKPT_V7_HAS_GPU_TABLE) == 0)) ||
            (vmas[i].is_island == CKPT_VMA_SHARED_FILE &&
             (db != 0 || !v7_ext || (v7_ext->flags & CKPT_V7_HAS_SHFILES) == 0))) {
            if (err_out) *err_out = "invalid/corrupt vma descriptor";
            return -1;
        }
        if (vmas[i].is_island == CKPT_VMA_SHARED_FILE) {
            int has_sf = 0;
            if (shfiles) {
                for (uint32_t s = 0; s < shfile_count; s++) {
                    if (shfiles[s].vma_start == st && shfiles[s].vma_len == (en - st)) {
                        uint64_t pend = 0;
                        int sf_nul = 0;
                        for (size_t k = 0; k < sizeof(shfiles[s].guest_path); k++) {
                            if (shfiles[s].guest_path[k] == '\0') { sf_nul = 1; break; }
                        }
                        if ((shfiles[s].pgoff & ((uint64_t)page_size - 1ULL)) == 0 &&
                            !__builtin_add_overflow(shfiles[s].pgoff, shfiles[s].vma_len, &pend) &&
                            sf_nul && shfiles[s].guest_path[0] == '/') {
                            has_sf = 1;
                        }
                        break;
                    }
                }
            }
            if (!has_sf) {
                if (err_out) *err_out = "invalid/orphan shfile vma descriptor";
                return -1;
            }
        }
        if (vmas[i].is_island == CKPT_VMA_ISLAND) {
            if ((en - st) != expected_isl_sz || db != (en - st) ||
                pr != (uint32_t)(PROT_READ | PROT_EXEC) || seen_islands >= RW_MAX_ISLANDS) {
                if (err_out) *err_out = "invalid island vma descriptor";
                return -1;
            }
            seen_islands++;
        }
        if (vmas[i].is_island == CKPT_VMA_SHMANON) {
            int has_sh = 0;
            if (v7_ext && shmanons) {
                for (uint32_t s = 0; s < v7_ext->shmanon_count; s++) {
                    if (shmanons[s].vma_start == st && shmanons[s].vma_len == (en - st)) {
                        has_sh = 1;
                        break;
                    }
                }
            }
            if (!has_sh) {
                if (err_out) *err_out = "orphan shmanon vma descriptor";
                return -1;
            }
        }
        for (uint32_t j = 0; j < i; j++) {
            if (st < vmas[j].end && en > vmas[j].start) {
                if (err_out) *err_out = "overlapping vma descriptors";
                return -1;
            }
        }
    }
    if (seen_islands != hdr->island_count) {
        if (err_out) *err_out = "island count mismatch";
        return -1;
    }

    for (uint32_t p = 0; p < hdr->pipe_count; p++) {
        if (pipes[p].data_bytes > MAX_PIPE_BUF) {
            if (err_out) *err_out = "invalid pipe buffer size";
            return -1;
        }
    }

    for (uint32_t s = 0; s < hdr->sock_count; s++) {
        if (!ckpt_sock_proto_ok(socks[s].domain, socks[s].type, socks[s].protocol)) {
            if (err_out) *err_out = "rejected disallowed socket tuple";
            return -1;
        }
        if (!ckpt_sock_addr_valid(&socks[s])) {
            if (err_out) *err_out = "rejected invalid socket address";
            return -1;
        }
        if (socks[s].domain == AF_UNIX && socks[s].addr[2] == '\0') {
            if (err_out) *err_out = "rejected abstract AF_UNIX socket";
            return -1;
        }
    }

    for (uint32_t e = 0; e < hdr->epoll_count; e++) {
        if (epolls[e].item_count > MAX_EPOLL_ITEMS) {
            if (err_out) *err_out = "invalid epoll item count";
            return -1;
        }
        for (uint32_t k = 0; k < epolls[e].item_count; k++) {
            int32_t tfd = epolls[e].items[k].tfd;
            if (tfd < 0 || tfd >= CKPT_STAGE_FD_BASE) {
                if (err_out) *err_out = "invalid epoll target fd";
                return -1;
            }
        }
    }

    uint8_t seen_fds[MAX_CKPT_FDS];
    k_memset(seen_fds, 0, sizeof(seen_fds));
    for (uint32_t i = 0; i < hdr->fd_count; i++) {
        int32_t gfd = fds[i].fd;
        if (gfd < 3 || gfd >= CKPT_STAGE_FD_BASE) {
            if (err_out) *err_out = "invalid fd descriptor";
            return -1;
        }
        if (seen_fds[gfd]) {
            if (err_out) *err_out = "duplicate fd descriptor";
            return -1;
        }
        seen_fds[gfd] = 1;
        switch (fds[i].kind) {
        case CKPT_FD_FILE: {
            int has_nul = 0;
            for (size_t k = 0; k < sizeof(fds[i].guest_path); k++) {
                if (fds[i].guest_path[k] == '\0') { has_nul = 1; break; }
            }
            if (!has_nul || fds[i].guest_path[0] != '/' ||
                fds[i].is_dir < 0 || fds[i].is_dir > 1 || fds[i].offset < 0) {
                if (err_out) *err_out = "invalid file fd descriptor";
                return -1;
            }
            break;
        }
        case CKPT_FD_PIPE_RD:
        case CKPT_FD_PIPE_WR:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= hdr->pipe_count) {
                if (err_out) *err_out = "invalid pipe fd index";
                return -1;
            }
            break;
        case CKPT_FD_SOCKET:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= hdr->sock_count) {
                if (err_out) *err_out = "invalid socket fd index";
                return -1;
            }
            break;
        case CKPT_FD_EPOLL:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= hdr->epoll_count) {
                if (err_out) *err_out = "invalid epoll fd index";
                return -1;
            }
            break;
        case CKPT_FD_EVENTFD:
            if (fds[i].is_dir < 0 || fds[i].is_dir > 1 ||
                (uint64_t)fds[i].offset == 0xFFFFFFFFFFFFFFFFULL) {
                if (err_out) *err_out = "invalid eventfd descriptor";
                return -1;
            }
            break;
        case CKPT_FD_TIMERFD:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= v7_ext->timerfd_count) {
                if (err_out) *err_out = "invalid timerfd index";
                return -1;
            }
            break;
        case CKPT_FD_MEMFD:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= v7_ext->memfd_count ||
                fds[i].offset < 0) {
                if (err_out) *err_out = "invalid memfd descriptor";
                return -1;
            }
            break;
        case CKPT_FD_SOCKPAIR:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= v7_ext->spair_count) {
                if (err_out) *err_out = "invalid sockpair fd index";
                return -1;
            }
            break;
        case CKPT_FD_TCP_HOLD:
            if (fds[i].pipe_idx < 0 || (uint32_t)fds[i].pipe_idx >= v7_ext->hold_count) {
                if (err_out) *err_out = "invalid tcp hold descriptor";
                return -1;
            }
            break;
        default:
            if (err_out) *err_out = "invalid fd kind";
            return -1;
        }
    }

    for (uint32_t i = 0; i < v7_ext->sigact_count; i++) {
        int sig = sigacts[i].signum;
        if (sig < 1 || sig > 64 || ckpt_sig_is_internal(sig)) {
            if (err_out) *err_out = "invalid sigaction descriptor";
            return -1;
        }
    }

    for (uint32_t i = 0; i < v7_ext->timerfd_count; i++) {
        if (!ckpt_clockid_valid(timers[i].clockid)) {
            if (err_out) *err_out = "invalid timerfd clockid";
            return -1;
        }
        if (timers[i].val_sec < 0 || timers[i].int_sec < 0 ||
            timers[i].val_nsec < 0 || timers[i].val_nsec >= 1000000000LL ||
            timers[i].int_nsec < 0 || timers[i].int_nsec >= 1000000000LL) {
            if (err_out) *err_out = "invalid timerfd timespec";
            return -1;
        }
    }

    uint64_t memfd_total = 0;
    for (uint32_t i = 0; i < v7_ext->memfd_count; i++) {
        uint32_t mb = memfds[i].data_bytes;
        if (memfds[i].is_memfd > 1U || mb > MAX_CKPT_MEMFD_BYTES ||
            memfd_total + mb > MAX_CKPT_MEMFD_TOTAL) {
            if (err_out) *err_out = "invalid memfd size";
            return -1;
        }
        memfd_total += mb;
    }
    if (v7_ext && spairs) {
        for (uint32_t s = 0; s < v7_ext->spair_count; s++) {
            int32_t stype = spairs[s].type;
            if ((stype != SOCK_STREAM && stype != SOCK_DGRAM && stype != SOCK_SEQPACKET) ||
                spairs[s].protocol != 0 || spairs[s].end_idx > 1U ||
                spairs[s].data_bytes > MAX_PIPE_BUF) {
                if (err_out) *err_out = "invalid sockpair descriptor";
                return -1;
            }
        }
    }
    if (v7_ext && shmanons) {
        uint64_t pmask = (uint64_t)page_size - 1ULL;
        for (uint32_t s = 0; s < v7_ext->shmanon_count; s++) {
            uint64_t sv = shmanons[s].vma_start;
            uint64_t sl = shmanons[s].vma_len;
            uint64_t sp = shmanons[s].pgoff;
            uint64_t vend = 0, pend = 0;
            if (sl == 0 || (sv & pmask) != 0 || (sl & pmask) != 0 || (sp & pmask) != 0 ||
                __builtin_add_overflow(sv, sl, &vend) ||
                __builtin_add_overflow(sp, sl, &pend) ||
                pend > MAX_CKPT_SHMANON_LEN) {
                if (err_out) *err_out = "invalid shmanon descriptor";
                return -1;
            }
        }
    }
    if (holds) {
        for (uint32_t h = 0; h < v7_ext->hold_count; h++) {
            if (holds[h].domain != AF_INET && holds[h].domain != AF_INET6) {
                if (err_out) *err_out = "invalid tcp hold domain";
                return -1;
            }
            if (holds[h].type != SOCK_STREAM) {
                if (err_out) *err_out = "invalid tcp hold socket type";
                return -1;
            }
            if (holds[h].protocol != 0 && holds[h].protocol != IPPROTO_TCP) {
                if (err_out) *err_out = "invalid tcp hold protocol";
                return -1;
            }
            if (holds[h].replay_rx_len > MAX_VWAKE_REPLAY_RX) {
                if (err_out) *err_out = "invalid tcp hold rx size";
                return -1;
            }
        }
    }
    if (v7_ext && (v7_ext->flags & CKPT_V7_HAS_ALTSTACK)) {
        if (!altstacks) {
            if (err_out) *err_out = "missing altstack table";
            return -1;
        }
        for (uint32_t i = 0; i < hdr->thread_count; i++) {
            if (altstacks[i].ss_flags == SS_DISABLE) {
                if (altstacks[i].ss_sp != 0 || altstacks[i].ss_size != 0) {
                    if (err_out) *err_out = "invalid disabled altstack descriptor";
                    return -1;
                }
            } else {
                uint64_t aend = 0;
                if ((altstacks[i].ss_flags & ~(int32_t)SS_AUTODISARM) != 0 ||
                    altstacks[i].ss_sp < (uint64_t)page_size ||
                    altstacks[i].ss_size < 2048ULL ||
                    __builtin_add_overflow(altstacks[i].ss_sp, altstacks[i].ss_size, &aend)) {
                    if (err_out) *err_out = "invalid altstack descriptor";
                    return -1;
                }
            }
        }
    }
    return 0;
}

static int ckpt_validate_mtree_table(const struct ckpt_mtree_header *mh,
                                     const struct ckpt_mtree_proc_entry *mp,
                                     uint64_t total_len,
                                     const char **err_out) {
    if (!mh || !mp) {
        if (err_out) *err_out = "null mtree table";
        return -1;
    }
    if (mh->magic != VROOT_MTREE_MAGIC ||
        (mh->version != 6U && mh->version != VROOT_CKPT_VERSION) ||
        mh->proc_count < 2U || mh->proc_count > MAX_CKPT_PROCS) {
        if (err_out) *err_out = "invalid mtree header";
        return -1;
    }
    if (mp[0].vpid != 1 || mp[0].parent_vpid != 0) {
        if (err_out) *err_out = "invalid mtree root entry";
        return -1;
    }
    uint64_t min_off = (uint64_t)sizeof(*mh) + (uint64_t)mh->proc_count * (uint64_t)sizeof(mp[0]);
    for (uint32_t k = 0; k < mh->proc_count; k++) {
        if (mp[k].img_off < min_off || mp[k].img_size == 0) {
            if (err_out) *err_out = "invalid mtree slice bounds";
            return -1;
        }
        uint64_t end_off = mp[k].img_off + mp[k].img_size;
        if (end_off < mp[k].img_off || (total_len > 0 && end_off > total_len)) {
            if (err_out) *err_out = "mtree slice out of bounds";
            return -1;
        }
        for (uint32_t j = 0; j < k; j++) {
            uint64_t j_end = mp[j].img_off + mp[j].img_size;
            if (mp[k].img_off < j_end && end_off > mp[j].img_off) {
                if (err_out) *err_out = "overlapping mtree slices";
                return -1;
            }
        }
        if (k > 0) {
            if (mp[k].vpid <= 1 || mp[k].vpid == mp[k].parent_vpid) {
                if (err_out) *err_out = "invalid mtree child vpid";
                return -1;
            }
            for (uint32_t j = 0; j < k; j++) {
                if (mp[j].vpid == mp[k].vpid) {
                    if (err_out) *err_out = "duplicate mtree vpid";
                    return -1;
                }
            }
            int has_par = 0;
            for (uint32_t j = 0; j < k; j++) {
                if (mp[j].vpid == mp[k].parent_vpid) { has_par = 1; break; }
            }
            if (!has_par) {
                if (err_out) *err_out = "mtree parent topology invalid";
                return -1;
            }
        }
    }
    return 0;
}

#ifdef VROOT_FUZZ_CHECKPOINT
static uint32_t ckpt_compute_buf_crc32(const uint8_t *buf, size_t len, size_t crc_off) {
    uint32_t crc = 0xFFFFFFFFu;
    size_t foff = 0;
    while (foff < len) {
        uint8_t cb[1024];
        size_t chunk = len - foff;
        if (chunk > sizeof(cb)) chunk = sizeof(cb);
        k_memcpy(cb, buf + foff, chunk);
        size_t zs = 0, zn = 0;
        if (foff <= crc_off) {
            if (foff + chunk > crc_off) {
                zs = crc_off - foff;
                size_t avail = chunk - zs;
                zn = (avail < 4) ? avail : 4;
            }
        } else if (foff < crc_off + 4) {
            size_t avail = (crc_off + 4) - foff;
            zn = (avail < chunk) ? avail : chunk;
        }
        for (size_t z = 0; z < zn; z++) cb[zs + z] = 0;
        crc = ckpt_crc32_update(crc, cb, chunk);
        foff += chunk;
    }
    return crc ^ 0xFFFFFFFFu;
}

static int ckpt_validate_slice_buf(const uint8_t *buf, size_t len, uint64_t expected_isl_sz,
                                   size_t page_size, int check_crc, const char **err_out) {
    if (!buf || len < sizeof(struct ckpt_header)) {
        if (err_out) *err_out = "truncated checkpoint header";
        return -1;
    }
    struct ckpt_header hdr;
    k_memcpy(&hdr, buf, sizeof(hdr));
    if (ckpt_validate_header(&hdr) != 0) {
        if (err_out) *err_out = "invalid checkpoint header";
        return -1;
    }
    if (check_crc && ckpt_compute_buf_crc32(buf, len, VROOT_CKPT_CRC_OFF) != hdr.crc32) {
        if (err_out) *err_out = "checkpoint image CRC32 mismatch";
        return -1;
    }

    size_t off = sizeof(hdr);
    struct ckpt_v7_ext v7_ext;
    k_memset(&v7_ext, 0, sizeof(v7_ext));
    if (hdr.version == 6U) {
        struct ckpt_v6_ext v6_legacy;
        if (len - off < sizeof(v6_legacy)) {
            if (err_out) *err_out = "truncated v6 extension header";
            return -1;
        }
        k_memcpy(&v6_legacy, buf + off, sizeof(v6_legacy));
        off += sizeof(v6_legacy);
        v7_ext.sigact_count = v6_legacy.sigact_count;
        v7_ext.timerfd_count = v6_legacy.timerfd_count;
        v7_ext.memfd_count = v6_legacy.memfd_count;
        v7_ext.vtid_count = v6_legacy.vtid_count;
    } else if (hdr.version >= 7U) {
        if (len - off < sizeof(v7_ext)) {
            if (err_out) *err_out = "truncated v7 extension header";
            return -1;
        }
        k_memcpy(&v7_ext, buf + off, sizeof(v7_ext));
        off += sizeof(v7_ext);
    }
    if (hdr.version >= 6U && ckpt_validate_v7_ext(&hdr, &v7_ext) != 0) {
        if (err_out) *err_out = "invalid checkpoint extension header";
        return -1;
    }

    size_t tsz = (size_t)hdr.thread_count * sizeof(struct ckpt_thread_desc);
    if (len - off < tsz) { if (err_out) *err_out = "truncated thread table"; return -1; }
    off += tsz;

    static struct ckpt_pipe_desc pipes[MAX_CKPT_PIPES];
    static struct ckpt_sock_desc socks[MAX_CKPT_SOCKS];
    static struct ckpt_epoll_desc epolls[MAX_CKPT_EPOLLS];
    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    static struct ckpt_vma_desc vmas[MAX_CKPT_VMAS];
    static struct ckpt_sigaction_desc sigacts[MAX_CKPT_SIGACTIONS];
    static struct ckpt_timerfd_desc timers[MAX_CKPT_TIMERS];
    static struct ckpt_memfd_desc memfds[MAX_CKPT_MEMFDS];
    static struct ckpt_spair_desc spairs[MAX_CKPT_SPAIRS];
    static struct ckpt_shmanon_desc shmanons[MAX_CKPT_SHMA];
    static struct ckpt_tcp_hold_desc holds[MAX_CKPT_HOLDS];
    static struct ckpt_altstack_desc altstacks[MAX_CKPT_THREADS];
    static struct ckpt_shfile_desc shfiles[MAX_CKPT_SHFILES];

    size_t psz = (size_t)hdr.pipe_count * sizeof(pipes[0]);
    if (len - off < psz) { if (err_out) *err_out = "truncated pipe table"; return -1; }
    if (psz) k_memcpy(pipes, buf + off, psz);
    off += psz;

    size_t ssz = (size_t)hdr.sock_count * sizeof(socks[0]);
    if (len - off < ssz) { if (err_out) *err_out = "truncated sock table"; return -1; }
    if (ssz) k_memcpy(socks, buf + off, ssz);
    off += ssz;

    size_t esz = (size_t)hdr.epoll_count * sizeof(epolls[0]);
    if (len - off < esz) { if (err_out) *err_out = "truncated epoll table"; return -1; }
    if (esz) k_memcpy(epolls, buf + off, esz);
    off += esz;

    size_t fsz = (size_t)hdr.fd_count * sizeof(fds[0]);
    if (len - off < fsz) { if (err_out) *err_out = "truncated fd table"; return -1; }
    if (fsz) k_memcpy(fds, buf + off, fsz);
    off += fsz;

    size_t vsz = (size_t)hdr.vma_count * sizeof(vmas[0]);
    if (len - off < vsz) { if (err_out) *err_out = "truncated vma table"; return -1; }
    if (vsz) k_memcpy(vmas, buf + off, vsz);
    off += vsz;

    size_t sasz = (size_t)v7_ext.sigact_count * sizeof(sigacts[0]);
    if (len - off < sasz) { if (err_out) *err_out = "truncated sigaction table"; return -1; }
    if (sasz) k_memcpy(sigacts, buf + off, sasz);
    off += sasz;

    size_t tmsz = (size_t)v7_ext.timerfd_count * sizeof(timers[0]);
    if (len - off < tmsz) { if (err_out) *err_out = "truncated timerfd table"; return -1; }
    if (tmsz) k_memcpy(timers, buf + off, tmsz);
    off += tmsz;

    size_t mfsz = (size_t)v7_ext.memfd_count * sizeof(memfds[0]);
    if (len - off < mfsz) { if (err_out) *err_out = "truncated memfd table"; return -1; }
    if (mfsz) k_memcpy(memfds, buf + off, mfsz);
    off += mfsz;

    size_t vtsz = (size_t)v7_ext.vtid_count * sizeof(struct ckpt_vtid_desc);
    if (len - off < vtsz) { if (err_out) *err_out = "truncated vtid table"; return -1; }
    off += vtsz;

    size_t spsz = (size_t)v7_ext.spair_count * sizeof(spairs[0]);
    if (len - off < spsz) { if (err_out) *err_out = "truncated sockpair table"; return -1; }
    if (spsz) k_memcpy(spairs, buf + off, spsz);
    off += spsz;

    size_t shsz = (size_t)v7_ext.shmanon_count * sizeof(shmanons[0]);
    if (len - off < shsz) { if (err_out) *err_out = "truncated shmanon table"; return -1; }
    if (shsz) k_memcpy(shmanons, buf + off, shsz);
    off += shsz;

    size_t hsz = (size_t)v7_ext.hold_count * sizeof(holds[0]);
    if (len - off < hsz) { if (err_out) *err_out = "truncated tcp hold table"; return -1; }
    if (hsz) k_memcpy(holds, buf + off, hsz);
    off += hsz;

    if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_GPU_TABLE)) {
        if (len - off < sizeof(uint64_t)) {
            if (err_out) *err_out = "truncated gpu table addr";
            return -1;
        }
        off += sizeof(uint64_t);
    }
    if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_FD_OFD)) {
        size_t ofdsz = (size_t)hdr.fd_count * sizeof(uint64_t);
        if (len - off < ofdsz) {
            if (err_out) *err_out = "truncated fd_ofd_ids table";
            return -1;
        }
        off += ofdsz;
    }
    if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_ALTSTACK)) {
        size_t asz = (size_t)hdr.thread_count * sizeof(altstacks[0]);
        if (len - off < asz) {
            if (err_out) *err_out = "truncated altstack table";
            return -1;
        }
        if (asz) k_memcpy(altstacks, buf + off, asz);
        off += asz;
    }
    uint32_t shfile_count = 0;
    if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_SHFILES)) {
        if (len - off < sizeof(uint32_t)) {
            if (err_out) *err_out = "truncated shfile count";
            return -1;
        }
        k_memcpy(&shfile_count, buf + off, sizeof(shfile_count));
        off += sizeof(shfile_count);
        if (shfile_count == 0 || shfile_count > MAX_CKPT_SHFILES) {
            if (err_out) *err_out = "invalid shfile count";
            return -1;
        }
        size_t shfsz = (size_t)shfile_count * sizeof(shfiles[0]);
        if (len - off < shfsz) {
            if (err_out) *err_out = "truncated shfile table";
            return -1;
        }
        k_memcpy(shfiles, buf + off, shfsz);
        off += shfsz;
    }

    for (uint32_t s = 0; s < v7_ext.spair_count; s++) {
        if (spairs[s].data_bytes > MAX_PIPE_BUF) {
            if (err_out) *err_out = "invalid sockpair payload size";
            return -1;
        }
    }

    if (ckpt_validate_tables(&hdr, &v7_ext, expected_isl_sz, page_size,
                             pipes, socks, epolls, fds, vmas, sigacts, timers, memfds,
                             spairs, shmanons, holds, altstacks, shfile_count, shfiles, err_out) != 0) {
        return -1;
    }

    for (uint32_t p = 0; p < hdr.pipe_count; p++) {
        if (len - off < pipes[p].data_bytes) {
            if (err_out) *err_out = "truncated pipe payload";
            return -1;
        }
        off += pipes[p].data_bytes;
    }
    for (uint32_t m = 0; m < v7_ext.memfd_count; m++) {
        if (len - off < memfds[m].data_bytes) {
            if (err_out) *err_out = "truncated memfd payload";
            return -1;
        }
        off += memfds[m].data_bytes;
    }
    for (uint32_t s = 0; s < v7_ext.spair_count; s++) {
        if (len - off < spairs[s].data_bytes) {
            if (err_out) *err_out = "truncated sockpair payload";
            return -1;
        }
        off += spairs[s].data_bytes;
    }
    for (uint32_t h = 0; h < v7_ext.hold_count; h++) {
        if (len - off < holds[h].replay_rx_len) {
            if (err_out) *err_out = "truncated tcp hold rx payload";
            return -1;
        }
        off += holds[h].replay_rx_len;
    }
    for (uint32_t i = 0; i < hdr.vma_count; i++) {
        if (vmas[i].data_bytes > (uint64_t)(len - off)) {
            if (err_out) *err_out = "truncated vma pages";
            return -1;
        }
        off += (size_t)vmas[i].data_bytes;
    }
    if (off != len) {
        if (err_out) *err_out = "trailing bytes in checkpoint image";
        return -1;
    }
    return 0;
}

static int ckpt_validate_image_buf(const uint8_t *buf, size_t len, uint64_t expected_isl_sz,
                                   size_t page_size, const char **err_out) {
    return ckpt_validate_slice_buf(buf, len, expected_isl_sz, page_size, 1, err_out);
}

static int ckpt_validate_mtree_buf(const uint8_t *buf, size_t len, uint64_t expected_isl_sz,
                                   size_t page_size, const char **err_out) {
    if (!buf || len < sizeof(struct ckpt_mtree_header)) {
        if (err_out) *err_out = "truncated mtree header";
        return -1;
    }
    struct ckpt_mtree_header mt_hdr;
    k_memcpy(&mt_hdr, buf, sizeof(mt_hdr));
    if (mt_hdr.magic != VROOT_MTREE_MAGIC ||
        (mt_hdr.version != 6U && mt_hdr.version != VROOT_CKPT_VERSION) ||
        mt_hdr.proc_count < 2U || mt_hdr.proc_count > MAX_CKPT_PROCS) {
        if (err_out) *err_out = "invalid mtree header";
        return -1;
    }
    if (ckpt_compute_buf_crc32(buf, len, CKPT_MTREE_CRC_OFF) != mt_hdr.crc32) {
        if (err_out) *err_out = "mtree CRC32 mismatch";
        return -1;
    }
    size_t ptsz = (size_t)mt_hdr.proc_count * sizeof(struct ckpt_mtree_proc_entry);
    if (len - sizeof(mt_hdr) < ptsz) {
        if (err_out) *err_out = "truncated mtree proc table";
        return -1;
    }
    static struct ckpt_mtree_proc_entry mt_procs[MAX_CKPT_PROCS];
    k_memcpy(mt_procs, buf + sizeof(mt_hdr), ptsz);
    if (ckpt_validate_mtree_table(&mt_hdr, mt_procs, (uint64_t)len, err_out) != 0) {
        return -1;
    }
    for (uint32_t k = 0; k < mt_hdr.proc_count; k++) {
        if (ckpt_validate_slice_buf(buf + (size_t)mt_procs[k].img_off,
                                    (size_t)mt_procs[k].img_size,
                                    expected_isl_sz, page_size, 0, err_out) != 0) {
            return -1;
        }
    }
    return 0;
}
#endif

static int ckpt_create_memfd_backing_named(const char *name) {
    int mfd_new = (int)svc2(__NR_memfd_create, (long)(name ? name : "vroot-ckpt"), MFD_CLOEXEC);
    if (mfd_new >= 0) return mfd_new;
    if ((mfd_new == -EACCES || mfd_new == -EPERM || mfd_new == -ENOSYS) && g_sock_dir[0] != '\0') {
        unsigned int seq = __atomic_add_fetch(&g_ckpt_mfd_seq, 1, __ATOMIC_RELAXED);
        long pid = svc1(__NR_getpid, 0);
        static char tpath[256];
        char nb[32];
        k_strlcpy(tpath, g_sock_dir, sizeof(tpath));
        size_t pos = k_strlen(tpath);
        k_strlcpy(tpath + pos, "/vr-mfd-", sizeof(tpath) - pos);
        pos = k_strlen(tpath);
        k_itoa(pid, nb);
        k_strlcpy(tpath + pos, nb, sizeof(tpath) - pos);
        pos = k_strlen(tpath);
        k_strlcpy(tpath + pos, "_", sizeof(tpath) - pos);
        pos = k_strlen(tpath);
        k_utoa((unsigned long)seq, nb);
        k_strlcpy(tpath + pos, nb, sizeof(tpath) - pos);
        mfd_new = (int)svc4(__NR_openat, AT_FDCWD, (long)tpath,
                            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (mfd_new >= 0) {
            svc3(__NR_unlinkat, AT_FDCWD, (long)tpath, 0);
            return mfd_new;
        }
    }
    return -1;
}

static int ckpt_create_memfd_backing(void) {
    return ckpt_create_memfd_backing_named("vroot-ckpt");
}

static __attribute__((noinline)) int ckpt_vgpu_recv_exact_fd(int sfd, void *buf, size_t len, int *fd_out) {
    if (fd_out) *fd_out = -1;
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    int got_fd = -1;
    while (done < len) {
        if (done == 0 && fd_out) {
            struct iovec iov;
            iov.iov_base = p;
            iov.iov_len = len;
            static uint8_t cbuf[64];
            k_memset(cbuf, 0, sizeof(cbuf));
            struct msghdr msg;
            k_memset(&msg, 0, sizeof(msg));
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf;
            msg.msg_controllen = sizeof(cbuf);
            long r = svc3(__NR_recvmsg, sfd, (long)&msg, MSG_CMSG_CLOEXEC);
            if (r < 0) {
                if (r == -EINTR) continue;
                return -1;
            }
            if (r == 0) return -1;
            size_t c_off = 0;
            size_t c_tot = (size_t)msg.msg_controllen;
            while (c_off + sizeof(struct cmsghdr) <= c_tot) {
                struct cmsghdr cm;
                k_memcpy(&cm, cbuf + c_off, sizeof(cm));
                size_t clen = (size_t)cm.cmsg_len;
                if (clen < sizeof(struct cmsghdr) || clen > c_tot - c_off) break;
                if (cm.cmsg_level == SOL_SOCKET && cm.cmsg_type == SCM_RIGHTS &&
                    clen >= CMSG_LEN(sizeof(int))) {
                    k_memcpy(&got_fd, cbuf + c_off + CMSG_LEN(0), sizeof(int));
                    break;
                }
                size_t step = CMSG_ALIGN(clen);
                if (step < sizeof(struct cmsghdr) || step > c_tot - c_off) break;
                c_off += step;
            }
            done += (size_t)r;
        } else {
            long r = svc3(__NR_read, sfd, (long)(p + done), (long)(len - done));
            if (r < 0) {
                if (r == -EINTR) continue;
                if (got_fd >= 0) svc1(__NR_close, got_fd);
                return -1;
            }
            if (r == 0) {
                if (got_fd >= 0) svc1(__NR_close, got_fd);
                return -1;
            }
            done += (size_t)r;
        }
    }
    if (fd_out) *fd_out = got_fd;
    return 0;
}

static __attribute__((noinline)) int ckpt_vgpu_rpc_call(
    int sfd, uint32_t op, const void *req, uint32_t req_len,
    void *resp, uint32_t resp_cap, int32_t *status_out, int *fd_out) {
    struct vgpu_vk_hdr hdr;
    hdr.magic = VGPU_VK_MAGIC;
    hdr.opcode = op;
    hdr.payload_len = req_len;
    hdr.status = 0;
    if (write_all_svc(sfd, &hdr, sizeof(hdr)) != (long)sizeof(hdr)) return -1;
    if (req_len > 0 && req && write_all_svc(sfd, req, req_len) != (long)req_len) return -1;

    struct vgpu_vk_hdr rh;
    if (ckpt_vgpu_recv_exact_fd(sfd, &rh, sizeof(rh), fd_out) != 0) return -1;
    if (rh.magic != VGPU_VK_MAGIC || rh.opcode != op) {
        if (fd_out && *fd_out >= 0) { svc1(__NR_close, *fd_out); *fd_out = -1; }
        return -1;
    }
    if (status_out) *status_out = rh.status;
    if (rh.payload_len > 0) {
        uint32_t to_read = (resp && resp_cap > 0)
                           ? ((rh.payload_len <= resp_cap) ? rh.payload_len : resp_cap)
                           : 0U;
        if (to_read > 0 && read_all_svc(sfd, resp, to_read) != (long)to_read) {
            if (fd_out && *fd_out >= 0) { svc1(__NR_close, *fd_out); *fd_out = -1; }
            return -1;
        }
        uint32_t drain = rh.payload_len - to_read;
        static uint8_t drain_buf[256];
        while (drain > 0) {
            uint32_t chunk = (drain < (uint32_t)sizeof(drain_buf)) ? drain : (uint32_t)sizeof(drain_buf);
            if (read_all_svc(sfd, drain_buf, chunk) != (long)chunk) {
                if (fd_out && *fd_out >= 0) { svc1(__NR_close, *fd_out); *fd_out = -1; }
                return -1;
            }
            drain -= chunk;
        }
    }
    return 0;
}

static __attribute__((noinline)) int ckpt_vgpu_rebind_all(
    uint64_t tbl_addr, const struct ckpt_vma_desc *vmas, uint32_t vma_cnt) {
    if (!ckpt_validate_vgpu_table(vmas, vma_cnt, tbl_addr)) return -1;
    struct vgpu_icd_ckpt_table *tbl = (struct vgpu_icd_ckpt_table *)(uintptr_t)tbl_addr;
    __atomic_store_n(&tbl->rpc_inflight, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&tbl->lock, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vgpu_icd_table, (uintptr_t)tbl_addr, __ATOMIC_RELEASE);

    int has_sock = 0;
    for (uint32_t i = 0; i < VGPU_ICD_MAX_SOCK_SLOTS; i++) {
        if (tbl->socks[i].in_use) { has_sock = 1; break; }
    }
    if (!has_sock) return 0;

    static char hsock[MAX_PATH];
    static char htok[MAX_PATH];
    if (resolve_path(AT_FDCWD, "/run/vgpu.sock", hsock, sizeof(hsock), NULL, 0, 1) != 0) {
        return -1;
    }
    static uint8_t auth_tok[VGPU_AUTH_TOKEN_LEN];
    int has_tok = 0;
    if (resolve_path(AT_FDCWD, "/run/vgpu.token", htok, sizeof(htok), NULL, 0, 1) == 0) {
        int tfd = (int)svc4(__NR_openat, AT_FDCWD, (long)htok, O_RDONLY | O_CLOEXEC, 0);
        if (tfd >= 0) {
            if (read_all_svc(tfd, auth_tok, sizeof(auth_tok)) == (long)sizeof(auth_tok)) {
                has_tok = 1;
            }
            svc1(__NR_close, tfd);
        }
    }

    static struct sockaddr_un su;
    k_memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    size_t hsl = k_strlen(hsock);
    if (hsl >= sizeof(su.sun_path)) return -1;
    k_memcpy(su.sun_path, hsock, hsl + 1);
    long salen = (long)(2 + hsl + 1);

    for (uint32_t si = 0; si < VGPU_ICD_MAX_SOCK_SLOTS; si++) {
        if (!tbl->socks[si].in_use) continue;
        int32_t target_sfd = tbl->socks[si].sock_fd;
        uint32_t sess_id = tbl->socks[si].session_id;
        uint64_t sptr = tbl->socks[si].sock_fd_ptr_addr;
        if (target_sfd < 3 || target_sfd >= CKPT_STAGE_FD_BASE || sess_id == 0) return -1;
        if (sptr != 0) {
            if ((sptr & 3ULL) != 0 ||
                !vma_range_is_guest_rw(vmas, vma_cnt, sptr, sizeof(int32_t)) ||
                vroot_vma_overlaps_protected((uintptr_t)sptr, (uintptr_t)(sptr + sizeof(int32_t)))) {
                return -1;
            }
        }

        int sfd = (int)svc3(__NR_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sfd < 0) return -1;
        if (svc3(__NR_connect, sfd, (long)&su, salen) != 0) {
            svc1(__NR_close, sfd);
            return -1;
        }

        int32_t st = -1;
        static struct vgpu_vk_hello_resp hresp;
        k_memset(&hresp, 0, sizeof(hresp));
        if (has_tok) {
            static struct vgpu_vk_hello_auth_req hreq;
            hreq.proto_ver = VGPU_VK_PROTO_VER;
            hreq.client_flags = VGPU_HELLO_FLAG_HAS_TOKEN;
            k_memcpy(hreq.auth_token, auth_tok, VGPU_AUTH_TOKEN_LEN);
            if (ckpt_vgpu_rpc_call(sfd, VGPU_VK_OP_HELLO, &hreq, sizeof(hreq),
                                   &hresp, sizeof(hresp), &st, NULL) != 0 || st != VGPU_VK_SUCCESS) {
                svc1(__NR_close, sfd);
                return -1;
            }
        } else {
            static struct vgpu_vk_hello_req hreq;
            hreq.proto_ver = VGPU_VK_PROTO_VER;
            hreq.client_flags = 0;
            if (ckpt_vgpu_rpc_call(sfd, VGPU_VK_OP_HELLO, &hreq, sizeof(hreq),
                                   &hresp, sizeof(hresp), &st, NULL) != 0 || st != VGPU_VK_SUCCESS) {
                svc1(__NR_close, sfd);
                return -1;
            }
        }

        static struct vgpu_vk_attach_sess_req areq;
        areq.session_id = sess_id;
        areq.flags = 0;
        static struct vgpu_vk_attach_sess_resp aresp;
        k_memset(&aresp, 0, sizeof(aresp));
        if (ckpt_vgpu_rpc_call(sfd, VGPU_VK_OP_ATTACH_SESSION, &areq, sizeof(areq),
                               &aresp, sizeof(aresp), &st, NULL) != 0 ||
            st != VGPU_VK_SUCCESS || aresp.session_id != sess_id) {
            svc1(__NR_close, sfd);
            return -1;
        }

        if (sfd != target_sfd) {
            if (svc3(__NR_dup3, sfd, target_sfd, O_CLOEXEC) < 0) {
                svc1(__NR_close, sfd);
                return -1;
            }
            svc1(__NR_close, sfd);
        }
        if (sptr != 0) *(int32_t *)(uintptr_t)sptr = target_sfd;

        for (uint32_t mi = 0; mi < VGPU_ICD_MAX_MEM_SLOTS; mi++) {
            struct vgpu_icd_mem_slot *ms = &tbl->mems[mi];
            if (!ms->in_use || ms->session_id != sess_id) continue;
            if (ms->fd_ptr_addr != 0 &&
                ((ms->fd_ptr_addr & 3ULL) != 0 ||
                 !vma_range_is_guest_rw(vmas, vma_cnt, ms->fd_ptr_addr, sizeof(int32_t)) ||
                 vroot_vma_overlaps_protected((uintptr_t)ms->fd_ptr_addr,
                                              (uintptr_t)(ms->fd_ptr_addr + sizeof(int32_t))))) {
                return -1;
            }
            if (ms->flags_ptr_addr != 0 &&
                ((ms->flags_ptr_addr & 3ULL) != 0 ||
                 !vma_range_is_guest_rw(vmas, vma_cnt, ms->flags_ptr_addr, sizeof(uint32_t)) ||
                 vroot_vma_overlaps_protected((uintptr_t)ms->flags_ptr_addr,
                                              (uintptr_t)(ms->flags_ptr_addr + sizeof(uint32_t))))) {
                return -1;
            }
            if (ms->mapped_sz_ptr_addr != 0 &&
                ((ms->mapped_sz_ptr_addr & 7ULL) != 0 ||
                 !vma_range_is_guest_rw(vmas, vma_cnt, ms->mapped_sz_ptr_addr, sizeof(uint64_t)) ||
                 vroot_vma_overlaps_protected((uintptr_t)ms->mapped_sz_ptr_addr,
                                              (uintptr_t)(ms->mapped_sz_ptr_addr + sizeof(uint64_t))))) {
                return -1;
            }
            if (ms->fd < 0) continue; // DEVICE_LOCAL has no backing FD or guest mmap
            int32_t target_mfd = ms->fd;
            if (target_mfd < 3 || target_mfd >= CKPT_STAGE_FD_BASE) return -1;

            static struct vgpu_vk_handle_req rreq;
            rreq.device_id = ms->device_id;
            rreq.handle_id = ms->mem_id;
            static struct vgpu_vk_rebind_mem_resp rresp;
            k_memset(&rresp, 0, sizeof(rresp));
            int new_mfd = -1;
            if (ckpt_vgpu_rpc_call(target_sfd, VGPU_VK_OP_REBIND_MEM_FD, &rreq, sizeof(rreq),
                                   &rresp, sizeof(rresp), &st, &new_mfd) != 0 ||
                st != VGPU_VK_SUCCESS || new_mfd < 0 || rresp.mapped_size == 0) {
                if (new_mfd >= 0) svc1(__NR_close, new_mfd);
                return -1;
            }

            if (ms->base_addr != 0) {
                uint64_t base = ms->base_addr;
                uint64_t map_len = ckpt_page_up_u64(rresp.mapped_size);
                if (map_len == 0 || base < (uint64_t)g_page_size ||
                    (base & ((uint64_t)g_page_size - 1ULL)) != 0 ||
                    base + map_len <= base || base + map_len >= (1ULL << 52)) {
                    svc1(__NR_close, new_mfd);
                    return -1;
                }
                if (vroot_vma_overlaps_protected((uintptr_t)base, (uintptr_t)(base + map_len)) ||
                    (g_pt_scratch_lo && g_pt_scratch_hi &&
                     base < g_pt_scratch_hi && base + map_len > g_pt_scratch_lo)) {
                    svc1(__NR_close, new_mfd);
                    return -1;
                }
                int reserved_match = 0;
                for (uint32_t k = 0; k < vma_cnt; k++) {
                    if (vmas[k].is_island == CKPT_VMA_VGPU_MEM &&
                        vmas[k].start == base && vmas[k].end == base + map_len) {
                        reserved_match = 1;
                        break;
                    }
                }
                if (!reserved_match) {
                    svc1(__NR_close, new_mfd);
                    return -1;
                }
                svc2(__NR_munmap, (long)base, (long)map_len);
                long mr = svc6(__NR_mmap, (long)base, (long)map_len, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_FIXED_NOREPLACE, new_mfd, 0);
                if ((mr < 0 && mr > -4096) || (uint64_t)mr != base) {
                    svc1(__NR_close, new_mfd);
                    return -1;
                }
            }

            if (new_mfd != target_mfd) {
                if (svc3(__NR_dup3, new_mfd, target_mfd, O_CLOEXEC) < 0) {
                    svc1(__NR_close, new_mfd);
                    return -1;
                }
                svc1(__NR_close, new_mfd);
            }
            ms->mem_flags = rresp.mem_flags;
            ms->mapped_size = rresp.mapped_size;
            if (ms->flags_ptr_addr != 0) *(uint32_t *)(uintptr_t)ms->flags_ptr_addr = rresp.mem_flags;
            if (ms->mapped_sz_ptr_addr != 0) *(uint64_t *)(uintptr_t)ms->mapped_sz_ptr_addr = rresp.mapped_size;
            if (ms->fd_ptr_addr != 0) *(int32_t *)(uintptr_t)ms->fd_ptr_addr = target_mfd;
        }
    }
    return 0;
}

static __attribute__((noinline)) long pread_all_svc(int fd, void *buf, size_t len, uint64_t *off_inout) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    uint64_t off = *off_inout;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 65536) chunk = 65536;
        long r = svc4(__NR_pread64, fd, (long)(p + done), (long)chunk, (long)off);
        if (r < 0) {
            if (r == -EINTR) continue;
            return r;
        }
        if (r == 0) {
            *off_inout = off;
            return (long)done;
        }
        done += (size_t)r;
        off += (uint64_t)r;
    }
    *off_inout = off;
    return (long)done;
}

static __attribute__((noinline)) int verify_file_crc32(int fd, uint64_t crc_off, uint32_t expected_crc) {
    uint32_t crc = 0xFFFFFFFFu;
    static uint8_t cb[65536];
    uint64_t foff = 0;
    for (;;) {
        long r = svc4(__NR_pread64, fd, (long)cb, (long)sizeof(cb), (long)foff);
        if (r < 0) return -1;
        if (r == 0) break;
        size_t zs = 0, zn = 0;
        if (foff <= crc_off) {
            if (foff + (uint64_t)r > crc_off) {
                zs = (size_t)(crc_off - foff);
                uint64_t avail = (uint64_t)r - zs;
                zn = (avail < 4) ? (size_t)avail : 4;
            }
        } else if (foff < crc_off + 4ULL) {
            uint64_t avail = (crc_off + 4ULL) - foff;
            zn = (avail < (uint64_t)r) ? (size_t)avail : (size_t)r;
        }
        for (size_t z = 0; z < zn; z++) cb[zs + z] = 0;
        crc = ckpt_crc32_update(crc, cb, (size_t)r);
        foff += (uint64_t)r;
    }
    return ((crc ^ 0xFFFFFFFFu) == expected_crc) ? 0 : -1;
}

static __attribute__((noinline)) int check_vmas_no_overlap(
    const struct ckpt_vma_desc *vmas, uint32_t vma_cnt) {
    for (uint32_t i = 0; i < vma_cnt; i++) {
        uint64_t st = vmas[i].start;
        uint64_t en = vmas[i].end;
        uint64_t db = vmas[i].data_bytes;
        uint32_t pr = vmas[i].prot;
        if (st < (uint64_t)g_page_size || en <= st ||
            (st & ((uint64_t)g_page_size - 1ULL)) != 0 ||
            (en & ((uint64_t)g_page_size - 1ULL)) != 0 ||
            (db != 0 && db != (en - st)) ||
            (pr & ~(uint32_t)(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0 ||
            vmas[i].is_island > CKPT_VMA_SHARED_FILE) {
            k_write_str(2, "vroot-restore: invalid/corrupt vma descriptor\n");
            return 125;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (st < vmas[j].end && en > vmas[j].start) {
                k_write_str(2, "vroot-restore: overlapping vma descriptors\n");
                return 125;
            }
        }
        if (is_host_or_internal_vma((uintptr_t)st, (uintptr_t)en, NULL)) {
            k_write_str(2, "vroot-restore: EADDRINUSE VA collision with host ASLR (retry restore)\n");
            return 75;
        }
    }
    int mfd = (int)svc_maps_open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (mfd < 0) {
        k_write_str(2, "vroot-restore: cannot open /proc/self/maps for collision check\n");
        return 125;
    }
    static char rbuf[4096], line[512];
    size_t lpos = 0;
    int eof = 0;
    while (!eof) {
        long nr = svc3(__NR_read, mfd, (long)rbuf, sizeof(rbuf));
        if (nr < 0) {
            if (nr == -EINTR) continue;
            svc1(__NR_close, mfd);
            k_write_str(2, "vroot-restore: failed reading /proc/self/maps for collision check\n");
            return 125;
        }
        if (nr == 0) eof = 1;
        for (long k = 0; k <= nr; k++) {
            int flush = (k == nr) ? (eof && lpos > 0) : (rbuf[k] == '\n');
            if (!flush) {
                if (k < nr && lpos + 1 < sizeof(line)) line[lpos++] = rbuf[k];
                continue;
            }
            line[lpos] = '\0';
            lpos = 0;
            const char *p = line;
            uint64_t mlo = 0, mhi = 0;
            if (!parse_hex_u64(&p, &mlo) || *p != '-') continue;
            p++;
            if (!parse_hex_u64(&p, &mhi) || mhi <= mlo) continue;
            for (uint32_t i = 0; i < vma_cnt; i++) {
                if (vmas[i].start < mhi && vmas[i].end > mlo) {
                    svc1(__NR_close, mfd);
                    k_write_str(2, "vroot-restore: EADDRINUSE live-map collision (retry restore)\n");
                    return 75;
                }
            }
        }
    }
    svc1(__NR_close, mfd);
    return 0;
}

static void close_tree_shared_fds(const struct tree_shared_fds *tsh) {
    if (!tsh) return;
    for (uint32_t p = 0; p < tsh->pipe_cnt; p++) {
        if (tsh->pipes[p].rfd >= 0) svc1(__NR_close, tsh->pipes[p].rfd);
        if (tsh->pipes[p].wfd >= 0) svc1(__NR_close, tsh->pipes[p].wfd);
    }
    for (uint32_t s = 0; s < tsh->spair_cnt; s++) {
        if (tsh->spairs[s].sv[0] >= 0) svc1(__NR_close, tsh->spairs[s].sv[0]);
        if (tsh->spairs[s].sv[1] >= 0) svc1(__NR_close, tsh->spairs[s].sv[1]);
    }
    for (uint32_t m = 0; m < tsh->shma_cnt; m++) {
        if (tsh->shma[m].mfd >= 0) svc1(__NR_close, tsh->shma[m].mfd);
    }
    for (uint32_t k = 0; k < tsh->sock_cnt; k++) {
        if (tsh->socks[k].fd >= 0) svc1(__NR_close, tsh->socks[k].fd);
    }
    for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
        if (tsh->ofds[o].fd >= 0) svc1(__NR_close, tsh->ofds[o].fd);
    }
}

static __attribute__((noinline)) int ckpt_open_one_file_fd(
    const struct ckpt_fd_desc *f, int stage_hi, int *used_vdevfull_out)
{
    if (used_vdevfull_out) *used_vdevfull_out = 0;
    static char hpath[MAX_PATH], gpath[MAX_PATH];
    uint64_t hl_ino = 0;
    int is_hl_blob = (!f->is_dir && g_upper_len > 0 &&
                      vmeta_parse_hl_gpath(f->guest_path, &hl_ino) == 1);
    int is_dedup_blob = (!f->is_dir && !is_hl_blob && g_dedup_dir_len > 0 &&
                         ovl_dedup_backing_path(f->guest_path, hpath, sizeof(hpath)) == 1);
    if (is_hl_blob) {
        ovl_hl_backing_path(hl_ino, hpath, sizeof(hpath));
        k_strlcpy(gpath, f->guest_path, sizeof(gpath));
    } else if (is_dedup_blob) {
        k_strlcpy(gpath, f->guest_path, sizeof(gpath));
        if ((f->open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0) {
            k_write_str(2, "vroot-restore: refusing writable FD reopen on dedup pool object\n");
            return -2;
        }
    } else if (resolve_path(AT_FDCWD, f->guest_path, hpath, sizeof(hpath), gpath, sizeof(gpath), 1) != 0 ||
               is_vroot_internal_sidecar(gpath) ||
               (k_strcmp(gpath, "/dev/kgsl-3d0") == 0 && !(g_vstate && g_vstate->gpu))) {
        return -1;
    }
    int ofl = f->open_flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC | O_NOCTTY | O_TMPFILE);
    if (f->is_dir) ofl |= O_DIRECTORY;
    if (is_hl_blob || is_dedup_blob) ofl |= O_NOFOLLOW;
    int acc = ofl & O_ACCMODE;
    int want_write = (acc == O_WRONLY || acc == O_RDWR || (ofl & O_APPEND) != 0);
    if (want_write && ckpt_is_ro_guest(gpath)) {
        k_write_str(2, "vroot-restore: refusing writable FD reopen on read-only path\n");
        return -2;
    }
    if (want_write && g_upper_len > 0 && is_overlay_path(gpath)) {
        static char up_path[MAX_PATH];
        ovl_join(g_upper, g_upper_len, gpath, up_path, sizeof(up_path));
        if (!ovl_lstat_exists(up_path, NULL)) {
            if (ovl_copy_up(gpath, 0) < 0) return -1;
        }
        k_strlcpy(hpath, up_path, sizeof(hpath));
    }
    int used_vf = 0;
    int nfd = (int)svc4(__NR_openat, AT_FDCWD, (long)hpath, ofl, 0);
    if (nfd < 0 && k_strcmp(gpath, "/dev/full") == 0 &&
        (nfd == -EACCES || nfd == -EPERM || nfd == -ENOENT)) {
        nfd = (int)vkernel_open_virtual_devfull(ofl);
        if (nfd >= 0) used_vf = 1;
    }
    if (nfd < 0) return -1;
    if (is_hl_blob || is_dedup_blob) {
        static struct stat hlst;
        if (svc2(__NR_fstat, nfd, (long)&hlst) != 0 || !S_ISREG(hlst.st_mode)) {
            svc1(__NR_close, nfd);
            return -1;
        }
    }
    if (!f->is_dir && f->offset > 0) {
        if (svc3(__NR_lseek, nfd, (long)f->offset, SEEK_SET) < 0) {
            if (used_vf) vkernel_clear_devfull_fd(nfd);
            svc1(__NR_close, nfd);
            return -1;
        }
    }
    if (stage_hi && nfd < CKPT_STAGE_FD_BASE) {
        int hi = (int)svc3(__NR_fcntl, nfd, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
        if (used_vf) {
            vkernel_clear_devfull_fd(nfd);
            if (hi >= 0) vkernel_mark_devfull_fd(hi);
        }
        svc1(__NR_close, nfd);
        if (hi < 0) return -1;
        nfd = hi;
    } else if (used_vdevfull_out) {
        *used_vdevfull_out = used_vf;
    }
    return nfd;
}

static __attribute__((noinline)) int ckpt_create_one_eventfd(const struct ckpt_fd_desc *f, int stage_hi) {
    int efl = EFD_CLOEXEC;
    if (f->open_flags & O_NONBLOCK) efl |= EFD_NONBLOCK;
    if (f->is_dir) efl |= EFD_SEMAPHORE;
    uint64_t eval = (uint64_t)f->offset;
    if (eval == 0xFFFFFFFFFFFFFFFFULL) return -1;
    int efd = (eval > 0xFFFFFFFFULL)
                  ? (int)svc2(__NR_eventfd2, 0, efl)
                  : (int)svc2(__NR_eventfd2, (long)(uint32_t)eval, efl);
    if (efd < 0) return -1;
    if (eval > 0xFFFFFFFFULL) {
        long wr;
        do {
            wr = svc3(__NR_write, efd, (long)&eval, 8);
        } while (wr == -EINTR);
        if (wr != 8) { svc1(__NR_close, efd); return -1; }
    }
    if (stage_hi && efd < CKPT_STAGE_FD_BASE) {
        int hi = (int)svc3(__NR_fcntl, efd, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
        svc1(__NR_close, efd);
        if (hi < 0) return -1;
        efd = hi;
    }
    return efd;
}

static __attribute__((noinline)) int ckpt_create_one_timerfd(
    const struct ckpt_fd_desc *f, const struct ckpt_timerfd_desc *tm, int stage_hi)
{
    int tfl = TFD_CLOEXEC;
    if (f->open_flags & O_NONBLOCK) tfl |= TFD_NONBLOCK;
    int tfd = (int)svc2(__NR_timerfd_create, tm->clockid, tfl);
    if (tfd < 0) return -1;
    struct ckpt_itimerspec its;
    k_memset(&its, 0, sizeof(its));
    int64_t vs = tm->val_sec, vn = tm->val_nsec;
    int64_t is = tm->int_sec, in_ns = tm->int_nsec;
    if (vs < 0) vs = 0;
    if (vn < 0 || vn >= 1000000000LL) vn = 0;
    if (is < 0) is = 0;
    if (in_ns < 0 || in_ns >= 1000000000LL) in_ns = 0;
    if (tm->pending_ticks > 0 && vs == 0 && vn == 0) vn = 1;
    if (vs > 0 || vn > 0) {
        its.it_value.tv_sec = (long)vs;
        its.it_value.tv_nsec = (long)vn;
        its.it_interval.tv_sec = (long)is;
        its.it_interval.tv_nsec = (long)in_ns;
        if (svc4(__NR_timerfd_settime, tfd, 0, (long)&its, 0) < 0) {
            svc1(__NR_close, tfd);
            return -1;
        }
    }
    if (stage_hi && tfd < CKPT_STAGE_FD_BASE) {
        int hi = (int)svc3(__NR_fcntl, tfd, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
        svc1(__NR_close, tfd);
        if (hi < 0) return -1;
        tfd = hi;
    }
    return tfd;
}

static __attribute__((noinline)) int ckpt_restore_one_shfile(
    const struct ckpt_vma_desc *vma, const struct ckpt_shfile_desc *sf)
{
    static char hpath[MAX_PATH], gpath[MAX_PATH];
    uint64_t hl_ino = 0;
    int is_hl_blob = (g_upper_len > 0 && vmeta_parse_hl_gpath(sf->guest_path, &hl_ino) == 1);
    int is_dedup_blob = (!is_hl_blob && g_dedup_dir_len > 0 &&
                         ovl_dedup_backing_path(sf->guest_path, hpath, sizeof(hpath)) == 1);
    if (is_hl_blob) {
        ovl_hl_backing_path(hl_ino, hpath, sizeof(hpath));
        k_strlcpy(gpath, sf->guest_path, sizeof(gpath));
    } else if (is_dedup_blob) {
        k_strlcpy(gpath, sf->guest_path, sizeof(gpath));
    } else if (resolve_path(AT_FDCWD, sf->guest_path, hpath, sizeof(hpath), gpath, sizeof(gpath), 1) != 0 ||
               is_vroot_internal_sidecar(gpath) ||
               k_strncmp(gpath, "/proc/", 6) == 0 ||
               k_strncmp(gpath, "/sys/", 5) == 0) {
        return 125;
    }
    int want_write = (vma->prot & PROT_WRITE) != 0;
    if (want_write && ckpt_is_ro_guest(gpath)) return 125;
    if (want_write && !is_hl_blob && !is_dedup_blob && g_upper_len > 0 && is_overlay_path(gpath)) {
        static char up_path[MAX_PATH];
        ovl_join(g_upper, g_upper_len, gpath, up_path, sizeof(up_path));
        if (!ovl_lstat_exists(up_path, NULL)) {
            if (ovl_copy_up(gpath, 0) < 0) return 125;
        }
        k_strlcpy(hpath, up_path, sizeof(hpath));
    }
    int ofl = (want_write ? O_RDWR : O_RDONLY) | O_CLOEXEC | ((is_hl_blob || is_dedup_blob) ? O_NOFOLLOW : 0);
    int sfd = (int)svc4(__NR_openat, AT_FDCWD, (long)hpath, ofl, 0);
    if (sfd < 0) return 125;
    static struct stat st;
    if (svc2(__NR_fstat, sfd, (long)&st) != 0 || !S_ISREG(st.st_mode)) {
        svc1(__NR_close, sfd);
        return 125;
    }
    uintptr_t lo = (uintptr_t)vma->start;
    size_t len = (size_t)(vma->end - vma->start);
    long m = svc6(__NR_mmap, (long)lo, (long)len, (long)vma->prot,
                  MAP_SHARED | MAP_FIXED_NOREPLACE, sfd, (long)sf->pgoff);
    if (m == -EEXIST) { svc1(__NR_close, sfd); return 75; }
    if (m == -EINVAL || m == -EOPNOTSUPP) {
        m = svc6(__NR_mmap, (long)lo, (long)len, (long)vma->prot,
                 MAP_SHARED | MAP_FIXED, sfd, (long)sf->pgoff);
    }
    svc1(__NR_close, sfd);
    if ((m < 0 && m > -4096) || (uintptr_t)m != lo) return 125;
    return 0;
}

static __attribute__((noinline)) void ckpt_track_dir_fd(int gfd, int is_dir, const char *guest_path) {
    if (!is_dir || !guest_path || !guest_path[0]) return;
    static char hpath[MAX_PATH], gpath[MAX_PATH];
    if (resolve_path(AT_FDCWD, guest_path, hpath, sizeof(hpath), gpath, sizeof(gpath), 1) != 0) return;
    if (g_vstate && g_vstate->init_pid > 0 &&
        (k_strcmp(gpath, "/proc") == 0 || k_strcmp(gpath, "/proc/") == 0)) {
        vproc_dir_track(gfd);
    } else if (g_upper_len > 0 && is_overlay_path(gpath)) {
        static char up_dir[MAX_PATH];
        ovl_join(g_upper, g_upper_len, gpath, up_dir, sizeof(up_dir));
        int in_upper = (k_strcmp(hpath, up_dir) == 0);
        int has_bind = ovl_has_child_bind(gpath);
        int open_lower = 0;
        if (in_upper) {
            struct stat ust;
            if (ovl_lstat_exists(up_dir, &ust) && S_ISDIR(ust.st_mode)) open_lower = 1;
        }
        if (open_lower || has_bind) ovl_dir_track(gfd, gpath, open_lower);
    } else if (ovl_has_child_bind(gpath)) {
        ovl_dir_track(gfd, gpath, 0);
    }
}

static __attribute__((noinline)) int restore_proc_v6_slice(
    int fd, uint64_t base_off, uint64_t slice_sz,
    const struct tree_shared_fds *tsh, int is_tree_member) {
    uint64_t cursor = base_off;
    uint64_t slice_end = (slice_sz > 0) ? (base_off + slice_sz) : ~0ULL;

    if (pread_all_svc(fd, &g_restore_hdr, sizeof(g_restore_hdr), &cursor) != (long)sizeof(g_restore_hdr) ||
        ckpt_validate_header(&g_restore_hdr) != 0) {
        k_write_str(2, "vroot-restore: invalid checkpoint header\n");
        return 125;
    }
    g_restore_hdr.current_exe[sizeof(g_restore_hdr.current_exe) - 1] = '\0';
    g_restore_hdr.cwd_guest[sizeof(g_restore_hdr.cwd_guest) - 1] = '\0';
    g_restore_hdr.hostname[sizeof(g_restore_hdr.hostname) - 1] = '\0';

    static struct ckpt_v7_ext v7_ext;
    k_memset(&v7_ext, 0, sizeof(v7_ext));
    if (g_restore_hdr.version == 6U) {
        static struct ckpt_v6_ext v6_legacy;
        if (pread_all_svc(fd, &v6_legacy, sizeof(v6_legacy), &cursor) != (long)sizeof(v6_legacy)) {
            k_write_str(2, "vroot-restore: truncated v6 extension header\n");
            return 125;
        }
        v7_ext.sigact_count = v6_legacy.sigact_count;
        v7_ext.timerfd_count = v6_legacy.timerfd_count;
        v7_ext.memfd_count = v6_legacy.memfd_count;
        v7_ext.vtid_count = v6_legacy.vtid_count;
    } else if (g_restore_hdr.version >= 7U) {
        if (pread_all_svc(fd, &v7_ext, sizeof(v7_ext), &cursor) != (long)sizeof(v7_ext)) {
            k_write_str(2, "vroot-restore: truncated v7 extension header\n");
            return 125;
        }
    }
    if (g_restore_hdr.version >= 6U && ckpt_validate_v7_ext(&g_restore_hdr, &v7_ext) != 0) {
        k_write_str(2, "vroot-restore: invalid checkpoint extension header\n");
        return 125;
    }

    {
        size_t tsz = (size_t)g_restore_hdr.thread_count * sizeof(g_restore_threads[0]);
        if (pread_all_svc(fd, g_restore_threads, tsz, &cursor) != (long)tsz) {
            k_write_str(2, "vroot-restore: truncated checkpoint thread table\n");
            return 125;
        }
    }

    static struct ckpt_pipe_desc pipes[MAX_CKPT_PIPES];
    static struct ckpt_sock_desc socks[MAX_CKPT_SOCKS];
    static struct ckpt_epoll_desc epolls[MAX_CKPT_EPOLLS];
    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    static struct ckpt_vma_desc vmas[MAX_CKPT_VMAS];
    static struct ckpt_sigaction_desc sigacts[MAX_CKPT_SIGACTIONS];
    static struct ckpt_timerfd_desc timers[MAX_CKPT_TIMERS];
    static struct ckpt_memfd_desc memfds[MAX_CKPT_MEMFDS];
    static struct ckpt_spair_desc spairs[MAX_CKPT_SPAIRS];
    static struct ckpt_shmanon_desc shmanons[MAX_CKPT_SHMA];
    static struct ckpt_tcp_hold_desc holds[MAX_CKPT_HOLDS];
    static uint64_t fd_ofd_ids[MAX_CKPT_FDS];
    static struct ckpt_shfile_desc shfiles[MAX_CKPT_SHFILES];
    k_memset(fd_ofd_ids, 0, sizeof(fd_ofd_ids));
    for (uint32_t i = 0; i < MAX_CKPT_THREADS; i++) {
        g_restore_altstacks[i].ss_sp = 0;
        g_restore_altstacks[i].ss_size = 0;
        g_restore_altstacks[i].ss_flags = SS_DISABLE;
        g_restore_altstacks[i]._pad = 0;
        g_restore_boot_ss[i] = 0;
    }

    if (g_restore_hdr.pipe_count > 0) {
        size_t psz = (size_t)g_restore_hdr.pipe_count * sizeof(pipes[0]);
        if (pread_all_svc(fd, pipes, psz, &cursor) != (long)psz) return 125;
    }
    if (g_restore_hdr.sock_count > 0) {
        size_t ssz = (size_t)g_restore_hdr.sock_count * sizeof(socks[0]);
        if (pread_all_svc(fd, socks, ssz, &cursor) != (long)ssz) return 125;
    }
    if (g_restore_hdr.epoll_count > 0) {
        size_t esz = (size_t)g_restore_hdr.epoll_count * sizeof(epolls[0]);
        if (pread_all_svc(fd, epolls, esz, &cursor) != (long)esz) return 125;
    }
    if (g_restore_hdr.fd_count > 0) {
        size_t fsz = (size_t)g_restore_hdr.fd_count * sizeof(fds[0]);
        if (pread_all_svc(fd, fds, fsz, &cursor) != (long)fsz) {
            k_write_str(2, "vroot-restore: truncated fd table\n");
            return 125;
        }
        for (uint32_t i = 0; i < g_restore_hdr.fd_count; i++) {
            fds[i].guest_path[sizeof(fds[i].guest_path) - 1] = '\0';
        }
    }
    if (g_restore_hdr.vma_count > 0) {
        size_t vsz = (size_t)g_restore_hdr.vma_count * sizeof(vmas[0]);
        if (pread_all_svc(fd, vmas, vsz, &cursor) != (long)vsz) return 125;
    }
    if (v7_ext.sigact_count > 0) {
        size_t sasz = (size_t)v7_ext.sigact_count * sizeof(sigacts[0]);
        if (pread_all_svc(fd, sigacts, sasz, &cursor) != (long)sasz) return 125;
    }
    if (v7_ext.timerfd_count > 0) {
        size_t tmsz = (size_t)v7_ext.timerfd_count * sizeof(timers[0]);
        if (pread_all_svc(fd, timers, tmsz, &cursor) != (long)tmsz) return 125;
    }
    if (v7_ext.memfd_count > 0) {
        size_t mfsz = (size_t)v7_ext.memfd_count * sizeof(memfds[0]);
        if (pread_all_svc(fd, memfds, mfsz, &cursor) != (long)mfsz) return 125;
    }
    g_restore_vtid_count = v7_ext.vtid_count;
    if (v7_ext.vtid_count > 0) {
        size_t vtsz = (size_t)v7_ext.vtid_count * sizeof(g_restore_vtids[0]);
        if (pread_all_svc(fd, g_restore_vtids, vtsz, &cursor) != (long)vtsz) return 125;
    }
    if (v7_ext.spair_count > 0) {
        size_t spsz = (size_t)v7_ext.spair_count * sizeof(spairs[0]);
        if (pread_all_svc(fd, spairs, spsz, &cursor) != (long)spsz) return 125;
    }
    if (v7_ext.shmanon_count > 0) {
        size_t shsz = (size_t)v7_ext.shmanon_count * sizeof(shmanons[0]);
        if (pread_all_svc(fd, shmanons, shsz, &cursor) != (long)shsz) return 125;
    }
    if (v7_ext.hold_count > 0) {
        size_t hsz = (size_t)v7_ext.hold_count * sizeof(holds[0]);
        if (pread_all_svc(fd, holds, hsz, &cursor) != (long)hsz) return 125;
    }
    uint64_t restore_gpu_table = 0;
    if (g_restore_hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_GPU_TABLE)) {
        if (pread_all_svc(fd, &restore_gpu_table, sizeof(restore_gpu_table), &cursor) != (long)sizeof(restore_gpu_table)) {
            k_write_str(2, "vroot-restore: truncated gpu table addr\n");
            return 125;
        }
        if (restore_gpu_table == 0) {
            k_write_str(2, "vroot-restore: zero gpu table addr\n");
            return 125;
        }
    }
    if (g_restore_hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_FD_OFD) && g_restore_hdr.fd_count > 0) {
        size_t ofdsz = (size_t)g_restore_hdr.fd_count * sizeof(fd_ofd_ids[0]);
        if (pread_all_svc(fd, fd_ofd_ids, ofdsz, &cursor) != (long)ofdsz) {
            k_write_str(2, "vroot-restore: truncated fd_ofd_ids table\n");
            return 125;
        }
    }
    if (g_restore_hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_ALTSTACK) && g_restore_hdr.thread_count > 0) {
        size_t asz = (size_t)g_restore_hdr.thread_count * sizeof(g_restore_altstacks[0]);
        if (pread_all_svc(fd, g_restore_altstacks, asz, &cursor) != (long)asz) {
            k_write_str(2, "vroot-restore: truncated altstack table\n");
            return 125;
        }
    }
    uint32_t shfile_count = 0;
    if (g_restore_hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_SHFILES)) {
        if (pread_all_svc(fd, &shfile_count, sizeof(shfile_count), &cursor) != (long)sizeof(shfile_count) ||
            shfile_count == 0 || shfile_count > MAX_CKPT_SHFILES) {
            k_write_str(2, "vroot-restore: invalid shfile count\n");
            return 125;
        }
        size_t shfsz = (size_t)shfile_count * sizeof(shfiles[0]);
        if (pread_all_svc(fd, shfiles, shfsz, &cursor) != (long)shfsz) {
            k_write_str(2, "vroot-restore: truncated shfile table\n");
            return 125;
        }
        for (uint32_t s = 0; s < shfile_count; s++) {
            shfiles[s].guest_path[sizeof(shfiles[s].guest_path) - 1] = '\0';
        }
    }
    if (cursor > slice_end) return 125;

    if (is_tree_member && g_vstate) {
        __atomic_fetch_add(&g_vstate->tree.vma_mapped_procs, 1, __ATOMIC_ACQ_REL);
        for (int w = 0; w < 200000; w++) {
            if (__atomic_load_n(&g_vstate->tree.restore_failed, __ATOMIC_ACQUIRE)) {
                int frc = __atomic_load_n(&g_vstate->tree.restore_fail_rc, __ATOMIC_ACQUIRE);
                return frc ? frc : 125;
            }
            if (__atomic_load_n(&g_vstate->tree.vma_mapped_procs, __ATOMIC_ACQUIRE) >=
                __atomic_load_n(&g_vstate->tree.expected_procs, __ATOMIC_ACQUIRE)) {
                break;
            }
            if ((w & 255) == 255 && g_vstate->init_pid > 0 &&
                svc2(__NR_kill, (long)g_vstate->init_pid, 0) == -ESRCH) {
                return 125;
            }
            svc1(__NR_sched_yield, 0);
            ckpt_pause_us(50);
        }
        if (__atomic_load_n(&g_vstate->tree.vma_mapped_procs, __ATOMIC_ACQUIRE) <
            __atomic_load_n(&g_vstate->tree.expected_procs, __ATOMIC_ACQUIRE)) {
            return 125;
        }
    }
    // Ensure slot 0 is ALWAYS the original process main thread (in case VROOT_CKPT_SIG was
    // delivered to a worker thread during dump) so the OS main thread restores main!
    for (uint32_t t = 1; t < g_restore_hdr.thread_count; t++) {
        if (g_restore_threads[t].is_main && !g_restore_threads[0].is_main) {
            static struct ckpt_thread_desc tmp_thr;
            k_memcpy(&tmp_thr, &g_restore_threads[0], sizeof(tmp_thr));
            k_memcpy(&g_restore_threads[0], &g_restore_threads[t], sizeof(tmp_thr));
            k_memcpy(&g_restore_threads[t], &tmp_thr, sizeof(tmp_thr));
            if (t < g_restore_vtid_count) {
                static struct ckpt_vtid_desc tmp_vt;
                k_memcpy(&tmp_vt, &g_restore_vtids[0], sizeof(tmp_vt));
                k_memcpy(&g_restore_vtids[0], &g_restore_vtids[t], sizeof(tmp_vt));
                k_memcpy(&g_restore_vtids[t], &tmp_vt, sizeof(tmp_vt));
            }
            {
                static struct ckpt_altstack_desc tmp_as;
                k_memcpy(&tmp_as, &g_restore_altstacks[0], sizeof(tmp_as));
                k_memcpy(&g_restore_altstacks[0], &g_restore_altstacks[t], sizeof(tmp_as));
                k_memcpy(&g_restore_altstacks[t], &tmp_as, sizeof(tmp_as));
            }
            break;
        }
    }

    // 0. Ensure RLIMIT_NOFILE >= 640 before staging pipe/memfd/socket FDs >= CKPT_STAGE_FD_BASE (512).
    ckpt_ensure_stage_nofile(fd);

    // 1. Strict header/table validation (bounds, alignment, islands, non-overlap, FDs, sockets, epolls)
    {
        const char *val_err = "invalid checkpoint image";
        if (ckpt_validate_tables(&g_restore_hdr, &v7_ext, (uint64_t)vroot_rw_island_size(), g_page_size,
                                 pipes, socks, epolls, fds, vmas, sigacts, timers, memfds,
                                 spairs, shmanons, holds, g_restore_altstacks, shfile_count, shfiles, &val_err) != 0) {
            k_write_str(2, "vroot-restore: ");
            k_write_str(2, val_err);
            k_write_str(2, "\n");
            return 125;
        }
    }
    int vc = check_vmas_no_overlap(vmas, g_restore_hdr.vma_count);
    if (vc != 0) return vc;

    // 1b. Pipe payloads (create locally only in 1-proc mode; pre-created in tsh for tree mode)
    static int rpfd[MAX_CKPT_PIPES][2];
    for (uint32_t p = 0; p < MAX_CKPT_PIPES; p++) { rpfd[p][0] = -1; rpfd[p][1] = -1; }
    for (uint32_t p = 0; p < g_restore_hdr.pipe_count; p++) {
        if (pipes[p].data_bytes > MAX_PIPE_BUF) {
            k_write_str(2, "vroot-restore: invalid pipe buffer size\n");
            return 125;
        }
        if (!tsh) {
            int tp[2] = { -1, -1 };
            if (svc2(__NR_pipe2, (long)tp, O_CLOEXEC) < 0) {
                k_write_str(2, "vroot-restore: pipe2 failed\n");
                return 125;
            }
            for (int k = 0; k < 2; k++) {
                int hi = (int)svc3(__NR_fcntl, tp[k], F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                if (hi < 0) {
                    k_write_str(2, "vroot-restore: failed to stage pipe fd >= 512\n");
                    svc1(__NR_close, tp[0]);
                    svc1(__NR_close, tp[1]);
                    return 125;
                }
                svc1(__NR_close, tp[k]);
                rpfd[p][k] = hi;
            }
            if (pipes[p].data_bytes > 0) {
                if (pread_all_svc(fd, g_pipe_scratch, pipes[p].data_bytes, &cursor) != (long)pipes[p].data_bytes) {
                    k_write_str(2, "vroot-restore: truncated pipe payload\n");
                    return 125;
                }
                if (write_all_svc(rpfd[p][1], g_pipe_scratch, pipes[p].data_bytes) < 0) {
                    k_write_str(2, "vroot-restore: pipe payload inject failed\n");
                    return 125;
                }
            }
        } else {
            cursor += (uint64_t)pipes[p].data_bytes;
        }
    }

    // 1c. Unlinked/memfd payloads (skip creating local memfd if already staged in tsh->ofds[])
    static int rmfd[MAX_CKPT_MEMFDS];
    for (uint32_t m = 0; m < MAX_CKPT_MEMFDS; m++) rmfd[m] = -1;
    uint64_t rmfd_total = 0;
    for (uint32_t m = 0; m < v7_ext.memfd_count; m++) {
        uint32_t mbytes = memfds[m].data_bytes;
        if (mbytes > MAX_CKPT_MEMFD_BYTES || rmfd_total + mbytes > MAX_CKPT_MEMFD_TOTAL) return 125;
        rmfd_total += mbytes;
        int in_tsh = 0;
        if (tsh) {
            for (uint32_t f = 0; f < g_restore_hdr.fd_count && !in_tsh; f++) {
                if (fds[f].kind == CKPT_FD_MEMFD && fds[f].pipe_idx == (int32_t)m && fd_ofd_ids[f] > 0) {
                    for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
                        if (tsh->ofds[o].kind == CKPT_FD_MEMFD && tsh->ofds[o].ofd_id == fd_ofd_ids[f]) {
                            in_tsh = 1;
                            break;
                        }
                    }
                }
            }
        }
        if (in_tsh) {
            cursor += (uint64_t)mbytes;
            continue;
        }
        int mfd_new = ckpt_create_memfd_backing();
        if (mfd_new < 0) {
            k_write_str(2, "vroot-restore: memfd_create failed\n");
            return 125;
        }
        int hi = (int)svc3(__NR_fcntl, mfd_new, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
        if (hi < 0) {
            k_write_str(2, "vroot-restore: failed to stage memfd >= 512\n");
            svc1(__NR_close, mfd_new);
            return 125;
        }
        svc1(__NR_close, mfd_new);
        rmfd[m] = hi;
        uint32_t rem = mbytes;
        while (rem > 0) {
            size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
            if (pread_all_svc(fd, g_pipe_scratch, chunk, &cursor) != (long)chunk) return 125;
            if (write_all_svc(rmfd[m], g_pipe_scratch, chunk) < 0) return 125;
            rem -= (uint32_t)chunk;
        }
        svc3(__NR_lseek, rmfd[m], 0, SEEK_SET);
    }

    // 1d. Socketpair payloads (for 1-proc mode create locally + register in g_vstate; tree mode skips payload)
    static int rspfd[MAX_CKPT_SPAIRS][2];
    for (uint32_t s = 0; s < MAX_CKPT_SPAIRS; s++) { rspfd[s][0] = -1; rspfd[s][1] = -1; }
    for (uint32_t s = 0; s < v7_ext.spair_count; s++) {
        if (spairs[s].data_bytes > MAX_PIPE_BUF) return 125;
        if (!tsh) {
            int idx_dup = -1;
            for (uint32_t k = 0; k < s; k++) {
                if (spairs[k].pair_id == spairs[s].pair_id) { idx_dup = (int)k; break; }
            }
            if (idx_dup >= 0) {
                rspfd[s][0] = rspfd[idx_dup][0];
                rspfd[s][1] = rspfd[idx_dup][1];
            } else {
                int sv[2] = { -1, -1 };
                if (svc4(__NR_socketpair, AF_UNIX, spairs[s].type | SOCK_CLOEXEC, spairs[s].protocol, (long)sv) < 0) return 125;
                for (int k = 0; k < 2; k++) {
                    int hi = (int)svc3(__NR_fcntl, sv[k], F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                    if (hi >= 0) { svc1(__NR_close, sv[k]); rspfd[s][k] = hi; }
                    else rspfd[s][k] = sv[k];
                }
                struct stat st0, st1;
                if (svc2(__NR_fstat, rspfd[s][0], (long)&st0) == 0 &&
                    svc2(__NR_fstat, rspfd[s][1], (long)&st1) == 0) {
                    vspair_record_with_id(spairs[s].pair_id, (uint64_t)st0.st_ino, (uint64_t)st1.st_ino,
                                          spairs[s].type, spairs[s].protocol);
                }
            }
            if (spairs[s].data_bytes > 0) {
                if (pread_all_svc(fd, g_pipe_scratch, spairs[s].data_bytes, &cursor) != (long)spairs[s].data_bytes) return 125;
                int wend = (spairs[s].end_idx == 0) ? 1 : 0;
                if (ckpt_sendto_all(rspfd[s][wend], g_pipe_scratch, spairs[s].data_bytes) < 0) {
                    k_write_str(2, "vroot-restore: failed to inject socketpair payload\n");
                    return 125;
                }
            }
        } else {
            cursor += (uint64_t)spairs[s].data_bytes;
        }
    }

    // 1d2. Stage unread TCP hold RX replay payloads into one private memfd before VMA map
    static uint64_t hold_rx_off[MAX_CKPT_HOLDS];
    int hold_rx_mfd = -1;
    uint64_t hold_rx_total = 0;
    for (uint32_t h = 0; h < v7_ext.hold_count; h++) {
        uint32_t rlen = holds[h].replay_rx_len;
        if (rlen > MAX_VWAKE_REPLAY_RX) {
            k_write_str(2, "vroot-restore: invalid tcp hold rx size\n");
            if (hold_rx_mfd >= 0) svc1(__NR_close, hold_rx_mfd);
            return 125;
        }
        hold_rx_off[h] = hold_rx_total;
        if (rlen == 0) continue;
        if (hold_rx_mfd < 0) {
            int raw_mfd = ckpt_create_memfd_backing_named("vroot-hold-rx");
            if (raw_mfd < 0) {
                k_write_str(2, "vroot-restore: hold rx memfd_create failed\n");
                return 125;
            }
            hold_rx_mfd = (int)svc3(__NR_fcntl, raw_mfd, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
            if (hold_rx_mfd >= 0) svc1(__NR_close, raw_mfd);
            else hold_rx_mfd = raw_mfd;
        }
        uint32_t rem = rlen;
        while (rem > 0) {
            size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
            if (pread_all_svc(fd, g_pipe_scratch, chunk, &cursor) != (long)chunk) {
                k_write_str(2, "vroot-restore: truncated tcp hold rx payload\n");
                svc1(__NR_close, hold_rx_mfd);
                return 125;
            }
            if (write_all_svc(hold_rx_mfd, g_pipe_scratch, chunk) < 0) {
                k_write_str(2, "vroot-restore: failed writing tcp hold rx payload\n");
                svc1(__NR_close, hold_rx_mfd);
                return 125;
            }
            rem -= (uint32_t)chunk;
        }
        hold_rx_total += (uint64_t)rlen;
    }

    // 1e. In 1-process mode, prepare local shmanon memfds before VMA mapping
    static int rshma[MAX_CKPT_SHMA];
    for (uint32_t m = 0; m < MAX_CKPT_SHMA; m++) rshma[m] = -1;
    if (!tsh && v7_ext.shmanon_count > 0) {
        for (uint16_t s = 0; s < v7_ext.shmanon_count; s++) {
            int dup_s = -1;
            for (uint16_t k = 0; k < s; k++) {
                if (shmanons[k].shma_ino == shmanons[s].shma_ino) { dup_s = (int)k; break; }
            }
            if (dup_s >= 0) {
                rshma[s] = rshma[dup_s];
            } else {
                uint64_t mx = 0;
                for (uint16_t k = s; k < v7_ext.shmanon_count; k++) {
                    if (shmanons[k].shma_ino == shmanons[s].shma_ino) {
                        uint64_t e = shmanons[k].pgoff + shmanons[k].vma_len;
                        if (e > mx) mx = e;
                    }
                }
                int mf = ckpt_create_memfd_backing_named("vroot-shma");
                if (mf < 0) return 125;
                if (mx > 0 && svc2(__NR_ftruncate, mf, (long)mx) < 0) { svc1(__NR_close, mf); return 125; }
                int hi = (int)svc3(__NR_fcntl, mf, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                if (hi >= 0) { svc1(__NR_close, mf); rshma[s] = hi; }
                else rshma[s] = mf;
            }
        }
    }

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
    vroot_rewriter_reset_on_exec();
    for (uint32_t i = 0; i < g_restore_hdr.vma_count; i++) {
        uintptr_t lo = (uintptr_t)vmas[i].start;
        size_t len = (size_t)(vmas[i].end - vmas[i].start);
        uint32_t prot = vmas[i].prot;

        if (vmas[i].is_island == CKPT_VMA_SHARED_FILE) {
            int sfi = -1;
            for (uint32_t s = 0; s < shfile_count; s++) {
                if (shfiles[s].vma_start == vmas[i].start && shfiles[s].vma_len == (uint64_t)len) {
                    sfi = (int)s;
                    break;
                }
            }
            if (sfi < 0) return 125;
            int shrc = ckpt_restore_one_shfile(&vmas[i], &shfiles[sfi]);
            if (shrc != 0) return shrc;
            continue;
        }

        if (vmas[i].is_island == CKPT_VMA_SHMANON) {
            int sidx = -1;
            for (uint16_t s = 0; s < v7_ext.shmanon_count; s++) {
                if (shmanons[s].vma_start == vmas[i].start && shmanons[s].vma_len == (uint64_t)len) {
                    sidx = (int)s;
                    break;
                }
            }
            if (sidx < 0) return 125;
            int sh_fd = -1;
            if (tsh) {
                for (uint32_t k = 0; k < tsh->shma_cnt; k++) {
                    if (tsh->shma[k].shma_ino == shmanons[sidx].shma_ino) { sh_fd = tsh->shma[k].mfd; break; }
                }
            } else {
                sh_fd = rshma[sidx];
                if (sh_fd >= 0 && vmas[i].data_bytes > 0) {
                    uint64_t rem = vmas[i].data_bytes;
                    uint64_t dst_off = shmanons[sidx].pgoff;
                    while (rem > 0) {
                        size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
                        if (pread_all_svc(fd, g_pipe_scratch, chunk, &cursor) != (long)chunk) return 125;
                        if (svc4(__NR_pwrite64, sh_fd, (long)g_pipe_scratch, (long)chunk, (long)dst_off) != (long)chunk) return 125;
                        dst_off += (uint64_t)chunk;
                        rem -= (uint64_t)chunk;
                    }
                } else {
                    cursor += vmas[i].data_bytes;
                }
            }
            if (tsh) cursor += vmas[i].data_bytes;
            if (sh_fd < 0) return 125;
            long m = svc6(__NR_mmap, (long)lo, (long)len, (long)prot,
                          MAP_SHARED | MAP_FIXED_NOREPLACE, sh_fd, (long)shmanons[sidx].pgoff);
            if (m == -EEXIST) return 75;
            if (m == -EINVAL || m == -EOPNOTSUPP) {
                m = svc6(__NR_mmap, (long)lo, (long)len, (long)prot,
                         MAP_SHARED | MAP_FIXED, sh_fd, (long)shmanons[sidx].pgoff);
            }
            if (m < 0 && m > -4096) return 125;
            continue;
        }

        if (vmas[i].data_bytes == 0) {
            uint32_t res_prot = (vmas[i].is_island == CKPT_VMA_VGPU_MEM) ? PROT_NONE : prot;
            long m = svc6(__NR_mmap, (long)lo, (long)len, (long)res_prot,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (m == -EEXIST) {
                k_write_str(2, "vroot-restore: EADDRINUSE MAP_FIXED_NOREPLACE collision (retry restore)\n");
                return 75;
            }
            if (m == -EINVAL || m == -EOPNOTSUPP) {
                m = svc6(__NR_mmap, (long)lo, (long)len, (long)res_prot,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            } else if (!(m < 0 && m > -4096) && (uintptr_t)m != lo) {
                svc2(__NR_munmap, m, (long)len);
                k_write_str(2, "vroot-restore: EADDRINUSE mmap address mismatch (retry restore)\n");
                return 75;
            }
            if ((m < 0 && m > -4096) || (uintptr_t)m != lo) {
                k_write_str(2, "vroot-restore: mmap PROT_NONE failed\n");
                return 125;
            }
            continue;
        }

        long m = svc6(__NR_mmap, (long)lo, (long)len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (m == -EEXIST) {
            k_write_str(2, "vroot-restore: EADDRINUSE MAP_FIXED_NOREPLACE collision (retry restore)\n");
            return 75;
        }
        if (m == -EINVAL || m == -EOPNOTSUPP) {
            m = svc6(__NR_mmap, (long)lo, (long)len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        } else if (!(m < 0 && m > -4096) && (uintptr_t)m != lo) {
            svc2(__NR_munmap, m, (long)len);
            k_write_str(2, "vroot-restore: EADDRINUSE mmap address mismatch (retry restore)\n");
            return 75;
        }
        if ((m < 0 && m > -4096) || (uintptr_t)m != lo) {
            k_write_str(2, "vroot-restore: mmap MAP_FIXED failed\n");
            return 125;
        }
        if (pread_all_svc(fd, (void *)lo, (size_t)vmas[i].data_bytes, &cursor) != (long)vmas[i].data_bytes) {
            k_write_str(2, "vroot-restore: truncated vma pages\n");
            return 125;
        }

        if (vmas[i].is_island == CKPT_VMA_ISLAND && len >= 16) {
            uint64_t new_bridge = (uint64_t)(uintptr_t)vroot_rewriter_bridge;
            k_memcpy((void *)(lo + 8), &new_bridge, sizeof(new_bridge));
            vroot_rw_register_restored_island(lo);
        }

        if (prot & PROT_EXEC) {
            __builtin___clear_cache((char *)lo, (char *)(lo + len));
        }
        if (prot != (PROT_READ | PROT_WRITE)) {
            if (svc3(__NR_mprotect, (long)lo, (long)len, (long)prot) != 0) {
                k_write_str(2, "vroot-restore: mprotect failed\n");
                return 125;
            }
        }
    }
    if (cursor > slice_end) return 125;

    if (is_tree_member && g_vstate) {
        __atomic_fetch_add(&g_vstate->tree.vma_mapped_procs, 1, __ATOMIC_ACQ_REL);
        for (int w = 0; w < 200000; w++) {
            if (__atomic_load_n(&g_vstate->tree.restore_failed, __ATOMIC_ACQUIRE)) {
                int frc = __atomic_load_n(&g_vstate->tree.restore_fail_rc, __ATOMIC_ACQUIRE);
                return frc ? frc : 125;
            }
            if (__atomic_load_n(&g_vstate->tree.vma_mapped_procs, __ATOMIC_ACQUIRE) >=
                __atomic_load_n(&g_vstate->tree.expected_procs, __ATOMIC_ACQUIRE)) {
                break;
            }
            if ((w & 255) == 255 && g_vstate->init_pid > 0 &&
                svc2(__NR_kill, (long)g_vstate->init_pid, 0) == -ESRCH) {
                return 125;
            }
            svc1(__NR_sched_yield, 0);
            ckpt_pause_us(50);
        }
        if (__atomic_load_n(&g_vstate->tree.vma_mapped_procs, __ATOMIC_ACQUIRE) <
            __atomic_load_n(&g_vstate->tree.expected_procs, __ATOMIC_ACQUIRE)) {
            return 125;
        }
    }

    __atomic_store_n(&g_virt_uid, g_restore_hdr.virt_uid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_virt_euid, g_restore_hdr.virt_euid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_virt_suid, g_restore_hdr.virt_suid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_virt_gid, g_restore_hdr.virt_gid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_virt_egid, g_restore_hdr.virt_egid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_virt_sgid, g_restore_hdr.virt_sgid, __ATOMIC_RELAXED);
    k_strlcpy(g_current_exe, g_restore_hdr.current_exe, sizeof(g_current_exe));
    {
        char rh[MAX_PATH];
        if (resolve_path(AT_FDCWD, g_current_exe, rh, sizeof(rh), NULL, 0, 1) == 0) {
            vproc_record_exe(g_current_exe, rh);
        } else {
            vproc_record_exe(g_current_exe, "");
        }
        vproc_publish_creds();
    }
    {
        const char *comm = g_current_exe;
        for (const char *q = g_current_exe; *q; q++) if (*q == '/') comm = q + 1;
        svc5(__NR_prctl, PR_SET_NAME, (long)comm, 0, 0, 0);
    }
    if (g_vstate && !is_tree_member && g_restore_hdr.hostname[0]) {
        k_strlcpy(g_vstate->hostname, g_restore_hdr.hostname, sizeof(g_vstate->hostname));
    }
    if (g_restore_hdr.cwd_guest[0]) {
        static char hcwd[MAX_PATH];
        if (resolve_path(AT_FDCWD, g_restore_hdr.cwd_guest, hcwd, sizeof(hcwd), NULL, 0, 1) == 0) {
            (void)k_chdir_path(hcwd);
        }
    }

    // 3b. Restore guest rt_sigaction dispositions (after guest code VMAs are mapped, before resuming!)
    for (uint32_t t = 0; t < g_restore_hdr.thread_count && t < MAX_CKPT_THREADS; t++) {
        if (!(g_restore_altstacks[t].ss_flags & SS_DISABLE) && g_restore_altstacks[t].ss_sp != 0) {
            vkernel_mark_guest_altstack_used();
            break;
        }
    }
    for (uint32_t i = 0; i < v7_ext.sigact_count; i++) {
        int sig = sigacts[i].signum;
        if (sig < 1 || sig > 64 || ckpt_sig_is_internal(sig)) continue;
        struct ckpt_k_sigaction ka;
        ka.handler = sigacts[i].handler;
        ka.flags = sigacts[i].flags;
        ka.restorer = sigacts[i].restorer;
        ka.mask = sigacts[i].mask &
            ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) |
              (1ULL << (SIGSYS - 1))  | (1ULL << (VROOT_CKPT_SIG - 1)) |
              (1ULL << (VROOT_KILL_THREAD_SIG - 1)));
        vkernel_ckpt_set_sigaction(sig, &ka);
    }

    // 4. Restore open Guest FDs in two passes (fail-closed on any duplicate/unrestorable FD):
    //    Pass 1: regular files, anonymous pipes, socketpairs, listening/bound sockets, eventfd, timerfd, unlinked/memfd
    //    Pass 2: epoll FDs + epoll_ctl(EPOLL_CTL_ADD) after all target FDs are at their exact final numbers!
    static int rsfd[MAX_CKPT_SOCKS];
    static int rhold[MAX_CKPT_HOLDS];
    static uint8_t restored_fds[MAX_CKPT_FDS];
    static uint8_t skipped_nonet_fds[MAX_CKPT_FDS];
    k_memset(restored_fds, 0, sizeof(restored_fds));
    k_memset(skipped_nonet_fds, 0, sizeof(skipped_nonet_fds));
    for (uint32_t s = 0; s < MAX_CKPT_SOCKS; s++) rsfd[s] = -1;
    for (uint32_t h = 0; h < MAX_CKPT_HOLDS; h++) rhold[h] = -1;
    for (uint32_t s = 0; s < g_restore_hdr.sock_count; s++) {
        if (tsh) {
            int rfd = -1;
            for (uint32_t k = 0; k < tsh->sock_cnt; k++) {
                if (tsh->socks[k].sock_ino == socks[s].sock_ino) {
                    rfd = tsh->socks[k].fd;
                    break;
                }
            }
            if (rfd == -2) {
                rsfd[s] = -2;
            } else if (rfd < 0) {
                k_write_str(2, "vroot-restore: missing tree shared socket\n");
                if (hold_rx_mfd >= 0) svc1(__NR_close, hold_rx_mfd);
                return 125;
            } else {
                rsfd[s] = rfd;
            }
            continue;
        }
        int rfd = ckpt_restore_one_sock(&socks[s]);
        if (rfd == -2) {
            rsfd[s] = -2; // Intentionally skipped under --no-net
        } else if (rfd < 0) {
            k_write_str(2, "vroot-restore: failed to restore socket\n");
            if (hold_rx_mfd >= 0) svc1(__NR_close, hold_rx_mfd);
            return 125;
        } else {
            rsfd[s] = rfd;
        }
    }
    for (uint32_t h = 0; h < v7_ext.hold_count; h++) {
        int hfd = ckpt_restore_one_tcp_hold(&holds[h], hold_rx_mfd, hold_rx_off[h]);
        if (hfd < 0) {
            k_write_str(2, "vroot-restore: failed to restore TCP hold socket\n");
            for (uint32_t prev = 0; prev < h; prev++) {
                if (rhold[prev] >= 0) { svc1(__NR_close, rhold[prev]); rhold[prev] = -1; }
            }
            for (uint32_t s = 0; s < g_restore_hdr.sock_count; s++) {
                if (rsfd[s] >= 0) { svc1(__NR_close, rsfd[s]); rsfd[s] = -1; }
            }
            if (hold_rx_mfd >= 0) svc1(__NR_close, hold_rx_mfd);
            return 125;
        }
        rhold[h] = hfd;
    }
    if (hold_rx_mfd >= 0) {
        svc1(__NR_close, hold_rx_mfd);
        hold_rx_mfd = -1;
    }

    static uint64_t local_ofd_id[MAX_CKPT_FDS];
    static int local_ofd_fd[MAX_CKPT_FDS];
    static uint8_t ep_from_tsh[MAX_CKPT_FDS];
    uint32_t local_ofd_cnt = 0;
    uint64_t max_restored_ofd = 0;
    k_memset(ep_from_tsh, 0, sizeof(ep_from_tsh));

    for (uint32_t i = 0; i < g_restore_hdr.fd_count; i++) {
        // H4.1: Never allow checkpoint FD replay to overwrite stdio (0..2), staging FDs (>= CKPT_STAGE_FD_BASE), or duplicate FDs!
        if (fds[i].fd < 3 || fds[i].fd >= CKPT_STAGE_FD_BASE || restored_fds[fds[i].fd]) {
            k_write_str(2, "vroot-restore: duplicate or invalid fd descriptor\n");
            return 125;
        }
        restored_fds[fds[i].fd] = 1;
        uint64_t cur_oid = fd_ofd_ids[i];
        if (cur_oid > max_restored_ofd) max_restored_ofd = cur_oid;
        if (fds[i].kind == CKPT_FD_EPOLL) {
            if (tsh && cur_oid > 0) {
                int tsh_ep = -1;
                for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
                    if (tsh->ofds[o].ofd_id == cur_oid && tsh->ofds[o].kind == CKPT_FD_EPOLL) {
                        tsh_ep = tsh->ofds[o].fd;
                        break;
                    }
                }
                if (tsh_ep >= 0) {
                    int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                    if (svc3(__NR_dup3, tsh_ep, fds[i].fd, dflags) < 0) {
                        k_write_str(2, "vroot-restore: shared epoll dup3 failed\n");
                        return 125;
                    }
                    ep_from_tsh[i] = 1;
                    vofd_set(fds[i].fd, cur_oid);
                }
            }
            continue; // Pass 2 adds items (and creates epoll if not shared from tsh)!
        }
        if (fds[i].kind == CKPT_FD_PIPE_RD || fds[i].kind == CKPT_FD_PIPE_WR) {
            int pi = fds[i].pipe_idx;
            if (pi < 0 || (uint32_t)pi >= g_restore_hdr.pipe_count) {
                k_write_str(2, "vroot-restore: invalid pipe fd index\n");
                return 125;
            }
            int src = -1;
            if (tsh) {
                for (uint32_t k = 0; k < tsh->pipe_cnt; k++) {
                    if (tsh->pipes[k].pipe_ino == pipes[pi].pipe_ino) {
                        src = (fds[i].kind == CKPT_FD_PIPE_WR) ? tsh->pipes[k].wfd : tsh->pipes[k].rfd;
                        break;
                    }
                }
            } else {
                src = (fds[i].kind == CKPT_FD_PIPE_WR) ? rpfd[pi][1] : rpfd[pi][0];
            }
            if (src < 0) {
                k_write_str(2, "vroot-restore: missing staged pipe fd\n");
                return 125;
            }
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                k_write_str(2, "vroot-restore: pipe dup3 failed\n");
                return 125;
            }
            if ((fds[i].open_flags & O_NONBLOCK) &&
                svc3(__NR_fcntl, fds[i].fd, F_SETFL, O_NONBLOCK) < 0) {
                k_write_str(2, "vroot-restore: pipe fcntl failed\n");
                return 125;
            }
            if (cur_oid > 0) vofd_set(fds[i].fd, cur_oid);
            continue;
        }
        if (fds[i].kind == CKPT_FD_SOCKPAIR) {
            int si = fds[i].pipe_idx;
            if (si < 0 || (uint16_t)si >= v7_ext.spair_count) {
                k_write_str(2, "vroot-restore: invalid sockpair fd index\n");
                return 125;
            }
            int src = -1;
            uint32_t end = spairs[si].end_idx ? 1U : 0U;
            if (tsh) {
                for (uint32_t k = 0; k < tsh->spair_cnt; k++) {
                    if (tsh->spairs[k].pair_id == spairs[si].pair_id) {
                        src = tsh->spairs[k].sv[end];
                        break;
                    }
                }
            } else {
                src = rspfd[si][end];
            }
            if (src < 0) {
                k_write_str(2, "vroot-restore: missing staged sockpair fd\n");
                return 125;
            }
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                k_write_str(2, "vroot-restore: sockpair dup3 failed\n");
                return 125;
            }
            if ((fds[i].open_flags & O_NONBLOCK) &&
                svc3(__NR_fcntl, fds[i].fd, F_SETFL, O_NONBLOCK) < 0) {
                k_write_str(2, "vroot-restore: sockpair fcntl failed\n");
                return 125;
            }
            continue;
        }
        if (fds[i].kind == CKPT_FD_TCP_HOLD) {
            int hi = fds[i].pipe_idx;
            if (hi < 0 || (uint32_t)hi >= v7_ext.hold_count) {
                k_write_str(2, "vroot-restore: invalid tcp hold fd index\n");
                return 125;
            }
            int src = rhold[hi];
            if (src < 0) {
                k_write_str(2, "vroot-restore: missing staged tcp hold fd\n");
                return 125;
            }
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                k_write_str(2, "vroot-restore: tcp hold dup3 failed\n");
                return 125;
            }
            if ((fds[i].open_flags & O_NONBLOCK) &&
                svc3(__NR_fcntl, fds[i].fd, F_SETFL, O_NONBLOCK) < 0) {
                k_write_str(2, "vroot-restore: tcp hold fcntl failed\n");
                return 125;
            }
            continue;
        }
        if (fds[i].kind == CKPT_FD_SOCKET) {
            int si = fds[i].pipe_idx;
            if (si < 0 || (uint32_t)si >= g_restore_hdr.sock_count) {
                k_write_str(2, "vroot-restore: invalid socket fd index\n");
                return 125;
            }
            int src = rsfd[si];
            if (src == -2) {
                skipped_nonet_fds[fds[i].fd] = 1;
                continue;
            }
            if (src < 0) {
                k_write_str(2, "vroot-restore: missing staged socket fd\n");
                return 125;
            }
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                k_write_str(2, "vroot-restore: socket dup3 failed\n");
                return 125;
            }
            if ((fds[i].open_flags & O_NONBLOCK) &&
                svc3(__NR_fcntl, fds[i].fd, F_SETFL, O_NONBLOCK) < 0) {
                k_write_str(2, "vroot-restore: socket fcntl failed\n");
                return 125;
            }
            continue;
        }
        if (fds[i].kind == CKPT_FD_EVENTFD) {
            int src = -1;
            if (tsh && cur_oid > 0) {
                for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
                    if (tsh->ofds[o].ofd_id == cur_oid && tsh->ofds[o].kind == CKPT_FD_EVENTFD) {
                        src = tsh->ofds[o].fd;
                        break;
                    }
                }
            }
            if (src < 0 && cur_oid > 0) {
                for (uint32_t l = 0; l < local_ofd_cnt; l++) {
                    if (local_ofd_id[l] == cur_oid) { src = local_ofd_fd[l]; break; }
                }
            }
            if (src >= 0) {
                int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                    k_write_str(2, "vroot-restore: shared eventfd dup3 failed\n");
                    return 125;
                }
            } else {
                int efd = ckpt_create_one_eventfd(&fds[i], 0);
                if (efd < 0) {
                    k_write_str(2, "vroot-restore: eventfd2 failed\n");
                    return 125;
                }
                if (efd != fds[i].fd) {
                    int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                    long dr = svc3(__NR_dup3, efd, fds[i].fd, dflags);
                    svc1(__NR_close, efd);
                    if (dr < 0) {
                        k_write_str(2, "vroot-restore: eventfd dup3 failed\n");
                        return 125;
                    }
                } else if (!(fds[i].fd_flags & FD_CLOEXEC)) {
                    svc3(__NR_fcntl, fds[i].fd, F_SETFD, 0);
                }
                if (cur_oid > 0 && local_ofd_cnt < MAX_CKPT_FDS) {
                    local_ofd_id[local_ofd_cnt] = cur_oid;
                    local_ofd_fd[local_ofd_cnt++] = fds[i].fd;
                }
            }
            if (cur_oid > 0) vofd_set(fds[i].fd, cur_oid);
            continue;
        }
        if (fds[i].kind == CKPT_FD_TIMERFD) {
            int ti = fds[i].pipe_idx;
            if (ti < 0 || (uint32_t)ti >= v7_ext.timerfd_count) {
                k_write_str(2, "vroot-restore: invalid timerfd index\n");
                return 125;
            }
            int src = -1;
            if (tsh && cur_oid > 0) {
                for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
                    if (tsh->ofds[o].ofd_id == cur_oid && tsh->ofds[o].kind == CKPT_FD_TIMERFD) {
                        src = tsh->ofds[o].fd;
                        break;
                    }
                }
            }
            if (src < 0 && cur_oid > 0) {
                for (uint32_t l = 0; l < local_ofd_cnt; l++) {
                    if (local_ofd_id[l] == cur_oid) { src = local_ofd_fd[l]; break; }
                }
            }
            if (src >= 0) {
                int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                    k_write_str(2, "vroot-restore: shared timerfd dup3 failed\n");
                    return 125;
                }
            } else {
                int tfd = ckpt_create_one_timerfd(&fds[i], &timers[ti], 0);
                if (tfd < 0) {
                    k_write_str(2, "vroot-restore: timerfd failed\n");
                    return 125;
                }
                if (tfd != fds[i].fd) {
                    int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                    long dr = svc3(__NR_dup3, tfd, fds[i].fd, dflags);
                    svc1(__NR_close, tfd);
                    if (dr < 0) {
                        k_write_str(2, "vroot-restore: timerfd dup3 failed\n");
                        return 125;
                    }
                } else if (!(fds[i].fd_flags & FD_CLOEXEC)) {
                    svc3(__NR_fcntl, fds[i].fd, F_SETFD, 0);
                }
                if (cur_oid > 0 && local_ofd_cnt < MAX_CKPT_FDS) {
                    local_ofd_id[local_ofd_cnt] = cur_oid;
                    local_ofd_fd[local_ofd_cnt++] = fds[i].fd;
                }
            }
            if (cur_oid > 0) vofd_set(fds[i].fd, cur_oid);
            continue;
        }
        if (fds[i].kind == CKPT_FD_MEMFD) {
            int mi = fds[i].pipe_idx;
            if (mi < 0 || (uint32_t)mi >= v7_ext.memfd_count) {
                k_write_str(2, "vroot-restore: invalid memfd index\n");
                return 125;
            }
            int src = -1;
            int from_shared_ofd = 0;
            if (tsh && cur_oid > 0) {
                for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
                    if (tsh->ofds[o].ofd_id == cur_oid && tsh->ofds[o].kind == CKPT_FD_MEMFD) {
                        src = tsh->ofds[o].fd;
                        from_shared_ofd = 1;
                        break;
                    }
                }
            }
            if (src < 0 && cur_oid > 0) {
                for (uint32_t l = 0; l < local_ofd_cnt; l++) {
                    if (local_ofd_id[l] == cur_oid) {
                        src = local_ofd_fd[l];
                        from_shared_ofd = 1;
                        break;
                    }
                }
            }
            if (src < 0) src = rmfd[mi];
            if (src < 0) {
                k_write_str(2, "vroot-restore: missing staged memfd\n");
                return 125;
            }
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            if (svc3(__NR_dup3, src, fds[i].fd, dflags) < 0) {
                k_write_str(2, "vroot-restore: memfd dup3 failed\n");
                return 125;
            }
            if (!from_shared_ofd) {
                int stfl = fds[i].open_flags & (O_NONBLOCK | O_APPEND);
                if (stfl) svc3(__NR_fcntl, fds[i].fd, F_SETFL, stfl);
                if (fds[i].offset > 0 &&
                    svc3(__NR_lseek, fds[i].fd, (long)fds[i].offset, SEEK_SET) < 0) {
                    k_write_str(2, "vroot-restore: memfd lseek failed\n");
                    return 125;
                }
                if (cur_oid > 0 && local_ofd_cnt < MAX_CKPT_FDS) {
                    local_ofd_id[local_ofd_cnt] = cur_oid;
                    local_ofd_fd[local_ofd_cnt++] = fds[i].fd;
                }
            }
            if (cur_oid > 0) vofd_set(fds[i].fd, cur_oid);
            continue;
        }
        {
            int std_alias = -1;
            if (k_strcmp(fds[i].guest_path, "/dev/stdin") == 0) std_alias = 0;
            else if (k_strcmp(fds[i].guest_path, "/dev/stdout") == 0) std_alias = 1;
            else if (k_strcmp(fds[i].guest_path, "/dev/stderr") == 0) std_alias = 2;
            if (std_alias >= 0) {
                int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                if (svc3(__NR_dup3, std_alias, fds[i].fd, dflags) < 0) {
                    k_write_str(2, "vroot-restore: stdio alias dup3 failed\n");
                    return 125;
                }
                continue;
            }
        }
        {
            int shared_src = -1;
            if (tsh && cur_oid > 0) {
                for (uint32_t o = 0; o < tsh->ofd_cnt; o++) {
                    if (tsh->ofds[o].ofd_id == cur_oid && tsh->ofds[o].kind == CKPT_FD_FILE) {
                        shared_src = tsh->ofds[o].fd;
                        break;
                    }
                }
            }
            if (shared_src < 0 && cur_oid > 0) {
                for (uint32_t l = 0; l < local_ofd_cnt; l++) {
                    if (local_ofd_id[l] == cur_oid) { shared_src = local_ofd_fd[l]; break; }
                }
            }
            if (shared_src >= 0) {
                int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                if (svc3(__NR_dup3, shared_src, fds[i].fd, dflags) < 0) {
                    k_write_str(2, "vroot-restore: shared file dup3 failed\n");
                    return 125;
                }
                if (vkernel_is_devfull_fd(shared_src)) vkernel_mark_devfull_fd(fds[i].fd);
                ckpt_track_dir_fd(fds[i].fd, fds[i].is_dir, fds[i].guest_path);
                if (cur_oid > 0) vofd_set(fds[i].fd, cur_oid);
                continue;
            }
        }
        int used_vdevfull = 0;
        int nfd = ckpt_open_one_file_fd(&fds[i], 0, &used_vdevfull);
        if (nfd < 0) {
            if (nfd != -2) k_write_str(2, "vroot-restore: failed to reopen file FD\n");
            return 125;
        }
        if (nfd != fds[i].fd) {
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            long dr = svc3(__NR_dup3, nfd, fds[i].fd, dflags);
            if (used_vdevfull) {
                vkernel_clear_devfull_fd(nfd);
                if (dr >= 0) vkernel_mark_devfull_fd(fds[i].fd);
            }
            svc1(__NR_close, nfd);
            if (dr < 0) {
                k_write_str(2, "vroot-restore: file dup3 failed\n");
                return 125;
            }
        } else if (fds[i].fd_flags & FD_CLOEXEC) {
            svc3(__NR_fcntl, fds[i].fd, F_SETFD, FD_CLOEXEC);
        }
        ckpt_track_dir_fd(fds[i].fd, fds[i].is_dir, fds[i].guest_path);
        if (cur_oid > 0) {
            vofd_set(fds[i].fd, cur_oid);
            if (local_ofd_cnt < MAX_CKPT_FDS) {
                local_ofd_id[local_ofd_cnt] = cur_oid;
                local_ofd_fd[local_ofd_cnt++] = fds[i].fd;
            }
        }
    }
    if (g_vstate && max_restored_ofd > 0) {
        uint64_t cur_next = __atomic_load_n(&g_vstate->tree.next_ofd_id, __ATOMIC_RELAXED);
        while (cur_next <= max_restored_ofd &&
               !__atomic_compare_exchange_n(&g_vstate->tree.next_ofd_id, &cur_next,
                                            max_restored_ofd + 1ULL, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
    }

    for (uint32_t p = 0; p < g_restore_hdr.pipe_count; p++) {
        if (rpfd[p][0] >= 0) svc1(__NR_close, rpfd[p][0]);
        if (rpfd[p][1] >= 0) svc1(__NR_close, rpfd[p][1]);
    }
    for (uint32_t m = 0; m < v7_ext.memfd_count; m++) {
        if (rmfd[m] >= 0) svc1(__NR_close, rmfd[m]);
    }
    if (!tsh) {
        for (uint32_t s = 0; s < g_restore_hdr.sock_count; s++) {
            if (rsfd[s] >= 0) svc1(__NR_close, rsfd[s]);
        }
    }
    for (uint32_t h = 0; h < v7_ext.hold_count; h++) {
        if (rhold[h] >= 0) svc1(__NR_close, rhold[h]);
    }
    if (!tsh) {
        for (uint16_t s = 0; s < v7_ext.spair_count; s++) {
            int k0 = rspfd[s][0], k1 = rspfd[s][1];
            if (k0 >= 0) {
                svc1(__NR_close, k0);
                for (uint16_t u = s + 1; u < v7_ext.spair_count; u++) {
                    if (rspfd[u][0] == k0) rspfd[u][0] = -1;
                }
            }
            if (k1 >= 0) {
                svc1(__NR_close, k1);
                for (uint16_t u = s + 1; u < v7_ext.spair_count; u++) {
                    if (rspfd[u][1] == k1) rspfd[u][1] = -1;
                }
            }
        }
        for (uint16_t m = 0; m < v7_ext.shmanon_count; m++) {
            int km = rshma[m];
            if (km >= 0) {
                svc1(__NR_close, km);
                for (uint16_t u = m + 1; u < v7_ext.shmanon_count; u++) {
                    if (rshma[u] == km) rshma[u] = -1;
                }
            }
        }
    }
    close_tree_shared_fds(tsh);

    static int ep_by_idx[MAX_CKPT_EPOLLS];
    for (uint32_t e = 0; e < MAX_CKPT_EPOLLS; e++) ep_by_idx[e] = -1;

    for (uint32_t i = 0; i < g_restore_hdr.fd_count; i++) {
        if (fds[i].kind != CKPT_FD_EPOLL) continue;
        int ei = fds[i].pipe_idx;
        if (ei < 0 || (uint32_t)ei >= g_restore_hdr.epoll_count) {
            k_write_str(2, "vroot-restore: invalid epoll fd index\n");
            return 125;
        }
        int dup_local = 0;
        if (ep_from_tsh[i]) {
            if (ep_by_idx[ei] < 0) ep_by_idx[ei] = fds[i].fd;
            else dup_local = 1;
        } else if (ep_by_idx[ei] >= 0) {
            int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
            if (svc3(__NR_dup3, ep_by_idx[ei], fds[i].fd, dflags) < 0) {
                k_write_str(2, "vroot-restore: dup epoll dup3 failed\n");
                return 125;
            }
            if (fd_ofd_ids[i] > 0) vofd_set(fds[i].fd, fd_ofd_ids[i]);
            continue;
        } else {
            int ep = (int)svc1(__NR_epoll_create1, EPOLL_CLOEXEC);
            if (ep < 0) {
                k_write_str(2, "vroot-restore: epoll_create1 failed\n");
                return 125;
            }
            if (ep != fds[i].fd) {
                int dflags = (fds[i].fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;
                long dr = svc3(__NR_dup3, ep, fds[i].fd, dflags);
                svc1(__NR_close, ep);
                if (dr < 0) {
                    k_write_str(2, "vroot-restore: epoll dup3 failed\n");
                    return 125;
                }
            } else if (!(fds[i].fd_flags & FD_CLOEXEC)) {
                svc3(__NR_fcntl, fds[i].fd, F_SETFD, 0);
            }
            ep_by_idx[ei] = fds[i].fd;
            if (fd_ofd_ids[i] > 0) vofd_set(fds[i].fd, fd_ofd_ids[i]);
        }
        if (dup_local) continue;
        uint32_t nitems = epolls[ei].item_count;
        if (nitems > MAX_EPOLL_ITEMS) {
            k_write_str(2, "vroot-restore: epoll item count exceeds MAX_EPOLL_ITEMS\n");
            return 125;
        }
        for (uint32_t k = 0; k < nitems; k++) {
            int32_t tfd = epolls[ei].items[k].tfd;
            if (tfd >= 0 && tfd < CKPT_STAGE_FD_BASE && skipped_nonet_fds[tfd]) continue;
            if (ep_from_tsh[i] && tfd > 2 &&
                (tfd >= CKPT_STAGE_FD_BASE || !restored_fds[tfd])) {
                continue;
            }
            struct epoll_event ev;
            k_memset(&ev, 0, sizeof(ev));
            ev.events = epolls[ei].items[k].events;
            ev.data.u64 = epolls[ei].items[k].data;
            long ec = svc4(__NR_epoll_ctl, fds[i].fd, EPOLL_CTL_ADD, tfd, (long)&ev);
            if (ec < 0 && !(ep_from_tsh[i] && ec == -EEXIST)) {
                k_write_str(2, "vroot-restore: epoll_ctl EPOLL_CTL_ADD failed\n");
                return 125;
            }
        }
    }

    // 4b. Re-attach GPU sessions to staged vgpud & rebind DMA-BUF/memfd VMAs + FDs (Lab Exp #2)
    if (restore_gpu_table != 0) {
        if (ckpt_vgpu_rebind_all(restore_gpu_table, vmas, g_restore_hdr.vma_count) != 0) {
            k_write_str(2, "vroot-restore: GPU session/VRAM rebind failed\n");
            return 125;
        }
    }

    // 5. Initialize Virtual TID Table for restored main thread + re-arm main clear_child_tid,
    // unblock VROOT_CKPT_SIG, spawn sibling threads onto dedicated static stacks (each sibling
    // registers its vtid -> new_host_tid and calls set_tid_address() before signaling ready!),
    // wait until all siblings are armed, and fire atomic EL1 rt_sigreturn resurrection!
    if (g_restore_vtid_count > 0) {
        int32_t max_vt = 100000;
        for (uint32_t t = 0; t < g_restore_vtid_count; t++) {
            if (g_restore_vtids[t].vtid > max_vt) max_vt = g_restore_vtids[t].vtid;
        }
        int32_t main_htid = (int32_t)svc1(__NR_gettid, 0);
        vtid_restore_begin(g_restore_vtids[0].vtid, main_htid, g_restore_vtids[0].clear_child_tid, max_vt);
        if (g_restore_vtids[0].clear_child_tid != 0) {
            (void)svc1(__NR_set_tid_address, (long)g_restore_vtids[0].clear_child_tid);
        }
        vtid_set_slot_altstack(0, g_restore_altstacks[0].ss_sp,
                               g_restore_altstacks[0].ss_size,
                               g_restore_altstacks[0].ss_flags);
    }
    g_restore_boot_ss[0] = ((g_restore_altstacks[0].ss_flags & SS_DISABLE) ||
                            g_restore_altstacks[0].ss_sp == 0)
        ? vtid_boot_altstack_for_slot(0) : 0;
    uint64_t unblock = (1ULL << (VROOT_CKPT_SIG - 1)) | (1ULL << (SIGSYS - 1));
    svc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock, 0, 8);

    uint32_t n_threads = g_restore_hdr.thread_count;
    __atomic_store_n(&g_restore_go, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_restore_ready_cnt, 0, __ATOMIC_RELEASE);
    for (uint32_t i = 0; i < n_threads; i++) {
        __atomic_store_n(&g_restore_slot_armed[i], 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_restore_pending, (int32_t)n_threads, __ATOMIC_RELEASE);

    for (uint32_t i = 1; i < n_threads; i++) {
        if (spawn_restore_sibling((int)i) < 0) {
            k_write_str(2, "vroot-restore: failed to clone restored sibling thread\n");
            __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
            (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
            return 124;
        }
    }
    int ready_ok = 0;
    for (int w = 0; w < 50000; w++) {
        if (__atomic_load_n(&g_restore_ready_cnt, __ATOMIC_ACQUIRE) >= (int32_t)(n_threads - 1)) {
            ready_ok = 1;
            break;
        }
        svc1(__NR_sched_yield, 0);
        if (w >= 256) ckpt_pause_us(100);
    }
    if (!ready_ok) {
        k_write_str(2, "vroot-restore: sibling thread arming timeout\n");
        __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
        (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
        svc1(__NR_exit_group, 124);
    }
    return 0;
}

static inline int ckpt_advance_off(uint64_t *cur, uint64_t delta, uint64_t limit) {
    uint64_t next = 0;
    if (__builtin_add_overflow(*cur, delta, &next) || next > limit) return -1;
    *cur = next;
    return 0;
}

struct tree_ofd_tally {
    uint64_t id;
    uint32_t kind;
    uint32_t cnt;
    int32_t  last_p;
};

static struct tree_ofd_tally g_prescan_tally[MAX_TREE_OFD_TRACK];
static uint32_t g_prescan_tally_cnt = 0;

static int tree_prescan_ofd_is_shared(uint64_t id) {
    if (id == 0) return 0;
    for (uint32_t i = 0; i < g_prescan_tally_cnt; i++) {
        if (g_prescan_tally[i].id == id) return (g_prescan_tally[i].cnt >= 2U) ? 1 : 0;
    }
    return 0;
}

static __attribute__((noinline)) int tree_prescan_pass_a(
    int fd, const struct ckpt_mtree_proc_entry *procs, uint32_t proc_count)
{
    g_prescan_tally_cnt = 0;
    static struct ckpt_header hdr;
    static struct ckpt_v7_ext v7_ext;
    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    static uint64_t fd_ofd_ids[MAX_CKPT_FDS];

    for (uint32_t p = 0; p < proc_count; p++) {
        uint64_t cur = procs[p].img_off;
        uint64_t send = 0;
        if (__builtin_add_overflow(cur, procs[p].img_size, &send)) return -1;
        if (pread_all_svc(fd, &hdr, sizeof(hdr), &cur) != (long)sizeof(hdr)) return -1;
        if (ckpt_validate_header(&hdr) != 0 || hdr.version < 6U) return -1;
        k_memset(&v7_ext, 0, sizeof(v7_ext));
        if (hdr.version == 6U) {
            static struct ckpt_v6_ext v6_legacy;
            if (pread_all_svc(fd, &v6_legacy, sizeof(v6_legacy), &cur) != (long)sizeof(v6_legacy)) return -1;
        } else {
            if (pread_all_svc(fd, &v7_ext, sizeof(v7_ext), &cur) != (long)sizeof(v7_ext)) return -1;
        }
        if (ckpt_validate_v7_ext(&hdr, &v7_ext) != 0) return -1;
        if (hdr.version < 7U || !(v7_ext.flags & CKPT_V7_HAS_FD_OFD) || hdr.fd_count == 0) continue;
        if (ckpt_advance_off(&cur, (uint64_t)hdr.thread_count * sizeof(struct ckpt_thread_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)hdr.pipe_count * sizeof(struct ckpt_pipe_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)hdr.sock_count * sizeof(struct ckpt_sock_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)hdr.epoll_count * sizeof(struct ckpt_epoll_desc), send) != 0) return -1;
        {
            size_t fsz = (size_t)hdr.fd_count * sizeof(fds[0]);
            if (cur > send || (uint64_t)fsz > send - cur) return -1;
            if (pread_all_svc(fd, fds, fsz, &cur) != (long)fsz) return -1;
        }
        if (ckpt_advance_off(&cur, (uint64_t)hdr.vma_count * sizeof(struct ckpt_vma_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.sigact_count * sizeof(struct ckpt_sigaction_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.timerfd_count * sizeof(struct ckpt_timerfd_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.memfd_count * sizeof(struct ckpt_memfd_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.vtid_count * sizeof(struct ckpt_vtid_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.spair_count * sizeof(struct ckpt_spair_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.shmanon_count * sizeof(struct ckpt_shmanon_desc), send) != 0) return -1;
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.hold_count * sizeof(struct ckpt_tcp_hold_desc), send) != 0) return -1;
        if (v7_ext.flags & CKPT_V7_HAS_GPU_TABLE) {
            if (ckpt_advance_off(&cur, sizeof(uint64_t), send) != 0) return -1;
        }
        {
            size_t ofdsz = (size_t)hdr.fd_count * sizeof(fd_ofd_ids[0]);
            if (cur > send || (uint64_t)ofdsz > send - cur) return -1;
            if (pread_all_svc(fd, fd_ofd_ids, ofdsz, &cur) != (long)ofdsz) return -1;
        }
        for (uint32_t i = 0; i < hdr.fd_count; i++) {
            uint64_t oid = fd_ofd_ids[i];
            if (oid == 0) continue;
            int idx = -1;
            for (uint32_t t = 0; t < g_prescan_tally_cnt; t++) {
                if (g_prescan_tally[t].id == oid) { idx = (int)t; break; }
            }
            if (idx < 0) {
                if (g_prescan_tally_cnt >= MAX_TREE_OFD_TRACK) continue;
                idx = (int)g_prescan_tally_cnt++;
                g_prescan_tally[idx].id = oid;
                g_prescan_tally[idx].kind = fds[i].kind;
                g_prescan_tally[idx].cnt = 1;
                g_prescan_tally[idx].last_p = (int32_t)p;
            } else {
                if (g_prescan_tally[idx].kind != fds[i].kind) return -1;
                if (g_prescan_tally[idx].last_p != (int32_t)p) {
                    g_prescan_tally[idx].cnt++;
                    g_prescan_tally[idx].last_p = (int32_t)p;
                }
            }
        }
    }
    return 0;
}

static __attribute__((noinline)) int tree_prescan_shared(
    int fd, const struct ckpt_mtree_proc_entry *procs, uint32_t proc_count) {
    k_memset(&g_tree_shared, 0, sizeof(g_tree_shared));
    for (uint32_t i = 0; i < MAX_TREE_PIPES; i++) { g_tree_shared.pipes[i].rfd = -1; g_tree_shared.pipes[i].wfd = -1; }
    for (uint32_t i = 0; i < MAX_TREE_SPAIRS; i++) { g_tree_shared.spairs[i].sv[0] = -1; g_tree_shared.spairs[i].sv[1] = -1; }
    for (uint32_t i = 0; i < MAX_TREE_SHMA; i++) { g_tree_shared.shma[i].mfd = -1; }
    for (uint32_t i = 0; i < MAX_TREE_SOCKS; i++) { g_tree_shared.socks[i].fd = -1; }
    for (uint32_t i = 0; i < MAX_TREE_OFDS; i++) { g_tree_shared.ofds[i].fd = -1; }

    if (tree_prescan_pass_a(fd, procs, proc_count) != 0) return -1;

    static struct ckpt_header hdr;
    static struct ckpt_v7_ext v7_ext;
    static struct ckpt_pipe_desc pipes[MAX_CKPT_PIPES];
    static struct ckpt_sock_desc socks[MAX_CKPT_SOCKS];
    static struct ckpt_fd_desc fds[MAX_CKPT_FDS];
    static struct ckpt_vma_desc vmas[MAX_CKPT_VMAS];
    static struct ckpt_timerfd_desc timers[MAX_CKPT_TIMERS];
    static struct ckpt_memfd_desc memfds[MAX_CKPT_MEMFDS];
    static struct ckpt_spair_desc spairs[MAX_CKPT_SPAIRS];
    static struct ckpt_shmanon_desc shmanons[MAX_CKPT_SHMA];
    static struct ckpt_tcp_hold_desc holds[MAX_CKPT_HOLDS];
    static uint64_t fd_ofd_ids[MAX_CKPT_FDS];

    uint64_t pmask = (uint64_t)g_page_size - 1ULL;
    for (uint32_t p = 0; p < proc_count; p++) {
        uint64_t cur = procs[p].img_off;
        uint64_t send = 0;
        if (__builtin_add_overflow(cur, procs[p].img_size, &send)) return -1;
        if (pread_all_svc(fd, &hdr, sizeof(hdr), &cur) != (long)sizeof(hdr)) return -1;
        if (ckpt_validate_header(&hdr) != 0 || hdr.version < 6U) return -1;
        k_memset(&v7_ext, 0, sizeof(v7_ext));
        if (hdr.version == 6U) {
            static struct ckpt_v6_ext v6_legacy;
            if (pread_all_svc(fd, &v6_legacy, sizeof(v6_legacy), &cur) != (long)sizeof(v6_legacy)) return -1;
            v7_ext.sigact_count = v6_legacy.sigact_count;
            v7_ext.timerfd_count = v6_legacy.timerfd_count;
            v7_ext.memfd_count = v6_legacy.memfd_count;
            v7_ext.vtid_count = v6_legacy.vtid_count;
        } else {
            if (pread_all_svc(fd, &v7_ext, sizeof(v7_ext), &cur) != (long)sizeof(v7_ext)) return -1;
        }
        if (ckpt_validate_v7_ext(&hdr, &v7_ext) != 0) return -1;

        if (ckpt_advance_off(&cur, (uint64_t)hdr.thread_count * sizeof(struct ckpt_thread_desc), send) != 0) return -1;
        if (hdr.pipe_count > 0) {
            size_t psz = (size_t)hdr.pipe_count * sizeof(pipes[0]);
            if (cur > send || (uint64_t)psz > send - cur) return -1;
            if (pread_all_svc(fd, pipes, psz, &cur) != (long)psz) return -1;
        }
        if (hdr.sock_count > 0) {
            size_t ssz = (size_t)hdr.sock_count * sizeof(socks[0]);
            if (cur > send || (uint64_t)ssz > send - cur) return -1;
            if (pread_all_svc(fd, socks, ssz, &cur) != (long)ssz) return -1;
        }
        if (ckpt_advance_off(&cur, (uint64_t)hdr.epoll_count * sizeof(struct ckpt_epoll_desc), send) != 0) return -1;
        if (hdr.fd_count > 0) {
            size_t fsz = (size_t)hdr.fd_count * sizeof(fds[0]);
            if (cur > send || (uint64_t)fsz > send - cur) return -1;
            if (pread_all_svc(fd, fds, fsz, &cur) != (long)fsz) return -1;
            for (uint32_t i = 0; i < hdr.fd_count; i++) fds[i].guest_path[sizeof(fds[i].guest_path) - 1] = '\0';
        }
        if (hdr.vma_count > 0) {
            size_t vsz = (size_t)hdr.vma_count * sizeof(vmas[0]);
            if (cur > send || (uint64_t)vsz > send - cur) return -1;
            if (pread_all_svc(fd, vmas, vsz, &cur) != (long)vsz) return -1;
        }
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.sigact_count * sizeof(struct ckpt_sigaction_desc), send) != 0) return -1;
        if (v7_ext.timerfd_count > 0) {
            size_t tmsz = (size_t)v7_ext.timerfd_count * sizeof(timers[0]);
            if (cur > send || (uint64_t)tmsz > send - cur) return -1;
            if (pread_all_svc(fd, timers, tmsz, &cur) != (long)tmsz) return -1;
        }
        if (v7_ext.memfd_count > 0) {
            size_t msz = (size_t)v7_ext.memfd_count * sizeof(memfds[0]);
            if (cur > send || (uint64_t)msz > send - cur) return -1;
            if (pread_all_svc(fd, memfds, msz, &cur) != (long)msz) return -1;
        }
        if (ckpt_advance_off(&cur, (uint64_t)v7_ext.vtid_count * sizeof(struct ckpt_vtid_desc), send) != 0) return -1;
        if (v7_ext.spair_count > 0) {
            size_t spsz = (size_t)v7_ext.spair_count * sizeof(spairs[0]);
            if (cur > send || (uint64_t)spsz > send - cur) return -1;
            if (pread_all_svc(fd, spairs, spsz, &cur) != (long)spsz) return -1;
        }
        if (v7_ext.shmanon_count > 0) {
            size_t shsz = (size_t)v7_ext.shmanon_count * sizeof(shmanons[0]);
            if (cur > send || (uint64_t)shsz > send - cur) return -1;
            if (pread_all_svc(fd, shmanons, shsz, &cur) != (long)shsz) return -1;
        }
        if (v7_ext.hold_count > 0) {
            size_t hsz = (size_t)v7_ext.hold_count * sizeof(holds[0]);
            if (cur > send || (uint64_t)hsz > send - cur) return -1;
            if (pread_all_svc(fd, holds, hsz, &cur) != (long)hsz) return -1;
        }
        if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_GPU_TABLE)) {
            uint64_t tmp_gtbl = 0;
            if (cur > send || (uint64_t)sizeof(tmp_gtbl) > send - cur) return -1;
            if (pread_all_svc(fd, &tmp_gtbl, sizeof(tmp_gtbl), &cur) != (long)sizeof(tmp_gtbl)) return -1;
        }
        k_memset(fd_ofd_ids, 0, sizeof(fd_ofd_ids));
        if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_FD_OFD) && hdr.fd_count > 0) {
            size_t ofdsz = (size_t)hdr.fd_count * sizeof(fd_ofd_ids[0]);
            if (cur > send || (uint64_t)ofdsz > send - cur) return -1;
            if (pread_all_svc(fd, fd_ofd_ids, ofdsz, &cur) != (long)ofdsz) return -1;
        }
        if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_ALTSTACK) && hdr.thread_count > 0) {
            if (ckpt_advance_off(&cur, (uint64_t)hdr.thread_count * sizeof(struct ckpt_altstack_desc), send) != 0) return -1;
        }
        if (hdr.version >= 7U && (v7_ext.flags & CKPT_V7_HAS_SHFILES)) {
            uint32_t shfc = 0;
            if (cur > send || (uint64_t)sizeof(shfc) > send - cur) return -1;
            if (pread_all_svc(fd, &shfc, sizeof(shfc), &cur) != (long)sizeof(shfc)) return -1;
            if (shfc == 0 || shfc > MAX_CKPT_SHFILES) return -1;
            if (ckpt_advance_off(&cur, (uint64_t)shfc * sizeof(struct ckpt_shfile_desc), send) != 0) return -1;
        }
        if (cur > send) return -1;

        for (uint32_t s = 0; s < hdr.sock_count; s++) {
            int sfound = -1;
            for (uint32_t t = 0; t < g_tree_shared.sock_cnt; t++) {
                if (g_tree_shared.socks[t].sock_ino == socks[s].sock_ino) { sfound = (int)t; break; }
            }
            if (sfound < 0) {
                if (g_tree_shared.sock_cnt >= MAX_TREE_SOCKS) return -1;
                int rfd = ckpt_restore_one_sock(&socks[s]);
                if (rfd == -1 || rfd < -2) return -1;
                if (rfd >= 0 && rfd < CKPT_STAGE_FD_BASE) {
                    int hi = (int)svc3(__NR_fcntl, rfd, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                    svc1(__NR_close, rfd);
                    if (hi < 0) return -1;
                    rfd = hi;
                }
                sfound = (int)g_tree_shared.sock_cnt++;
                g_tree_shared.socks[sfound].sock_ino = socks[s].sock_ino;
                g_tree_shared.socks[sfound].fd = rfd;
            }
        }

        for (uint32_t i = 0; i < hdr.fd_count; i++) {
            uint64_t oid = fd_ofd_ids[i];
            if (oid == 0 || !tree_prescan_ofd_is_shared(oid)) continue;
            if (fds[i].kind != CKPT_FD_FILE && fds[i].kind != CKPT_FD_EVENTFD &&
                fds[i].kind != CKPT_FD_TIMERFD && fds[i].kind != CKPT_FD_EPOLL) {
                continue;
            }
            if (fds[i].kind == CKPT_FD_FILE &&
                (k_strcmp(fds[i].guest_path, "/dev/stdin") == 0 ||
                 k_strcmp(fds[i].guest_path, "/dev/stdout") == 0 ||
                 k_strcmp(fds[i].guest_path, "/dev/stderr") == 0)) {
                continue;
            }
            int found = -1;
            for (uint32_t t = 0; t < g_tree_shared.ofd_cnt; t++) {
                if (g_tree_shared.ofds[t].ofd_id == oid) { found = (int)t; break; }
            }
            if (found >= 0) continue;
            if (g_tree_shared.ofd_cnt >= MAX_TREE_OFDS) return -1;
            int nfd = -1;
            if (fds[i].kind == CKPT_FD_FILE) {
                nfd = ckpt_open_one_file_fd(&fds[i], 1, NULL);
            } else if (fds[i].kind == CKPT_FD_EVENTFD) {
                nfd = ckpt_create_one_eventfd(&fds[i], 1);
            } else if (fds[i].kind == CKPT_FD_TIMERFD) {
                int ti = fds[i].pipe_idx;
                if (ti < 0 || (uint32_t)ti >= v7_ext.timerfd_count) return -1;
                nfd = ckpt_create_one_timerfd(&fds[i], &timers[ti], 1);
            } else if (fds[i].kind == CKPT_FD_EPOLL) {
                int ep = (int)svc1(__NR_epoll_create1, EPOLL_CLOEXEC);
                if (ep >= 0) {
                    nfd = (int)svc3(__NR_fcntl, ep, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                    svc1(__NR_close, ep);
                }
            }
            if (nfd < 0) return -1;
            found = (int)g_tree_shared.ofd_cnt++;
            g_tree_shared.ofds[found].ofd_id = oid;
            g_tree_shared.ofds[found].kind = fds[i].kind;
            g_tree_shared.ofds[found].fd = nfd;
            g_tree_shared.ofds[found].injected = 1;
        }

        for (uint32_t q = 0; q < hdr.pipe_count; q++) {
            if (pipes[q].data_bytes > MAX_PIPE_BUF) return -1;
            int found = -1;
            for (uint32_t t = 0; t < g_tree_shared.pipe_cnt; t++) {
                if (g_tree_shared.pipes[t].pipe_ino == pipes[q].pipe_ino) { found = (int)t; break; }
            }
            if (found < 0) {
                if (g_tree_shared.pipe_cnt >= MAX_TREE_PIPES) return -1;
                int tp[2] = { -1, -1 };
                if (svc2(__NR_pipe2, (long)tp, O_CLOEXEC) < 0) return -1;
                found = (int)g_tree_shared.pipe_cnt++;
                g_tree_shared.pipes[found].pipe_ino = pipes[q].pipe_ino;
                g_tree_shared.pipes[found].injected = 0;
                for (int k = 0; k < 2; k++) {
                    int hi = (int)svc3(__NR_fcntl, tp[k], F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                    if (hi >= 0) { svc1(__NR_close, tp[k]); }
                    else hi = tp[k];
                    if (k == 0) g_tree_shared.pipes[found].rfd = hi;
                    else g_tree_shared.pipes[found].wfd = hi;
                }
            }
            if (pipes[q].data_bytes > 0) {
                if (cur > send || (uint64_t)pipes[q].data_bytes > send - cur) return -1;
                if (pread_all_svc(fd, g_pipe_scratch, pipes[q].data_bytes, &cur) != (long)pipes[q].data_bytes) return -1;
                if (!g_tree_shared.pipes[found].injected) {
                    if (write_all_svc(g_tree_shared.pipes[found].wfd, g_pipe_scratch, pipes[q].data_bytes) < 0) return -1;
                    g_tree_shared.pipes[found].injected = 1;
                }
            }
        }

        for (uint32_t m = 0; m < v7_ext.memfd_count; m++) {
            if (memfds[m].data_bytes > MAX_CKPT_MEMFD_BYTES) return -1;
            int sh_idx = -1;
            uint64_t sh_oid = 0;
            int32_t sh_fl = 0;
            int64_t sh_off = 0;
            for (uint32_t i = 0; i < hdr.fd_count; i++) {
                if (fds[i].kind == CKPT_FD_MEMFD && fds[i].pipe_idx == (int32_t)m &&
                    fd_ofd_ids[i] > 0 && tree_prescan_ofd_is_shared(fd_ofd_ids[i])) {
                    sh_oid = fd_ofd_ids[i];
                    sh_fl = fds[i].open_flags;
                    sh_off = fds[i].offset;
                    for (uint32_t t = 0; t < g_tree_shared.ofd_cnt; t++) {
                        if (g_tree_shared.ofds[t].ofd_id == sh_oid) { sh_idx = (int)t; break; }
                    }
                    if (sh_idx < 0) {
                        if (g_tree_shared.ofd_cnt >= MAX_TREE_OFDS) return -1;
                        int mf = ckpt_create_memfd_backing();
                        if (mf < 0) return -1;
                        int hi = (int)svc3(__NR_fcntl, mf, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                        svc1(__NR_close, mf);
                        if (hi < 0) return -1;
                        sh_idx = (int)g_tree_shared.ofd_cnt++;
                        g_tree_shared.ofds[sh_idx].ofd_id = sh_oid;
                        g_tree_shared.ofds[sh_idx].kind = CKPT_FD_MEMFD;
                        g_tree_shared.ofds[sh_idx].fd = hi;
                        g_tree_shared.ofds[sh_idx].injected = 0;
                    }
                    break;
                }
            }
            if (sh_idx >= 0 && !g_tree_shared.ofds[sh_idx].injected) {
                uint32_t rem = memfds[m].data_bytes;
                while (rem > 0) {
                    size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
                    if (cur > send || (uint64_t)chunk > send - cur) return -1;
                    if (pread_all_svc(fd, g_pipe_scratch, chunk, &cur) != (long)chunk) return -1;
                    if (write_all_svc(g_tree_shared.ofds[sh_idx].fd, g_pipe_scratch, chunk) < 0) return -1;
                    rem -= (uint32_t)chunk;
                }
                int stfl = sh_fl & (O_NONBLOCK | O_APPEND);
                if (stfl) svc3(__NR_fcntl, g_tree_shared.ofds[sh_idx].fd, F_SETFL, stfl);
                if (sh_off >= 0) svc3(__NR_lseek, g_tree_shared.ofds[sh_idx].fd, (long)sh_off, SEEK_SET);
                g_tree_shared.ofds[sh_idx].injected = 1;
            } else {
                if (ckpt_advance_off(&cur, (uint64_t)memfds[m].data_bytes, send) != 0) return -1;
            }
        }

        for (uint16_t s = 0; s < v7_ext.spair_count; s++) {
            int32_t stype = spairs[s].type;
            if ((stype != SOCK_STREAM && stype != SOCK_DGRAM && stype != SOCK_SEQPACKET) ||
                spairs[s].protocol != 0 || spairs[s].end_idx > 1U ||
                spairs[s].data_bytes > MAX_PIPE_BUF) {
                return -1;
            }
            int found = -1;
            for (uint32_t t = 0; t < g_tree_shared.spair_cnt; t++) {
                if (g_tree_shared.spairs[t].pair_id == spairs[s].pair_id) { found = (int)t; break; }
            }
            if (found < 0) {
                if (g_tree_shared.spair_cnt >= MAX_TREE_SPAIRS) return -1;
                int sv[2] = { -1, -1 };
                if (svc4(__NR_socketpair, AF_UNIX, spairs[s].type | SOCK_CLOEXEC, spairs[s].protocol, (long)sv) < 0) return -1;
                found = (int)g_tree_shared.spair_cnt++;
                g_tree_shared.spairs[found].pair_id = spairs[s].pair_id;
                g_tree_shared.spairs[found].injected_mask = 0;
                g_tree_shared.spairs[found].type = spairs[s].type;
                g_tree_shared.spairs[found].protocol = spairs[s].protocol;
                for (int k = 0; k < 2; k++) {
                    int hi = (int)svc3(__NR_fcntl, sv[k], F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                    if (hi >= 0) { svc1(__NR_close, sv[k]); g_tree_shared.spairs[found].sv[k] = hi; }
                    else g_tree_shared.spairs[found].sv[k] = sv[k];
                }
                struct stat st0, st1;
                if (svc2(__NR_fstat, g_tree_shared.spairs[found].sv[0], (long)&st0) == 0 &&
                    svc2(__NR_fstat, g_tree_shared.spairs[found].sv[1], (long)&st1) == 0) {
                    vspair_record_with_id(spairs[s].pair_id, (uint64_t)st0.st_ino, (uint64_t)st1.st_ino,
                                          spairs[s].type, spairs[s].protocol);
                }
            }
            if (spairs[s].data_bytes > 0) {
                uint32_t e = spairs[s].end_idx ? 1U : 0U;
                if (cur > send || (uint64_t)spairs[s].data_bytes > send - cur) return -1;
                if (pread_all_svc(fd, g_pipe_scratch, spairs[s].data_bytes, &cur) != (long)spairs[s].data_bytes) return -1;
                if (!(g_tree_shared.spairs[found].injected_mask & (1U << e))) {
                    int wend = e ^ 1U;
                    if (ckpt_sendto_all(g_tree_shared.spairs[found].sv[wend], g_pipe_scratch, spairs[s].data_bytes) < 0) {
                        return -1;
                    }
                    g_tree_shared.spairs[found].injected_mask |= (1U << e);
                }
            }
        }
        for (uint32_t h = 0; h < v7_ext.hold_count; h++) {
            if (holds[h].replay_rx_len > MAX_VWAKE_REPLAY_RX) return -1;
            if (ckpt_advance_off(&cur, (uint64_t)holds[h].replay_rx_len, send) != 0) return -1;
        }

        uint64_t vma_cur = cur;
        for (uint32_t v = 0; v < hdr.vma_count; v++) {
            if (vmas[v].end <= vmas[v].start ||
                (vmas[v].data_bytes != 0 && vmas[v].data_bytes != (vmas[v].end - vmas[v].start))) {
                return -1;
            }
            if (vmas[v].is_island == CKPT_VMA_SHMANON) {
                int sidx = -1;
                for (uint16_t s = 0; s < v7_ext.shmanon_count; s++) {
                    if (shmanons[s].vma_start == vmas[v].start &&
                        shmanons[s].vma_len == (vmas[v].end - vmas[v].start)) {
                        sidx = (int)s;
                        break;
                    }
                }
                if (sidx < 0) return -1;
                uint64_t sv = shmanons[sidx].vma_start;
                uint64_t sl = shmanons[sidx].vma_len;
                uint64_t sp = shmanons[sidx].pgoff;
                uint64_t vend = 0, need_len = 0;
                if (sl == 0 || (sv & pmask) != 0 || (sl & pmask) != 0 || (sp & pmask) != 0 ||
                    __builtin_add_overflow(sv, sl, &vend) ||
                    __builtin_add_overflow(sp, sl, &need_len) ||
                    need_len > MAX_CKPT_SHMANON_LEN) {
                    return -1;
                }
                int found = -1;
                for (uint32_t t = 0; t < g_tree_shared.shma_cnt; t++) {
                    if (g_tree_shared.shma[t].shma_ino == shmanons[sidx].shma_ino) { found = (int)t; break; }
                }
                if (found < 0) {
                    if (g_tree_shared.shma_cnt >= MAX_TREE_SHMA) return -1;
                    int mf = ckpt_create_memfd_backing_named("vroot-shma");
                    if (mf < 0) return -1;
                    int hi = (int)svc3(__NR_fcntl, mf, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
                    if (hi >= 0) svc1(__NR_close, mf);
                    else hi = mf;
                    found = (int)g_tree_shared.shma_cnt++;
                    g_tree_shared.shma[found].shma_ino = shmanons[sidx].shma_ino;
                    g_tree_shared.shma[found].max_len = 0;
                    g_tree_shared.shma[found].mfd = hi;
                }
                if (need_len > g_tree_shared.shma[found].max_len) {
                    if (svc2(__NR_ftruncate, g_tree_shared.shma[found].mfd, (long)need_len) < 0) return -1;
                    g_tree_shared.shma[found].max_len = need_len;
                }
                if (vmas[v].data_bytes > 0) {
                    if (vma_cur > send || vmas[v].data_bytes > send - vma_cur) return -1;
                    uint64_t rem = vmas[v].data_bytes;
                    uint64_t dst_off = shmanons[sidx].pgoff;
                    while (rem > 0) {
                        size_t chunk = (rem > sizeof(g_pipe_scratch)) ? sizeof(g_pipe_scratch) : (size_t)rem;
                        if (pread_all_svc(fd, g_pipe_scratch, chunk, &vma_cur) != (long)chunk) return -1;
                        if (svc4(__NR_pwrite64, g_tree_shared.shma[found].mfd, (long)g_pipe_scratch,
                                 (long)chunk, (long)dst_off) != (long)chunk) return -1;
                        dst_off += (uint64_t)chunk;
                        rem -= (uint64_t)chunk;
                    }
                }
            } else {
                if (ckpt_advance_off(&vma_cur, vmas[v].data_bytes, send) != 0) return -1;
            }
        }
        if (vma_cur > send) return -1;
    }
    return 0;
}

static __attribute__((noinline)) int spawn_tree_children_rec(
    int32_t my_vpid, const struct ckpt_mtree_proc_entry *procs, uint32_t proc_count,
    uint32_t visited_mask, uint32_t depth, int *my_slice_out) {
    if (depth >= MAX_CKPT_PROCS || proc_count > MAX_CKPT_PROCS) return -1;
    int my_idx = -1;
    for (uint32_t i = 0; i < proc_count; i++) {
        if (procs[i].vpid == my_vpid) { my_idx = (int)i; break; }
    }
    if (my_idx < 0 || (visited_mask & (1U << (uint32_t)my_idx))) return -1;
    visited_mask |= (1U << (uint32_t)my_idx);
    *my_slice_out = my_idx;

    for (uint32_t k = 1; k < proc_count; k++) {
        if (procs[k].parent_vpid != my_vpid) continue;
        if (procs[k].vpid == my_vpid || (visited_mask & (1U << k))) return -1;
        long cr = svc5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
        if (cr < 0) return -1;
        if (cr == 0) {
            pid_t ch = (pid_t)svc1(__NR_getpid, 0);
            (void)vpid_register_restored(ch, procs[k].vpid, procs[k].parent_vpid,
                                         procs[k].pgid_vpid, procs[k].sid_vpid);
            return spawn_tree_children_rec(procs[k].vpid, procs, proc_count,
                                           visited_mask, depth + 1U, my_slice_out);
        } else {
            (void)vpid_register_restored((pid_t)cr, procs[k].vpid, procs[k].parent_vpid,
                                         procs[k].pgid_vpid, procs[k].sid_vpid);
        }
    }
    return 0;
}

static __attribute__((noinline)) int spawn_tree_children(
    int32_t my_vpid, const struct ckpt_mtree_proc_entry *procs, uint32_t proc_count,
    int *my_slice_out) {
    return spawn_tree_children_rec(my_vpid, procs, proc_count, 0U, 0U, my_slice_out);
}

static __attribute__((noinline, noreturn)) void tree_restore_coord(int fd) {
    static struct ckpt_mtree_header mt_hdr;
    static struct ckpt_mtree_proc_entry mt_procs[MAX_CKPT_PROCS];
    uint64_t off = 0;
    if (pread_all_svc(fd, &mt_hdr, sizeof(mt_hdr), &off) != (long)sizeof(mt_hdr) ||
        mt_hdr.magic != VROOT_MTREE_MAGIC ||
        (mt_hdr.version != 6U && mt_hdr.version != VROOT_CKPT_VERSION) ||
        mt_hdr.proc_count < 2 || mt_hdr.proc_count > MAX_CKPT_PROCS) {
        k_write_str(2, "vroot-restore: invalid mtree header\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }
    if (verify_file_crc32(fd, (uint64_t)CKPT_MTREE_CRC_OFF, mt_hdr.crc32) != 0) {
        k_write_str(2, "vroot-restore: mtree CRC32 mismatch\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }
    size_t ptsz = (size_t)mt_hdr.proc_count * sizeof(mt_procs[0]);
    if (pread_all_svc(fd, mt_procs, ptsz, &off) != (long)ptsz) {
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }
    const char *mt_err = NULL;
    if (ckpt_validate_mtree_table(&mt_hdr, mt_procs, 0, &mt_err) != 0) {
        k_write_str(2, "vroot-restore: ");
        k_write_str(2, mt_err ? mt_err : "invalid mtree table");
        k_write_str(2, "\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    if (tree_prescan_shared(fd, mt_procs, mt_hdr.proc_count) != 0) {
        k_write_str(2, "vroot-restore: mtree shared IPC setup failed\n");
        close_tree_shared_fds(&g_tree_shared);
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    if (g_vstate) {
        vpid_reset_for_restore((pid_t)svc1(__NR_getpid, 0), mt_hdr.next_vpid);
        __atomic_store_n(&g_vstate->tree.expected_procs, mt_hdr.proc_count, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.vma_ready_procs, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.vma_mapped_procs, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.restored_procs, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.restore_go, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.restore_failed, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vstate->tree.restore_fail_rc, 0, __ATOMIC_RELEASE);
    }

    int my_slice = -1;
    if (spawn_tree_children(1, mt_procs, mt_hdr.proc_count, &my_slice) != 0 || my_slice < 0) {
        if (g_vstate) {
            __atomic_store_n(&g_vstate->tree.restore_fail_rc, 125, __ATOMIC_RELEASE);
            __atomic_store_n(&g_vstate->tree.restore_failed, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_vstate->tree.restore_go, 2U, __ATOMIC_RELEASE);
            (void)svc6(__NR_futex, (long)&g_vstate->tree.restore_go, FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
        }
        __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
        (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
        close_tree_shared_fds(&g_tree_shared);
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    int rc = restore_proc_v6_slice(fd, mt_procs[my_slice].img_off, mt_procs[my_slice].img_size, &g_tree_shared, 1);
    svc1(__NR_close, fd);
    g_restore_fd = -1;
    if (rc != 0) {
        if (g_vstate) {
            __atomic_store_n(&g_vstate->tree.restore_fail_rc, rc, __ATOMIC_RELEASE);
            __atomic_store_n(&g_vstate->tree.restore_failed, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_vstate->tree.restore_go, 2U, __ATOMIC_RELEASE);
            (void)svc6(__NR_futex, (long)&g_vstate->tree.restore_go, FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
        }
        __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
        (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
        close_tree_shared_fds(&g_tree_shared);
        svc1(__NR_exit_group, rc);
    }

    if (g_vstate) {
        uint32_t done_cnt = __atomic_add_fetch(&g_vstate->tree.restored_procs, 1, __ATOMIC_ACQ_REL);
        if (done_cnt >= mt_hdr.proc_count &&
            !__atomic_load_n(&g_vstate->tree.restore_failed, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&g_vstate->tree.restore_go, 1U, __ATOMIC_RELEASE);
            (void)svc6(__NR_futex, (long)&g_vstate->tree.restore_go, FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
        }
        struct ckpt_timespec fts = { .tv_sec = 0, .tv_nsec = 50000000L };
        for (int w = 0; w < 200; w++) {
            if (__atomic_load_n(&g_vstate->tree.restore_failed, __ATOMIC_ACQUIRE)) {
                int frc = __atomic_load_n(&g_vstate->tree.restore_fail_rc, __ATOMIC_ACQUIRE);
                __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
                (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
                svc1(__NR_exit_group, frc ? frc : 125);
            }
            if (__atomic_load_n(&g_vstate->tree.restore_go, __ATOMIC_ACQUIRE) == 1U) break;
            if (my_slice != 0 && g_vstate->init_pid > 0 &&
                svc2(__NR_kill, (long)g_vstate->init_pid, 0) == -ESRCH) {
                __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
                (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
                svc1(__NR_exit_group, 125);
            }
            (void)svc6(__NR_futex, (long)&g_vstate->tree.restore_go, FUTEX_WAIT, 0, (long)&fts, 0, 0);
        }
        if (__atomic_load_n(&g_vstate->tree.restore_go, __ATOMIC_ACQUIRE) != 1U ||
            __atomic_load_n(&g_vstate->tree.restore_failed, __ATOMIC_ACQUIRE)) {
            int frc = __atomic_load_n(&g_vstate->tree.restore_fail_rc, __ATOMIC_ACQUIRE);
            __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
            (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
            svc1(__NR_exit_group, frc ? frc : 125);
        }
    }

    __atomic_store_n(&g_restore_go, 1U, __ATOMIC_RELEASE);
    (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);

    long pid = svc1(__NR_getpid, 0);
    long tid = svc1(__NR_gettid, 0);
    svc3(__NR_tgkill, pid, tid, VROOT_CKPT_SIG);
    svc1(__NR_exit_group, 124);
    for (;;) {}
}

static void __attribute__((noreturn)) restore_on_loader_stack(void) {
    if (g_host_vma_overflow) {
        k_write_str(2, "vroot-restore: host VMA table overflow\n");
        svc1(__NR_exit_group, 125);
    }
    int fd = g_restore_fd;
    if (fd < 0) {
        fd = (int)svc4(__NR_openat, AT_FDCWD, (long)g_restore_img_path, O_RDONLY | O_CLOEXEC, 0);
    }
    if (fd < 0) {
        k_write_str(2, "vroot-restore: cannot open checkpoint image\n");
        svc1(__NR_exit_group, 125);
    }
    ckpt_ensure_stage_nofile(fd);
    if (fd < CKPT_STAGE_FD_BASE) {
        int hi = (int)svc3(__NR_fcntl, fd, F_DUPFD_CLOEXEC, CKPT_STAGE_FD_BASE);
        if (hi < 0) {
            k_write_str(2, "vroot-restore: failed to stage image fd >= 512\n");
            svc1(__NR_close, fd);
            svc1(__NR_exit_group, 125);
        }
        svc1(__NR_close, fd);
        fd = hi;
    }
    g_restore_fd = fd;

    uint64_t magic = 0;
    uint64_t off0 = 0;
    if (pread_all_svc(fd, &magic, sizeof(magic), &off0) != (long)sizeof(magic)) {
        k_write_str(2, "vroot-restore: cannot read checkpoint magic\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    if (magic == VROOT_MTREE_MAGIC) {
        tree_restore_coord(fd);
    }

    if (magic != VROOT_CKPT_MAGIC) {
        k_write_str(2, "vroot-restore: invalid checkpoint magic\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    off0 = 0;
    if (pread_all_svc(fd, &g_restore_hdr, sizeof(g_restore_hdr), &off0) != (long)sizeof(g_restore_hdr)) {
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }
    if (verify_file_crc32(fd, (uint64_t)VROOT_CKPT_CRC_OFF, g_restore_hdr.crc32) != 0) {
        k_write_str(2, "vroot-restore: checkpoint image CRC32 mismatch (truncated or tampered)\n");
        svc1(__NR_close, fd);
        svc1(__NR_exit_group, 125);
    }

    int rc = restore_proc_v6_slice(fd, 0, 0, NULL, 0);
    svc1(__NR_close, fd);
    g_restore_fd = -1;
    if (rc != 0) {
        __atomic_store_n(&g_restore_go, 2U, __ATOMIC_RELEASE);
        (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
        svc1(__NR_exit_group, rc);
    }

    __atomic_store_n(&g_restore_go, 1U, __ATOMIC_RELEASE);
    (void)svc6(__NR_futex, (long)&g_restore_go, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);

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

void vroot_ckpt_reset_on_exec(void) {
    __atomic_store_n(&g_mt_ckpt.phase, MT_IDLE, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mt_ckpt.parked_siblings, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mt_ckpt.captured_siblings, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mt_ckpt.dirty_retry, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vgpu_icd_table, 0ULL, __ATOMIC_RELEASE);
    ckpt_wait_uc_reset_all();
}
