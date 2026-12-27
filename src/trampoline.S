// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

.text
.balign 16

// long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
// C ABI: x0=nr, x1=a0, x2=a1, x3=a2, x4=a3, x5=a4, x6=a5
// Linux AArch64 syscall ABI: x8=nr, x0..x5=a0..a5
.global real_svc6
.global real_svc_start
.global real_svc_end
.global real_svc_ckpt6
.global real_svc_ckpt_start
.global real_svc_ckpt_end
.global real_svc_maps6
.global real_svc_maps_start
.global real_svc_maps_end
real_svc6:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
real_svc_start:
    svc #0
    ret

// long real_svc_ckpt6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
// Dedicated internal syscall site for supervisor-authorized checkpoint ctl/out/done opens ONLY.
real_svc_ckpt6:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
real_svc_ckpt_start:
    svc #0
    ret
real_svc_ckpt_end:

// long real_svc_maps6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
// Dedicated internal syscall site for opening /proc/<pid>/maps from vroot internals ONLY.
real_svc_maps6:
    mov  x8, x0
    mov  x0, x1
    mov  x1, x2
    mov  x2, x3
    mov  x3, x4
    mov  x4, x5
    mov  x5, x6
real_svc_maps_start:
    svc  #0
    ret
real_svc_maps_end:

// long real_svc_clone_thread(long flags, long stack, long ptid, long tls, long ctid,
//                            struct clone_thr_ctx *ctx)
// Executes CLONE_THREAD from SIGSYS handler with Virtual TID Table registration,
// CLONE_PARENT_SETTID/CLONE_CHILD_SETTID vtid writes, and exact guest uc_sigmask restore.
.balign 16
.global real_svc_clone_thread
real_svc_clone_thread:
    stp x19, x20, [sp, #-32]!
    stp x29, x30, [sp, #16]
    mov x19, x5                 // x19 = ctx
    ldr x20, [x19, #280]        // x20 = ctx->done
    mov x8, #220                // __NR_clone
    svc #0
    cbz x0, .L_clone_thr_child
    cmp x0, #0
    b.lt .L_clone_thr_parent_ret
.L_clone_thr_wait:
    ldar w9, [x20]
    cbnz w9, .L_clone_thr_parent_ret
    yield
    b   .L_clone_thr_wait
.L_clone_thr_parent_ret:
    ldp x29, x30, [sp, #16]
    ldp x19, x20, [sp], #32
    ret
.L_clone_thr_child:
    // 1) Record child's real kernel host_tid into g_vtid_table[slot].host_tid
    mov x8, #178                // __NR_gettid
    svc #0
    ldr x9, [x19, #256]         // ctx->slot_host_tid
    cbz x9, .L_clone_no_slot
    stlr w0, [x9]
.L_clone_no_slot:
    // 2) Write virtual TID into *ptid (CLONE_PARENT_SETTID) and *ctid (CLONE_CHILD_SETTID)
    ldr w10, [x19, #296]        // ctx->vtid
    ldr x9,  [x19, #264]        // ctx->ptid
    cbz x9, .L_clone_no_ptid
    str w10, [x9]
.L_clone_no_ptid:
    ldr x9,  [x19, #272]        // ctx->ctid
    cbz x9, .L_clone_no_ctid
    str w10, [x9]
.L_clone_no_ctid:
    // 3) Arm per-slot bootstrap sigaltstack WHILE every signal is still blocked (inherited SIGSYS
    //    handler mask), so the first signal can never land on the guest red-zone [sp - 32 .. sp - 1].
    ldr x9, [x19, #304]         // ctx->boot_ss.ss_sp
    cbz x9, .L_clone_no_altstk
    add x0, x19, #304           // &ctx->boot_ss
    mov x1, #0
    mov x8, #132                // __NR_sigaltstack
    svc #0
.L_clone_no_altstk:
    // 4) Restore guest registers (except x0..x3/x8 carried in the child-owned boot_buf), then
    //    release the parent BEFORE unmasking: a VROOT_KILL_THREAD_SIG from execve() can no longer
    //    strand the parent spinning, and no handler can observe x19 = &ctx (parent stack).
    ldr x17, [x19, #328]        // x17 = ctx->boot_buf (vtid slot memory, never the parent stack)
    ldr x16, [x19, #248]        // x16 = regs32[31] = guest pc
    ldp x4,  x5,  [x19, #32]
    ldp x6,  x7,  [x19, #48]
    ldr x9,  [x19, #72]
    ldp x10, x11, [x19, #80]
    ldp x12, x13, [x19, #96]
    ldp x14, x15, [x19, #112]
    ldr x18, [x19, #144]
    ldp x21, x22, [x19, #168]
    ldp x23, x24, [x19, #184]
    ldp x25, x26, [x19, #200]
    ldp x27, x28, [x19, #216]
    ldp x29, x30, [x19, #232]
    mov x0,  x20                // x0 = ctx->done
    ldr x20, [x19, #160]
    ldr x19, [x19, #152]        // last read of ctx; restores guest x19 with 0 child stack writes!
    mov w1,  #1
    stlr w1, [x0]               // Release parent stack frame (ctx is dead from here on)
    // 5) Restore guest sigmask from boot_buf[0] (unblocks SIGSYS & VROOT_CKPT_SIG)
    mov x0, #2                  // SIG_SETMASK
    mov x1, x17                 // &boot_buf[0]
    mov x2, #0
    mov x3, #8
    mov x8, #135                // __NR_rt_sigprocmask
    svc #0
real_svc_end:
    ldp x1,  x2,  [x17, #8]     // guest x1, x2
    ldp x3,  x8,  [x17, #24]    // guest x3, x8
    mov x17, #0
    mov x0,  #0                 // Child clone() return value
    br  x16

// void jump_to_guest(uintptr_t entry, uintptr_t guest_sp)
.global jump_to_guest
jump_to_guest:
    mov x16, x0
    mov sp, x1
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x6, #0
    mov x7, #0
    mov x8, #0
    mov x9, #0
    mov x10, #0
    mov x11, #0
    mov x12, #0
    mov x13, #0
    mov x14, #0
    mov x15, #0
    mov x17, #0
    mov x18, #0
    mov x19, #0
    mov x20, #0
    mov x21, #0
    mov x22, #0
    mov x23, #0
    mov x24, #0
    mov x25, #0
    mov x26, #0
    mov x27, #0
    mov x28, #0
    mov x29, #0
    mov x30, #0
    br x16

// --- ARM64 Dynamic Binary Rewriting Templates (Zero-SIGSYS) ---
.balign 8
.global vroot_island_hdr_template
vroot_island_hdr_template:
    ldr x17, .+8            // +0x00: load 64-bit &vroot_rewriter_bridge from +0x08
    br  x17                 // +0x04: jump to vroot_rewriter_bridge
    .quad 0                 // +0x08: filled at runtime

.balign 8
.global vroot_stub_template
vroot_stub_template:
    stp x16, x17, [sp, #-144]!  // +0x00: skip 128B red-zone (Go runtime.clone!) & save guest x16, x17
    adr x16, .+8                // +0x04: x16 = stub + 0x0C (stub_ret)
    b   .                       // +0x08: patched to `b island_base`
    ldp x16, x17, [sp], #144    // +0x0C: stub_ret (restore x16, x17 & sp)
    b   .                       // +0x10: patched to `b (P + 4)`
    ldp x16, x17, [sp], #144    // +0x14: stub_fallback (= stub_ret + 8)
    svc #0                      // +0x18: fallback svc #0 (outside real_svc_start..end)
    b   .                       // +0x1C: patched to `b (P + 4)`

// --- Zero-SIGSYS ARM64 Syscall Bridge ---
// Entry contract from stub_i -> island_dispatch:
//   [sp] = {guest x16, guest x17}; x16 = stub_ret (stub_fallback = x16 + 8); x17 = scratch
//   ALL other GPRs (x0..x15, x18..x30), NZCV, and NEON q0..q31 are 100% guest state!
// Preserves 100% of x1..x30, sp, NZCV, and q0..q31 (modifies ONLY x0 on handled syscalls,
// or ZERO registers on fallback). Uses <= 64 bytes on guest stack (safe for 2KB Go goroutines!).
.balign 16
.global vroot_rewriter_bridge
vroot_rewriter_bridge:
    stp  x14, x15, [sp, #-16]!
    mrs  x14, nzcv
    lsr  x17, x8, #32
    cbnz x17, .L_reject_high_nr
    cmp  x8, #512
    b.hs .L_fast_fallback
    adrp x15, g_syscall_class
    add  x15, x15, :lo12:g_syscall_class
    ldrb w17, [x15, x8]
    cbz  w17, .L_fast_fallback
    cmp  w17, #2                        // RW_CLASS_LEAF (pure-ASM leaf fast-path)
    b.eq .L_leaf_asm
    cmp  w17, #3                        // RW_CLASS_EXEC_HOOK (mmap / mprotect)
    b.eq .L_exec_hook_chk

.L_enter_vkernel:
    stp  x10, x11, [sp, #-16]!
    stp  x12, x13, [sp, #-16]!
    adrp x10, g_vk_stack_arena
    ldr  x10, [x10, :lo12:g_vk_stack_arena]
    cbz  x10, .L_fallback_pop4
    adrp x15, g_vk_stack_used
    add  x15, x15, :lo12:g_vk_stack_used
    mov  x12, #0
    mov  w11, #1
.L_try_slot:
    add  x13, x15, x12
.L_cas_retry:
    ldaxrb w17, [x13]
    cbnz w17, .L_next_slot
    stlxrb w17, w11, [x13]
    cbnz w17, .L_cas_retry
    b    .L_got_slot
.L_next_slot:
    add  x12, x12, #1
    cmp  x12, #64
    b.lo .L_try_slot

.L_fallback_pop4:
    ldp  x12, x13, [sp], #16
    ldp  x10, x11, [sp], #16
.L_fast_fallback:
    msr  nzcv, x14
    ldp  x14, x15, [sp], #16
    add  x16, x16, #8                   // x16 = stub_fallback
    br   x16

.L_reject_high_nr:
    mov  x0, #-38                       // -ENOSYS (reject non-zero upper 32 bits of x8)
    msr  nzcv, x14
    ldp  x14, x15, [sp], #16
    br   x16                            // stub_ret (skip fallback svc #0)

.L_exec_hook_chk:
    tbnz x2, #2, .L_enter_vkernel       // PROT_EXEC -> hook
    cmp  x8, #222                       // __NR_mmap
    b.ne .L_fast_fallback
    tbz  x3, #0, .L_fast_fallback       // !(flags & MAP_SHARED)
    tbz  x3, #5, .L_fast_fallback       // !(flags & MAP_ANONYMOUS)
    b    .L_enter_vkernel

// Pure-ARM64 Leaf Syscall Fast-Path (0 stack pivot, 0 slot lock, 0 NEON spill):
// Handles trivial read/stub syscalls directly when !vseccomp_active() && !trace.
.L_leaf_asm:
    cmp  x8, #172                       // __NR_getpid
    b.eq .L_leaf_getpid
    cmp  x8, #174                       // __NR_getuid
    b.eq .L_leaf_getuid
    cmp  x8, #175                       // __NR_geteuid
    b.eq .L_leaf_geteuid
    cmp  x8, #176                       // __NR_getgid
    b.eq .L_leaf_getgid
    cmp  x8, #177                       // __NR_getegid
    b.eq .L_leaf_getegid
    mov  x0, #0                         // brk, mount, umount2, setgroups, capset
.L_leaf_ret:
    msr  nzcv, x14
    ldp  x14, x15, [sp], #16
    br   x16
.L_leaf_getuid:
    adrp x15, g_virt_uid
    ldr  w0, [x15, :lo12:g_virt_uid]
    b    .L_leaf_ret
.L_leaf_geteuid:
    adrp x15, g_virt_euid
    ldr  w0, [x15, :lo12:g_virt_euid]
    b    .L_leaf_ret
.L_leaf_getgid:
    adrp x15, g_virt_gid
    ldr  w0, [x15, :lo12:g_virt_gid]
    b    .L_leaf_ret
.L_leaf_getegid:
    adrp x15, g_virt_egid
    ldr  w0, [x15, :lo12:g_virt_egid]
    b    .L_leaf_ret
.L_leaf_getpid:
    mov  x17, x30
    adr  x30, .L_after_leaf_getpid
    b    real_svc_start
.L_after_leaf_getpid:
    mov  x30, x17
    adrp x15, g_vstate
    ldr  x15, [x15, :lo12:g_vstate]
    cbz  x15, .L_leaf_ret
    ldrsw x17, [x15, #68]               // VKERNEL_INIT_PID_OFF (checked via _Static_assert)
    cmp  x17, #0
    b.le .L_leaf_ret
    cmp  x0, x17
    b.ne .L_leaf_ret
    mov  x0, #1
    b    .L_leaf_ret

.L_got_slot:
    // Pivot to 256 KiB usable + extra guard private vkernel stack slot: arena + (idx + 1) * g_vk_stack_stride
    // All vroot C code is compiled with -mgeneral-regs-only -fno-builtin (0 NEON q0..q31 touches),
    // eliminating 384 bytes (48 SIMD stp/ldp ops) per handled syscall!
    add  x17, x12, #1
    adrp x15, g_vk_stack_stride
    ldr  x15, [x15, :lo12:g_vk_stack_stride]
    madd x17, x17, x15, x10
    mov  x15, sp                        // save guest sp
    mov  sp, x17

    sub  sp, sp, #160
    stp  x0,  x1,  [sp, #0]
    stp  x2,  x3,  [sp, #16]
    stp  x4,  x5,  [sp, #32]
    stp  x6,  x7,  [sp, #48]
    stp  x8,  x9,  [sp, #64]
    stp  x18, x19, [sp, #80]
    stp  x20, x21, [sp, #96]
    stp  x22, x23, [sp, #112]
    stp  x29, x30, [sp, #128]

    mov  x19, x15                       // saved guest sp
    mov  x20, x13                       // &g_vk_stack_used[idx]
    mov  x21, x16                       // stub_ret
    mov  x22, x14                       // guest NZCV
    mov  x29, #0
    str  wzr, [sp, #144]                // ctx.need_fallback = 0
    str  x21, [sp, #152]                // ctx.stub_ret = stub_ret (for C-13 exact guest IP)

    // Call C: vroot_rewriter_dispatch(nr, a0, a1, a2, a3, a4, a5, &ctx)
    ldr  x0,  [sp, #64]                 // nr (guest x8)
    ldp  x1,  x2, [sp, #0]              // a0, a1
    ldp  x3,  x4, [sp, #16]             // a2, a3
    ldp  x5,  x6, [sp, #32]             // a4, a5
    add  x7,  sp, #144                  // &ctx
    bl   vroot_rewriter_dispatch

    ldr  w9,  [sp, #144]
    cbnz w9,  .L_c_wants_fallback
    str  x0,  [sp, #0]                  // store syscall return value into saved x0
.L_c_wants_fallback:
    cmp  w9,  #0
    add  x16, x21, #8
    csel x16, x21, x16, eq              // x16 = (need_fallback == 0) ? stub_ret : stub_fallback
    mov  x14, x22                       // guest NZCV
    mov  x15, x19                       // guest sp
    mov  x13, x20                       // &g_vk_stack_used[idx]

    ldp  x0,  x1,  [sp, #0]
    ldp  x2,  x3,  [sp, #16]
    ldp  x4,  x5,  [sp, #32]
    ldp  x6,  x7,  [sp, #48]
    ldp  x8,  x9,  [sp, #64]
    ldp  x18, x19, [sp, #80]
    ldp  x20, x21, [sp, #96]
    ldp  x22, x23, [sp, #112]
    ldp  x29, x30, [sp, #128]

    // Switch back to guest sp BEFORE releasing pool slot (prevents any race on slot reuse!)
    mov  sp, x15
    stlrb wzr, [x13]

    msr  nzcv, x14
    ldp  x12, x13, [sp], #16
    ldp  x10, x11, [sp], #16
    ldp  x14, x15, [sp], #16
    br   x16

// --- SIGSYS Private-Stack Wrapper ---
// Pivots vroot_sigsys_handler(sig, info, uctx) onto a 256 KiB private slot (+ guard page) from g_vk_stack_arena
// (using only 32 bytes on the caller's signal stack, preventing Go 32 KiB gsignal overflow under MAX_PATH=4096!).
.balign 16
.global vroot_sigsys_handler
vroot_sigsys_handler:
    adrp x10, g_vk_stack_arena
    ldr  x10, [x10, :lo12:g_vk_stack_arena]
    cbz  x10, .L_sig_direct
    adrp x15, g_vk_stack_used
    add  x15, x15, :lo12:g_vk_stack_used
    mov  x12, #0
    mov  w11, #1
.L_sig_try:
    add  x13, x15, x12
.L_sig_cas:
    ldaxrb w17, [x13]
    cbnz w17, .L_sig_next
    stlxrb w17, w11, [x13]
    cbnz w17, .L_sig_cas
    b    .L_sig_got
.L_sig_next:
    add  x12, x12, #1
    cmp  x12, #64
    b.lo .L_sig_try
.L_sig_direct:
    // All arena slots busy (>64 threads in vkernel): never run the deep vkernel frames on a 16 KiB
    // boot_ss / Go gsignal stack. Map a transient 256 KiB private stack instead (VROOT_CKPT_SIG is
    // masked by SIGSYS sa_mask, so checkpoint never observes it); on mmap failure keep old path.
    sub  sp, sp, #64
    stp  x29, x30, [sp, #0]
    stp  x19, x20, [sp, #16]
    stp  x0,  x1,  [sp, #32]
    str  x2,       [sp, #48]
    mov  x0, #0
    mov  x1, #0x40000           // 256 KiB
    mov  x2, #3                 // PROT_READ | PROT_WRITE
    mov  x3, #0x22              // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222               // __NR_mmap
    bl   real_svc_start
    mov  x9, #-4096
    cmp  x0, x9
    b.hi .L_sig_dyn_fail
    cbz  x0, .L_sig_dyn_fail
    mov  x19, sp
    mov  x20, x0
    add  x17, x0, #0x40000
    mov  sp, x17
    mov  x29, #0
    ldp  x0,  x1,  [x19, #32]
    ldr  x2,       [x19, #48]
    bl   vroot_sigsys_handler_c
    mov  sp, x19
    mov  x0, x20
    mov  x1, #0x40000
    mov  x8, #215               // __NR_munmap
    bl   real_svc_start
    ldp  x19, x20, [sp, #16]
    ldp  x29, x30, [sp, #0]
    add  sp, sp, #64
    ret
.L_sig_dyn_fail:
    ldp  x0,  x1,  [sp, #32]
    ldr  x2,       [sp, #48]
    ldp  x19, x20, [sp, #16]
    ldp  x29, x30, [sp, #0]
    add  sp, sp, #64
    b    vroot_sigsys_handler_c
.L_sig_got:
    stp  x29, x30, [sp, #-32]!
    stp  x19, x20, [sp, #16]
    mov  x19, sp
    mov  x20, x13
    add  x17, x12, #1
    adrp x15, g_vk_stack_stride
    ldr  x15, [x15, :lo12:g_vk_stack_stride]
    madd x17, x17, x15, x10
    mov  sp, x17
    mov  x29, #0
    bl   vroot_sigsys_handler_c
    mov  sp, x19
    stlrb wzr, [x20]
    ldp  x19, x20, [sp, #16]
    ldp  x29, x30, [sp], #32
    ret

// void vroot_ckpt_call_on_stack(ucontext_t *uc, uintptr_t sp_top, void (*fn)(ucontext_t *))
// Pivots only the checkpoint coordinator onto a private static dump stack after winning CAS.
.balign 16
.global vroot_ckpt_call_on_stack
vroot_ckpt_call_on_stack:
    stp  x29, x30, [sp, #-32]!
    stp  x19, x20, [sp, #16]
    mov  x19, sp
    and  x1,  x1, #-16
    mov  sp,  x1
    mov  x29, #0
    blr  x2
    mov  sp,  x19
    ldp  x19, x20, [sp, #16]
    ldp  x29, x30, [sp], #32
    ret
