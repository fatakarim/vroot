.text
.balign 16

// long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
// C ABI: x0=nr, x1=a0, x2=a1, x3=a2, x4=a3, x5=a4, x6=a5
// Linux AArch64 syscall ABI: x8=nr, x0..x5=a0..a5
.global real_svc6
.global real_svc_start
.global real_svc_end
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
real_svc_end:
    ret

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
