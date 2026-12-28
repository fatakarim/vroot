// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// vseccomp.c - Userspace Classic BPF (cBPF) VM for Guest seccomp() & PR_SET_NO_NEW_PRIVS.
// Enables seccomp-aware Linux apps (Chromium, Electron, OpenSSH, systemd, libseccomp)
// without ptrace and without weakening vroot's own outer --sandbox filter.
#include "vroot.h"

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xC00000B7U
#endif
#ifndef SECCOMP_SET_MODE_STRICT
#define SECCOMP_SET_MODE_STRICT 0U
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1U
#endif
#ifndef SECCOMP_GET_ACTION_AVAIL
#define SECCOMP_GET_ACTION_AVAIL 2U
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_KILL_THREAD
#define SECCOMP_RET_KILL_THREAD 0x00000000U
#endif
#ifndef SECCOMP_RET_TRAP
#define SECCOMP_RET_TRAP 0x00030000U
#endif
#ifndef SECCOMP_RET_ERRNO
#define SECCOMP_RET_ERRNO 0x00050000U
#endif
#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE 0x7ff00000U
#endif
#ifndef SECCOMP_RET_LOG
#define SECCOMP_RET_LOG 0x7ffc0000U
#endif
#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7fff0000U
#endif
#ifndef SECCOMP_RET_ACTION_FULL
#define SECCOMP_RET_ACTION_FULL 0xffff0000U
#endif
#ifndef SECCOMP_RET_DATA
#define SECCOMP_RET_DATA 0x0000ffffU
#endif
#ifndef PR_GET_SECCOMP
#define PR_GET_SECCOMP 21
#endif
#ifndef PR_SET_SECCOMP
#define PR_SET_SECCOMP 22
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif

#define MAX_GUEST_BPF_FILTERS 16
#define MAX_GUEST_BPF_INSNS   512

struct guest_bpf_prog {
    uint16_t len;
    struct sock_filter insns[MAX_GUEST_BPF_INSNS];
};

struct guest_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    uint64_t mask;
};

static volatile int g_guest_bpf_lock = 0;
static volatile int g_guest_nnp = 0;
static volatile int g_guest_sc_mode = 0; // 0=disabled, 1=strict, 2=filter
static volatile int g_guest_bpf_count = 0;
static struct guest_bpf_prog g_guest_bpf_chain[MAX_GUEST_BPF_FILTERS];
static struct guest_sigaction g_guest_sigsys_act;

void vseccomp_reset_lock(void) {
    g_guest_bpf_lock = 0;
}

long vseccomp_rt_sigaction(const void *act, void *oldact, size_t sigsetsize) {
    if (sigsetsize != 8) return -EINVAL;
    // C-14: Copy guest structs outside g_guest_bpf_lock so invalid guest pointers never fault under lock!
    struct guest_sigaction new_sa, old_sa;
    if (act) k_memcpy(&new_sa, act, sizeof(new_sa));
    uint64_t sm = k_async_sig_shield_enter();
    k_lock(&g_guest_bpf_lock);
    old_sa = g_guest_sigsys_act;
    if (act) g_guest_sigsys_act = new_sa;
    k_unlock(&g_guest_bpf_lock);
    k_async_sig_shield_exit(sm);
    if (oldact) k_memcpy(oldact, &old_sa, sizeof(old_sa));
    return 0;
}

void vseccomp_reset_sigsys_on_exec(void) {
    // POSIX: caught signal handlers reset to SIG_DFL on execve; SIG_IGN is preserved
    if (g_guest_sigsys_act.handler != NULL && g_guest_sigsys_act.handler != (void *)1) {
        k_memset(&g_guest_sigsys_act, 0, sizeof(g_guest_sigsys_act));
    }
}

int vseccomp_active(void) {
    return __atomic_load_n(&g_guest_sc_mode, __ATOMIC_ACQUIRE) != 0;
}

int vseccomp_get_mode(void) {
    return __atomic_load_n(&g_guest_sc_mode, __ATOMIC_ACQUIRE);
}

long vseccomp_prctl_nnp(int is_set, long a1, long a2, long a3, long a4) {
    if (!is_set) {
        if (a1 || a2 || a3 || a4) return -EINVAL;
        return __atomic_load_n(&g_guest_nnp, __ATOMIC_ACQUIRE);
    }
    if (a1 != 1 || a2 || a3 || a4) return -EINVAL;
    __atomic_store_n(&g_guest_nnp, 1, __ATOMIC_RELEASE);
    return 0;
}

// Validate classic BPF program (bounds, forward-only jumps, terminating RET, no div-by-zero const)
static int validate_cbpf(const struct sock_filter *f, uint16_t len) {
    if (len == 0 || len > MAX_GUEST_BPF_INSNS) return -EINVAL;
    for (uint32_t pc = 0; pc < len; pc++) {
        uint16_t code = f[pc].code;
        uint16_t cls = code & 0x07U;
        uint32_t k = f[pc].k;
        switch (cls) {
        case BPF_LD:
            if (code == (BPF_LD | BPF_W | BPF_ABS)) {
                if ((k & 3U) != 0 || k > sizeof(struct seccomp_data) - 4U) return -EINVAL;
            } else if (code == (BPF_LD | BPF_W | BPF_LEN) || code == (BPF_LD | BPF_IMM)) {
                // OK
            } else if (code == (BPF_LD | BPF_MEM)) {
                if (k >= 16U) return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        case BPF_LDX:
            if (code == (BPF_LDX | BPF_W | BPF_LEN) || code == (BPF_LDX | BPF_IMM)) {
                // OK
            } else if (code == (BPF_LDX | BPF_MEM)) {
                if (k >= 16U) return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        case BPF_ST:
            if (code != BPF_ST || k >= 16U) return -EINVAL;
            break;
        case BPF_STX:
            if (code != BPF_STX || k >= 16U) return -EINVAL;
            break;
        case BPF_ALU: {
            uint16_t op = code & 0xf0U;
            uint16_t src = code & 0x08U;
            if ((code & ~0xffU) != 0) return -EINVAL;
            if (op == BPF_NEG) {
                if (src != BPF_K) return -EINVAL;
            } else if (op == BPF_ADD || op == BPF_SUB || op == BPF_MUL ||
                       op == BPF_DIV || op == BPF_MOD || op == BPF_AND ||
                       op == BPF_OR  || op == BPF_XOR || op == BPF_LSH || op == BPF_RSH) {
                if ((op == BPF_DIV || op == BPF_MOD) && src == BPF_K && k == 0) {
                    return -EINVAL;
                }
            } else {
                return -EINVAL;
            }
            break;
        }
        case BPF_JMP: {
            uint16_t op = code & 0xf0U;
            if ((code & ~0xffU) != 0) return -EINVAL;
            if (op == BPF_JA) {
                if ((code & 0x08U) != BPF_K) return -EINVAL;
                if ((uint64_t)pc + 1ULL + (uint64_t)k >= (uint64_t)len) return -EINVAL;
            } else if (op == BPF_JEQ || op == BPF_JGT || op == BPF_JGE || op == BPF_JSET) {
                if ((uint64_t)pc + 1ULL + (uint64_t)f[pc].jt >= (uint64_t)len ||
                    (uint64_t)pc + 1ULL + (uint64_t)f[pc].jf >= (uint64_t)len) return -EINVAL;
            } else {
                return -EINVAL;
            }
            break;
        }
        case BPF_MISC:
            if (code != (BPF_MISC | BPF_TAX) && code != (BPF_MISC | BPF_TXA)) return -EINVAL;
            break;
        case BPF_RET:
            if (code != (BPF_RET | BPF_K) && code != (BPF_RET | BPF_A)) return -EINVAL;
            break;
        default:
            return -EINVAL;
        }
    }
    if ((f[len - 1].code & 0x07U) != BPF_RET) return -EINVAL;
    return 0;
}

static uint32_t run_cbpf(const struct guest_bpf_prog *prog, const uint8_t *sd) {
    uint32_t A = 0, X = 0;
    uint32_t M[16];
    k_memset(M, 0, sizeof(M));
    uint32_t pc = 0;
    uint32_t len = prog->len;

    while (pc < len) {
        const struct sock_filter *ins = &prog->insns[pc];
        uint16_t code = ins->code;
        uint32_t k = ins->k;
        switch (code) {
        case BPF_LD | BPF_W | BPF_ABS: {
            uint32_t v = 0;
            k_memcpy(&v, sd + k, 4);
            A = v;
            break;
        }
        case BPF_LD | BPF_W | BPF_LEN:
            A = (uint32_t)sizeof(struct seccomp_data);
            break;
        case BPF_LD | BPF_IMM:
            A = k;
            break;
        case BPF_LD | BPF_MEM:
            A = M[k & 15U];
            break;
        case BPF_LDX | BPF_W | BPF_LEN:
            X = (uint32_t)sizeof(struct seccomp_data);
            break;
        case BPF_LDX | BPF_IMM:
            X = k;
            break;
        case BPF_LDX | BPF_MEM:
            X = M[k & 15U];
            break;
        case BPF_ST:
            M[k & 15U] = A;
            break;
        case BPF_STX:
            M[k & 15U] = X;
            break;
        case BPF_ALU | BPF_ADD | BPF_K: A += k; break;
        case BPF_ALU | BPF_SUB | BPF_K: A -= k; break;
        case BPF_ALU | BPF_MUL | BPF_K: A *= k; break;
        case BPF_ALU | BPF_DIV | BPF_K: A = k ? (A / k) : 0; break;
        case BPF_ALU | BPF_MOD | BPF_K: A = k ? (A % k) : 0; break;
        case BPF_ALU | BPF_AND | BPF_K: A &= k; break;
        case BPF_ALU | BPF_OR  | BPF_K: A |= k; break;
        case BPF_ALU | BPF_XOR | BPF_K: A ^= k; break;
        case BPF_ALU | BPF_LSH | BPF_K: A <<= (k & 31U); break;
        case BPF_ALU | BPF_RSH | BPF_K: A >>= (k & 31U); break;
        case BPF_ALU | BPF_ADD | BPF_X: A += X; break;
        case BPF_ALU | BPF_SUB | BPF_X: A -= X; break;
        case BPF_ALU | BPF_MUL | BPF_X: A *= X; break;
        case BPF_ALU | BPF_DIV | BPF_X: if (X == 0) return SECCOMP_RET_KILL_THREAD; A /= X; break;
        case BPF_ALU | BPF_MOD | BPF_X: if (X == 0) return SECCOMP_RET_KILL_THREAD; A %= X; break;
        case BPF_ALU | BPF_AND | BPF_X: A &= X; break;
        case BPF_ALU | BPF_OR  | BPF_X: A |= X; break;
        case BPF_ALU | BPF_XOR | BPF_X: A ^= X; break;
        case BPF_ALU | BPF_LSH | BPF_X: A <<= (X & 31U); break;
        case BPF_ALU | BPF_RSH | BPF_X: A >>= (X & 31U); break;
        case BPF_ALU | BPF_NEG:         A = (uint32_t)(0U - A); break;
        case BPF_JMP | BPF_JA:
            pc += 1U + k;
            continue;
        case BPF_JMP | BPF_JEQ | BPF_K: pc += 1U + ((A == k) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JGT | BPF_K: pc += 1U + ((A >  k) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JGE | BPF_K: pc += 1U + ((A >= k) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JSET | BPF_K: pc += 1U + ((A & k) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JEQ | BPF_X: pc += 1U + ((A == X) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JGT | BPF_X: pc += 1U + ((A >  X) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JGE | BPF_X: pc += 1U + ((A >= X) ? ins->jt : ins->jf); continue;
        case BPF_JMP | BPF_JSET | BPF_X: pc += 1U + ((A & X) ? ins->jt : ins->jf); continue;
        case BPF_MISC | BPF_TAX: X = A; break;
        case BPF_MISC | BPF_TXA: A = X; break;
        case BPF_RET | BPF_K:    return k;
        case BPF_RET | BPF_A:    return A;
        default:
            return SECCOMP_RET_KILL_PROCESS;
        }
        pc++;
    }
    return SECCOMP_RET_KILL_PROCESS;
}

static uint32_t action_rank(uint32_t act) {
    uint32_t a = act & SECCOMP_RET_ACTION_FULL;
    if (a == SECCOMP_RET_KILL_PROCESS) return 0;
    if (a == SECCOMP_RET_KILL_THREAD)  return 1;
    if (a == SECCOMP_RET_TRAP)         return 2;
    if (a == SECCOMP_RET_ERRNO)        return 3;
    if (a == SECCOMP_RET_TRACE)        return 4;
    if (a == SECCOMP_RET_LOG)          return 5;
    if (a == SECCOMP_RET_ALLOW)        return 6;
    return 0;
}

long vseccomp_syscall(unsigned int op, unsigned int flags, void *uargs) {
    if (op == SECCOMP_GET_ACTION_AVAIL) {
        if (flags != 0 || !uargs) return -EINVAL;
        uint32_t act = 0;
        k_memcpy(&act, uargs, sizeof(act));
        switch (act) {
        case SECCOMP_RET_KILL_PROCESS:
        case SECCOMP_RET_KILL_THREAD:
        case SECCOMP_RET_TRAP:
        case SECCOMP_RET_ERRNO:
        case SECCOMP_RET_LOG:
        case SECCOMP_RET_ALLOW:
            return 0;
        default:
            return -EOPNOTSUPP;
        }
    }

    if (op == SECCOMP_SET_MODE_STRICT) {
        if (flags != 0 || uargs != NULL) return -EINVAL;
        uint64_t sm = k_async_sig_shield_enter();
        k_lock(&g_guest_bpf_lock);
        if (__atomic_load_n(&g_guest_sc_mode, __ATOMIC_ACQUIRE) != 0) {
            k_unlock(&g_guest_bpf_lock);
            k_async_sig_shield_exit(sm);
            return -EINVAL;
        }
        __atomic_store_n(&g_guest_sc_mode, 1, __ATOMIC_RELEASE);
        k_unlock(&g_guest_bpf_lock);
        k_async_sig_shield_exit(sm);
        vroot_rewriter_on_guest_seccomp();
        return 0;
    }

    if (op == SECCOMP_SET_MODE_FILTER) {
        if (!uargs) return -EFAULT;
        // Allow standard filter flags (TSYNC=1, LOG=2, SPEC_ALLOW=4, WAIT_KILLABLE=16); reject NEW_LISTENER (8)
        if (flags & ~0x17U) return -EINVAL;
        if (!__atomic_load_n(&g_guest_nnp, __ATOMIC_ACQUIRE) && __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED) != 0) {
            return -EACCES;
        }
        struct sock_fprog prog;
        k_memcpy(&prog, uargs, sizeof(prog));
        if (!prog.filter || prog.len == 0 || prog.len > MAX_GUEST_BPF_INSNS) return -EINVAL;

        struct sock_filter tmp[MAX_GUEST_BPF_INSNS];
        k_memcpy(tmp, prog.filter, (size_t)prog.len * sizeof(struct sock_filter));
        int vrc = validate_cbpf(tmp, prog.len);
        if (vrc < 0) return vrc;

        uint64_t sm = k_async_sig_shield_enter();
        k_lock(&g_guest_bpf_lock);
        if (__atomic_load_n(&g_guest_sc_mode, __ATOMIC_ACQUIRE) == 1) {
            k_unlock(&g_guest_bpf_lock);
            k_async_sig_shield_exit(sm);
            return -EINVAL;
        }
        int cur = __atomic_load_n(&g_guest_bpf_count, __ATOMIC_ACQUIRE);
        if (cur >= MAX_GUEST_BPF_FILTERS) {
            k_unlock(&g_guest_bpf_lock);
            k_async_sig_shield_exit(sm);
            return -ENOMEM;
        }
        g_guest_bpf_chain[cur].len = prog.len;
        k_memcpy(g_guest_bpf_chain[cur].insns, tmp, (size_t)prog.len * sizeof(struct sock_filter));
        __atomic_store_n(&g_guest_bpf_count, cur + 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_guest_sc_mode, 2, __ATOMIC_RELEASE);
        k_unlock(&g_guest_bpf_lock);
        k_async_sig_shield_exit(sm);

        vroot_rewriter_on_guest_seccomp();
        return 0;
    }

    return -EINVAL;
}

long vseccomp_prctl_set(long mode, void *uargs) {
    if (mode == SECCOMP_MODE_STRICT) return vseccomp_syscall(SECCOMP_SET_MODE_STRICT, 0, NULL);
    if (mode == SECCOMP_MODE_FILTER) return vseccomp_syscall(SECCOMP_SET_MODE_FILTER, 0, uargs);
    return -EINVAL;
}

// Returns 0 if syscall is ALLOWED, or 1 if intercepted (result placed in *out_ret).
int vseccomp_check(uint64_t nr, long a0, long a1, long a2, long a3, long a4, long a5,
                   uint64_t ip, ucontext_t *uc, long *out_ret) {
    if ((nr >> 32) != 0) {
        if (out_ret) *out_ret = -ENOSYS;
        return 1;
    }
    int mode = __atomic_load_n(&g_guest_sc_mode, __ATOMIC_ACQUIRE);
    if (mode == 0) return 0;

    if (mode == 1) {
        if (nr == __NR_read || nr == __NR_write || nr == __NR_exit ||
            nr == __NR_exit_group || nr == __NR_rt_sigreturn) {
            return 0;
        }
        svc1(__NR_exit_group, 128 + SIGKILL);
        for (;;) {}
    }

    struct seccomp_data sd;
    sd.nr = (int)(uint32_t)nr;
    sd.arch = AUDIT_ARCH_AARCH64;
    sd.instruction_pointer = ip;
    sd.args[0] = (uint64_t)a0;
    sd.args[1] = (uint64_t)a1;
    sd.args[2] = (uint64_t)a2;
    sd.args[3] = (uint64_t)a3;
    sd.args[4] = (uint64_t)a4;
    sd.args[5] = (uint64_t)a5;

    int cnt = __atomic_load_n(&g_guest_bpf_count, __ATOMIC_ACQUIRE);
    uint32_t best = SECCOMP_RET_ALLOW;
    uint32_t best_r = action_rank(best);
    // Evaluate newest-to-oldest, taking lowest action rank (exact Linux kernel semantics!)
    for (int i = cnt - 1; i >= 0; i--) {
        uint32_t act = run_cbpf(&g_guest_bpf_chain[i], (const uint8_t *)&sd);
        uint32_t r = action_rank(act);
        if (r < best_r) {
            best = act;
            best_r = r;
            if (best_r == 0) break;
        }
    }

    uint32_t action = best & SECCOMP_RET_ACTION_FULL;
    if (action == SECCOMP_RET_ALLOW || action == SECCOMP_RET_LOG) {
        return 0;
    }
    if (action == SECCOMP_RET_ERRNO) {
        uint32_t err = best & SECCOMP_RET_DATA;
        if (err > 4095U) err = 4095U; // L3: match Linux kernel SECCOMP_RET_ERRNO clamp
        *out_ret = err ? -(long)err : 0;
        return 1;
    }
    if (action == SECCOMP_RET_TRACE) {
        // H5.2: Without a ptrace tracer attached, Linux SECCOMP_RET_TRACE returns -ENOSYS!
        *out_ret = -ENOSYS;
        return 1;
    }
    if (action == SECCOMP_RET_TRAP) {
        struct guest_sigaction ga;
        uint64_t sm = k_async_sig_shield_enter();
        k_lock(&g_guest_bpf_lock);
        ga = g_guest_sigsys_act;
        if ((ga.flags & SA_RESETHAND) && ga.handler != NULL && ga.handler != (void *)1) {
            g_guest_sigsys_act.handler = NULL;
        }
        k_unlock(&g_guest_bpf_lock);
        k_async_sig_shield_exit(sm);

        if (ga.handler != NULL && ga.handler != (void *)1) {
            siginfo_t si;
            k_memset(&si, 0, sizeof(si));
            si.si_signo = SIGSYS;
            si.si_errno = (int)(best & SECCOMP_RET_DATA);
            si.si_code  = 1; // SYS_SECCOMP
#ifdef si_syscall
            si.si_call_addr = (void *)(uintptr_t)ip;
            si.si_syscall   = (int)nr;
            si.si_arch      = AUDIT_ARCH_AARCH64;
#else
            {
                uint8_t *raw = (uint8_t *)&si;
                uint64_t ca = ip;
                int32_t snr = (int32_t)nr;
                uint32_t sarch = AUDIT_ARCH_AARCH64;
                k_memcpy(raw + 16, &ca, 8);
                k_memcpy(raw + 24, &snr, 4);
                k_memcpy(raw + 28, &sarch, 4);
            }
#endif
            ucontext_t uc_local;
            ucontext_t *ucp = uc;
            if (!ucp) {
                k_memset(&uc_local, 0, sizeof(uc_local));
                uc_local.uc_mcontext.regs[0] = (uint64_t)a0;
                uc_local.uc_mcontext.regs[1] = (uint64_t)a1;
                uc_local.uc_mcontext.regs[2] = (uint64_t)a2;
                uc_local.uc_mcontext.regs[3] = (uint64_t)a3;
                uc_local.uc_mcontext.regs[4] = (uint64_t)a4;
                uc_local.uc_mcontext.regs[5] = (uint64_t)a5;
                uc_local.uc_mcontext.regs[8] = (uint64_t)nr;
                uc_local.uc_mcontext.pc = ip;
                ucp = &uc_local;
            }
            uint64_t old_sigmask = 0;
            uint64_t guest_mask = ga.mask;
            if (uc) {
                uint64_t um = 0;
                k_memcpy(&um, &uc->uc_sigmask, 8);
                guest_mask |= um;
            } else {
                (void)svc4(__NR_rt_sigprocmask, SIG_BLOCK, 0, (long)&old_sigmask, 8);
                guest_mask |= old_sigmask;
            }
            // C-13: Explicitly UNBLOCK SIGSYS (and vroot internal signals) via SIG_SETMASK
            // because when invoked from vroot_sigsys_handler (--no-rewrite), kernel has SIGSYS
            // masked and any vroot-trapped syscall inside the guest SIGSYS handler would self-kill!
            // When uc != NULL (--no-rewrite SIGSYS frame resides on boot_ss/altstack while sp
            // is pivoted onto g_vk_stack_arena), temporarily shield kernel sigaltstack (SS_DISABLE)
            // so a nested SIGSYS delivers on the arena stack rather than smashing the outer frame!
            stack_t saved_ss;
            k_memset(&saved_ss, 0, sizeof(saved_ss));
            int disabled_ss = 0;
            if (uc != NULL) {
                stack_t dis_ss = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
                if (svc2(__NR_sigaltstack, (long)&dis_ss, (long)&saved_ss) == 0) {
                    disabled_ss = 1;
                }
            }
            guest_mask &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) |
                            (1ULL << (SIGSYS - 1)) | (1ULL << (VROOT_CKPT_SIG - 1)) |
                            (1ULL << (VROOT_KILL_THREAD_SIG - 1)));
            int masked_ok = (svc4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&guest_mask, (long)&old_sigmask, 8) == 0);
            if (ga.flags & SA_SIGINFO) {
                void (*fn)(int, siginfo_t *, void *) = (void (*)(int, siginfo_t *, void *))ga.handler;
                fn(SIGSYS, &si, ucp);
            } else {
                void (*fn)(int) = (void (*)(int))ga.handler;
                fn(SIGSYS);
            }
            if (masked_ok) {
                (void)svc4(__NR_rt_sigprocmask, SIG_SETMASK, (long)&old_sigmask, 0, 8);
            }
            if (disabled_ss && !(saved_ss.ss_flags & SS_DISABLE)) {
                stack_t cur_ss;
                k_memset(&cur_ss, 0, sizeof(cur_ss));
                if (svc2(__NR_sigaltstack, 0, (long)&cur_ss) == 0 &&
                    (cur_ss.ss_flags & SS_DISABLE)) {
                    saved_ss.ss_flags &= ~(int)SS_ONSTACK;
                    (void)svc2(__NR_sigaltstack, (long)&saved_ss, 0);
                }
            }
            *out_ret = (long)ucp->uc_mcontext.regs[0];
            return 1;
        }
        svc1(__NR_exit_group, 128 + SIGSYS);
        for (;;) {}
    }
    if (action == SECCOMP_RET_KILL_THREAD) {
        svc1(__NR_exit, 128 + SIGSYS);
        for (;;) {}
    }
    svc1(__NR_exit_group, 128 + SIGSYS);
    for (;;) {}
}
