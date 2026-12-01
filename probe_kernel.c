// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON 1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

static volatile char g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
static volatile int g_trapped_nr = -1;
static volatile int g_trap_count = 0;

static inline long raw_syscall1(long nr, long a0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline long raw_syscall2(long nr, long a0, long a1) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}

static void sigsys_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    // Allow rt_sigreturn and any syscalls after this trap
    g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    ucontext_t *uc = (ucontext_t *)ucontext;
    long nr = (long)uc->uc_mcontext.regs[8];
    g_trapped_nr = (int)nr;
    g_trap_count++;

    if (nr == __NR_getuid) {
        // Fake root UID = 0!
        uc->uc_mcontext.regs[0] = 0;
    } else if (nr == __NR_sethostname) {
        // Fake success (0) on privileged syscall!
        uc->uc_mcontext.regs[0] = 0;
    } else {
        uc->uc_mcontext.regs[0] = (uint64_t)(-ENOSYS);
    }
    (void)info;
}

static void install_sigsys(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL) != 0) {
        perror("sigaction(SIGSYS)");
        _exit(10);
    }
}

static void run_isolated(const char *name, void (*fn)(void)) {
    printf("\n=== [TEST] %s ===\n", name);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fn();
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status)) {
        printf("  -> CRASHED by signal %d (%s)\n", WTERMSIG(status), strsignal(WTERMSIG(status)));
    } else if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        printf("  -> FAILED with exit code %d\n", WEXITSTATUS(status));
    }
}

static void test_sud_getuid(void) {
    install_sigsys();
    uid_t real_uid = (uid_t)raw_syscall1(__NR_getuid, 0);
    printf("  Real UID before SUD   : %u\n", real_uid);

    int rc = prctl(PR_SET_SYSCALL_USER_DISPATCH,
                   PR_SYS_DISPATCH_ON,
                   0UL, 0UL,
                   (unsigned long)&g_sud_selector);
    if (rc != 0) {
        printf("  SUD prctl FAILED      : errno=%d (%s)\n", errno, strerror(errno));
        return;
    }
    printf("  SUD prctl             : OK (SUPPORTED!)\n");

    g_trap_count = 0;
    g_trapped_nr = -1;
    g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    long fake_uid = raw_syscall1(__NR_getuid, 0);
    g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    printf("  Fake UID via SUD      : %ld (trapped nr=%d, count=%d)\n",
           fake_uid, g_trapped_nr, g_trap_count);
    if (fake_uid == 0 && g_trap_count == 1) {
        printf("  RESULT                : PASS! SUD in-process interception works!\n");
    }
}

static void test_sud_privileged_syscall(void) {
    install_sigsys();
    long direct = raw_syscall2(__NR_sethostname, (long)"vroot", 5);
    printf("  Direct sethostname()  : %ld (expected -EPERM/-1 or blocked)\n", direct);

    int rc = prctl(PR_SET_SYSCALL_USER_DISPATCH,
                   PR_SYS_DISPATCH_ON,
                   0UL, 0UL,
                   (unsigned long)&g_sud_selector);
    if (rc != 0) {
        printf("  SUD not available     : errno=%d (%s)\n", errno, strerror(errno));
        return;
    }

    g_trap_count = 0;
    g_trapped_nr = -1;
    g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
    long fake = raw_syscall2(__NR_sethostname, (long)"vroot", 5);
    g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

    printf("  Fake sethostname()    : %ld (trapped nr=%d, count=%d)\n",
           fake, g_trapped_nr, g_trap_count);
    if (fake == 0 && g_trap_count == 1) {
        printf("  RESULT                : PASS! SUD intercepts BEFORE Android seccomp!\n");
    }
}

static void test_seccomp_trap(void) {
    install_sigsys();
    uid_t real_uid = (uid_t)raw_syscall1(__NR_getuid, 0);
    printf("  Real UID before BPF   : %u\n", real_uid);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        printf("  PR_SET_NO_NEW_PRIVS failed: %s\n", strerror(errno));
        return;
    }

    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sethostname, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        printf("  SECCOMP_RET_TRAP FAIL : errno=%d (%s)\n", errno, strerror(errno));
        return;
    }

    g_trap_count = 0;
    long fake_uid = raw_syscall1(__NR_getuid, 0);
    long fake_host = raw_syscall2(__NR_sethostname, (long)"vroot", 5);
    printf("  Fake UID via SECCOMP  : %ld\n", fake_uid);
    printf("  Fake sethostname()    : %ld (total traps=%d)\n", fake_host, g_trap_count);
    if (fake_uid == 0 && fake_host == 0 && g_trap_count == 2) {
        printf("  RESULT                : PASS! SECCOMP_RET_TRAP works on both!\n");
    }
}

static void test_elf_primitives(void) {
    // 1. Test RW -> RX mprotect (needed for freestanding ELF loader)
    size_t sz = 4096;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("  mmap RW               : FAIL (%s)\n", strerror(errno));
    } else {
        // ARM64 machine code: mov x0, #42; ret
        uint32_t code[2] = { 0xd2800540, 0xd65f03c0 };
        memcpy(p, code, sizeof(code));
        if (mprotect(p, sz, PROT_READ | PROT_EXEC) != 0) {
            printf("  mprotect RW->RX       : FAIL (%s)\n", strerror(errno));
        } else {
            __builtin___clear_cache((char *)p, (char *)p + sizeof(code));
            int (*fn)(void) = (int (*)(void))p;
            int val = fn();
            printf("  mprotect RW->RX + exec: PASS (returned %d, expected 42)\n", val);
        }
        munmap(p, sz);
    }

    // 2. Test RWX mmap directly
    void *rwx = mmap(NULL, sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rwx == MAP_FAILED) {
        printf("  mmap RWX              : BLOCKED (%s)\n", strerror(errno));
    } else {
        printf("  mmap RWX              : ALLOWED\n");
        munmap(rwx, sz);
    }

    // 3. Test memfd_create (needed for vshm / virtual /proc)
    int mfd = (int)syscall(__NR_memfd_create, "vroot_test", 0);
    if (mfd < 0) {
        printf("  memfd_create          : FAIL (%s)\n", strerror(errno));
    } else {
        printf("  memfd_create          : PASS (fd=%d)\n", mfd);
        close(mfd);
    }
}

int main(void) {
    printf("vroot kernel capability probe (PID=%d, UID=%u)\n", getpid(), getuid());
    run_isolated("1. Syscall User Dispatch (SUD) -> Fake UID 0", test_sud_getuid);
    run_isolated("2. SUD on privileged syscall (sethostname)", test_sud_privileged_syscall);
    run_isolated("3. SECCOMP_RET_TRAP -> Fake UID 0 & sethostname", test_seccomp_trap);
    run_isolated("4. ELF Loader & VFS primitives (mprotect RX, RWX, memfd)", test_elf_primitives);
    return 0;
}
