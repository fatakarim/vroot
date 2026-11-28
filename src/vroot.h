#ifndef VROOT_H
#define VROOT_H

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/stat.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <ucontext.h>
#include <unistd.h>

extern char **environ;
extern long real_svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
extern char real_svc_start[];
extern char real_svc_end[];
extern void jump_to_guest(uintptr_t entry, uintptr_t guest_sp) __attribute__((noreturn));

static inline long svc1(long nr, long a0) { return real_svc6(nr, a0, 0, 0, 0, 0, 0); }
static inline long svc2(long nr, long a0, long a1) { return real_svc6(nr, a0, a1, 0, 0, 0, 0); }
static inline long svc3(long nr, long a0, long a1, long a2) { return real_svc6(nr, a0, a1, a2, 0, 0, 0); }
static inline long svc4(long nr, long a0, long a1, long a2, long a3) { return real_svc6(nr, a0, a1, a2, a3, 0, 0); }
static inline long svc5(long nr, long a0, long a1, long a2, long a3, long a4) { return real_svc6(nr, a0, a1, a2, a3, a4, 0); }
static inline long svc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) { return real_svc6(nr, a0, a1, a2, a3, a4, a5); }

// --- Freestanding helpers (never call Bionic after seccomp is active!) ---
static inline size_t k_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static inline void k_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

static inline void k_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
}

static inline int k_strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static inline int k_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i];
        if (!a[i]) return 0;
    }
    return 0;
}

static inline void k_strlcpy(char *dst, const char *src, size_t sz) {
    if (!sz) return;
    size_t i = 0;
    while (i + 1 < sz && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static inline void k_write_str(int fd, const char *s) {
    svc3(__NR_write, fd, (long)s, (long)k_strlen(s));
}

static inline void k_utoa(unsigned long v, char *buf) {
    char tmp[32];
    int i = 0;
    if (v == 0) { buf[0] = '0'; buf[1] = '\0'; return; }
    while (v) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    int j = 0;
    while (i > 0) buf[j++] = tmp[--i];
    buf[j] = '\0';
}

static inline void k_itoa(long v, char *buf) {
    if (v < 0) {
        buf[0] = '-';
        k_utoa((unsigned long)(-v), buf + 1);
    } else {
        k_utoa((unsigned long)v, buf);
    }
}

static inline unsigned long k_atou(const char *s) {
    unsigned long v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (unsigned long)(*s - '0'); s++; }
    return v;
}

static inline void k_lock(volatile int *lk) {
    while (__atomic_exchange_n(lk, 1, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile("yield");
    }
}

static inline void k_unlock(volatile int *lk) {
    __atomic_store_n(lk, 0, __ATOMIC_RELEASE);
}

static inline void k_hex64(uint64_t v, char *buf) {
    static const char hex[] = "0123456789abcdef";
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 15; i >= 0; i--) { buf[2 + (15 - i)] = hex[(v >> (i * 4)) & 0xf]; }
    buf[18] = '\0';
}

// --- Virtual Kernel Constants & State ---
#define MAX_PATH 1024
#define MAX_GUEST_MAPS 64
#define MAX_EXEC_ARGS 256
#define MAX_EXEC_ENVS 256
#define EXEC_STRBUF_SZ 65536
#define MAX_PORT_MAPS 32
#define MAX_BIND_MOUNTS 16
#define MAX_VSHM 32
#define MAX_VSHM_ATTACH 64
#define DEFAULT_PORT_OFFSET 10000
#define MAX_OVL_DIRS 64
#define MAX_OVL_SEEN 2048
#define ALTSTACK_SZ (128 * 1024)
#define LOADER_STACK_SZ (256 * 1024)
#define GUEST_STACK_SZ (4 * 1024 * 1024)
#define VROOT_KILL_THREAD_SIG 64

struct port_map {
    uint16_t guest_port;
    uint16_t host_port;
};

struct bind_mount {
    char guest_prefix[256];
    size_t guest_len;
    char host_prefix[MAX_PATH];
};

struct vshm_entry {
    int in_use;
    int id;
    int key;
    size_t size;
    int nattch;
    int rmid;
    pid_t cpid;
    pid_t lpid;
    char backing_path[256];
};

struct vkernel_state {
    char hostname[65];
    int port_map_count;
    struct port_map port_maps[MAX_PORT_MAPS];
    int bind_count;
    struct bind_mount binds[MAX_BIND_MOUNTS];
    uint32_t vnet_ip;
    pid_t init_pid;
    volatile int shm_lock;
    int next_shmid;
    struct vshm_entry shms[MAX_VSHM];
    int debug;
    int trace;
};

struct vshm_attach {
    void *addr;
    size_t size;
    int shmid;
};

struct v_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

struct ovl_dir_slot {
    int in_use;
    int fd;
    int lower_fd;
    int phase;
    int is_opaque;
    char guest_path[MAX_PATH];
    int seen_count;
    uint64_t seen_hashes[MAX_OVL_SEEN];
};

struct guest_map {
    void *addr;
    size_t len;
};

// --- Shared Globals (defined in src/main.c) ---
extern struct vkernel_state *g_vstate;
extern struct vshm_attach g_shm_attaches[MAX_VSHM_ATTACH];
extern volatile int g_shm_att_lock;
extern char g_rootfs[MAX_PATH];
extern size_t g_rootfs_len;
extern char g_upper[MAX_PATH];
extern size_t g_upper_len;
extern char g_sock_dir[128];
extern struct ovl_dir_slot g_ovl_dirs[MAX_OVL_DIRS];
extern volatile int g_ovl_dir_active;
extern volatile int g_ovl_lock;
extern char g_current_exe[MAX_PATH];
extern uid_t g_virt_uid, g_virt_euid, g_virt_suid;
extern gid_t g_virt_gid, g_virt_egid, g_virt_sgid;
extern struct guest_map g_guest_maps[MAX_GUEST_MAPS];
extern int g_guest_map_count;
extern uint8_t *g_altstack_mem;
extern uint8_t *g_loader_stack_mem;
extern char g_exec_host_path[MAX_PATH];
extern char g_exec_guest_path[MAX_PATH];
extern char *g_exec_argv[MAX_EXEC_ARGS];
extern char *g_exec_envp[MAX_EXEC_ENVS];
extern char g_exec_strbuf[EXEC_STRBUF_SZ];
extern int g_exec_argc;
extern int g_exec_envc;

// --- src/overlayfs.c ---
int is_host_passthrough(const char *guest_path);
int host_to_guest(const char *host, char *guest, size_t gsz);
int is_overlay_path(const char *guest);
void ovl_join(const char *base, size_t blen, const char *guest, char *out, size_t osz);
int ovl_lstat_exists(const char *hpath, struct stat *st_out);
int ovl_is_opaque_dir(const char *guest_dir);
int ovl_is_hidden_lower(const char *guest);
void ovl_mkdir_parents(const char *upper_path);
void ovl_clear_whiteout(const char *guest);
void ovl_create_whiteout(const char *guest);
int ovl_copy_up(const char *guest, int skip_file_contents);
void ovl_dir_close_slot(int fd);
void ovl_dir_track(int fd, const char *guest);
int ovl_seen_has(struct ovl_dir_slot *s, const char *name);
void ovl_seen_add(struct ovl_dir_slot *s, const char *name);
void ovl_mark_opaque(const char *guest_dir);
int ovl_parent_exists(const char *guest);
int ovl_dir_is_empty(const char *guest_dir);
void ovl_rm_whiteouts_in_dir(const char *up_dir);
void ovl_copy_up_tree(const char *guest, int depth);
void guest_to_host(const char *guest, char *host, size_t hsz);
int get_dirfd_guest_path(int dirfd, char *guest_dir, size_t gsz);
int resolve_path(int dirfd, const char *in_path, char *host_out, size_t host_sz,
                 char *guest_out, size_t guest_sz, int follow_last);
void remap_unix_path(const char *guest_path, char *out, size_t outsz);

// --- src/elf_loader.c ---
void debug_segv_handler(int sig, siginfo_t *info, void *uctx);
void kill_sibling_thread_handler(int sig);
void __attribute__((noreturn)) in_process_execve_trampoline(void);
int stage_execve(const char *guest_path, char *const argv[], char *const envp[]);

// --- src/vkernel.c ---
void vroot_sigsys_handler(int sig, siginfo_t *info, void *uctx);
int install_vroot_seccomp(void);

#endif // VROOT_H
