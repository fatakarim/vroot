// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"
#include <dirent.h>

_Static_assert(offsetof(struct vkernel_state, init_pid) == VKERNEL_INIT_PID_OFF,
               "Update VKERNEL_INIT_PID_OFF in vroot.h / trampoline.S");

struct vkernel_state *g_vstate = NULL;
struct ovl_shm_state *g_ovl_shm = NULL;
struct vshm_attach g_shm_attaches[MAX_VSHM_ATTACH];
volatile int g_shm_att_lock = 0;

char g_rootfs[MAX_PATH];
size_t g_rootfs_len = 0;
char g_upper[MAX_PATH];
size_t g_upper_len = 0;
char g_meta_dir[MAX_PATH];
size_t g_meta_dir_len = 0;
char g_sock_dir[128] = "/data/data/com.termux/files/usr/tmp";
int g_sock_dir_ephemeral = 0;

struct ovl_dir_slot g_ovl_dirs[MAX_OVL_DIRS];
volatile int g_ovl_dir_active = 0;
volatile int g_ovl_lock = 0;
size_t g_page_size = 4096;
char g_current_exe[MAX_PATH] = "/bin/sh";
char g_current_exe_host[MAX_PATH] = "";
uint64_t g_current_exe_dev = 0;
uint64_t g_current_exe_ino = 0;
int g_current_exe_has_stat = 0;
char g_current_cmdline[4096] = "/bin/sh";
size_t g_current_cmdline_len = 8;

uid_t g_host_uid = 0;
gid_t g_host_gid = 0;
uid_t g_virt_uid = 0, g_virt_euid = 0, g_virt_suid = 0;
gid_t g_virt_gid = 0, g_virt_egid = 0, g_virt_sgid = 0;

struct guest_map g_guest_maps[MAX_GUEST_MAPS];
int g_guest_map_count = 0;

uint8_t *g_altstack_mem = NULL;
uint8_t *g_loader_stack_mem = NULL;
uint16_t g_vwake_reattach_port = 0;

char g_exec_host_path[MAX_PATH];
char g_exec_guest_path[MAX_PATH];
void *g_exec_stage_buf = NULL;
size_t g_exec_stage_sz = 0;
char **g_exec_argv = NULL;
char **g_exec_envp = NULL;
char **g_exec_guest_argv = NULL;
char **g_exec_guest_envp = NULL;
int g_exec_argc_cap = 0;
int g_exec_argc = 0;
int g_exec_envc = 0;

static char *find_in_path(const char *cmd, char *buf, size_t bufsz, char **envp) {
    if (strchr(cmd, '/')) {
        snprintf(buf, bufsz, "%s", cmd);
        return buf;
    }
    const char *path = NULL;
    if (envp) {
        for (size_t i = 0; envp[i]; i++) {
            if (strncmp(envp[i], "PATH=", 5) == 0) {
                path = envp[i] + 5;
                break;
            }
        }
    }
    if (!path) path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    const char *p = path;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t tlen = colon ? (size_t)(colon - p) : strlen(p);
        if (tlen > 0 && p[0] == '/' && tlen < MAX_PATH - 2) {
            char cand_guest[MAX_PATH], cand_host[MAX_PATH];
            int n = snprintf(cand_guest, sizeof(cand_guest), "%.*s/%s", (int)tlen, p, cmd);
            if (n > 0 && (size_t)n < sizeof(cand_guest) &&
                resolve_path(AT_FDCWD, cand_guest, cand_host, sizeof(cand_host), NULL, 0, 1) == 0) {
                struct stat st;
                if (stat(cand_host, &st) == 0 && S_ISREG(st.st_mode)) {
                    mode_t eff_mode = st.st_mode;
                    uint32_t vu = 0, vg = 0, vm = 0, vfl = 0;
                    if (vmeta_lookup(cand_guest, &vu, &vg, &vm, &vfl) && (vfl & VMETA_HAS_MODE)) {
                        eff_mode = (eff_mode & ~(mode_t)07777) | (mode_t)(vm & 07777);
                    }
                    if ((eff_mode & 0111) != 0) {
                        snprintf(buf, bufsz, "%s", cand_guest);
                        return buf;
                    }
                }
            }
        }
        if (!colon) break;
        p = colon + 1;
    }
    snprintf(buf, bufsz, "%s", cmd);
    return buf;
}

static void close_inherited_host_fds(int keep_fd) {
    // Prevent stray non-CLOEXEC host FDs (e.g. parent eventpoll/pipes/sockets) from leaking
    // into the container or --sandbox supervisor. Stream in passes so >256 FDs are ALL closed (H-14).
    for (int pass = 0; pass < 64; pass++) {
        DIR *dp = opendir("/proc/self/fd");
        if (!dp) break;
        int dfd = dirfd(dp);
        int to_close[256];
        int n = 0;
        struct dirent *de;
        while ((de = readdir(dp)) != NULL && n < 256) {
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            int fd = atoi(de->d_name);
            if (fd >= 3 && fd != dfd && fd != keep_fd) {
                to_close[n++] = fd;
            }
        }
        closedir(dp);
        if (n == 0) return;
        for (int i = 0; i < n; i++) close(to_close[i]);
        if (n < 256) return;
    }
    for (int fd = 3; fd < 1024; fd++) {
        if (fd != keep_fd) close(fd);
    }
}

static int parse_u16_port_strict(const char *s, size_t len, uint16_t *out) {
    if (!s || len == 0 || len > 5) return 0;
    unsigned long val = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        val = val * 10UL + (unsigned long)(s[i] - '0');
    }
    if (val < 1UL || val > 65535UL) return 0;
    *out = (uint16_t)val;
    return 1;
}

int main(int argc, char **argv) {
    {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps >= 4096 && (ps & (ps - 1)) == 0 && ps <= 65536) g_page_size = (size_t)ps;
    }
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0)) {
        printf("vroot %s (aarch64, page_size=%zu, ckpt=v7, vmeta=v3, cbpf=1)\n",
               VROOT_VERSION, g_page_size);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--probe-kernel") == 0) {
        return vroot_probe_kernel();
    }
    const char *hostname = "vroot-android";
    const char *workdir = "/";
    const char *vnet_ip_str = NULL;
    const char *upper_arg = NULL;
    const char *meta_dir_arg = NULL;
    const char *dedup_dir_arg = NULL;
    const char *ckpt_ctl_arg = NULL;
    const char *restore_arg = NULL;
    int inherit_env = 0;
    int enable_pid1 = 0;
    pid_t join_init_pid = 0;
    int debug = 0;
    int trace = 0;
    int no_rewrite = 0;
    int anon_exec = 0;
    const char *ae_env = getenv("VROOT_ANON_EXEC");
    if (ae_env && ae_env[0] == '1' && ae_env[1] == '\0') anon_exec = 1;
    int enable_gpu = 0;
    int enable_sandbox = 0;
    int explicit_sandbox = 0;
    int hardened_fast = 0;
    int sandbox_mode = SANDBOX_MODE_DEFAULT;
    int no_net = 0;
    int no_dns_remap = 0;
    int read_only = 0;
    int pids_limit = 0;
    struct port_map pmaps[MAX_PORT_MAPS];
    int pmap_count = 0;
    uint16_t allow_lb[MAX_LOOPBACK_PORTS];
    int allow_lb_count = 0;
    struct bind_mount binds[MAX_BIND_MOUNTS];
    int bind_count = 0;

    int i = 1;
    while (i < argc && argv[i][0] == '-') {
        if (strcmp(argv[i], "--hostname") == 0 && i + 1 < argc) {
            hostname = argv[++i];
        } else if (strcmp(argv[i], "--workdir") == 0 && i + 1 < argc) {
            workdir = argv[++i];
        } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
            vnet_ip_str = argv[++i];
        } else if (strcmp(argv[i], "--upper") == 0 && i + 1 < argc) {
            upper_arg = argv[++i];
        } else if (strcmp(argv[i], "--meta-dir") == 0 && i + 1 < argc) {
            meta_dir_arg = argv[++i];
        } else if (strcmp(argv[i], "--dedup-dir") == 0 && i + 1 < argc) {
            dedup_dir_arg = argv[++i];
        } else if (strcmp(argv[i], "--ckpt-ctl") == 0 && i + 1 < argc) {
            ckpt_ctl_arg = argv[++i];
        } else if (strcmp(argv[i], "--restore") == 0 && i + 1 < argc) {
            restore_arg = argv[++i];
        } else if (strcmp(argv[i], "--init-pid") == 0 && i + 1 < argc) {
            join_init_pid = (pid_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--inherit-env") == 0) {
            inherit_env = 1;
        } else if (strcmp(argv[i], "--pid1") == 0) {
            enable_pid1 = 1;
        } else if (strcmp(argv[i], "--debug") == 0) {
            debug = 1;
        } else if (strcmp(argv[i], "--trace") == 0) {
            trace = 1;
        } else if (strcmp(argv[i], "--no-rewrite") == 0) {
            no_rewrite = 1;
        } else if (strcmp(argv[i], "--anon-exec") == 0) {
            anon_exec = 1;
        } else if (strcmp(argv[i], "--gpu") == 0) {
            enable_gpu = 1;
        } else if (strcmp(argv[i], "--sandbox") == 0) {
            enable_sandbox = 1;
            explicit_sandbox = 1;
        } else if (strcmp(argv[i], "--sandbox-strict") == 0) {
            enable_sandbox = 1;
            explicit_sandbox = 1;
            sandbox_mode = SANDBOX_MODE_STRICT;
        } else if (strcmp(argv[i], "--sandbox-audit") == 0) {
            enable_sandbox = 1;
            explicit_sandbox = 1;
            sandbox_mode = SANDBOX_MODE_AUDIT;
        } else if (strcmp(argv[i], "--hardened") == 0) {
            hardened_fast = 1;
        } else if (strcmp(argv[i], "--no-net") == 0) {
            no_net = 1;
        } else if (strcmp(argv[i], "--no-dns-remap") == 0) {
            no_dns_remap = 1;
        } else if (strcmp(argv[i], "--read-only") == 0) {
            read_only = 1;
        } else if (strcmp(argv[i], "--pids-limit") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            char *endp = NULL;
            errno = 0;
            long pl = strtol(val, &endp, 10);
            if (errno != 0 || !val[0] || endp == val || *endp != '\0' || pl <= 0 || pl > 1000000L) {
                fprintf(stderr, "vroot: invalid --pids-limit '%s' (expected positive integer)\n", val);
                return 1;
            }
            pids_limit = (int)pl;
        } else if (strcmp(argv[i], "--allow-loopback") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            char *endp = NULL;
            errno = 0;
            long lp = strtol(val, &endp, 10);
            if (errno != 0 || !val[0] || endp == val || *endp != '\0' || lp < 1 || lp > 65535) {
                fprintf(stderr, "vroot: invalid --allow-loopback port '%s' (expected 1..65535)\n", val);
                return 1;
            }
            if (allow_lb_count < MAX_LOOPBACK_PORTS) {
                allow_lb[allow_lb_count++] = (uint16_t)lp;
            }
        } else if (strcmp(argv[i], "--vwake-reattach") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            char *endp = NULL;
            errno = 0;
            long rp = strtol(val, &endp, 10);
            if (errno != 0 || !val[0] || endp == val || *endp != '\0' || rp < 1 || rp > 65535) {
                fprintf(stderr, "vroot: invalid --vwake-reattach port '%s' (expected 1..65535)\n", val);
                return 1;
            }
            g_vwake_reattach_port = (uint16_t)rp;
            int seen = 0;
            for (int k = 0; k < allow_lb_count; k++) {
                if (allow_lb[k] == (uint16_t)rp) { seen = 1; break; }
            }
            if (!seen && allow_lb_count < MAX_LOOPBACK_PORTS) {
                allow_lb[allow_lb_count++] = (uint16_t)rp;
            }
        } else if (strcmp(argv[i], "--map-port") == 0 && i + 1 < argc) {
            // format: GUEST:HOST (defaults to 127.0.0.1) or GUEST:HOST:BIND_IP (e.g. 80:8080:0.0.0.0)
            const char *spec = argv[++i];
            uint16_t gp = 0, hp = 0;
            const char *c1 = strchr(spec, ':');
            const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
            if (!c1 || (c2 && strchr(c2 + 1, ':') != NULL) ||
                !parse_u16_port_strict(spec, (size_t)(c1 - spec), &gp) ||
                !parse_u16_port_strict(c1 + 1, c2 ? (size_t)(c2 - (c1 + 1)) : strlen(c1 + 1), &hp)) {
                fprintf(stderr, "vroot: invalid --map-port spec '%s' (expected GUEST:HOST[:BIND_IP], ports 1..65535)\n", spec);
                return 1;
            }
            struct in_addr ina;
            ina.s_addr = htonl(INADDR_LOOPBACK);
            if (c2) {
                const char *bip = c2 + 1;
                if (!bip[0] || inet_pton(AF_INET, bip, &ina) != 1) {
                    fprintf(stderr, "vroot: invalid --map-port bind IP '%s'\n", bip);
                    return 1;
                }
            }
            if (pmap_count >= MAX_PORT_MAPS) {
                fprintf(stderr, "vroot: too many --map-port entries (max %d)\n", MAX_PORT_MAPS);
                return 1;
            }
            pmaps[pmap_count].guest_port = gp;
            pmaps[pmap_count].host_port = hp;
            pmaps[pmap_count].bind_ip = ina.s_addr;
            pmap_count++;
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            // format: HOST_PATH:GUEST_PATH[:ro|:rw]
            const char *spec = argv[++i];
            const char *colon = strchr(spec, ':');
            if (!colon) {
                fprintf(stderr, "vroot: invalid --bind spec '%s' (expected HOST:GUEST[:ro|:rw])\n", spec);
                return 1;
            }
            if (bind_count >= MAX_BIND_MOUNTS) {
                fprintf(stderr, "vroot: too many --bind mounts (max %d)\n", MAX_BIND_MOUNTS);
                return 1;
            }
            char hraw[MAX_PATH], hreal[MAX_PATH], gbuf[256];
            size_t hl = (size_t)(colon - spec);
            if (hl == 0 || hl >= sizeof(hraw)) {
                fprintf(stderr, "vroot: invalid --bind host path in '%s'\n", spec);
                return 1;
            }
            memcpy(hraw, spec, hl);
            hraw[hl] = '\0';
            const char *gp_raw = colon + 1;
            int bind_ro = 0;
            const char *opt = strchr(gp_raw, ':');
            size_t gl_raw = opt ? (size_t)(opt - gp_raw) : strlen(gp_raw);
            if (opt) {
                if (strcmp(opt + 1, "ro") == 0) {
                    bind_ro = 1;
                } else if (strcmp(opt + 1, "rw") == 0) {
                    bind_ro = 0;
                } else {
                    fprintf(stderr, "vroot: unrecognized --bind option '%s' (expected :ro or :rw)\n", opt + 1);
                    return 1;
                }
            }
            if (gl_raw == 0 || gl_raw >= sizeof(gbuf) || gp_raw[0] != '/') {
                fprintf(stderr, "vroot: invalid --bind guest path in '%s'\n", spec);
                return 1;
            }
            memcpy(gbuf, gp_raw, gl_raw);
            gbuf[gl_raw] = '\0';
            if (!realpath(hraw, hreal)) {
                fprintf(stderr, "vroot: cannot resolve --bind host path '%s': %s\n", hraw, strerror(errno));
                return 1;
            }
            snprintf(binds[bind_count].host_prefix, sizeof(binds[bind_count].host_prefix), "%s", hreal);
            snprintf(binds[bind_count].guest_prefix, sizeof(binds[bind_count].guest_prefix), "%s", gbuf);
            size_t gl = strlen(binds[bind_count].guest_prefix);
            while (gl > 1 && binds[bind_count].guest_prefix[gl - 1] == '/') {
                binds[bind_count].guest_prefix[--gl] = '\0';
            }
            binds[bind_count].guest_len = gl;
            binds[bind_count].read_only = bind_ro;
            bind_count++;
            // Also alias /var/run/... <-> /run/... since Alpine/Debian symlink /var/run -> /run!
            if (strncmp(gbuf, "/var/run/", 9) == 0 && bind_count < MAX_BIND_MOUNTS) {
                snprintf(binds[bind_count].host_prefix, sizeof(binds[bind_count].host_prefix), "%s", hreal);
                snprintf(binds[bind_count].guest_prefix, sizeof(binds[bind_count].guest_prefix), "/run/%s", gbuf + 9);
                size_t al = strlen(binds[bind_count].guest_prefix);
                while (al > 1 && binds[bind_count].guest_prefix[al - 1] == '/') binds[bind_count].guest_prefix[--al] = '\0';
                binds[bind_count].guest_len = al;
                binds[bind_count].read_only = bind_ro;
                bind_count++;
            }
        } else if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        } else {
            break;
        }
        i++;
    }

    if (i >= argc) {
        fprintf(stderr, "Usage: %s [--hostname H] [--workdir W] [--upper DIR] [--map-port G:H] [--inherit-env] <rootfs> [cmd args...]\n", argv[0]);
        return 1;
    }

    if (!realpath(argv[i], g_rootfs)) {
        perror("realpath(rootfs)");
        return 1;
    }
    g_rootfs_len = strlen(g_rootfs);
    while (g_rootfs_len > 1 && g_rootfs[g_rootfs_len - 1] == '/') {
        g_rootfs[--g_rootfs_len] = '\0';
    }
    if (upper_arg) {
        mkdir(upper_arg, 0755);
        if (!realpath(upper_arg, g_upper)) {
            perror("realpath(upper)");
            return 1;
        }
        g_upper_len = strlen(g_upper);
        while (g_upper_len > 1 && g_upper[g_upper_len - 1] == '/') {
            g_upper[--g_upper_len] = '\0';
        }
        if (meta_dir_arg) {
            // Host-only metadata directory (Stage 2B): physically outside rootfs & upper!
            (void)mkdir(meta_dir_arg, 0700);
            struct stat mst;
            if (lstat(meta_dir_arg, &mst) != 0 || !S_ISDIR(mst.st_mode)) {
                fprintf(stderr, "vroot: --meta-dir must be a non-symlink directory: %s\n", meta_dir_arg);
                return 1;
            }
            if (!realpath(meta_dir_arg, g_meta_dir)) {
                perror("realpath(meta-dir)");
                return 1;
            }
            g_meta_dir_len = strlen(g_meta_dir);
            while (g_meta_dir_len > 1 && g_meta_dir[g_meta_dir_len - 1] == '/') {
                g_meta_dir[--g_meta_dir_len] = '\0';
            }
            (void)chmod(g_meta_dir, 0700);
            int ov_rf = (strncmp(g_meta_dir, g_rootfs, g_rootfs_len) == 0 &&
                         (g_meta_dir[g_rootfs_len] == '\0' || g_meta_dir[g_rootfs_len] == '/')) ||
                        (strncmp(g_rootfs, g_meta_dir, g_meta_dir_len) == 0 &&
                         (g_rootfs[g_meta_dir_len] == '\0' || g_rootfs[g_meta_dir_len] == '/'));
            int ov_up = (strncmp(g_meta_dir, g_upper, g_upper_len) == 0 &&
                         (g_meta_dir[g_upper_len] == '\0' || g_meta_dir[g_upper_len] == '/')) ||
                        (strncmp(g_upper, g_meta_dir, g_meta_dir_len) == 0 &&
                         (g_upper[g_meta_dir_len] == '\0' || g_upper[g_meta_dir_len] == '/'));
            if (ov_rf || ov_up) {
                fprintf(stderr, "vroot: --meta-dir '%s' must not overlap rootfs or upper!\n", g_meta_dir);
                return 1;
            }
        }
        if (!read_only) {
            ovl_init_shm();
            vmeta_init();
            // Ensure / (0755) and /tmp (1777) present POSIX modes inside containers (even under Termux 0077 host perms)
            uint32_t tu = 0, tg = 0, tm = 0, tfl = 0;
            if (!vmeta_lookup("/", &tu, &tg, &tm, &tfl) || !(tfl & VMETA_HAS_MODE)) {
                vmeta_set_mode("/", 0755);
            }
            tu = tg = tm = tfl = 0;
            if (!vmeta_lookup("/tmp", &tu, &tg, &tm, &tfl) || !(tfl & VMETA_HAS_MODE)) {
                vmeta_set_mode("/tmp", 01777);
            }
        } else {
            // L2: Honor saved upper/.vroot_meta ownership/modes even in --read-only mode!
            vmeta_init_ro();
        }
    }

    if (dedup_dir_arg && dedup_dir_arg[0]) {
        struct stat dst;
        if (lstat(dedup_dir_arg, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
            fprintf(stderr, "vroot: --dedup-dir must be a non-symlink directory: %s\n", dedup_dir_arg);
            return 1;
        }
        if (!realpath(dedup_dir_arg, g_dedup_dir)) {
            perror("realpath(dedup-dir)");
            return 1;
        }
        g_dedup_dir_len = strlen(g_dedup_dir);
        while (g_dedup_dir_len > 1 && g_dedup_dir[g_dedup_dir_len - 1] == '/') {
            g_dedup_dir[--g_dedup_dir_len] = '\0';
        }
        int ov_drf = (strncmp(g_dedup_dir, g_rootfs, g_rootfs_len) == 0 &&
                      (g_dedup_dir[g_rootfs_len] == '\0' || g_dedup_dir[g_rootfs_len] == '/')) ||
                     (strncmp(g_rootfs, g_dedup_dir, g_dedup_dir_len) == 0 &&
                      (g_rootfs[g_dedup_dir_len] == '\0' || g_rootfs[g_dedup_dir_len] == '/'));
        int ov_dup = (g_upper_len > 0) &&
                     ((strncmp(g_dedup_dir, g_upper, g_upper_len) == 0 &&
                       (g_dedup_dir[g_upper_len] == '\0' || g_dedup_dir[g_upper_len] == '/')) ||
                      (strncmp(g_upper, g_dedup_dir, g_dedup_dir_len) == 0 &&
                       (g_upper[g_dedup_dir_len] == '\0' || g_upper[g_dedup_dir_len] == '/')));
        int ov_dmd = (g_meta_dir_len > 0) &&
                     ((strncmp(g_dedup_dir, g_meta_dir, g_meta_dir_len) == 0 &&
                       (g_dedup_dir[g_meta_dir_len] == '\0' || g_dedup_dir[g_meta_dir_len] == '/')) ||
                      (strncmp(g_meta_dir, g_dedup_dir, g_dedup_dir_len) == 0 &&
                       (g_meta_dir[g_dedup_dir_len] == '\0' || g_meta_dir[g_dedup_dir_len] == '/')));
        if (ov_drf || ov_dup || ov_dmd) {
            fprintf(stderr, "vroot: --dedup-dir '%s' must not overlap rootfs, upper, or meta-dir!\n", g_dedup_dir);
            return 1;
        }
    }

    // Auto-detect writable base temp dir and create a per-container 0700 isolated socket subdir
    // so --sandbox containers can NEVER touch or delete sibling containers' vr-*.sock files!
    {
        const char *base_tmp = "/tmp";
        const char *env_tmp = getenv("TMPDIR");
        if (env_tmp && env_tmp[0] == '/' && strlen(env_tmp) <= 64 && access(env_tmp, W_OK) == 0) {
            base_tmp = env_tmp;
        } else if (access("/data/data/com.termux/files/usr/tmp", W_OK) == 0) {
            base_tmp = "/data/data/com.termux/files/usr/tmp";
        }
        char iso_dir[128];
        if (g_upper_len > 0) {
            // Deterministic per-container hash of upper/ so `vrun exec` shares the exact isolated dir!
            uint64_t h = 1469598103934665603ULL;
            for (size_t k = 0; g_upper[k]; k++) h = (h ^ (uint8_t)g_upper[k]) * 1099511628211ULL;
            snprintf(iso_dir, sizeof(iso_dir), "%s/vrs-%012llx", base_tmp,
                     (unsigned long long)(h & 0xffffffffffffULL));
            g_sock_dir_ephemeral = 0;
        } else if (enable_sandbox) {
            uint64_t rnd = (uint64_t)getpid() ^ ((uint64_t)(uintptr_t)&iso_dir >> 4);
            (void)syscall(__NR_getrandom, &rnd, sizeof(rnd), 0);
            snprintf(iso_dir, sizeof(iso_dir), "%s/vrs-%012llx", base_tmp,
                     (unsigned long long)(rnd & 0xffffffffffffULL));
            g_sock_dir_ephemeral = 1;
        } else {
            snprintf(iso_dir, sizeof(iso_dir), "%s", base_tmp);
            g_sock_dir_ephemeral = 0;
        }
        if (g_upper_len > 0 || enable_sandbox) {
            mode_t old_um = umask(0077);
            int mrc = mkdir(iso_dir, 0700);
            umask(old_um);
            struct stat dst;
            if ((mrc == 0 || errno == EEXIST) && lstat(iso_dir, &dst) == 0 &&
                S_ISDIR(dst.st_mode) && dst.st_uid == getuid()) {
                (void)chmod(iso_dir, 0700);
                snprintf(g_sock_dir, sizeof(g_sock_dir), "%s", iso_dir);
            } else {
                if (enable_sandbox) {
                    fprintf(stderr, "[vroot --sandbox] Failed to create/verify isolated socket dir '%s'; refusing fail-open fallback to '%s'\n",
                            iso_dir, base_tmp);
                    return 1;
                }
                snprintf(g_sock_dir, sizeof(g_sock_dir), "%s", base_tmp);
                g_sock_dir_ephemeral = 0;
            }
        } else {
            snprintf(g_sock_dir, sizeof(g_sock_dir), "%s", base_tmp);
        }
    }
    i++;

    const char *raw_cmd = (i < argc) ? argv[i] : "/bin/sh";
    char *default_argv[] = { "/bin/sh", NULL };
    char **guest_argv = (i < argc) ? &argv[i] : default_argv;

    char *default_envp[] = {
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME=/root",
        "USER=root",
        "LOGNAME=root",
        "TERM=xterm-256color",
        "PS1=root@vroot:\\w# ",
        NULL
    };
    char **guest_envp = inherit_env ? environ : default_envp;
    char **filtered_envp = NULL;
    if (inherit_env && environ) {
        size_t ecnt = 0;
        while (environ[ecnt]) ecnt++;
        filtered_envp = (char **)calloc(ecnt + 1, sizeof(char *));
        if (filtered_envp) {
            size_t out = 0;
            for (size_t k = 0; k < ecnt; k++) {
                // Keep host-only sandbox control vars visible to vroot/supervisor via getenv(),
                // but strip them from the guest container's staged environment.
                if (strncmp(environ[k], "VROOT_SANDBOX_BACKEND=", 22) == 0 ||
                    strncmp(environ[k], "VROOT_SANDBOX_LOG=", 18) == 0) {
                    continue;
                }
                filtered_envp[out++] = environ[k];
            }
            filtered_envp[out] = NULL;
            guest_envp = filtered_envp;
        }
    }

    g_host_uid = getuid();
    g_host_gid = getgid();
    size_t vstate_sz = (size_t)k_page_up(sizeof(struct vkernel_state));
    g_vstate = mmap(NULL, vstate_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    g_altstack_mem = mmap(NULL, ALTSTACK_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    g_loader_stack_mem = mmap(NULL, LOADER_STACK_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_vstate == MAP_FAILED || g_altstack_mem == MAP_FAILED || g_loader_stack_mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    if (!g_ovl_shm) {
        g_vstate->direct_ovl_shm.has_whiteouts = 0;
        g_vstate->direct_ovl_shm.gen = 1;
        __atomic_store_n(&g_vstate->direct_ovl_shm.magic, OVL_SHM_MAGIC, __ATOMIC_RELEASE);
        g_ovl_shm = &g_vstate->direct_ovl_shm;
    }
    snprintf(g_vstate->hostname, sizeof(g_vstate->hostname), "%s", hostname);
    g_vstate->port_map_count = pmap_count;
    for (int k = 0; k < pmap_count; k++) g_vstate->port_maps[k] = pmaps[k];
    g_vstate->allow_loopback_count = allow_lb_count;
    for (int k = 0; k < allow_lb_count; k++) g_vstate->allow_loopback[k] = allow_lb[k];
    g_vstate->bind_count = bind_count;
    for (int k = 0; k < bind_count; k++) g_vstate->binds[k] = binds[k];
    if (vnet_ip_str) {
        struct in_addr ina;
        if (inet_pton(AF_INET, vnet_ip_str, &ina) == 1) g_vstate->vnet_ip = ina.s_addr;
    }
    g_vstate->next_spair_id = 1;
    g_vstate->tree.next_ofd_id = 1ULL;
    if (enable_pid1) {
        g_vstate->init_pid = getpid();
        g_vstate->next_vpid = 2;
        g_vstate->vpids[0].host_pid = g_vstate->init_pid;
        g_vstate->vpids[0].vpid = 1;
        g_vstate->vpids[0].parent_vpid = 0;
        g_vstate->vpids[0].pgid_vpid = 1;
        g_vstate->vpids[0].sid_vpid = 1;
        g_vstate->vpids[0].flags = 1;
        prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    } else if (join_init_pid > 0) {
        g_vstate->init_pid = join_init_pid;
        if (g_vstate->next_vpid < 2) g_vstate->next_vpid = 2;
    }
    vproc_dir_reset();
    // Decide --no-net execution mode:
    // - If user asked for --hardened (without explicit --sandbox), stay in Hardened Fast Mode.
    // - If user passed --no-net alone: use full --sandbox (USER_NOTIF on 5.9+ or SECCOMP_RET_TRACE
    //   fallback on 4.14–5.8), or fall back to Hardened Fast Mode with an explicit one-line warning
    //   when neither supervisor backend is available (never silently downgrade explicit --sandbox!).
    if (no_net && !explicit_sandbox && !hardened_fast) {
        if (sandbox_kernel_supported()) {
            enable_sandbox = 1;
        } else {
            struct utsname u;
            const char *rel = (uname(&u) == 0) ? u.release : "unknown";
            fprintf(stderr,
                    "[vroot --no-net] Host kernel %s lacks full --sandbox (requires 5.9+ USER_NOTIF or 4.14+ SECCOMP_RET_TRACE/ptrace); "
                    "activating Hardened Fast Mode (AF_INET/AF_INET6 + 62 syscalls blocked in kernel, NO filesystem isolation).\n",
                    rel);
            hardened_fast = 1;
        }
    }

    g_vstate->debug = debug;
    g_vstate->trace = trace;
    g_vstate->no_rewrite = no_rewrite;
    {
        const char *fvhl = getenv("VROOT_FORCE_VHL");
        if (fvhl && strcmp(fvhl, "1") == 0) g_vstate->force_vhl = 1;
    }
    g_vstate->anon_exec = anon_exec;
    g_vstate->gpu = enable_gpu;
    g_vstate->sandbox = enable_sandbox;
    g_vstate->sandbox_mode = sandbox_mode;
    g_vstate->no_net = no_net;
    g_vstate->no_dns_remap = no_dns_remap;
    g_vstate->read_only = read_only;
    g_vstate->pids_limit = pids_limit;
    if (pids_limit > 0) {
        g_vstate->tracked_pids[0] = getpid();
        g_vstate->tracked_pid_count = 1;
    }

    // Keep sigaltstack disabled by default so every pthread runs SIGSYS on its own private stack (zero race!),
    // while Go runtime's per-M gsignal stacks and CLONE_VFORK children still benefit from SA_ONSTACK!
    {
        stack_t ss = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
        (void)sigaltstack(&ss, NULL);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = vroot_sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    // Shield SIGSYS handler from async nested signals (SIGALRM/SIGCHLD/SIGUSR1) while SIGSYS is masked!
    sigfillset(&sa.sa_mask);
    sigdelset(&sa.sa_mask, SIGSEGV);
    sigdelset(&sa.sa_mask, SIGBUS);
    sigdelset(&sa.sa_mask, SIGTRAP);
    sigdelset(&sa.sa_mask, SIGILL);
    if (sigaction(SIGSYS, &sa, NULL) != 0) { perror("sigaction(SIGSYS)"); return 1; }
    {
        struct sigaction csa;
        memset(&csa, 0, sizeof(csa));
        csa.sa_sigaction = vroot_ckpt_signal_handler;
        csa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
        sigfillset(&csa.sa_mask);
        sigdelset(&csa.sa_mask, SIGSEGV);
        sigdelset(&csa.sa_mask, SIGBUS);
        sigdelset(&csa.sa_mask, SIGTRAP);
        sigdelset(&csa.sa_mask, SIGILL);
        sigaction(VROOT_CKPT_SIG, &csa, NULL);
    }
    if (ckpt_ctl_arg) snprintf(g_ckpt_ctl_path, sizeof(g_ckpt_ctl_path), "%s", ckpt_ctl_arg);
    if (restore_arg) {
        snprintf(g_restore_img_path, sizeof(g_restore_img_path), "%s", restore_arg);
        g_restore_fd = open(restore_arg, O_RDONLY | O_CLOEXEC);
        if (g_restore_fd < 0) {
            perror("open(--restore)");
            return 1;
        }
    }

    {
        struct sigaction ksa;
        memset(&ksa, 0, sizeof(ksa));
        ksa.sa_handler = kill_sibling_thread_handler;
        ksa.sa_flags = SA_RESTART;
        sigemptyset(&ksa.sa_mask);
        sigaction(VROOT_KILL_THREAD_SIG, &ksa, NULL);
    }
    if (debug) {
        struct sigaction ssa;
        memset(&ssa, 0, sizeof(ssa));
        ssa.sa_sigaction = debug_segv_handler;
        ssa.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigemptyset(&ssa.sa_mask);
        sigaction(SIGSEGV, &ssa, NULL);
        sigaction(SIGTRAP, &ssa, NULL);
        sigaction(SIGILL, &ssa, NULL);
        sigaction(SIGBUS, &ssa, NULL);
    }

    // Set initial working directory inside rootfs (never mutating read-only lower/host when --read-only or --upper is set!)
    char host_wd[MAX_PATH], guest_wd[MAX_PATH];
    if (resolve_path(AT_FDCWD, workdir, host_wd, sizeof(host_wd), guest_wd, sizeof(guest_wd), 1) == 0 &&
        !is_host_passthrough(guest_wd)) {
        struct stat wst;
        if (stat(host_wd, &wst) != 0 && !read_only) {
            int wd_ro = 0;
            int best_bl = 0;
            for (int bi = 0; bi < bind_count; bi++) {
                size_t bl = binds[bi].guest_len;
                if (bl > (size_t)best_bl &&
                    strncmp(guest_wd, binds[bi].guest_prefix, bl) == 0 &&
                    (guest_wd[bl] == '\0' || guest_wd[bl] == '/')) {
                    best_bl = (int)bl;
                    wd_ro = binds[bi].read_only;
                }
            }
            if (!wd_ro) {
                if (g_upper_len > 0 && is_overlay_path(guest_wd)) {
                    ovl_join(g_upper, g_upper_len, guest_wd, host_wd, sizeof(host_wd));
                    ovl_mkdir_parents(host_wd);
                    mkdir(host_wd, 0755);
                } else if (best_bl > 0 || (g_upper_len == 0 && strncmp(host_wd, g_rootfs, g_rootfs_len) == 0)) {
                    mkdir(host_wd, 0755);
                }
            }
        }
        if (chdir(host_wd) != 0) (void)chdir(g_upper_len > 0 ? g_upper : g_rootfs);
    } else {
        (void)chdir(g_upper_len > 0 ? g_upper : g_rootfs);
    }

    // Close any inherited non-CLOEXEC host FDs >= 3 BEFORE snapshotting host VMAs so any transient
    // opendir()/closedir() buffers are already freed, and snapshot BEFORE stage_execve() so the
    // transient g_exec_stage_buf (munmap'd when guest starts) is NEVER poisoned into g_host_vmas[]!
    close_inherited_host_fds(restore_arg ? g_restore_fd : -1);
    vroot_rewriter_init();
    vroot_snapshot_host_vmas();

    if (!restore_arg) {
        char resolved_cmd[MAX_PATH];
        find_in_path(raw_cmd, resolved_cmd, sizeof(resolved_cmd), guest_envp);

        if (stage_execve(resolved_cmd, guest_argv, guest_envp) != 0) {
            fprintf(stderr, "vroot: cannot stage command: %s\n", resolved_cmd);
            return 1;
        }
    }

    // Normalize container default umask to POSIX/OCI standard 0022 BEFORE forking the
    // --sandbox supervisor (Termux host defaults to 0077, which otherwise causes supervisor
    // mkdirat/openat(O_CREAT) to produce 0700 dirs and break Debian dpkg-deb -b!).
    umask(0022);

    if (enable_sandbox) {
        if (enable_gpu) {
            fprintf(stderr, "[vroot warning] --gpu exposes /dev/kgsl-3d0 kernel GPU driver IOCTLs to guest code, significantly weakening --sandbox isolation!\n");
        }
        if (enter_sandbox_supervisor(no_net, sandbox_mode) != 0) {
            fprintf(stderr, "vroot: failed to start --sandbox supervisor\n");
            return 1;
        }
    } else if (hardened_fast) {
        if (install_hardened_fast_filter(no_net) != 0) {
            perror("install_hardened_fast_filter");
            return 1;
        }
    }

    if (install_vroot_seccomp() != 0) {
        perror("install_vroot_seccomp");
        return 1;
    }

    if (restore_arg) {
        in_process_restore_trampoline();
    }

    in_process_execve_trampoline();
}
