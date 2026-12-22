# Security Policy & Threat Model (`v4.2.2`)

`vroot` provides two execution modes (plus `--hardened` Fast Mode) with distinct trust boundaries. Because **100% non-root Android** does not grant Linux user/mount/network namespaces or cgroups v2, **neither mode should be treated as a formally audited, VM-grade sandbox for hostile untrusted binaries.**

---

## Mode 1: Default Fast Mode (`vrun run ...`)

- **Architecture**: In-process ARM64 `svc #0` binary rewriter (`src/rewriter.c`) + `SECCOMP_RET_TRAP` virtual kernel sharing an address space with the guest process.
- **Security Boundary**: **NOT a security sandbox.** Because `vroot` and guest code share one address space, a malicious guest can locate `[real_svc_start..real_svc_end]` in `src/trampoline.S` or corrupt in-process `vroot` state to bypass virtualization.
- **Intended Use**: Trusted local developer workloads (`postgres`, `redis`, `nginx`, `traefik`, Dockerfile builds).

---

## Mode 2: Out-of-Process Hardened Mode (`--sandbox` / `--sandbox-strict` / `--no-net`)

- **Status**: **Best-effort defense-in-depth hardening — NOT formally audited and NOT guaranteed immune to sandbox escape.**
- **Architecture**: Forks a separate Supervisor OS process (`src/sandbox.c`, separate address space) and installs an outer kernel seccomp filter with **zero IP-range bypass** (`SECCOMP_RET_USER_NOTIF` on Linux `5.9+`, or automatic `SECCOMP_RET_TRACE + PTRACE_SEIZE + PTRACE_O_TRACESECCOMP + PTRACE_O_EXITKILL` fallback on Linux `4.14–5.8` using a `64 KiB` cBPF-guarded scratch pool). Even if guest code jumps directly to `real_svc6` or tampers with trampoline islands, the outer kernel filter intercepts the host syscall. Passing `--sandbox-strict` adds a **`139`-syscall binary-search cBPF allowlist** (unknown/future syscalls fall back to `-ENOSYS`). Passing `--hardened` (without `--sandbox`) installs the `81`-syscall hard-deny cBPF filter directly over Fast Mode with no filesystem isolation.

### Exact TOCTOU & Enforcement Breakdown (`USER_NOTIF` / `SECCOMP_RET_TRACE`)

Inspecting guest memory and replying with `CONTINUE` is vulnerable to multithreaded Time-Of-Check-to-Time-Of-Use (TOCTOU) races, where a sibling thread mutates a path/`sockaddr` buffer or swaps an FD after validation and before kernel execution. `src/sandbox.c` splits syscalls into three categories so that **no guest path-buffer, `sockaddr`, or `connect`/`bind` FD-swap `CONTINUE` TOCTOU surface remains**:

1. **Kernel ABI Guard & Hard-Denied Syscalls (`AUDIT_ARCH_AARCH64` + `81` syscalls `SECCOMP_RET_ERRNO | EPERM` + `clone3`/`openat2 -> ENOSYS` — Zero Userspace Race)**:
   - Architecture ABI guard (first BPF instruction in both `--sandbox` and Fast Mode filters): `seccomp_data.arch != AUDIT_ARCH_AARCH64` is immediately terminated with `SECCOMP_RET_KILL_PROCESS` (falling back to `SECCOMP_RET_KILL` only on kernels `< 4.14`) so 32-bit ARM compat syscalls (`CONFIG_COMPAT=y`) cannot bypass ARM64 syscall tables.
   - Process inspection & kernel interfaces: `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `kexec_load`, `init_module`, `finit_module`, `delete_module`, `perf_event_open`, `open_by_handle_at`, `userfaultfd`.
   - Mount, namespace & chroot escapes: `mount`, `umount2`, `pivot_root`, `chroot`, `setns`, `unshare`, `open_tree`, `move_mount`, `mount_setattr`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `name_to_handle_at`.
   - Raw kernel exec & chdir bypasses: `execve`, `execveat`, `chdir` (`vroot` executes all guest `execve`/`execveat` 100% in-process in `src/elf_loader.c` and lowers `chdir` to TOCTOU-free `openat(O_RDONLY|O_DIRECTORY)+fchdir()` in `src/vroot.h`, so direct kernel `execve`/`execveat`/`chdir` syscalls only ever come from memory-gadget bypass attempts).
   - Kernel async worker bypass (`io_uring` executes work on kernel threads bypassing per-syscall seccomp argument checks on 5.15): `io_uring_setup`, `io_uring_enter`, `io_uring_register`.
   - Keyring, cross-process introspection, signals & same-UID `pidfd` primitives: `keyctl`, `add_key`, `request_key`, `kcmp`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`, `move_pages`, `migrate_pages`, `tkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, plus self-only `get_robust_list(arg0 == 0)` (`arg0 != 0` returns `-EPERM`) and domain-restricted `socket()` (`AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK` with `NETLINK_ROUTE` only).
   - Path/xattr/node/notify/IPC/quota/accounting & Linux 6.x surfaces: `setxattr`, `lsetxattr`, `getxattr`, `lgetxattr`, `listxattr`, `llistxattr`, `removexattr`, `lremovexattr`, `fchownat`, `mknodat` (non-FIFO; `S_IFIFO` permitted), `fanotify_init`, `fanotify_mark`, `mq_open`, `mq_unlink`, `quotactl`, `acct`, `statmount`, `listmount`, `*xattrat`, `file_getattr`/`file_setattr`, SysV IPC (`msg*`, `sem*`), and direct host SysV SHM (`shmget`, `shmctl`, `shmat`, `shmdt`; guest SysV SHM is emulated in userspace `vshm` via higher-priority `SECCOMP_RET_TRAP`).
   - `clone3` and `openat2` return `-ENOSYS` so glibc/musl/Go/Rust cleanly fall back to `clone` and `openat`.
   - Host-disruptive primitives: `reboot`, `swapon`, `swapoff`.
   - Under `--no-net`: `socket(AF_INET)` and `socket(AF_INET6)` return `EACCES` directly in kernel BPF. `AF_NETLINK` restricted strictly to `NETLINK_ROUTE` is intentionally kept permitted for `getifaddrs()`, Go runtime, and libc compatibility, with the conscious tradeoff that guests can still read host network interface and routing metadata (while all outbound network traffic, `AF_INET`/`AF_INET6`, raw sockets, and non-`NETLINK_ROUTE` netlink protocols remain blocked).

2. **Supervisor-Executed / `ADDFD` Syscalls (Path-Buffer, `upper/` Symlink-Swap, & `connect`/`bind` FD-Swap TOCTOU Closed)**:
   - Supervisor hardening: Runs with `prctl(PR_SET_DUMPABLE, 0)`, isolates the sandbox root into its own process group (`setpgid(0, 0)` + `PR_SET_PDEATHSIG(SIGKILL)` + `SIGTERM`/`SIGINT` group forwarding), and pre-opens anchor directory FDs (`rootfs`, `upper`, `sock_dir`, directory `--bind` mounts).
   - `openat`, `unlinkat`, `mkdirat`, `symlinkat`: Supervisor copies paths into its own memory (`read_guest_str` + `NOTIF_ID_VALID` or `ptrace` stop), canonicalizes via `realpath()` (resolving `/proc/self` → `/proc/<tgid>`, blocking foreign `/proc/<pid>`, denying `/proc/*/root`, `/proc/*/mem`, `/proc/*/map_files`, `/proc/*/maps` raw guest opens, `/proc/*/pagemap`, `smaps*`, `numa_maps`, while scoping sanitized virtual `/proc/*/maps` reads strictly to the internal `real_svc_maps6` site), walks guest-writable/anchor trees component-by-component with `openat(dirfd, comp, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (closing `upper/` symlink-swap races), and injects opened FDs (`ADDFD` on `5.9+`, or scratch-slot `openat` via `ptrace` on `4.14–5.8`). `vrun` also isolates `vmeta` metadata into host-only `containers/<name>/meta/` (`--meta-dir`) away from guest-writable `upper/`.
   - `--no-net` `/proc` hardening: Blocks `/proc/sys/net/*` and `/proc/<pid>/net/*` in addition to `AF_INET`/`AF_INET6`/raw sockets (`AF_UNIX` + `AF_NETLINK` (`NETLINK_ROUTE` only) remain allowed).
   - Directory/metadata/watch syscalls: `linkat`, `renameat`, `renameat2`, `truncate`, `fchmodat` / `fchmodat2`, `utimensat`, `newfstatat` (incl. `AT_EMPTY_PATH`), `statx`, `faccessat` / `faccessat2` (emulated safely without Android-blocked `__NR_faccessat2`), `readlinkat`, `statfs`, and `inotify_add_watch` (using borrowed FDs via `pidfd_open(tgid)` + `pidfd_getfd()` and `process_vm_writev()` guarded by `NOTIF_ID_VALID`).
   - `connect`, `bind` & `sendmsg` (`AF_UNIX` + Network Sockets — **zero `CONTINUE`**): Supervisor borrows the kernel socket FD via `dup_guest_fd()`, checks immutable kernel `SO_DOMAIN`, copies `sockaddr` into supervisor memory, validates bounded `cmsg_len` on `sendmsg` `SCM_RIGHTS` control buffers (`-EINVAL` on `cmsg_len < sizeof(struct cmsghdr)` or out-of-bounds), **blocks abstract namespace `AF_UNIX` (`sun_path[0] == '\0'`) and autobind sockets (`-EACCES` / `-ECONNREFUSED` for X11 fallback)**, **isolates host loopback (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::`, `::ffff:127.0.0.0/104`, `::ffff:0.0.0.0` -> `-EACCES`)** except container self-bound ports (recorded via `getsockname()` on `bind()`), published `--map-port` ports, `127.0.0.53:53` DNS, and explicit `--allow-loopback <port>` allowlists, canonicalizes filesystem `AF_UNIX` paths, pins resolved targets via parent-FD `O_NOFOLLOW` (`sup_pin_unix_path`, closing symlink-swap TOCTOU across both `USER_NOTIF` and `ptrace`), and executes `bind()`/`connect()` directly inside the supervisor (offloading blocking TCP `connect()` to a bounded detached supervisor worker thread holding the borrowed `sfd` so FD-swap TOCTOU is closed without stalling other guest threads).
   - Dual-enforced `--read-only` rootfs: When `--read-only` is set, `sandbox_path_allowed()` returns `-EROFS` directly from the out-of-process supervisor for any write/mutating syscall targeting `rootfs/` or `upper/` (even if guest code bypasses in-process `vkernel.c`), while keeping explicit `--bind` mounts and `/dev/null`..`/dev/pts/*` writable.

3. **Remaining `SECCOMP_USER_NOTIF_FLAG_CONTINUE` Cases (Scalar PID / Quota Gates Only — Zero Guest Pointer Reads)**:
   - `kill`, `tgkill`: Scalar PID/TID targets only; `kill(-1, ...)` is **hard-blocked (`-EPERM`)**, `kill(0, ...)` and negative process groups require the target process group to belong to the isolated sandbox, and positive PIDs/TGIDs are verified in sandbox lineage via `/proc/<pid>/stat` (reaped/non-existent PIDs > 1 return `-ESRCH`; zero guest memory pointers read by kernel).
   - `clone` (ONLY when `--pids-limit <N>` is enabled): Scalar task-quota gate only — supervisor counts live processes and `CLONE_THREAD` threads inside the sandbox directly via `/proc/<tgid>/task` and returns `-EAGAIN` when `live >= limit`, or replies with `CONTINUE` when under quota (no guest memory/path pointers inspected, so no new TOCTOU surface is introduced; `clone3` remains hard-denied with `-ENOSYS`).
   - *Residual surface note*: Bind-mounted host directories (`--bind`) shared concurrently with external host processes are still subject to normal host filesystem races outside the container's control.

### Supply-Chain & Artifact Integrity Gates

- **OCI Manifest & Layer Blob Verification (`vrun.py`)**: `vrun pull` supports pinned digest references (`image@sha256:<digest>`), verifies manifest and index-child SHA-256 digests, and `download_blob()` recomputes the SHA-256 digest of every downloaded layer before extraction (deleting temporary files on failure).
- **Mini-CRIU Checkpoint Integrity vs Authenticity (`src/checkpoint.c`, format v6, v5-compatible)**: Every checkpoint image carries a whole-file reflected CRC-32 (`0xEDB88320`) and optional `--sha256` bundle digest check verified before any FD/VMA descriptor table or memory page is restored, and socket restore (`ckpt_restore_one_sock()`) enforces strict `(domain, type, protocol)` allowlists, `--no-net` rejection, abstract `AF_UNIX` rejection, and single-leaf `<sock_dir>/vr-*` path validation. **Warning: CRC-32 and SHA-256 detect accidental corruption only — `.vckpt` bundles are NOT cryptographically authenticated.** Restoring a malicious or untrusted `.vckpt` file is equivalent to executing arbitrary code (especially in Fast Mode); never restore checkpoints obtained from untrusted parties.
- **Release Build Provenance**: Official GitHub Release artifacts (`.tar.gz`, `.deb`, `SHA256SUMS`) emit SLSA build provenance attestations (`actions/attest-build-provenance`, verifiable with `gh attestation verify`).

### Hardware GPU Security Boundary (`--gpu`)

- By default (without `--gpu`), `/dev/kgsl-3d0` is **denied (`-EACCES`)** in both Fast Mode and `--sandbox`.
- **`vrun run --sandbox --gpu` (Compute-Only Vulkan ICD — Reduced-Surface Default in `v4.0+`)**: Automatically starts a dedicated per-container `vgpud` listening on an isolated `0600` Unix socket bind-mounted only to that container's `/run/vgpu.sock`, authenticates the `HELLO` handshake using a 32-byte `getrandom` token file (`/run/vgpu.token`, constant-time verified, never exposed in environment variables), enforces a per-session GPU memory quota (`--max-vram-mb` / `VGPU_MAX_VRAM_MB`, default `min(2048 MiB, 25% host RAM)`), caps `vkWaitForFences` waits (`--max-fence-ms` / `VGPU_MAX_FENCE_MS`, default `10000 ms`), tears down sessions immediately on `VK_ERROR_DEVICE_LOST`, invalidates dependent descriptor/buffer bindings on `VGPU_VK_OP_FREE_MEMORY`, fails closed above `VGPU_DS_TRACK_MAX` (`16`) descriptor bindings, validates bound memory/pipeline state on command replay (`DISPATCH`/`*_BUFFER`), and keeps raw **`/dev/kgsl-3d0` 100% blocked (`-EACCES`)** inside `--sandbox`. Guest Vulkan compute workloads (`vulkaninfo`, `vk_saxpy`, `llama.cpp` `ggml-vulkan`) communicate strictly over the bounded `/run/vgpu.sock` RPC v2 + `SCM_RIGHTS` `DMA-BUF`/`memfd` channel — never touching raw kernel GPU driver IOCTLs.
- **When raw `/dev/kgsl-3d0` IS opened (`--gui --gpu --sandbox` or low-level `vroot --gpu --sandbox`)**: Combining `--gui` with `--gpu` (for 3D Turnip+Zink graphics) or passing `--gpu` directly to the low-level `vroot` binary grants `O_RDWR` access to `/dev/kgsl-3d0`, exposing Qualcomm KGSL kernel GPU driver IOCTLs to guest code and **weakening `--sandbox` isolation** (a warning is printed to `stderr`). Do **not** pass `--gui --gpu` or raw `vroot --gpu` to untrusted workloads.

### Other Non-Root Android Limitations

- **Shared Host Network Stack, `vrun_ui.py` & `vswarm.py` (`--host 0.0.0.0`)**: Without `--no-net`, outbound LAN/Internet traffic shares the Android host network stack (while `--sandbox` blocks connections to unrelated host loopback ports unless explicitly allowlisted with `--allow-loopback`). Published `-p HOST:GUEST` ports bind `127.0.0.1` by default, `vrun ui` fails closed unless bound to loopback or configured with `--token`, `vrootd` binds `0600` Unix socket, and `vswarm init`/`join` defaults to `--host 0.0.0.0` (protected by `X-Swarm-Token`, plaintext HTTP for private LANs only — do not run `vswarm` on untrusted public Wi-Fi).
- **No Synchronous Kernel Cgroups**: `--mem` is enforced asynchronously via `vrootd` RSS polling (~1s), while `--pids-limit` is enforced synchronously at `clone()` without touching shared-UID `RLIMIT_NPROC`.
- **Shared Host Kernel**: Host kernel vulnerabilities are outside the container threat model.

---

## Regression Testing vs Security Guarantees

`make gate` (5 static/ABI/ELF Fortress gates), `make test-security` (`168+` automated security & regression tests across `tests/test_*.py`), the 11-part suite in `test_vroot.py`, and the **152,000-case ASan+UBSan CI fuzzers** (`fuzz_vroot` 50k, `fuzz_elf` 30k, `fuzz_sandbox` 30k, `fuzz_checkpoint` 20k, `fuzz_vproc` 20k, `fuzz_vgpud` 2k) are **self-authored regression suites** used to prevent accidental regressions in `src/sandbox.c`, `src/elf_loader.c`, `src/checkpoint.c`, `src/vproc.c`, and `src/vgpud.c`. Passing these tests does **not** prove the absence of undiscovered bypasses or kernel bugs.

## Reporting Vulnerabilities

Please report security issues privately using **[GitHub Private Vulnerability Reporting](https://github.com/fatakarim/vroot/security/advisories/new)** (do not open public issues for unpatched `--sandbox` escapes or memory-safety vulnerabilities).

Reports of `--sandbox` escapes, OverlayFS leaks to read-only base images, `vgpud` isolation/resource-limit bugs, checkpoint parsing bugs, or memory-safety issues are very welcome. Please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown`
3. Minimal reproduction or `vrun strace` log (and exact flags used).
