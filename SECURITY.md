# Security Policy & Threat Model (`v4.0`)

`vroot` provides two execution modes with distinct trust boundaries. Because non-root Android does not grant Linux user/mount/network namespaces or cgroups v2, **neither mode should be treated as a formally audited, VM-grade sandbox for hostile untrusted binaries.**

---

## Mode 1: Default Fast Mode (`vrun run ...`)

- **Architecture**: In-process ARM64 `svc #0` binary rewriter (`src/rewriter.c`) + `SECCOMP_RET_TRAP` virtual kernel sharing an address space with the guest process.
- **Security Boundary**: **NOT a security sandbox.** Because `vroot` and guest code share one address space, a malicious guest can locate `[real_svc_start..real_svc_end]` in `src/trampoline.S` or corrupt in-process `vroot` state to bypass virtualization.
- **Intended Use**: Trusted local developer workloads (`postgres`, `redis`, `nginx`, `traefik`, Dockerfile builds).

---

## Mode 2: Out-of-Process Hardened Mode (`vrun run --sandbox` / `--no-net`)

- **Status**: **Best-effort defense-in-depth hardening — NOT formally audited and NOT guaranteed immune to sandbox escape.**
- **Architecture**: Forks a separate Supervisor OS process (`src/sandbox.c`, separate address space) and installs an outer kernel `SECCOMP_RET_USER_NOTIF` filter with **zero IP-range bypass**. Even if guest code jumps directly to `real_svc6` or tampers with trampoline islands, the outer kernel filter intercepts the host syscall.

### Exact TOCTOU & Enforcement Breakdown (`seccomp_unotify(2)`)

Linux `seccomp_unotify(2)` warns that inspecting guest memory and replying with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is vulnerable to multithreaded Time-Of-Check-to-Time-Of-Use (TOCTOU) races, where a sibling thread mutates a path/sockaddr buffer or swaps an FD after validation and before kernel execution. `src/sandbox.c` splits syscalls into three categories so that **no guest path-buffer, `sockaddr`, or `connect`/`bind` FD-swap `CONTINUE` TOCTOU surface remains**:

1. **Kernel ABI Guard & Hard-Denied Syscalls (`AUDIT_ARCH_AARCH64` + 62 syscalls `SECCOMP_RET_ERRNO | EPERM` + `clone3 -> ENOSYS` — Zero Userspace Race)**:
   - Architecture ABI guard (first BPF instruction in both `--sandbox` and Fast Mode filters): `seccomp_data.arch != AUDIT_ARCH_AARCH64` is immediately terminated with `SECCOMP_RET_KILL_PROCESS` (falling back to `SECCOMP_RET_KILL` only on kernels `< 4.14`) so 32-bit ARM compat syscalls (`CONFIG_COMPAT=y`) cannot bypass ARM64 syscall tables.
   - Process inspection & kernel interfaces: `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `kexec_load`, `init_module`, `finit_module`, `delete_module`, `perf_event_open`, `open_by_handle_at`, `userfaultfd`, `openat2`.
   - Mount, namespace & chroot escapes: `mount`, `umount2`, `pivot_root`, `chroot`, `setns`, `unshare`, `open_tree`, `move_mount`, `mount_setattr`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `name_to_handle_at`.
   - Raw kernel exec & chdir bypasses: `execve`, `execveat`, `chdir` (`vroot` executes all guest `execve`/`execveat` 100% in-process in `src/elf_loader.c` and lowers `chdir` to TOCTOU-free `openat(O_RDONLY|O_DIRECTORY)+fchdir()` in `src/vroot.h`, so direct kernel `execve`/`execveat`/`chdir` syscalls only ever come from memory-gadget bypass attempts).
   - Kernel async worker bypass (`io_uring` executes work on kernel threads bypassing per-syscall seccomp argument checks on 5.15): `io_uring_setup`, `io_uring_enter`, `io_uring_register`.
   - Keyring, cross-process introspection & same-UID `pidfd` primitives: `keyctl`, `add_key`, `request_key`, `kcmp`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`.
   - Path/xattr/node/notify/IPC/quota/accounting: `setxattr`, `lsetxattr`, `getxattr`, `lgetxattr`, `listxattr`, `llistxattr`, `removexattr`, `lremovexattr`, `fchownat`, `mknodat`, `fanotify_init`, `fanotify_mark`, `mq_open`, `mq_unlink`, `quotactl`, `acct`, and direct host SysV SHM (`shmget`, `shmctl`, `shmat`, `shmdt`; guest SysV SHM is emulated in userspace `vshm` via higher-priority `SECCOMP_RET_TRAP`).
   - `clone3` returns `-ENOSYS` so glibc/musl/Go cleanly fall back to `clone`.
   - Host-disruptive primitives: `reboot`, `swapon`, `swapoff`.
   - Under `--no-net`: `socket(AF_INET)` and `socket(AF_INET6)` return `EACCES` directly in kernel BPF.

2. **Supervisor-Executed / `ADDFD` Syscalls (Path-Buffer, `upper/` Symlink-Swap, & `connect`/`bind` FD-Swap TOCTOU Closed)**:
   - Supervisor hardening: Runs with `prctl(PR_SET_DUMPABLE, 0)`, isolates the sandbox root into its own process group (`setpgid(0, 0)` + `PR_SET_PDEATHSIG(SIGKILL)` + `SIGTERM`/`SIGINT` group forwarding), and pre-opens anchor directory FDs (`rootfs`, `upper`, `sock_dir`, directory `--bind` mounts).
   - `openat`, `unlinkat`, `mkdirat`, `symlinkat`: Supervisor copies paths into its own memory (`read_guest_str` + `SECCOMP_IOCTL_NOTIF_ID_VALID`), canonicalizes via `realpath()` (resolving `/proc/self` → `/proc/<tgid>`, blocking foreign `/proc/<pid>`, and explicitly denying `/proc/*/root`, `/proc/*/mem`, and `/proc/*/map_files`), walks guest-writable/anchor trees component-by-component with `openat(dirfd, comp, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (closing `upper/` symlink-swap races without requiring Android-blocked `__NR_openat2`), and injects opened FDs via `SECCOMP_IOCTL_NOTIF_ADDFD` (with 2-step `ADDFD` + `NOTIF_SEND` fallback on kernels `5.9–5.13`).
   - Directory/metadata/watch syscalls: `linkat`, `renameat`, `renameat2`, `truncate`, `fchmodat` / `fchmodat2`, `utimensat`, `newfstatat` (incl. `AT_EMPTY_PATH`), `statx`, `faccessat` / `faccessat2` (emulated safely without Android-blocked `__NR_faccessat2`), `readlinkat`, `statfs`, and `inotify_add_watch` (using borrowed FDs via `pidfd_open(tgid)` + `pidfd_getfd()` and `process_vm_writev()` guarded by `NOTIF_ID_VALID`).
   - `connect` & `bind` (ALL socket domains — **zero `CONTINUE`**): Supervisor borrows the kernel socket FD via `dup_guest_fd()`, checks immutable kernel `SO_DOMAIN`, copies `sockaddr` into supervisor memory, **blocks abstract namespace `AF_UNIX` (`sun_path[0] == '\0'`) and autobind sockets (`-EACCES` / `-ECONNREFUSED` for X11 fallback)**, **isolates host loopback (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::`, `::ffff:127.0.0.0/104`, `::ffff:0.0.0.0` -> `-EACCES`)** except container self-bound ports (recorded via `getsockname()` on `bind()`), published `--map-port` ports, `127.0.0.53:53` DNS, and explicit `--allow-loopback <port>` allowlists, canonicalizes filesystem `AF_UNIX` paths, and executes `bind()`/`connect()` directly inside the supervisor (offloading blocking TCP `connect()` to a bounded detached supervisor worker thread holding the borrowed `sfd` so FD-swap TOCTOU is closed without stalling other guest threads).
   - Dual-enforced `--read-only` rootfs: When `--read-only` is set, `sandbox_path_allowed()` returns `-EROFS` directly from the out-of-process supervisor for any write/mutating syscall targeting `rootfs/` or `upper/` (even if guest code bypasses in-process `vkernel.c`), while keeping explicit `--bind` mounts and `/dev/null`..`/dev/pts/*` writable.

3. **Remaining `SECCOMP_USER_NOTIF_FLAG_CONTINUE` Cases (Scalar PID / Quota Gates Only — Zero Guest Pointer Reads)**:
   - `kill`, `tgkill`: Scalar PID/TID targets only; `kill(-1, ...)` is **hard-blocked (`-EPERM`)**, `kill(0, ...)` and negative process groups require the target process group to belong to the isolated sandbox, and positive PIDs/TGIDs are verified in sandbox lineage via `/proc/<pid>/stat` (reaped/non-existent PIDs > 1 return `-ESRCH`; zero guest memory pointers read by kernel).
   - `clone` (ONLY when `--pids-limit <N>` is enabled): Scalar task-quota gate only — supervisor counts live processes and `CLONE_THREAD` threads inside the sandbox directly via `/proc/<tgid>/task` and returns `-EAGAIN` when `live >= limit`, or replies with `CONTINUE` when under quota (no guest memory/path pointers inspected, so no new TOCTOU surface is introduced; `clone3` remains hard-denied with `-ENOSYS`).
   - *Residual surface note*: Bind-mounted host directories (`--bind`) shared concurrently with external host processes are still subject to normal host filesystem races outside the container's control.

### Supply-Chain & Artifact Integrity Gates

- **OCI Manifest & Layer Blob Verification (`vrun.py`)**: `vrun pull` supports pinned digest references (`image@sha256:<digest>`), verifies manifest and index-child SHA-256 digests, and `download_blob()` recomputes the SHA-256 digest of every downloaded layer before extraction (deleting temporary files on failure).
- **Mini-CRIU Checkpoint Integrity vs Authenticity (`src/checkpoint.c`, format v5)**: Every checkpoint image carries a whole-file reflected CRC-32 (`0xEDB88320`) and optional `--sha256` bundle digest check verified before any FD/VMA descriptor table or memory page is restored. **Warning: CRC-32 and SHA-256 detect accidental corruption only — `.vckpt` bundles are NOT cryptographically authenticated.** Restoring a malicious or untrusted `.vckpt` file is equivalent to executing arbitrary code (especially in Fast Mode); never restore checkpoints obtained from untrusted parties.
- **Release Build Provenance**: Official GitHub Release artifacts (`.tar.gz`, `.deb`, `SHA256SUMS`) emit SLSA build provenance attestations (`actions/attest-build-provenance`, verifiable with `gh attestation verify`).

### Hardware GPU Security Boundary (`--gpu`)

- By default (without `--gpu`), `/dev/kgsl-3d0` is **denied (`-EACCES`)** in both Fast Mode and `--sandbox`.
- **`vrun run --sandbox --gpu` (Compute-Only Vulkan ICD — Reduced-Surface Default in `v4.0+`)**: Automatically starts a dedicated per-container `vgpud` listening on an isolated `0600` Unix socket bind-mounted only to that container's `/run/vgpu.sock`, authenticates the `HELLO` handshake using a 32-byte `getrandom` token file (`/run/vgpu.token`, constant-time verified, never exposed in environment variables), enforces a per-session GPU memory quota (`--max-vram-mb` / `VGPU_MAX_VRAM_MB`, default `min(2048 MiB, 25% host RAM)`), caps `vkWaitForFences` waits (`--max-fence-ms` / `VGPU_MAX_FENCE_MS`, default `10000 ms`), tears down sessions immediately on `VK_ERROR_DEVICE_LOST`, and keeps raw **`/dev/kgsl-3d0` 100% blocked (`-EACCES`)** inside `--sandbox`. Guest Vulkan compute workloads (`vulkaninfo`, `vk_saxpy`, `llama.cpp` `ggml-vulkan`) communicate strictly over the bounded `/run/vgpu.sock` RPC v2 + `SCM_RIGHTS` `DMA-BUF`/`memfd` channel — never touching raw kernel GPU driver IOCTLs.
- **When raw `/dev/kgsl-3d0` IS opened (`--gui --gpu --sandbox` or low-level `vroot --gpu --sandbox`)**: Combining `--gui` with `--gpu` (for 3D Turnip+Zink graphics) or passing `--gpu` directly to the low-level `vroot` binary grants `O_RDWR` access to `/dev/kgsl-3d0`, exposing Qualcomm KGSL kernel GPU driver IOCTLs to guest code and **weakening `--sandbox` isolation** (a warning is printed to `stderr`). Do **not** pass `--gui --gpu` or raw `vroot --gpu` to untrusted workloads.

### Other Non-Root Android Limitations

- **Shared Host Network Stack (unless `--no-net` is used)**: Without `--no-net`, outbound LAN/Internet traffic shares the Android host network stack (while `--sandbox` blocks connections to unrelated host loopback ports unless explicitly allowlisted with `--allow-loopback`).
- **No Synchronous Kernel Cgroups**: `--mem` is enforced asynchronously via `vrootd` RSS polling (~1s), while `--pids-limit` is enforced synchronously at `clone()` without touching shared-UID `RLIMIT_NPROC`.
- **Shared Host Kernel**: Host kernel vulnerabilities are outside the container threat model.

---

## Regression Testing vs Security Guarantees

The 26-vector Red-Team test + loopback/`--read-only`/`--pids-limit` suite in `test_vroot.py` and the 110,000-case ASan+UBSan CI fuzzers (`tests/fuzz_vroot.c`, `tests/fuzz_elf.c`, `tests/fuzz_sandbox.c`) are **self-authored regression suites** used to prevent accidental regressions in `src/sandbox.c` and `src/elf_loader.c`. Passing these tests does **not** prove the absence of undiscovered bypasses or kernel bugs.

## Reporting Vulnerabilities

Please report security issues privately using **[GitHub Private Vulnerability Reporting](https://github.com/fatakarim/vroot/security/advisories/new)** (do not open public issues for unpatched `--sandbox` escapes or memory-safety vulnerabilities).

Reports of `--sandbox` escapes, OverlayFS leaks to read-only base images, `vgpud` isolation/resource-limit bugs, checkpoint parsing bugs, or memory-safety issues are very welcome. Please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown`
3. Minimal reproduction or `vrun strace` log (and exact flags used).
