# Security Policy & Threat Model (`v3.0`)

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

Linux `seccomp_unotify(2)` warns that inspecting guest memory and replying with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is vulnerable to multithreaded Time-Of-Check-to-Time-Of-Use (TOCTOU) races, where a sibling thread mutates a path/sockaddr buffer after validation and before kernel execution. `src/sandbox.c` splits syscalls into three categories:

1. **Kernel Hard-Denied Syscalls (39 syscalls, `SECCOMP_RET_ERRNO | EPERM` — Zero Userspace Race)**:
   - Process inspection & kernel interfaces: `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `kexec_load`, `init_module`, `finit_module`, `delete_module`, `perf_event_open`, `open_by_handle_at`, `userfaultfd`, `openat2`.
   - Mount, namespace & chroot escapes: `mount`, `umount2`, `pivot_root`, `chroot`, `setns`, `unshare`, `open_tree`, `move_mount`, `mount_setattr`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `name_to_handle_at`.
   - Kernel async worker bypass (`io_uring` executes work on kernel threads bypassing per-syscall seccomp argument checks on 5.15): `io_uring_setup`, `io_uring_enter`, `io_uring_register`.
   - Keyring, cross-process introspection & same-UID `pidfd` primitives: `keyctl`, `add_key`, `request_key`, `kcmp`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`.
   - Host-disruptive primitives: `reboot`, `swapon`, `swapoff`.
   - Under `--no-net`: `socket(AF_INET)` and `socket(AF_INET6)` return `EACCES` directly in kernel BPF.

2. **Supervisor-Executed / `ADDFD` Syscalls (Path-Buffer TOCTOU Closed)**:
   - `openat`: Supervisor copies the path into its own memory, canonicalizes via `realpath()`, checks allowed roots (`upper/`, writable binds, read-only `rootfs`), opens the file itself, and injects the FD atomically via `SECCOMP_IOCTL_NOTIF_ADDFD`.
   - `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `renameat`, `renameat2`, `truncate`, `fchmodat`: Supervisor executes the operation directly on the canonicalized host path inside its own memory rather than returning `CONTINUE`.

3. **`SECCOMP_USER_NOTIF_FLAG_CONTINUE` Syscalls (Known Multithread TOCTOU Residual Risk)**:
   - `execve`, `execveat`, `chdir`, `newfstatat`, `statx`, `faccessat`, `faccessat2`, `readlinkat`, `statfs`, `utimensat`, `connect`, `bind`, `inotify_add_watch`, and `/proc/self/*` `openat` currently validate guest memory via `process_vm_readv()` (guarded by `SECCOMP_IOCTL_NOTIF_ID_VALID`) and reply with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
   - A sophisticated multithreaded malicious guest **could attempt to race-modify these buffers in memory** between supervisor validation and kernel execution.

### Supply-Chain & Artifact Integrity Gates

- **OCI Layer Blob Verification (`vrun.py`)**: `download_blob()` recomputes the SHA-256 digest of every downloaded layer and rejects mismatches before extraction (deleting temporary files on failure).
- **Mini-CRIU Checkpoint Integrity (`src/checkpoint.c`, format v2)**: Every checkpoint image carries a whole-file reflected CRC-32 (`0xEDB88320`) verified before any FD/VMA descriptor table or memory page is trusted at restore time.

### Hardware GPU Warning (`--gpu`)

- By default, `/dev/kgsl-3d0` is **denied (`-EACCES`)** in both Fast Mode and `--sandbox`.
- Passing **`--gpu` explicitly weakens `--sandbox` isolation**: granting direct `O_RDWR` access to `/dev/kgsl-3d0` exposes the entire Qualcomm KGSL kernel GPU driver IOCTL attack surface directly to guest code (and prints a warning to `stderr` when combined with `--sandbox`). Do **not** pass `--gpu` to untrusted workloads.

### Other Non-Root Android Limitations

- **Shared Host Network Stack (unless `--no-net` is used)**: Without `--no-net`, TCP/UDP traffic shares the Android host loopback/network stack.
- **No Synchronous Kernel Cgroups**: `--mem` is enforced asynchronously via `vrootd` RSS polling (~1s), not synchronously by kernel cgroups v2.
- **Shared Host Kernel**: Host kernel vulnerabilities are outside the container threat model.

---

## Regression Testing vs Security Guarantees

The 15-vector Red-Team test in `test_vroot.py` is a **self-authored regression suite** used to prevent accidental regressions in `src/sandbox.c` (covering direct `real_svc6` gadget jumps, RO rootfs writes, symlink escapes, `ptrace`, `unshare`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`, foreign `inotify_add_watch`, host `AF_UNIX`, and `--no-net`). Passing these 15 tests does **not** prove the absence of undiscovered bypasses or TOCTOU bugs.

## Reporting Vulnerabilities

Reports of `--sandbox` escapes, OverlayFS leaks to read-only base images, checkpoint parsing bugs, or memory-safety issues are very welcome. Please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown`
3. Minimal reproduction or `vrun strace` log (and exact flags used).
