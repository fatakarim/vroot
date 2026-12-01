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

Linux `seccomp_unotify(2)` warns that inspecting guest memory and replying with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is vulnerable to multithreaded Time-Of-Check-to-Time-Of-Use (TOCTOU) races, where a sibling thread mutates a path/sockaddr buffer after validation and before kernel execution. `src/sandbox.c` splits syscalls into three categories so that **no guest path-buffer or `sockaddr_un` `CONTINUE` TOCTOU surface remains**:

1. **Kernel Hard-Denied Syscalls (42 syscalls, `SECCOMP_RET_ERRNO | EPERM` — Zero Userspace Race)**:
   - Process inspection & kernel interfaces: `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `kexec_load`, `init_module`, `finit_module`, `delete_module`, `perf_event_open`, `open_by_handle_at`, `userfaultfd`, `openat2`.
   - Mount, namespace & chroot escapes: `mount`, `umount2`, `pivot_root`, `chroot`, `setns`, `unshare`, `open_tree`, `move_mount`, `mount_setattr`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `name_to_handle_at`.
   - Raw kernel exec & chdir bypasses: `execve`, `execveat`, `chdir` (`vroot` executes all guest `execve`/`execveat` 100% in-process in `src/elf_loader.c` and lowers `chdir` to TOCTOU-free `openat(O_RDONLY|O_DIRECTORY)+fchdir()` in `src/vroot.h`, so direct kernel `execve`/`execveat`/`chdir` syscalls only ever come from memory-gadget bypass attempts).
   - Kernel async worker bypass (`io_uring` executes work on kernel threads bypassing per-syscall seccomp argument checks on 5.15): `io_uring_setup`, `io_uring_enter`, `io_uring_register`.
   - Keyring, cross-process introspection & same-UID `pidfd` primitives: `keyctl`, `add_key`, `request_key`, `kcmp`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`.
   - Host-disruptive primitives: `reboot`, `swapon`, `swapoff`.
   - Under `--no-net`: `socket(AF_INET)` and `socket(AF_INET6)` return `EACCES` directly in kernel BPF.

2. **Supervisor-Executed / `ADDFD` Syscalls (Path-Buffer & `AF_UNIX` `sockaddr` TOCTOU Closed)**:
   - `openat`: Supervisor copies the path into its own memory (`read_guest_str` + `SECCOMP_IOCTL_NOTIF_ID_VALID`), canonicalizes via `realpath()` (resolving `/proc/self` → `/proc/<tgid>` and forcing `/proc/*/root`, `/cwd`, `/exe`, `/fd/<N>` symlinks through `realpath()` so `/proc/self/root/...` cannot escape), checks allowed roots (`upper/`, writable binds, read-only `rootfs`), opens the file/dir itself (no `O_NOCTTY` downgrade; includes an `O_RDONLY` retry when Linux 5.15 `ADDFD` rejects `O_PATH`), and injects the FD atomically via `SECCOMP_IOCTL_NOTIF_ADDFD`.
   - Directory/metadata mutations: `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `renameat`, `renameat2`, `truncate`, `fchmodat`, `utimensat` (copies optional `timespec[2]` into supervisor memory and uses `dup_guest_fd()` when `pathname == NULL`).
   - Metadata, access, links, filesystem stat & inotify watches: `newfstatat` (incl. `AT_EMPTY_PATH` via `dup_guest_fd()`), `statx` (incl. `AT_EMPTY_PATH`), `faccessat`, `faccessat2` (emulated safely via `newfstatat(AT_SYMLINK_NOFOLLOW)` + `faccessat(48)` without calling Android app-seccomp-blocked `__NR_faccessat2`), `readlinkat` (incl. empty-path `O_PATH` fd links and `/proc/self` / `/proc/thread-self` links), `statfs`, and `inotify_add_watch` (executed directly on the canonical path using the borrowed inotify FD from `pidfd_open(tgid)` + `pidfd_getfd()`), writing kernel-ABI output buffers (`128B` `stat`, `256B` `statx`, `120B` `statfs`, link target) back via `process_vm_writev()` guarded by `SECCOMP_IOCTL_NOTIF_ID_VALID`.
   - `connect` & `bind` for `AF_UNIX` sockets: Supervisor borrows the socket FD via `dup_guest_fd()`, verifies its immutable kernel `SO_DOMAIN`, copies `sockaddr_un` into supervisor memory, canonicalizes pathname sockets, and executes `connect()`/`bind()` inside the supervisor itself.

3. **Remaining `SECCOMP_USER_NOTIF_FLAG_CONTINUE` Cases (Scalar / Kernel-Domain Validated Only)**:
   - `kill`, `tgkill`: Scalar PID/TID targets only (verified to belong to the sandbox lineage via `/proc/<pid>/stat`); zero guest memory pointers read by kernel.
   - `connect`, `bind` on non-`AF_UNIX` sockets (`AF_INET`/`AF_INET6`/`AF_NETLINK`): `CONTINUE` is only returned after `getsockopt(sfd, SOL_SOCKET, SO_DOMAIN)` confirms the socket in kernel space is *not* `AF_UNIX`, preventing family-swap TOCTOU while keeping TCP/UDP non-blocking performance untouched.
   - *Residual surface note*: Bind-mounted host directories (`--bind`) shared concurrently with external host processes are still subject to normal host filesystem races outside the container's control.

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

The 21-vector Red-Team test in `test_vroot.py` is a **self-authored regression suite** used to prevent accidental regressions in `src/sandbox.c` (covering direct `real_svc6` gadget jumps, RO rootfs writes, symlink escapes, `O_NOCTTY` openat downgrade, `/proc/self/root` traversal, live multithreaded pointer-flip TOCTOU races across `openat`/`newfstatat`/`AT_EMPTY_PATH`/`statx`/`faccessat2`/`statfs`/`inotify_add_watch`/`connect(AF_UNIX)`, `ptrace`, `unshare`, `execveat`, `chdir`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`, foreign `inotify_add_watch`, host `AF_UNIX`, and `--no-net`). Passing these 21 tests does **not** prove the absence of undiscovered bypasses or kernel bugs.

## Reporting Vulnerabilities

Reports of `--sandbox` escapes, OverlayFS leaks to read-only base images, checkpoint parsing bugs, or memory-safety issues are very welcome. Please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown`
3. Minimal reproduction or `vrun strace` log (and exact flags used).
