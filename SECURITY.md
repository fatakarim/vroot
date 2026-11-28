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

Linux `seccomp_unotify(2)` warns that inspecting guest memory and replying with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is vulnerable to multithreaded Time-Of-Check-to-Time-Of-Use (TOCTOU) races, where a sibling thread mutates a path/sockaddr buffer after validation and before kernel execution. `src/sandbox.c` splits syscalls into two categories:

1. **Supervisor-Executed / `ADDFD` Syscalls (Path-Buffer TOCTOU Closed)**:
   - `openat`: Supervisor copies the path into its own memory, canonicalizes via `realpath()`, checks allowed roots (`upper/`, writable binds, read-only `rootfs`), opens the file itself, and injects the FD atomically via `SECCOMP_IOCTL_NOTIF_ADDFD`.
   - `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `renameat`, `renameat2`, `truncate`, `fchmodat`: Supervisor executes the operation directly on the canonicalized host path inside its own memory rather than returning `CONTINUE`.
   - Hard-denied directly in kernel BPF (zero userspace race): `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `userfaultfd`, `openat2`, `kexec_load`, `init_module`, `finit_module`, and (under `--no-net`) `socket(AF_INET)` / `socket(AF_INET6)`.

2. **`SECCOMP_USER_NOTIF_FLAG_CONTINUE` Syscalls (Known Multithread TOCTOU Residual Risk)**:
   - `execve`, `execveat`, `chdir`, `statx`, `readlinkat`, `statfs`, `connect`, `bind`, and `/proc/self/*` `openat` currently validate guest memory via `process_vm_readv()` and reply with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
   - A sophisticated multithreaded malicious guest **could attempt to race-modify these buffers in memory** between supervisor validation and kernel execution.

### Hardware GPU Warning (`--gpu`)

- By default, `/dev/kgsl-3d0` is **denied (`-EACCES`)** in both Fast Mode and `--sandbox`.
- Passing **`--gpu` explicitly weakens `--sandbox` isolation**: granting direct `O_RDWR` access to `/dev/kgsl-3d0` exposes the entire Qualcomm KGSL kernel GPU driver IOCTL attack surface directly to guest code (and prints a warning to `stderr` when combined with `--sandbox`). Do **not** pass `--gpu` to untrusted workloads.

### Other Non-Root Android Limitations

- **Shared Host Network Stack (unless `--no-net` is used)**: Without `--no-net`, TCP/UDP traffic shares the Android host loopback/network stack.
- **No Synchronous Kernel Cgroups**: `--mem` is enforced asynchronously via `vrootd` RSS polling (~1s), not synchronously by kernel cgroups v2.
- **Shared Host Kernel**: Host kernel vulnerabilities are outside the container threat model.

---

## Regression Testing vs Security Guarantees

The 10-vector Red-Team test in `test_vroot.py` is a **self-authored regression suite** used to prevent accidental regressions in `src/sandbox.c`. Passing those 10 tests does **not** prove the absence of undiscovered bypasses or TOCTOU bugs.

## Reporting Vulnerabilities

Reports of `--sandbox` escapes, OverlayFS leaks to read-only base images, or memory-safety bugs are very welcome. Please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown`
3. Minimal reproduction or `vrun strace` log (and exact flags used).
