# Security Policy & Threat Model (`v3.0`)

`vroot` provides **two explicit execution modes** with distinct security boundaries. Choose the mode that matches your workload's threat model.

---

## Mode 1: Default Fast Mode (`vrun run ...`)

- **Architecture**: In-process **Zero-SIGSYS ARM64 Dynamic Binary Rewriter** (`src/rewriter.c`) + `SECCOMP_RET_TRAP` safety-net virtual kernel sharing an address space with the guest process.
- **Security Boundary**: **NOT a security sandbox for untrusted code.** Because `vroot` and guest code share one address space, a malicious guest can inspect `/proc/self/maps`, locate `[real_svc_start..real_svc_end]` in `src/trampoline.S`, and bypass the in-process filter.
- **Intended Use**: Trusted local developer workloads (`postgres`, `redis`, `nginx`, `traefik`, Dockerfile builds) where maximum speed (`108 ns` `getuid`, `~6 µs` OverlayFS `stat`) is desired.

---

## Mode 2: Hardened Out-of-Process Sandbox (`vrun run --sandbox` / `--no-net`)

- **Architecture**: Forks an **isolated Out-of-Process Supervisor** (`src/sandbox.c`, separate OS address space untouchable by the guest) and installs a **kernel-enforced outer `SECCOMP_RET_USER_NOTIF` filter with ZERO IP-range bypass**. Zero-SIGSYS rewriting remains orthogonal and safe because every real host syscall still goes through `real_svc6()`, which is intercepted by the outer kernel `USER_NOTIF` filter.
- **What `--sandbox` Genuinely Enforces in the Linux Kernel**:
  1. **Eliminates In-Process Seccomp Bypass**: Even if a malicious guest finds and jumps directly to `real_svc6` in `src/trampoline.S` (or tampers with trampoline islands / in-process `vroot` globals), the outer `SECCOMP_RET_USER_NOTIF` filter traps the syscall in the kernel and routes it to the separate Supervisor process.
  2. **Zero-TOCTOU Filesystem Boundary**: For `openat`, the Supervisor canonicalizes paths (`realpath()`), verifies they reside strictly within allowed roots (`upper/`, writable binds, or read-only `rootfs`), opens the file itself, and injects the FD atomically via `SECCOMP_IOCTL_NOTIF_ADDFD`. For `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `renameat`, `renameat2`, `truncate`, and `fchmodat`, the Supervisor executes the operation directly on the canonical path — preventing read-only base image tampering, symlink escapes, and path-buffer TOCTOU races.
  3. **Opt-In Hardware GPU Gate (`--gpu`)**: Hardware GPU device `/dev/kgsl-3d0` is **DENIED (`-EACCES`) by default** in both Fast Mode and `--sandbox`. Only containers explicitly launched with `--gpu` are authorized to open `/dev/kgsl-3d0` or connect to the bind-mounted `/run/vgpu.sock` compute bridge.
  4. **Host Process & Execution Isolation**: Blocks `kill`/`tgkill` to foreign host PIDs (`-EPERM`), blocks `execve`/`execveat` of host binaries outside the container, blocks `chdir`/`statx`/`readlinkat` host enumeration, and hard-denies `ptrace`, `process_vm_readv/writev`, `bpf`, `userfaultfd`, `openat2`, `kexec_load`, and module syscalls directly in kernel BPF.
  5. **AF_UNIX Socket Firewall**: Blocks `connect`/`bind` to host Unix sockets outside explicitly mounted binds or container `vr-*.sock` paths.
  6. **Optional Kernel Air-Gap (`--no-net`)**: Hard-blocks `socket(AF_INET)` and `socket(AF_INET6)` in kernel BPF (`-EACCES`), cutting off all TCP/UDP networking.
  7. **Sandboxed Mini-CRIU Restore (`vrun restore --sandbox`)**: Checkpoint images are pre-opened before entering the sandbox supervisor so resurrected containers immediately run under full out-of-process supervision.

### Honest Remaining Limits of `--sandbox` (Non-Root Android)

Even with `--sandbox`, non-root Android does not grant Linux kernel namespaces (`CLONE_NEWNET`, `CLONE_NEWUSER`) or cgroups v2:
- **Shared Loopback Network (unless `--no-net` is used)**: Without `--no-net`, TCP/UDP traffic shares the host network stack (meaning a guest could still attempt TCP connections to localhost host services listening on `127.0.0.1`). Use `--no-net` for offline/air-gapped isolation.
- **No Kernel Hard-OOM Cgroups**: Memory limits (`--mem`) are enforced asynchronously by the `vrootd` RSS watchdog (~1s polling), not synchronously by kernel cgroups v2.
- **Shared Host Kernel**: Like all container runtimes (including Docker), a host Linux kernel vulnerability is outside the container threat model.

---

## Reporting Vulnerabilities & Bugs

We take sandbox escapes in `--sandbox` / `--no-net` mode, OverlayFS writes leaking to read-only base images, and multithread `SIGSYS` races seriously!

When reporting an issue, please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown`
3. Minimal reproduction or `vrun strace` log (and whether `--sandbox` / `--no-net` was enabled).
