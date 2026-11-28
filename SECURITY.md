# Security Policy & Threat Model

## Threat Model (Read Before Use)

`vroot` is an **in-process userspace virtualization and compatibility runtime** designed to run **trusted Linux developer workloads** on non-root Android devices without PRoot or QEMU.

**`vroot` is NOT a security boundary or multi-tenant sandbox.**

### Known Architectural Design Limits (Not Treated as Sandbox Escapes)

Because `vroot` executes inside the same virtual address space as the guest binary and operates without root privileges or Linux kernel namespaces:

1. **In-Process Seccomp Bypass**: The Seccomp-BPF filter allows raw host syscalls originating from the instruction pointer range `[real_svc_start..real_svc_end]` in `src/trampoline.S`. A malicious guest binary with knowledge of `vroot` can inspect `/proc/self/maps`, locate `real_svc_start`, and jump to that `svc #0` instruction to invoke host syscalls directly under the Termux user's UID.
2. **In-Process State Tampering**: Guest code shares memory protections with `vroot` globals (`g_rootfs`, `g_upper`, `g_vstate`, `vroot_sigsys_handler`).
3. **Host `/proc` & `/sys` Passthrough**: Without kernel PID, mount, or network namespaces, guest processes can view other processes belonging to the same Android app UID via `/proc`.
4. **Virtual UID/GID Spoofing**: Virtual root (`uid=0`) and `setuid()` transitions are emulated purely for application compatibility (e.g., PostgreSQL refusing to run as root) and do not enforce real Unix discretionary access controls.

### Safe vs. Unsafe Use Cases

- **Appropriate**: Local development databases (`postgres`, `redis`), web servers (`nginx`), reverse proxies (`traefik`), local CI/Dockerfile builds, personal DevOps labs, and learning systems programming on Android.
- **Inappropriate**: Executing untrusted third-party binaries, hosting public multi-tenant workloads, or isolating malware.

## Reporting Bugs & Reliability Issues

We still take crashes, data-corruption bugs (e.g., OverlayFS leaking writes into read-only base images), multithread `SIGSYS` races, and accidental host path traversal bugs very seriously!

When reporting an issue, please include:
1. Output of `vrun doctor`
2. Output of `vrun bench --markdown` (if reproducible)
3. Minimal command or `vrun strace` log reproducing the issue.
