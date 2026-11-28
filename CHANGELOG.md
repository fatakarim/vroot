# Changelog

All notable changes to `vroot` / `vrun` are documented in this file.

## [2.0.0] - 2026-11-28
### Added
- **Out-of-Process Security Sandbox (`--sandbox` & `--no-net`) in `src/sandbox.c`**:
  - Stacked kernel-enforced `SECCOMP_RET_USER_NOTIF` supervisor running in a separate OS process with **zero IP-range bypass**.
  - TOCTOU-free `openat` via `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND` and supervisor-executed `unlinkat`/`mkdirat`/`symlinkat`/`linkat`/`renameat`/`truncate`/`fchmodat`.
  - Blocks host file reads/deletes, read-only base rootfs tampering, symlink escapes, foreign host PID `kill`/`tgkill`, host `execve`/`chdir`/`statx`/`readlinkat`, foreign `AF_UNIX` socket `connect`/`bind`, and hard-denies `ptrace`/`process_vm_*`/`bpf`/`userfaultfd`/`openat2`.
  - `--no-net` air-gap mode hard-blocks `socket(AF_INET/AF_INET6)` in kernel BPF.
  - Verified against a live **10-vector ARM64 Red-Team exploit** (which locates and jumps directly to `real_svc6` in memory) — **10/10 attacks blocked**, plus 8-thread `SIGSYS` torture & Traefik Go 3.2.5 passing inside `--sandbox`.
- **Virtual `/proc` PID Namespace (`src/vproc.c`)**:
  - Filters `getdents64("/proc")` to container processes only (mapping container `init_pid` → `1` and hiding all host processes), blocks direct access to foreign `/proc/<host_pid>` (`-ENOENT`), and synthesizes `/proc/<pid>/stat`, `/proc/<pid>/status`, and `/proc/sys/kernel/hostname` via `memfd_create`.
  - Sets kernel `PR_SET_NAME` task comm on in-process `execve` so `ps` shows real process names (`nginx`, `postgres`, `redis-server`, `busybox`) instead of `vroot`.
  - Added `--init-pid <PID>` wiring in `vrun exec`.
- **OverlayFS Fast-Path & Cross-Process Coherence (`src/overlayfs.c`)**:
  - Added `MAP_SHARED` `<upper>/.wh..wh..shm` coherence page (`gen` counter + `has_whiteouts` flag) shared across `fork()` and separate `vrun exec` processes.
  - Added 64-slot spinlocked resolved-path cache + single-pass `lstat` walk — cutting `newfstatat` OverlayFS latency from `~62–91 µs` down to **`~15 µs`** (`~3×` native, hitting the theoretical `SIGSYS` + 1 host syscall floor!).
- **Core Engine Syscall Completeness**:
  - Added `__NR_sendmmsg`, `__NR_recvmmsg`, and `__NR_getpeername` port remapping in `src/vkernel.c`.
  - Added dead-PID automatic garbage collection for orphaned `IPC_RMID` `vshm` segments after `SIGKILL`.
  - Raised ELF program header limit `e_phnum` from `64` → `256` in `src/elf_loader.c`.
  - Expanded `test_vroot.py` to an 8-part adversarial suite including `vproc`, cross-process OverlayFS coherence, 10-vector `--sandbox`/`--no-net` Red-Team exploit, and sandboxed 8-thread + Go Traefik torture tests.

## [1.4.0] - 2026-11-28
### Added
- **Modular C Architecture (`src/`)**: Split monolithic `vroot.c` into `src/vroot.h`, `src/main.c`, `src/vkernel.c`, `src/overlayfs.c`, `src/elf_loader.c`, and `src/trampoline.S` (0 warnings).
- **`vrun bench [--markdown|--json]`**: Reproducible Native vs `vroot` vs PRoot microbenchmark & multi-device Markdown report generator.
- **Open-Source Release Pack**: `README.md`, `LICENSE` (MIT), `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `.gitignore`, `install.sh`, and portable `BASE_DIR`/`$TMPDIR` resolution.

## [1.3.0] - 2026-11-28
### Added
- Multithread `SIGSYS` stack hardening, async nested-signal shield (`sigfillset`), ARM64 atomic spinlocks, `/proc/self/fd` unlimited `FD_CLOEXEC`, `PR_SET_CHILD_SUBREAPER`, OverlayFS `rewinddir()`, `vrun top`, `--cores`, `--restart`, `--mem` watchdog, `vrun doctor`, `vrun strace`, and `test_vroot.py`.

## [1.2.0] - 2026-11-28
### Added
- True Userspace OverlayFS (`--upper <dir>`) with CoW copy-up, `.wh.<name>` whiteouts, `.wh..wh..opq` opaque dirs, merged `getdents64`, clean `vrun commit`, and `vrun prune`.

## [1.1.0] - 2026-11-27
### Added
- Multi-Node Phone Swarm (`vswarm.py`) with Round-Robin Ingress Load Balancer + automatic failover.

## [1.0.0] - 2026-11-27
### Added
- Instant Snapshot, Time-Travel Restore, Clone & Commit (`vrun snapshot`, `vrun clone`, `vrun commit`).

## [0.1.0 - 0.9.0] - 2026-11-27
### Added
- Initial `vroot` ARM64 ELF loader + `SECCOMP_RET_TRAP` virtual kernel, VNET, `vshm` for PostgreSQL, OCI `pull`/`build`/`run`/`exec`, `vrootd.py` (Docker API v1.47 + `vroot-dns`), `vcompose.py`, and `vrun_ui.py`.
