# Changelog

All notable changes to `vroot` / `vrun` are documented in this file.

## [1.4.0] - 2026-11-28
### Added
- **Modular C Architecture (`src/`)**: Split monolithic `vroot.c` (3,200 lines) into clean modules: `src/vroot.h`, `src/main.c`, `src/vkernel.c`, `src/overlayfs.c`, `src/elf_loader.c`, and `src/trampoline.S` (compiles with `-Wall -Wextra`, 0 warnings).
- **`vrun bench [--markdown|--json]`**: Signature reproducible benchmark & multi-device compatibility report generator (runs identical freestanding ARM64 ELF on Native Termux, `vroot`, and auto-detected `proot`, plus 8-thread `SIGSYS` torture check).
- **Open-Source Release Pack**: Added `README.md`, `LICENSE` (MIT), `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `.gitignore`, and 1-line Termux `install.sh`.

## [1.3.0] - 2026-11-28
### Added
- **Multithread `SIGSYS` Hardening**: Disabled shared `sigaltstack` by default so every `pthread` uses its own private stack, armed private `g_altstack_mem` only on forked `CLONE_VFORK` children, and kept `SA_ONSTACK` compatibility for Go runtime's per-M `gsignal`.
- **Async Nested-Signal Shield**: Masked async signals via `sigfillset(&sa.sa_mask)` during `SIGSYS` handler execution.
- **ARM64 Atomic Spinlocks**: Protected `g_ovl_dirs[]` (expanded to 64 slots / 2,048 dedup entries), cross-process `g_vstate->shms[]`, and `g_shm_attaches[]`.
- **Unlimited FD `close_cloexec_fds()`**: Enumerates `/proc/self/fd` instead of stopping at FD 255.
- **Virtual PID 1 Subreaper**: Enabled `PR_SET_CHILD_SUBREAPER` when `--pid1` is active.
- **OverlayFS `rewinddir()`**: Intercepted `lseek(dirfd, 0, SEEK_SET)` to reset merged directory streams.
- **Resource Control & Diagnostics**: Added `vrun top`, `--cores <cpuset>`, `--restart <no|always|on-failure>`, `--mem <MB>` RSS watchdog in `vrootd.py`, `vrun doctor`, and built-in non-root syscall tracer `vroot --trace` / `vrun strace`.
- **Adversarial Verification Suite (`test_vroot.py`)**: Automated hot-path benchmark + 8-thread `SIGSYS` + 500 Hz `SIGALRM` storm + Go Traefik + watchdog tests.

## [1.2.0] - 2026-11-28
### Added
- **True Userspace OverlayFS (`--upper <dir>`)**: Read-only shared base rootfs, automatic Copy-on-Write copy-up, `.wh.<name>` whiteouts, `.wh..wh..opq` opaque dirs, merged `getdents64`, and clean `vrun commit`.
- **Storage Hygiene**: Added `vrun prune`.

## [1.1.0] - 2026-11-27
### Added
- **Multi-Node Phone Swarm (`vswarm.py`)**: Manager/worker cluster API, replica scheduling, remote `exec`, and Round-Robin Ingress Load Balancer with automatic failover.

## [1.0.0] - 2026-11-27
### Added
- **Instant Snapshot, Time-Travel Restore, Clone & Commit**: Added `vrun snapshot`, `vrun clone`, and `vrun commit` plus Web UI integration.

## [0.9.0] - 2026-11-27
### Added
- **Standard `docker-compose.yml` (`vcompose.py`) & Micro-DNS (`vroot-dns`)**: Topological `depends_on`, `healthcheck`, `.env`, and `sendmsg`/`recvmsg` DNS interception for `musl 1.2.5+`.

## [0.1.0 - 0.8.0] - 2026-11-27
### Added
- Initial `vroot` in-process ARM64 ELF loader + `SECCOMP_RET_TRAP` virtual kernel (`trampoline.S`), VNET (`127.10.x.y`), AF_UNIX short-path hash, Virtual SysV Shared Memory (`vshm`) for PostgreSQL, OCI `pull`/`build`/`run`/`exec`, Docker Engine API v1.47 (`vrootd.py`) for Traefik v3.2, and Web Control Panel (`vrun_ui.py`).
