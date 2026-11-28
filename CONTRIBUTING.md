# Contributing to `vroot`

Thanks for your interest in `vroot`! Even if you don't write C, running **`vrun bench --markdown`** on your Android device and sharing the output helps expand our multi-device compatibility matrix.

## Codebase Map (`v2.0`)

| Path | Responsibility |
|---|---|
| `src/vroot.h` | Shared data structures, freestanding string/mem helpers (no Bionic calls inside `SIGSYS`!), ARM64 spinlocks |
| `src/trampoline.S` | ARM64 `real_svc6` raw syscall bridge (`real_svc_start..real_svc_end`) and `jump_to_guest` |
| `src/overlayfs.c` | Path translation, Copy-on-Write copy-up, `.wh.*` whiteouts, opaque dirs, merged `getdents64`, `MAP_SHARED` coherence page & 64-slot path cache |
| `src/vproc.c` | Virtual `/proc` PID namespace (`getdents64` filtering, `/proc/<host_pid>` hiding, `memfd_create` `/proc/<pid>/stat` & `status` synthesis) |
| `src/sandbox.c` | Out-of-process `SECCOMP_RET_USER_NOTIF` + `ADDFD` security supervisor (`--sandbox` & `--no-net` air-gap) |
| `src/elf_loader.c` | In-process ARM64 ELF loader (`e_phnum <= 256`), `PR_SET_NAME`, shebang, `de_thread()`, `/proc/self/fd` `FD_CLOEXEC`, `execve` trampoline |
| `src/vkernel.c` | `vroot_sigsys_handler()` (PID 1, UID/GID, VNET, `sendmmsg`/`recvmmsg`, `vshm` + dead-PID GC, `--trace`, Android polyfills) & BPF filter |
| `src/main.c` | CLI parser, `PR_SET_CHILD_SUBREAPER`, `SIGSYS` async-signal shield, startup |
| `vrun.py` | Zero-dependency OCI CLI (`pull`, `build`, `run`, `exec`, `top`, `doctor`, `bench`, `strace`, `snapshot`, `clone`, `commit`, `prune`) |
| `vrootd.py` | Docker Engine API v1.47 daemon + `vroot-dns` + `--restart`/`--mem` watchdog |
| `vcompose.py` | `docker-compose.yml` orchestrator |
| `vswarm.py` | Multi-Node Phone Swarm + Round-Robin Ingress LB |
| `vrun_ui.py` | Real-time Web Control Panel |
| `vbench.py` | `vrun bench` reproducible Native vs `vroot` (vs PRoot) benchmark & Markdown report generator |
| `test_vroot.py` | 8-part adversarial torture, 10-vector Red-Team sandbox exploit & regression test suite |

## Coding Rules

1. **Zero compiler warnings**: `make clean && make` must compile cleanly with `-O2 -fno-stack-protector -Wall -Wextra`.
2. **Freestanding inside `SIGSYS`**: Never call Bionic `libc` functions (`malloc`, `printf`, `strcmp`, `errno`) inside `vroot_sigsys_handler()` or any function reachable from it — use `k_*` helpers and `svc1..svc6` in `src/vroot.h`. (Out-of-process `src/sandbox.c` runs in the separate supervisor process and may use standard libc safely.)
3. **Zero external Python dependencies**: Keep all `.py` tools pure Python 3 stdlib so installation stays instant on Termux.
4. **Always verify before PR**:
   ```bash
   make clean && make
   vrun doctor
   python3 test_vroot.py
   ```

## Good First Issues

- [ ] **Multi-device testing**: Run `vrun bench --markdown` on Android 12–16 / Snapdragon / MediaTek / Exynos devices and add to the Compatibility Matrix in `README.md`.
- [ ] **GHCR / Private Registry Auth**: Extend `get_token()` in `vrun.py` to parse `WWW-Authenticate` Bearer headers dynamically for `ghcr.io`, `quay.io`, and custom registries.
- [ ] **Extended Dockerfile Builder**: Add `ARG`, `USER`, `HEALTHCHECK`, and layer caching in `cmd_build()` (`vrun.py`).
- [ ] **Full `DOCKER_HOST` Client Compatibility**: Expand `vrootd.py` (`/info`, `/images/create`, `/containers/{id}/exec`) for direct official `docker` CLI / Lazydocker control.
- [ ] **Sandboxed TCP Loopback Filtering**: Add optional localhost port allowlist in `src/sandbox.c` `connect()` handler for finer network control without full `--no-net`.
