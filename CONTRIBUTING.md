# Contributing to `vroot`

Thanks for your interest in `vroot`! Even if you don't write C, running **`vrun bench --markdown`** on your Android device and sharing the output helps expand our multi-device compatibility matrix.

## Codebase Map

| Path | Responsibility |
|---|---|
| `src/vroot.h` | Shared data structures, freestanding string/mem helpers (no Bionic calls inside `SIGSYS`!), ARM64 spinlocks |
| `src/trampoline.S` | ARM64 `real_svc6` raw syscall bridge (`real_svc_start..real_svc_end`) and `jump_to_guest` |
| `src/overlayfs.c` | Guest↔host path translation, bind mounts, Copy-on-Write copy-up, `.wh.*` whiteouts, opaque dirs, merged `getdents64` |
| `src/elf_loader.c` | In-process ARM64 ELF loader, shebang interpreter, `de_thread()`, `/proc/self/fd` `FD_CLOEXEC`, `execve` trampoline |
| `src/vkernel.c` | `vroot_sigsys_handler()` (PID 1, UID/GID, VNET, `vshm`, `--trace`, Android polyfills) & Seccomp-BPF filter |
| `src/main.c` | CLI parser, `PR_SET_CHILD_SUBREAPER`, `SIGSYS` async-signal shield, initialization |
| `vrun.py` | Zero-dependency OCI CLI (`pull`, `build`, `run`, `exec`, `top`, `doctor`, `strace`, `snapshot`, `clone`, `commit`, `prune`) |
| `vrootd.py` | Docker Engine API v1.47 daemon + `vroot-dns` + `--restart`/`--mem` watchdog |
| `vcompose.py` | `docker-compose.yml` orchestrator |
| `vswarm.py` | Multi-Node Phone Swarm + Round-Robin Ingress LB |
| `vrun_ui.py` | Real-time Web Control Panel |
| `vbench.py` | `vrun bench` reproducible benchmark & Markdown report generator |
| `test_vroot.py` | Adversarial torture & regression test suite |

## Coding Rules

1. **Zero compiler warnings**: `make clean && make` must compile cleanly with `-O2 -fno-stack-protector -Wall -Wextra`.
2. **Freestanding inside `SIGSYS`**: Never call Bionic `libc` functions (`malloc`, `printf`, `strcmp`, `errno`) inside `vroot_sigsys_handler()` or any function reachable from it — use `k_*` helpers and `svc1..svc6` in `src/vroot.h`.
3. **Zero external Python dependencies**: Keep all `.py` tools pure Python 3 stdlib so installation stays instant on Termux.
4. **Always verify before PR**:
   ```bash
   make clean && make
   vrun doctor
   python3 test_vroot.py
   ```

## Good First Issues

Looking for a concrete place to contribute? Here are well-scoped improvements from our known limitations:
- [ ] **Multi-device testing**: Run `vrun bench --markdown` on Android 12–16 / Snapdragon / MediaTek / Exynos devices and add to the Compatibility Matrix in `README.md`.
- [ ] **Network syscalls**: Intercept `__NR_sendmmsg`, `__NR_recvmmsg`, and `__NR_getpeername` port reverse-mapping in `src/vkernel.c`.
- [ ] **GHCR / Private Registry Auth**: Extend `get_token()` in `vrun.py` to parse `WWW-Authenticate` Bearer headers dynamically for `ghcr.io` and custom registries.
- [ ] **Extended Dockerfile Builder**: Add `ARG`, `USER`, and `HEALTHCHECK` support in `cmd_build()` (`vrun.py`).
- [ ] **Dynamic `e_phnum` / `PT_GNU_STACK`**: Remove the fixed 64 program header cap in `src/elf_loader.c`.
