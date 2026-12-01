# Contributing to `vroot`

Thanks for your interest in `vroot`! Even if you don't write C or ARM64 assembly, running **`vrun bench --markdown`** on your Android phone, ARM64 SBC, or Linux server and filing a Device Compatibility Report helps expand our hardware matrix.

For deep implementation notes (ABI constraints, trampoline islands, Mini-CRIU `vma_merge()` handling, `ADDFD` vs `CONTINUE` TOCTOU), read **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Codebase Map (`v3.0`)

| Path | Responsibility |
|---|---|
| `src/vroot.h` | Shared data structures, freestanding string/mem helpers (no libc calls inside `SIGSYS` / rewritten dispatch!), ARM64 spinlocks |
| `src/trampoline.S` | ARM64 `real_svc6` raw syscall bridge (`real_svc_start..real_svc_end`), `jump_to_guest`, 32B near-island stub template & 64KB lock-free stack-pool bridge |
| `src/rewriter.c` | Experimental ARM64 `svc #0` binary rewriter, `±128 MB` near islands, `MOVZ X8` elision, `mmap`/`mprotect` hooks |
| `src/checkpoint.c` | Experimental rootless Mini-CRIU v4 (multi-thread `/proc/self/task` quiesce, anonymous pipes + `FIONREAD` in-flight buffers, whole-image CRC-32, `VROOT_CKPT_SIG`, VMA subtraction, island re-binding & `clone` + `rt_sigreturn` resurrection) |
| `src/overlayfs.c` | Path translation, Copy-on-Write copy-up, `.wh.*` whiteouts, opaque dirs, merged `getdents64`, `MAP_SHARED` coherence page & 64-slot path cache |
| `src/vmeta.c` | Zero-SQLite persistent virtual `chown`/`chmod` sidecar (`upper/.vroot_meta` `MAP_SHARED` open-addressing hash table, `suid`/`sgid`/`sticky` bits & non-root UID/GID) |
| `src/vseccomp.c` | Userspace classic BPF (cBPF) VM for guest `seccomp()` & `PR_SET_NO_NEW_PRIVS` (filter validation, stacking, `RW_CLASS_SECCOMP_GATE` native syscall gating) |
| `src/vproc.c` | Virtual `/proc` PID namespace (`getdents64` filtering, `/proc/<host_pid>` hiding, `memfd_create` `/proc/<pid>/stat` & `status` synthesis) |
| `src/sandbox.c` | Out-of-process `SECCOMP_RET_USER_NOTIF` + `ADDFD` / `pidfd_getfd` security supervisor (`--sandbox`, `--no-net`, `--gpu` gate, `--probe-kernel`, 42 kernel hard-denied syscalls, TOCTOU-closed) |
| `src/elf_loader.c` | In-process ARM64 ELF loader (`e_phnum <= 256`, dynamic `4K`/`16K`/`64K` `PT_LOAD` shared-page merging), `SHF_EXECINSTR` rewrite, `PR_SET_NAME`, shebang, `de_thread()`, `/proc/self/fd` `FD_CLOEXEC`, `execve` trampoline |
| `src/vkernel.c` | Shared syscall dispatcher (PID 1, UID/GID, VNET, `sendmmsg`/`recvmmsg`, `vshm` + dead-PID GC, `--trace`, Android polyfills) & inner BPF filter |
| `src/main.c` | CLI parser (`--sandbox`, `--no-net`, `--gpu`, `--ckpt-ctl`, `--restore`, `--no-rewrite`), `PR_SET_CHILD_SUBREAPER`, `SIGSYS` async-signal shield |
| `src/vgpud.c` | Experimental Adreno Turnip Vulkan 1.3 compute RPC server (SPIR-V SAXPY & SGEMM) |
| `vrun.py` | Zero-dependency OCI CLI (`pull` w/ SHA-256 verification, `build`, `run`, `exec`, `checkpoint`, `restore`, `top`, `doctor`, `bench`, `strace`, `snapshot`, `clone`, `commit`, `prune`) |
| `vrootd.py` | Optional companion: Docker Engine API v1.47 daemon + `vroot-dns` + `--restart`/`--mem` watchdog |
| `vcompose.py` | Optional companion: `docker-compose.yml` orchestrator |
| `vswarm.py` | Optional companion: Multi-Node LAN Swarm + Round-Robin Ingress LB |
| `vrun_ui.py` | Optional companion: Real-time Web Control Panel |
| `vbench.py` | `vrun bench` reproducible Native vs `vroot` (vs PRoot) benchmark & Markdown report generator |
| `test_vroot.py` | 11-part adversarial torture, 21-vector Red-Team sandbox + MT TOCTOU regression, ABI red-zone canary & Mini-CRIU verification suite |
| `.github/workflows/ci.yml` | Native `ubuntu-24.04-arm` CI (build, `pyflakes` hard gate, and full adversarial suite) |

## Coding Rules

1. **Zero compiler warnings**: `make clean && make` must compile cleanly with `-O2 -fno-stack-protector -ffixed-x28 -Wall -Wextra`.
2. **Freestanding inside guest-context syscall dispatch**: Never call Bionic/glibc `libc` functions (`malloc`, `printf`, `strcmp`, `errno`) inside `vroot_sigsys_handler()` or any function reachable from the rewritten trampoline or `SIGSYS` path — use `k_*` helpers and `svc1..svc6` in `src/vroot.h`. Keep `-ffixed-x28` intact so Go's `g` register is never clobbered. (Out-of-process `src/sandbox.c` runs in the separate supervisor process and may use standard libc safely.)
3. **Zero external Python dependencies & zero `pyflakes` warnings**: Keep all `.py` tools pure Python 3 stdlib and pass `python3 -m pyflakes *.py`.
4. **Always verify before PR**:
   ```bash
   make clean && make
   python3 -m pyflakes *.py && python3 -m py_compile *.py
   vrun doctor
   python3 test_vroot.py
   ```

## Good First Issues

- [ ] **Multi-device testing**: Run `vrun bench --markdown` on Android 12–16 (Snapdragon / MediaTek / Exynos / Tensor) or ARM64 Linux SBCs/servers and submit a Device Compatibility Report.
- [ ] **GHCR / Private Registry Auth**: Extend `get_token()` in `vrun.py` to parse `WWW-Authenticate` Bearer headers dynamically for `ghcr.io`, `quay.io`, and custom registries.
- [ ] **Extended Dockerfile Builder**: Add `ARG`, `USER`, `HEALTHCHECK`, and layer caching in `cmd_build()` (`vrun.py`).
- [x] **Multi-Thread Mini-CRIU Checkpoint (`src/checkpoint.c`)**: Quiesce sibling threads under `/proc/self/task`, capture & restore per-thread GPR/NEON/`TPIDR_EL0`/`uc->uc_sigmask` state cleanly (shipped in Mini-CRIU v3, up to 64 threads).
- [ ] **Syscall & Binary-Rewriter Fuzzer**: Fuzz `--sandbox` path canonicalization edge cases and `src/rewriter.c` instruction-boundary scanning.
- [ ] **Sandboxed TCP Loopback Filtering**: Add optional localhost port allowlist in `src/sandbox.c` `connect()` handler for finer network control without full `--no-net`.

## License

`vroot` is licensed under the **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**. Contributions are submitted under the same license; please include the `SPDX-License-Identifier: MPL-2.0` Exhibit A header in new source files.
