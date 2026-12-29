# Contributing to `vroot`

Thanks for your interest in `vroot`! Adding new virtualized kernel syscalls in C/ARM64 assembly has strict ABI and freestanding constraints, **so first-time contributors do NOT need to touch core C or assembly code** to make high-impact PRs or reports.

## Non-Core Ways to Start (No C/ASM Required)

1. **Report missing syscalls via `--sandbox-audit`**: Run your favorite workload with `vrun run --sandbox-audit ...` and submit a **[Sandbox Strict Audit Report](.github/ISSUE_TEMPLATE/sandbox-audit-report.yml)** — no C edits needed!
2. **Expand CLI & regression tests (`tests/test_*.py`)**: Add focused Python `unittest` cases for `vrun` commands (`ps`, `images`, `exec`, `logs`, `rmi`), guest CLI smoke tests (`ls`, `ps`, `sh`), error exit codes, flag validation, `vcompose.py`, or `vrun_ui.py`.
3. **Improve Python CLI UX & error hints (`vrun.py`, `vcompose.py`, `vrun_ui.py`, `vrootd.py`)**: Better actionable messages when an image/flag/socket/container path fails, while preserving `0` third-party dependencies.
4. **Docs, Cookbooks & Compatibility Matrix**: Add verified workload guides (`docs/`), keep **[docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md)** synced with `python3 scripts/gen_syscall_board.py --check`, or submit hardware runs (`vrun bench --markdown`) via **[Device Compatibility Report](.github/ISSUE_TEMPLATE/device-report.yml)**.

Pick or propose a starter task using the **[Good First Issue](.github/ISSUE_TEMPLATE/good-first-issue.yml)** template. For deep implementation notes (ARM64 ABI, trampoline islands, Mini-CRIU `vma_merge()`, `ADDFD` vs `CONTINUE` TOCTOU, OverlayFS coherence), read **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** and **[SECURITY.md](SECURITY.md)**.

---

## Codebase Map (`v4.3.2`)

| Path | Responsibility |
|---|---|
| `src/vroot.h` | Shared structs (`struct vkernel_state`, `struct ckpt_tree_ctl`), freestanding `k_*` helpers, dynamic `g_page_size`, signal shields, 64-bit owner spinlocks, non-EINTR retry allowlist |
| `src/trampoline.S` | ARM64 `real_svc6` / `real_svc_maps6` raw syscall bridges, `jump_to_guest`, 32B near-island stub template, `boot_ss` signal hardening & `256 KiB` lock-free stack-arena pivot |
| `src/rewriter.c` | Experimental ARM64 `svc #0` binary rewriter, `±128 MB` islands, `MOVZ X8` elision, `RW_CLASS_LEAF` / `RW_CLASS_FAST` / `RW_CLASS_EXEC_HOOK` (`mmap`/`mprotect`) |
| `src/checkpoint.c` | Experimental rootless `Mini-CRIU v7` (`MTREE` multi-process trees, `vtid`, `socketpair`, `shmanon`, `rt_sigaction`, `timerfd`, `memfd`/unlinked, `vwake` TCP holds, live GPU quiesce/restore, `2048` VMAs / `512` FDs, `--sandbox` ckpt, CRC-32) |
| `src/overlayfs.c` | Userspace OverlayFS translation, atomic CoW copy-up, `.wh.*` whiteouts, `.vroot_hl` virtual hardlinks, opaque dirs, merged `getdents64`, `MAP_SHARED` coherence page & 512-slot path cache |
| `src/vmeta.c` | Crash-atomic ping-pong `vmeta v3` (`tbl[2]`) persistent virtual `chown`/`chmod`/hardlink store (`meta/.vroot_meta`, lock-free VMA check, 64-bit `(pid, starttime)` locks, `--read-only` guarded) |
| `src/vseccomp.c` | Userspace classic BPF (cBPF) VM for guest `seccomp()` & `PR_SET_NO_NEW_PRIVS` (`SECCOMP_RET_KILL_THREAD` semantics on div/mod by zero) |
| `src/vproc.c` | Virtual `/proc` PID 1 & `vpid` namespace (`/proc/{self,thread-self,<pid>}[/task/<tid>]/*`), `/proc/stat` cpuidle telemetry, `memfd_create`, runtime `/proc/*/maps` anti-recon filtering |
| `src/vtid.c` | Virtual TID (`vtid`) table, generation-tagged slot lifecycle, `boot_ss` `PROT_NONE` guard pages, and Go red-zone / signal safety |
| `src/sandbox.c` | Out-of-process supervisor (`USER_NOTIF` `5.9+` & `SECCOMP_RET_TRACE` + `PTRACE_SEIZE` `4.14–5.8`), `81` cBPF hard-denies, `139`-syscall `--sandbox-strict` allowlist, `--no-net`, loopback, `.vroot_hl`/`.vroot_meta` confinement & `AF_UNIX` `O_NOFOLLOW` pinning |
| `src/elf_loader.c` | In-process ARM64 ELF loader (`elf_validate_plan`, `4K`/`16K`/`64K` `PT_LOAD` merging), opt-in `--anon-exec`, `SHF_EXECINSTR` rewrite, `PR_SET_NAME`, `de_thread()`, `execve` trampoline |
| `src/vkernel.c` | Decomposed virtual syscall dispatcher (`vk=128`, `vroot_dispatch_core` -> 5 `vk_ops_*`), `--read-only`, `--pids-limit`, `vshm`, unified `__NR_mmap` (`shmanon` + `--anon-exec`), non-EINTR retry, strict 64-bit `x8` rejection |
| `src/main.c` | CLI parser (`--sandbox`, `--sandbox-strict`, `--sandbox-audit`, `--hardened`, `--meta-dir`, `--no-net`, `--read-only`, `--pids-limit`, `--anon-exec`, `--gpu`, `--probe-kernel`, `--restore`, `--no-rewrite`) |
| `src/vwake.c` | Non-blocking `18 KB` native C `epoll` Scale-to-Zero holding proxy (`VWH1` TCP hold/reattach, dual-signal `--idle-freeze`, concurrent client buffering, `--health-path`) |
| `src/vgpu_proto.h` | Shared Vulkan Compute RPC wire protocol, checkpoint tables & local `vkCmd*` command stream definitions |
| `src/libvulkan_vroot.c` | Zero-libc (`-nostdlib`, `0 DT_NEEDED`, `0 U`) Compute-Only Khronos Vulkan ICD (`SCM_RIGHTS` `DMA-BUF`/`memfd` & live VRAM checkpoint support) |
| `src/vgpud.c`, `src/vgpud_ckpt_engine.inc` | Decomposed Vulkan Compute RPC server (`DMA-BUF`/`external_memory_host`, `/run/vgpu.token` auth, VRAM/fence quotas, UAF/descriptor guards & quiesce/replay checkpoint engine) |
| `scripts/ci_fortress_gate.py` | Automated **6-gate** static, ABI, stack-budget, lock-hygiene, cBPF & runtime-ABI (`-ffixed-x18`/`-ffixed-x28`, `0 @plt`) checker (`make gate`) |
| `scripts/gen_syscall_board.py` | Generates & `--check`s [docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md) + `README.md` metrics directly from `src/` |
| `vrun.py`, `vrootd.py`, `vcompose.py`, `vswarm.py`, `vrun_ui.py`, `vbench.py` | Zero-dependency Python 3 stdlib OCI CLI (default `--sandbox` for `vrun build` `RUN`), Unix-socket Docker daemon wrapper, Compose, LAN/loopback Swarm, DOM-safe Web UI, and benchmark runner |
| `tests/` | `6` ASan+UBSan fuzz targets (`tests/fuzz_*.c`) + self-authored security/regression suites (`tests/test_*.py`) |
| `test_vroot.py` | 11-part end-to-end functional & adversarial suite (`nginx:alpine`, `traefik:v3.2`, compose, Mini-CRIU v7, GPU) |

---

## Core Engineering Rules & 6 Fortress Gates (`make gate`)

All PRs touching runtime code must respect the rules below and pass `make gate`:

1. **Zero compiler warnings**: `make clean && make all` must compile cleanly with `-Wall -Wextra` (runtime C uses `-O2 -fno-stack-protector -ffixed-x18 -ffixed-x28 -mgeneral-regs-only -fno-builtin`).
2. **Freestanding inside guest-context dispatch**: Never call Bionic/glibc `libc` functions (`malloc`, `printf`, `strcmp`, `errno`) from rewritten/SIGSYS handlers — use `k_*` helpers and `svc1..svc6` in `src/vroot.h`. Keep `-ffixed-x18` (Android ShadowCallStack) and `-ffixed-x28` (Go `g`) intact. (`src/sandbox.c` runs out-of-process and uses standard libc.)
3. **6 Fortress Gates (`make gate` / `scripts/ci_fortress_gate.py`)**:
   - **Gate 1 — ABI & Struct Layout**: `offsetof(struct vkernel_state, init_pid) == 68`, `>= 64 B` cacheline padding between `MAP_SHARED` locks, and `RW_VK_STACK_USABLE >= 262144`.
   - **Gate 2 — Stack-Frame Budget**: Enforces per-module `-Wframe-larger-than` ceilings (`src/checkpoint.c <= 8192 B`, `vroot_dispatch_core <= 2048 B`, etc.).
   - **Gate 3 — Async-Signal & Lock Hygiene**: `0` heap/stdio calls (`fopen`/`malloc`/`calloc`/`realloc`/`free`) in `src/checkpoint.c`, resilient `k_lock_shared` across `MAP_SHARED` `g_vstate` locks, and lock-free `vmeta_is_internal_vma`.
   - **Gate 4 — Syscall & cBPF Coverage**: Comment/string-stripped semantic verification of `AUDIT_ARCH_AARCH64` guards, `PTRACE_O_EXITKILL`, and critical deny/trap syscalls.
   - **Gate 5 — ELF, Zero-Libc ICD & Android API-26**: `libvulkan_vroot.so` must keep `0 DT_NEEDED` and `0` undefined dynamic symbols; Android binaries must keep `16 KiB` `PT_LOAD` alignment and `0` strong imports post-API-26.
   - **Gate 6 — Runtime ABI Isolation**: Verifies `-ffixed-x18`/`-ffixed-x28`, `0` `x18`/`x28`/NEON clobbers across 9 runtime modules via `objdump`, and `0 @plt` calls in all post-guest dispatch functions.
4. **Keep Fuzz Targets Synchronized**: `tests/fuzz_*.c` compile subsets of `src/` in isolation. If you introduce a new cross-module function call (e.g., from `elf_loader.c` or `vkernel.c`), check and update stubs in `tests/fuzz_*.c` and verify with `make fuzz`.
5. **Zero External Python Dependencies & Clean Lint**: Keep root/script Python modules pure Python 3 stdlib and pass `pyflakes` + `py_compile`.
6. **Keep Docs & Syscall Counts in Sync**: If you change syscall tables in `src/vkernel.c`, `src/rewriter.c`, or `src/sandbox.c`, update `README.md` if needed and regenerate `docs/SYSCALL_COVERAGE.md` with `python3 scripts/gen_syscall_board.py`.

---

## Verification Checklist Before Opening a PR

Run the checks matching the scope of your change:

```bash
# Docs / Python / Tests only:
make docs-check
python3 -m pyflakes *.py scripts/*.py tests/*.py && python3 -m py_compile *.py scripts/*.py tests/*.py
make test-security

# When modifying C / Assembly / Sandbox / Rewriter / Loader:
make clean && make all
make gate
make fuzz FUZZ_CFLAGS="-O2 -g -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer"
make test-security                                   # default backend (USER_NOTIF on 5.9+, ptrace on 4.14–5.8)
VROOT_SANDBOX_BACKEND=ptrace make test-security      # explicit ptrace parity check (when touching sandbox/ptrace)
python3 test_vroot.py                                # full 11-part end-to-end suite (requires pulled images)
```

---

## Starter Backlog Ideas (Non-Core Friendly)

- [ ] **CLI & UX Error Hints (`vrun.py`, `vcompose.py`)**: Add clearer hints for common failures (e.g., missing container name suggestions, `:ro` bind write hints, missing `vulkan-loader` inside Alpine `--gpu` guests).
- [ ] **Command & Flag Unit Tests (`tests/`)**: Add isolated unit/integration tests for `vrun ps` / `images` / `exec` / `logs` / `rmi`, guest `ls` / `ps` smoke tests, and invalid CLI argument diagnostics.
- [ ] **Workload Audit & Docs (`docs/`)**: Profile popular ARM64 images with `--sandbox-audit`, file **[Sandbox Strict Audit Reports](.github/ISSUE_TEMPLATE/sandbox-audit-report.yml)**, or contribute verified container cookbooks under `docs/`.
- [ ] **Multi-Device Hardware Reports**: Run `vrun bench --markdown` on Android 8–16 (especially 16 KiB page phones and Mali/Xclipse/PowerVR GPUs) or ARM64 Linux SBCs and open a **[Device Compatibility Report](.github/ISSUE_TEMPLATE/device-report.yml)**.

## License

`vroot` is licensed under the **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**. Contributions are submitted under the same license; please include the `SPDX-License-Identifier: MPL-2.0` Exhibit A header in new source files.
