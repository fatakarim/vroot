# vroot — Userspace ARM64 Linux Container Engine for Non-Root Android

> **Run ARM64 Linux OCI containers (`postgres`, `redis`, `nginx`, `traefik`) on non-root Android without PRoot (`ptrace`), QEMU, or external Python `pip` dependencies.**

`vroot` is an experimental, modular C + ARM64 assembly userspace ELF loader and virtual kernel paired with a zero-dependency Python OCI runner (`vrun`).

In addition to core container virtualization (Userspace OverlayFS, virtual `/proc` PID 1 namespace, SysV `vshm`, VNET, Docker Engine API v1.47, Compose, Swarm), `v3.0` adds three **experimental** systems components:
1. **ARM64 `svc #0` Binary Rewriting (`src/rewriter.c`, opt-out via `--no-rewrite`)**: Rewrites guest `svc #0` instructions at load time into PC-relative branches (`b stub_i`) to bypass the `~10–13 µs` kernel `SECCOMP_RET_TRAP` → `SIGSYS` round-trip.
2. **Rootless Live Process Checkpoint & Restore (`Mini-CRIU` in `src/checkpoint.c`)**: Single-threaded cooperative freeze (`VROOT_CKPT_SIG`) and `rt_sigreturn`-based restore of ARM64 GPRs, NEON `v0..v31`, `TPIDR_EL0` TLS, guest VMAs, open regular/dir FDs with `lseek()` offsets, and OverlayFS `upper/` without root or `CONFIG_CHECKPOINT_RESTORE`.
3. **Opt-In Bare-Metal Adreno GPU Passthrough & Turnip Vulkan 1.3 Compute (`--gpu` + `src/vgpud.c`)**: Blocks `/dev/kgsl-3d0` by default (`-EACCES`), enables opt-in KGSL access under `--gpu`, and provides a standalone Turnip Vulkan 1.3 compute RPC bridge (`/run/vgpu.sock`).

> **Security Boundary (Read [SECURITY.md](SECURITY.md) First):**
> - **Default Fast Mode (`vrun run`)**: In-process virtualizer for **trusted developer workloads only** — **NOT** a security sandbox.
> - **Hardened Mode (`vrun run --sandbox` / `--no-net`)**: **Best-effort defense-in-depth hardening** using an out-of-process `SECCOMP_RET_USER_NOTIF` supervisor. **Not formally audited, not guaranteed immune to escape** (see [SECURITY.md](SECURITY.md) for the exact breakdown of TOCTOU-free `ADDFD`/supervisor-executed syscalls vs `CONTINUE`-based syscalls).
> - **GPU Warning (`--gpu`)**: Combining `--gpu` with `--sandbox` exposes `/dev/kgsl-3d0` kernel GPU driver IOCTLs directly to guest code and **significantly weakens `--sandbox` isolation**.

---

## Quickstart (Termux on ARM64 Android)

```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
vrun doctor                                               # Check kernel, seccomp, OverlayFS & GPU
vrun run -d --sandbox --name web -p 8080:80 nginx:alpine  # Run Docker Hub ARM64 image
vrun checkpoint web web-frozen                            # Experimental live freeze (single-threaded)
vrun restore web-frozen --name web-clone -d               # Restore into a new container
vrun bench --markdown                                     # Reproduce Native vs vroot benchmark locally
```

---

## Architecture Overview

```text
Guest ARM64 ELF (musl / glibc / Go / Python)
   │  svc #0 ──▶ [Binary Rewriter, optional] patched in-place to `b stub_i` (128B red-zone skip)
   │               ├── Native/Fallback (`read`/`write`/`clone`/`execve`) ──▶ `svc #0; b P+4`
   │               └── Virtualized (`getuid`/`getpid`/`stat`/`openat`)   ──▶ 64KB lock-free stack pool
   │                                                                        ──▶ C virtual kernel (no SIGSYS)
   ▼
Linux Kernel Seccomp-BPF Filters
   ├── [--sandbox outer filter]  SECCOMP_RET_USER_NOTIF (no IP bypass) ──▶ Out-of-Process Supervisor
   │                                                                        • ADDFD / supervisor-exec for openat/unlinkat/mkdirat/renameat
   │                                                                        • CONTINUE-checked for execve/chdir/statx/connect (see SECURITY.md)
   └── [inner vroot safety net]  Unpatched/Fallback syscalls           ──▶ SECCOMP_RET_TRAP (SIGSYS)
```

### Modular Source Layout (`10` C/ASM modules, compiles with `-Wall -Wextra` and `0` warnings)

```text
src/
├── vroot.h         # Shared structs, freestanding k_* helpers, ARM64 atomic spinlocks
├── trampoline.S    # real_svc6, jump_to_guest, 32B near-island stub template & 64KB stack-pool bridge
├── rewriter.c      # Experimental ARM64 svc #0 scanner, +/-128MB islands, MOVZ X8 elision, mmap/mprotect hooks
├── checkpoint.c    # Experimental rootless Mini-CRIU freeze (SIG 63), VMA subtraction, island re-bind & rt_sigreturn
├── overlayfs.c     # Path virtualization, CoW, whiteouts, merged getdents64, MAP_SHARED path cache
├── vproc.c         # Virtual /proc PID namespace & memfd_create stat/status synthesis
├── sandbox.c       # Out-of-process SECCOMP_RET_USER_NOTIF supervisor (--sandbox / --no-net / --gpu gate)
├── elf_loader.c    # In-process ARM64 ELF loader (e_phnum <= 256), SHF_EXECINSTR rewrite, PR_SET_NAME, de_thread()
├── vkernel.c       # Shared syscall dispatcher, VNET, sendmmsg/recvmmsg, vshm + GC, --trace
├── main.c          # CLI parser (--sandbox, --no-net, --gpu, --ckpt-ctl, --restore, --no-rewrite)
└── vgpud.c         # Experimental Adreno Turnip Vulkan 1.3 compute RPC server (SPIR-V SAXPY & SGEMM)
```

---

## Reproducible Benchmarks & Why `newfstatat` Dropped from `91 µs` → `5.96 µs`

Every number below is reproducible locally via `taskset -c 4-7 vrun bench --markdown` or `python3 test_vroot.py`.

**Single-Device Testbed:** `CPH2631` (Android 16, Snapdragon `bengal` + Adreno 610, pinned to `cpu4-7@2.40GHz`, Kernel `5.15.197`, 7.4 GiB RAM).  
**Methodology:** Identical freestanding static ARM64 Linux ELF executed natively on Termux, inside `vroot v3.0` (Binary Rewriting + OverlayFS), and inside `vroot --no-rewrite` (`SIGSYS` + OverlayFS).

| Benchmark | Native Termux | `vroot v3.0` (Rewritten) | `vroot --no-rewrite` (`SIGSYS`) | Notes |
|---|---:|---:|---:|---|
| **`getuid()`** | `422 ns` | **`108 ns`** | `13,162 ns` | **Answered purely in userspace without a kernel syscall** (`121.9×` faster than `SIGSYS`; not directly comparable to a kernel `getuid()` syscall) |
| **`getpid()`** | `392 ns` | **`634 ns`** | `13,570 ns` | Real host `getpid()` + PID 1 remap (`1.62×` native, `21.4×` faster than `SIGSYS`) |
| **`newfstatat` (OverlayFS)** | `5,306 ns` | **`5,962 ns`** | `19,428 ns` | Real host `newfstatat` + cached OverlayFS resolution (`1.12×` native; `3.26×` faster than `SIGSYS`; `~42×` faster than Termux PRoot `250.6 µs` measured on the same device) |
| **`pipe r+w` (hot-path)** | `2,266 ns` | **`2,811 ns`** | `2,730 ns` | Native pass-through (`1.24×` native) |

### Why OverlayFS `newfstatat` Latencies Changed Across Versions
- **`v1.2–v1.4` (`~62–91 µs`)**: `SIGSYS` trap (`~10–13 µs`) + per-path-component `lstat()`/`readlinkat()` + `.wh.*` whiteout checks (~8–14 host syscalls per `stat`).
- **`v2.0` (`~15–19 µs`)**: Added `MAP_SHARED` `<upper>/.wh..wh..shm` generation counter + 64-slot path cache, collapsing repeated lookups to `SIGSYS` (`~10–13 µs`) + `1` host `stat` (`~5 µs`).
- **`v3.0` (`~5.96 µs`)**: Added ARM64 `svc #0` binary rewriting, removing the `~10–13 µs` `SIGSYS` kernel signal-frame round-trip and leaving `~0.6 µs` userspace dispatch + `~5.3 µs` real host `newfstatat`.

---

## Automated Regression Suite (`python3 test_vroot.py` — 11 Parts)

> *Note: These are self-authored functional and regression tests, not an independent security audit.*

1. **Microbenchmark & Hot-Path Check**: Native vs `vroot` `pipe`, `mmap`, `futex`, pure CPU, `getpid`, `newfstatat`.
2. **Concurrency Torture**: 8 concurrent OS threads × 300 OverlayFS ops (`2,400` ops) under a 500 Hz `SIGALRM` storm → `0` errors in both Fast Mode and `--sandbox`.
3. **Filesystem & IPC Hardening**: `O_CREAT|O_EXCL`, `ENOENT` missing parent, `vshm`, FD 320 `O_CLOEXEC`, `PR_SET_CHILD_SUBREAPER` orphan reaping.
4. **Tooling & Watchdog**: `vrun doctor`, `vrun strace`, `vrun top`, `--cores 0-3` kernel affinity verification, `vrootd --restart always`.
5. **Go Runtime Compatibility**: `traefik:v3.2.5` (Fast Mode + `--sandbox`) and `gosu` inside `postgres:16-alpine` (protected by `-ffixed-x28` and 128-byte red-zone skip).
6. **Virtual `/proc` & OverlayFS Coherence**: `vproc` PID 1 `nginx`/`postgres`, foreign `/proc/<host_pid>` hidden, cross-process `vrun exec` cache invalidation.
7. **Self-Authored 10-Vector `--sandbox` / `--no-net` Regression Test**: Attempts direct `real_svc6` memory gadget jumps (host file read/unlink, RO base rootfs write, foreign `kill`, symlink escape, `ptrace`, host `execve`, host `chdir`, host `AF_UNIX`, `--no-net` `AF_INET`) — all 10 blocked in test.
8. **ARM64 Binary Rewriter ABI & Red-Zone Canary**: Checks bit-exact preservation of `x1..x30`, `NZCV`, NEON `q0..q31`, and `[sp-32..sp-1]`.
9. **Experimental Mini-CRIU Freeze & Restore**: Live Alpine container (`5.56 MB` RAM, 43 VMAs, 1 island, open FD cursor) frozen (`25–36 ms`), original PID killed, restored twice (`59 ms`, Fast Mode + `--sandbox`); separate C test verifies NEON `double`, `TPIDR_EL0`, heap, and `lseek()` preservation.
10. **Experimental `--gpu` Gate & Vulkan 1.3 Compute**: Confirms `/dev/kgsl-3d0` returns `-EACCES` without `--gpu`; confirms raw Adreno 610 PM4 `CP_MEM_WRITE` (`0xcafebabe 0x56524f54`) and Turnip Vulkan 1.3 `SAXPY 1M` (`6.57 ms`) + `SGEMM 512×512` (`123–138 ms`, `1.94–2.17 GFLOP/s`) against CPU reference.
11. **3-Tier Production Stack (`docker-compose.yml`)**: `postgres:16-alpine` (`Up (healthy)`), `redis:alpine` (`PONG`), `nginx:alpine` (`HTTP 200`).

---

## CLI Cheat Sheet

```bash
# Container lifecycle, hardening, GPU & resource control
vrun pull postgres:16-alpine
vrun run -d --sandbox --name web -p 8080:80 --cores 0-3 --restart always --mem 128 nginx:alpine
vrun run --gpu --name gpu-job nginx:alpine /bin/sh -c 'ls -l /dev/kgsl-3d0 /run/vgpu.sock'
vrun ps && vrun top && vrun exec web ps -o pid,ppid,comm

# Experimental rootless live checkpoint & restore (single-threaded)
vrun checkpoint web web-ckpt-1 [--leave-running]
vrun checkpoints
vrun restore web-ckpt-1 --name web-clone -d

# Snapshots, clone, commit, Compose, Swarm, tracing & benchmark
vrun snapshot create web before-change && vrun clone web web-staging -s && vrun commit web my-nginx:v1
vrun daemon & && vrun compose -f docker-compose.yml up -d
vrun strace nginx:alpine /bin/sh -c 'cat /etc/hosts >/dev/null'
vrun doctor && vrun bench --markdown
```

---

## Known Limitations

- **Single-Device Verification**: Tested only on Android 16 (`CPH2631`, Snapdragon `bengal` + Adreno 610, Linux `5.15.197`, Termux). Expected to run on other ARM64 Android/Linux kernels supporting `SECCOMP_MODE_FILTER` (`SECCOMP_FILTER_FLAG_NEW_LISTENER` + `ADDFD` for `--sandbox`; Qualcomm `/dev/kgsl-3d0` + Turnip for `--gpu`), but untested elsewhere yet.
- **Experimental Binary Rewriting (`src/rewriter.c`)**:
  - May not intercept `svc #0` emitted dynamically by **self-modifying code or runtime JITs** that write into already-executable pages without a fresh `mmap`/`mprotect(PROT_EXEC)` (those instructions still fall back transparently to `SECCOMP_RET_TRAP` `SIGSYS`).
  - Binaries that verify cryptographic checksums of their own `.text` pages will observe modified bytes; pass **`--no-rewrite`** to disable binary rewriting cleanly.
- **Security & TOCTOU Boundaries**:
  - Default Fast Mode is NOT a sandbox.
  - `--sandbox` is best-effort hardening, not a formally audited security boundary; `CONTINUE`-based syscalls (`execve`, `chdir`, `statx`, `readlinkat`, `connect`, `bind`) remain vulnerable to multithreaded memory-modification TOCTOU races (see [SECURITY.md](SECURITY.md)).
  - Enabling `--gpu` exposes `/dev/kgsl-3d0` kernel driver IOCTLs to guest code and substantially lowers `--sandbox` isolation.
- **Experimental Mini-CRIU Scope (`src/checkpoint.c`)**:
  - Supports single-threaded processes (RAM VMAs, Zero-SIGSYS islands, GPR/NEON/TLS registers, regular/dir/chrdev FDs with `lseek()` offsets, `cwd`, and OverlayFS `upper/`). Does **not** checkpoint multi-threaded sibling groups, active TCP/Unix sockets, or open pipes.
- **Subset of OCI Spec**: Supports practical Docker Hub v2 ARM64 pulls, `Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`ExposedPorts`, whiteouts, and core Dockerfile instructions; does not yet implement full OCI Runtime `config.json` or private registry auth.

---

## Contributing & License

Device reports (`vrun bench --markdown`), bug reports, and security feedback are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)**.  
Licensed under the **[MIT License](LICENSE)**.
