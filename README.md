# vroot v3.0 — Zero-SIGSYS ARM64 Container Engine, Rootless Mini-CRIU & Adreno GPU Compute for Non-Root Android

> **Run real ARM64 Linux OCI containers (`postgres`, `redis`, `nginx`, `traefik`) natively on non-root Android — zero root, zero PRoot (`ptrace`), zero QEMU, zero external `pip` dependencies.**

`vroot v3.0` pushes non-root Android systems engineering past three major boundaries:
1. **Zero-SIGSYS ARM64 Dynamic Binary Syscall Rewriting (`src/rewriter.c`)**: Rewrites guest `svc #0` instructions at load time into near-island direct branches — **`getuid()` drops to `108 ns` (`3.91×` faster than native Linux, `121.9×` faster than `SIGSYS`)** and **Userspace OverlayFS `newfstatat` drops to `5.96 µs` (`1.12×` native Linux, `~42×` faster than Termux PRoot!)**.
2. **Rootless Live Process Checkpoint & Restore (`Mini-CRIU` in `src/checkpoint.c`)**: Freeze a live running container (`35 ms`) — full ARM64 GPRs, `PC`, `SP`, `PSTATE`, **32 NEON registers `v0..v31`**, **`TPIDR_EL0` TLS**, all guest VMAs, Zero-SIGSYS islands, open FDs with exact `lseek()` cursors, and OverlayFS `upper/` — kill the process (`0 B` RAM), and resurrect it (`59 ms`, even into dual parallel `--sandbox` clones!) at the exact frozen instruction & RAM state without root or `CONFIG_CHECKPOINT_RESTORE`.
3. **Bare-Metal Adreno GPU Passthrough & Turnip Vulkan 1.3 Compute (`--gpu` + `src/vgpud.c`)**: Enforces default `/dev/kgsl-3d0` denial (`-EACCES`), unlocks bare-metal KGSL PM4 silicon execution under `--gpu` (including inside `--sandbox`!), and provides a zero-SDK-dependency Turnip Vulkan 1.3 Compute Server (`/run/vgpu.sock`) executing real SPIR-V `SAXPY` (1M FP32) and `SGEMM` (`512×512` = 268.4M FLOPs) shaders on Adreno 610 from inside isolated Alpine containers.

> **🛡️ Dual-Mode Security Boundary:**
> - **Default Fast Mode (`vrun run`)**: In-process Zero-SIGSYS virtualizer for **trusted developer workloads** (`~6 µs` OverlayFS `stat`; NOT a security sandbox).
> - **Hardened Sandbox Mode (`vrun run --sandbox` / `--no-net`)**: Out-of-process `SECCOMP_RET_USER_NOTIF` + `ADDFD` supervisor (zero IP-range bypass) — **verified blocking 10/10 Red-Team escape vectors**, including live `real_svc6` gadget jumps and default `/dev/kgsl-3d0` denial! See **[SECURITY.md](SECURITY.md)**.

---

## Quickstart (6 Lines in Termux)

```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
vrun doctor                                               # Verify kernel, Zero-SIGSYS, OverlayFS & GPU
vrun run -d --sandbox --name web -p 8080:80 nginx:alpine  # Run Docker Hub ARM64 image in --sandbox
vrun checkpoint web web-frozen                            # Live freeze RAM + regs + FDs (~35 ms)
vrun restore web-frozen --name web-clone -d --sandbox     # Resurrect live container (~59 ms)
vrun bench --markdown                                     # Reproducible Native vs Zero-SIGSYS vs SIGSYS report
```

---

## Why `vroot v3.0` Exists

| Capability | Docker (Linux Native) | Termux PRoot (`ptrace`) | QEMU | **`vroot` / `vrun` v3.0** |
|---|---|---|---|---|
| Root / Kernel Namespaces Required | Yes | No | No | **No** |
| Path Syscall (`newfstatat`) | Kernel native (`5.3 µs`) | `ptrace` (`250.6 µs`) | Emulated | **Zero-SIGSYS Binary Rewrite (`5.96 µs` = `1.12×` native, `~42×` faster than PRoot)** |
| Virtualized `getuid()` | Kernel (`422 ns`) | `ptrace` | Emulated | **`108 ns` (`3.91×` FASTER than native Linux, `121.9×` faster than `SIGSYS`)** |
| Live Freeze & Resurrect (CRIU) | Needs `CAP_SYS_ADMIN` | Unsupported | VM snapshot | **Rootless Mini-CRIU (`35 ms` freeze / `59 ms` restore; NEON + TLS + FDs + RAM)** |
| Bare-Metal GPU & Vulkan Compute | Native / NVIDIA | No | Software | **Opt-in `--gpu` KGSL PM4 + Turnip Vulkan 1.3 Compute (`vgpud` → `/run/vgpu.sock`)** |
| Filesystem Isolation | Kernel OverlayFS | Path rewrite | Disk image | **True Userspace OverlayFS (CoW + `.wh.*` whiteouts + `MAP_SHARED` path cache)** |
| `/proc` PID Isolation | Kernel PID ns | Host `/proc` exposed | Full VM | **Virtual `/proc` (`vproc` via `memfd_create` + `PR_SET_NAME`: `PID 1`, host PIDs hidden)** |
| SysV Shared Memory (PostgreSQL) | Kernel native | Blocked on Android | Full | **Virtual `vshm` over `MAP_SHARED` + dead-PID GC** |
| Security Boundary | Strong (namespaces) | Weak | Strong (VM) | **Dual-mode: Fast (trusted) or `--sandbox`/`--no-net` (Out-of-process `USER_NOTIF` + `ADDFD`)** |

---

## Architecture (`v3.0`)

```text
Guest ARM64 ELF (musl / glibc / Go / Python)
   │  svc #0 ──▶ [ARM64 Binary Rewriter] patched in-place to `b stub_i` (128B red-zone skip!)
   │               ├── Native/Fallback (`read`/`write`/`clone`/`execve`) ──▶ `svc #0; b P+4` (0-clobber)
   │               └── Fast Virtualized (`getuid`/`getpid`/`stat`/`openat`) ──▶ 64KB lock-free stack pool
   │                                                                           ──▶ C Virtual Kernel (ZERO SIGSYS!)
   ▼
Linux Kernel Stacked Seccomp-BPF Filters
   ├── [--sandbox outer filter]  SECCOMP_RET_USER_NOTIF (NO IP bypass!) ──▶ Out-of-Process Supervisor
   │                                                                         • realpath() + RO rootfs guard
   │                                                                         • ADDFD zero-TOCTOU openat
   │                                                                         • /dev/kgsl-3d0 gate (--gpu)
   │                                                                         • AF_UNIX / execve / kill guard
   └── [inner vroot safety net]  Unpatched/Fallback syscalls            ──▶ SECCOMP_RET_TRAP (SIGSYS)
```

### Modular Source Layout (`10` C/ASM modules, `0` warnings)

```text
src/
├── vroot.h         # Shared structs, freestanding k_* helpers, ARM64 atomic spinlocks
├── trampoline.S    # real_svc6, jump_to_guest, Zero-SIGSYS 32B stub template & 64KB stack-pool bridge
├── rewriter.c      # ARM64 svc #0 scanner, +/-128MB trampoline islands, MOVZ X8 static elision, mmap/mprotect hooks
├── checkpoint.c    # Rootless Mini-CRIU live freeze (SIG 63), VMA interval subtraction, island re-bind & rt_sigreturn restore
├── overlayfs.c     # Path virtualization, CoW, whiteouts, merged getdents64, MAP_SHARED path cache
├── vproc.c         # Virtual /proc PID namespace & memfd_create stat/status synthesis
├── sandbox.c       # Out-of-process SECCOMP_RET_USER_NOTIF + ADDFD security supervisor (--sandbox/--no-net/--gpu)
├── elf_loader.c    # In-process ARM64 ELF loader (e_phnum <= 256), SHF_EXECINSTR rewrite, PR_SET_NAME, de_thread()
├── vkernel.c       # Shared Zero-SIGSYS/SIGSYS dispatcher, VNET, sendmmsg/recvmmsg, vshm + GC, --trace
├── main.c          # CLI parser (--sandbox, --no-net, --gpu, --ckpt-ctl, --restore, --no-rewrite)
└── vgpud.c         # Standalone Adreno Turnip Vulkan 1.3 Compute server (hand-assembled SPIR-V SAXPY & SGEMM)
```

---

## Real Benchmarks & Adversarial Verification (`v3.0`)

Run `taskset -c 4-7 vrun bench --markdown` or `python3 test_vroot.py` to reproduce on your own Android device.

**Device (pinned big-core microbenchmark):** `CPH2631` (Android 16, Snapdragon `bengal`, pinned to `cpu4-7@2.40GHz`, Kernel `5.15.197`, Adreno 610, 7.4 GiB RAM).  
**Methodology:** Identical freestanding ARM64 Linux ELF executed natively on Termux, inside `vroot v3.0` (Zero-SIGSYS + OverlayFS), and inside `vroot --no-rewrite` (`SIGSYS` + OverlayFS).

| Benchmark | Native Termux | **`vroot v3.0` Zero-SIGSYS** | `vroot` SIGSYS (`--no-rewrite`) | v3 vs SIGSYS | v3 vs Native |
|---|---:|---:|---:|---:|---:|
| **`getuid()` [virtual]** | `422 ns` | **`108 ns`** | `13,162 ns` | **`121.9×` faster** | **`0.26×` (`3.91×` faster than native!)** |
| **`getpid()` [PID 1 ns]** | `392 ns` | **`634 ns`** | `13,570 ns` | **`21.4×` faster** | **`1.62×`** |
| **`newfstatat` [OverlayFS]** | `5,306 ns` | **`5,962 ns`** | `19,428 ns` | **`3.26×` faster** | **`1.12×` (~`42×` faster than PRoot `250.6 µs`!)** |
| **`pipe r+w` [hot-path]** | `2,266 ns` | **`2,811 ns`** | `2,730 ns` | `0.97×` | `1.24×` |

**Verified 11-Part Adversarial & Production Suite (`python3 test_vroot.py` — 11/11 PASS):**
- **Zero-SIGSYS ARM64 ABI + Red-Zone Canary**: Verified `0` corrupted bits across `x1..x30`, `NZCV`, NEON `q0..q31`, and 32-byte Go red-zone `[sp-32..sp-1]` (`['0','0','0']` — matching native hardware!).
- **Rootless Mini-CRIU Live Freeze & Dual Resurrect**: Live Alpine container (`5.56 MB` RAM, 43 VMAs, 1 Zero-SIGSYS island, open FD cursor) frozen in **`36.3 ms`**, original PID killed (`0 B` RAM), resurrected twice in **`58.8 ms`** (Fast Mode + `--sandbox`) with bit-exact RAM counter, NEON `double` accumulator, `TPIDR_EL0` TLS, heap, and `lseek()` cursor continuity.
- **Bare-Metal Adreno 610 GPU (`--gpu` + `vgpud`)**: Default `/dev/kgsl-3d0` blocked (`EACCES`); `--gpu --sandbox` executes raw Adreno A6xx PM4 `CP_MEM_WRITE` on silicon (`0xcafebabe 0x56524f54`) AND runs Turnip Vulkan 1.3.363 `SAXPY 1M` (`6.57 ms`) + `SGEMM 512×512` (`123.56 ms`, `2.17 GFLOP/s`, 268.4M FLOPs, 100% verified against CPU) from inside Alpine!
- **10-Vector Red-Team Exploit vs `--sandbox` / `--no-net`**: 10/10 attacks blocked (including live `real_svc6` memory jump, symlink escape, RO rootfs tamper, foreign `AF_UNIX`, and `--no-net` air-gap).
- **Full Production Stack (`docker-compose.yml`)**: `postgres:16-alpine` (including Go `gosu` under `-ffixed-x28` + 128B red-zone skip, `vproc` `PID 1 postgres` + 5 workers), `redis:alpine` (`PONG`), `nginx:alpine` (`HTTP 200`), and Go `traefik:v3.2.5` (Fast Mode + `--sandbox`).

---

## CLI Cheat Sheet

```bash
# Container lifecycle, --sandbox, --no-net, --gpu & resource control
vrun pull postgres:16-alpine
vrun run -d --sandbox --name web -p 8080:80 --cores 0-3 --restart always --mem 128 nginx:alpine
vrun run --gpu --sandbox --name gpu-job nginx:alpine /bin/sh -c 'ls -l /dev/kgsl-3d0 /run/vgpu.sock'
vrun ps && vrun top && vrun exec web ps -o pid,ppid,comm

# Rootless Mini-CRIU Live Freeze & Time-Travel Resurrect
vrun checkpoint web web-ckpt-1 [--leave-running]
vrun checkpoints
vrun restore web-ckpt-1 --name web-clone -d [--sandbox]

# Snapshots, instant clone, OCI commit, Compose, Swarm, Trace & Benchmark
vrun snapshot create web before-change && vrun clone web web-staging -s && vrun commit web my-nginx:v1
vrun daemon & && vrun compose -f docker-compose.yml up -d
vrun strace nginx:alpine /bin/sh -c 'cat /etc/hosts >/dev/null'
vrun doctor && vrun bench --markdown
```

---

## Known Limitations

- **Platform & Kernel Requirements**:
  - **Verified on**: Android 16 (`CPH2631`, Snapdragon `bengal` + Adreno 610), Linux kernel `5.15.197` (`aarch64`), Termux.
  - **Expected to work on**: ARM64 (`aarch64`) Android/Linux devices with `SECCOMP_MODE_FILTER` (`SECCOMP_FILTER_FLAG_NEW_LISTENER` + `SECCOMP_IOCTL_NOTIF_ADDFD` for `--sandbox`; Qualcomm `/dev/kgsl-3d0` + Mesa Turnip for `--gpu`).
- **Mini-CRIU Scope**: Restores single-threaded live processes (RAM VMAs, Zero-SIGSYS islands, ARM64 GPR/NEON/TLS registers, regular/dir/chrdev FDs with `lseek()` offsets, `cwd`, and OverlayFS `upper/`); does not yet checkpoint active TCP sockets, multi-thread sibling groups, or open pipes.
- **Security Boundaries**: Default Fast Mode is NOT a security sandbox; `--sandbox` enforces kernel-backed filesystem, GPU device, process, `execve`, and `AF_UNIX` boundaries, but shares host loopback TCP/UDP unless `--no-net` is enabled (see [SECURITY.md](SECURITY.md)).
- **Subset of OCI Spec**: Supports practical Docker Hub v2 ARM64 pulls, `Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`ExposedPorts`, whiteouts, and core Dockerfile instructions; does not yet implement full OCI Runtime `config.json` or private registry auth.

---

## Contributing & License

Contributions, multi-device benchmark reports (`vrun bench --markdown`), and security reports are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)**.  
Licensed under the **[MIT License](LICENSE)**.
