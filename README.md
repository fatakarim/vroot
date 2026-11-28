# vroot v2.0 — Pocket OCI Container Engine & Dual-Mode Virtual Kernel for Non-Root Android

> **Run real ARM64 Linux OCI containers (`postgres`, `redis`, `nginx`, `traefik`) natively on non-root Android — zero root, zero PRoot (`ptrace`), zero QEMU, zero external `pip` dependencies.**

`vroot` combines a modular **in-process ARM64 ELF loader** and **`SECCOMP_RET_TRAP` userspace virtual kernel** (C + ARM64 Assembly) with an optional **kernel-enforced Out-of-Process `SECCOMP_RET_USER_NOTIF` Security Supervisor (`--sandbox` / `--no-net`)**, **Virtual `/proc` PID Namespace (`vproc`)**, **True Userspace OverlayFS (`15 µs` `stat`, `16.75×` faster than Termux PRoot)**, and a **zero-dependency Python OCI engine** (`vrun`).

> **🛡️ Dual-Mode Security Boundary:**
> - **Default Fast Mode (`vrun run`)**: In-process virtualizer for **trusted developer workloads** (~`15 µs` OverlayFS `stat`; NOT a security sandbox).
> - **Hardened Sandbox Mode (`vrun run --sandbox` / `--no-net`)**: Out-of-process `SECCOMP_RET_USER_NOTIF` + `ADDFD` supervisor (zero IP-range bypass) — **verified blocking 10/10 Red-Team escape vectors**, including live `real_svc6` memory gadget jumps! See **[SECURITY.md](SECURITY.md)** for full details and remaining limits.

---

## Quickstart (5 Lines in Termux)

```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
vrun doctor                                               # Verify kernel, seccomp, PID 1 & OverlayFS
vrun run -d --sandbox --name web -p 8080:80 nginx:alpine  # Run real Docker Hub ARM64 image in --sandbox
vrun exec web ps -o pid,ppid,comm                         # Clean vproc PID 1 namespace (0 host PIDs!)
vrun bench --markdown                                     # Reproducible Native vs vroot (vs PRoot) report
```

---

## Why `vroot` Exists

| Feature | Docker (Linux Native) | Termux PRoot (`ptrace` + seccomp) | QEMU | **`vroot` / `vrun` v2.0** |
|---|---|---|---|---|
| Root / Kernel Namespaces Required | Yes | No | No | **No** |
| CPU Execution | Native | Native | Emulated / JIT | **Native ARM64** *(1.00× vs PRoot on pinned 2.4 GHz benchmark)* |
| Path Syscall Interception (`newfstatat`) | Kernel native | External `ptrace` (`251 µs`) | Full translation | **In-process `SECCOMP_RET_TRAP` (`15 µs`, `16.75×` faster than PRoot)** |
| Hot-Path Syscalls (`read`/`write`/`futex`) | Kernel native | Seccomp bypass (near-native) | Full translation | **Seccomp bypass (near-native)** |
| Filesystem Isolation | Kernel OverlayFS | Path rewrite | Disk image | **True Userspace OverlayFS (CoW + `.wh.*` whiteouts + merged `getdents64` + `MAP_SHARED` path cache)** |
| `/proc` PID Isolation | Kernel PID ns | Host `/proc` exposed | Full VM | **Virtual `/proc` (`vproc` via `memfd_create` + `PR_SET_NAME`: `PID 1`, host PIDs hidden)** |
| SysV Shared Memory (PostgreSQL) | Kernel native | Blocked on Android | Full | **Virtual `vshm` over `MAP_SHARED` + dead-PID GC** |
| Container Writable Overhead | Delta layer | Copy / bind | Full image | **~90 B – 15 KB delta `upper/`** |
| Security Boundary | Strong (namespaces) | Weak | Strong (VM) | **Dual-mode: Fast (trusted) or `--sandbox`/`--no-net` (Out-of-process `USER_NOTIF` + `ADDFD`)** |

---

## What's New & Unique in `v2.0`

1. **Out-of-Process Security Supervisor (`--sandbox` & `--no-net` in `src/sandbox.c`)**:
   - Forks a separate supervisor process whose memory is untouchable by the guest and installs an outer kernel `SECCOMP_RET_USER_NOTIF` filter with **zero IP-range bypass**.
   - **Zero-TOCTOU**: Opens validated files in the supervisor and injects FDs atomically via `SECCOMP_IOCTL_NOTIF_ADDFD`; executes `unlinkat`/`mkdirat`/`symlinkat`/`linkat`/`renameat`/`truncate`/`fchmodat` directly on `realpath()`-canonicalized paths.
   - Enforces read-only base `rootfs`, `AF_UNIX` socket firewall, host `execve`/`chdir`/`kill` blocking, hard-denied `ptrace`/`bpf`/`process_vm_*`/`userfaultfd`, and `--no-net` kernel air-gap (`AF_INET`/`AF_INET6` blocked in BPF).
2. **Virtual `/proc` PID Namespace (`src/vproc.c`)**:
   - Filters `getdents64("/proc")` to container processes only (`init_pid` → `1`), returns `-ENOENT` on foreign `/proc/<host_pid>`, sets kernel `PR_SET_NAME` comm on `execve`, and synthesizes `/proc/<pid>/stat`, `/proc/<pid>/status`, and `/proc/sys/kernel/hostname` via `memfd_create`:
   ```text
   $ vrun exec db ps -o pid,ppid,comm
   PID   PPID  COMMAND
       1     0 postgres
   30980     1 postgres
   30981     1 postgres
   30984     1 postgres
   30989     1 postgres
   30991     1 postgres
   ```
3. **Theoretical-Floor OverlayFS Fast-Path (`src/overlayfs.c`)**:
   - Cross-process coherent `MAP_SHARED` `<upper>/.wh..wh..shm` generation counter + `has_whiteouts` atomic flag + 64-slot spinlocked path cache drops `newfstatat` from `91 µs` → **`14.9 µs`** (`3.20×` native, **`16.75×` faster than Termux PRoot**).
4. **Virtual SysV Shared Memory (`vshm`) + `sendmmsg`/`recvmmsg`**:
   - Runs official `postgres:16-alpine` natively on Android (where kernel SysV IPC is disabled) with spinlock protection and dead-PID automatic GC.
5. **Built-in Non-Root Syscall Tracer (`vrun strace`) & Reproducible Benchmark (`vrun bench --markdown`)**:
   - Inspect syscalls without `ptrace` or root, and generate copy-paste multi-device benchmark reports in one command.
6. **Zero-Dependency Server-on-Phone Stack**:
   - `vrun` (OCI `pull`/`build`/`run`/`exec`/`ps`/`top`/`snapshot`/`clone`/`commit`/`prune`/`doctor`/`bench`/`strace`), `vrootd` (Docker Engine API **v1.47** for Traefik v3.2 + `vroot-dns` + `--restart`/`--mem` watchdog), `vcompose` (`docker-compose.yml`), `vswarm` (Multi-Node Phone Swarm + Round-Robin Ingress LB), and `vrun ui`.

---

## Architecture

```text
Guest ARM64 ELF (musl / glibc / Go / Python)
   │  svc #0
   ▼
Linux Kernel Stacked Seccomp-BPF Filters
   ├── [--sandbox outer filter]  SECCOMP_RET_USER_NOTIF (NO IP bypass!) ──▶ Out-of-Process Supervisor
   │                                                                         • Separate address space
   │                                                                         • realpath() + RO rootfs guard
   │                                                                         • ADDFD zero-TOCTOU openat
   │                                                                         • AF_UNIX / execve / kill guard
   ├── [inner vroot filter]      CLONE_THREAD / read / write / futex    ──▶ SECCOMP_RET_ALLOW (near-native)
   └── [inner vroot filter]      FS / OverlayFS / vproc / VNET / vshm   ──▶ SECCOMP_RET_TRAP (in-process SIGSYS)
```

### Modular Source Layout (`4,818` lines C + ARM64 ASM, `0` warnings)

```text
src/
├── vroot.h         # Shared structs, freestanding k_* helpers, ARM64 atomic spinlocks
├── trampoline.S    # ARM64 raw svc #0 ABI bridge (real_svc6) & jump_to_guest
├── overlayfs.c     # Path virtualization, CoW, whiteouts, merged getdents64, MAP_SHARED path cache
├── vproc.c         # Virtual /proc PID namespace & memfd_create stat/status synthesis
├── sandbox.c       # Out-of-process SECCOMP_RET_USER_NOTIF + ADDFD security supervisor (--sandbox/--no-net)
├── elf_loader.c    # In-process ARM64 ELF loader (e_phnum <= 256), PR_SET_NAME, de_thread(), cloexec
├── vkernel.c       # SIGSYS syscall dispatcher, VNET, sendmmsg/recvmmsg, vshm + GC, --trace
└── main.c          # CLI parser, PR_SET_CHILD_SUBREAPER, SIGSYS async-signal shield
```

---

## Real Benchmarks & Adversarial Verification (`v2.0`)

Run `taskset -c 4-7 vrun bench --markdown` or `python3 test_vroot.py` to reproduce on your own Android device.

**Device (single-device pinned big-core microbenchmark):** `CPH2631` (Android 16, Snapdragon `bengal`, pinned to `cpu4-7@2.40GHz`, Kernel `5.15.197`, 7.4 GiB RAM).  
**Methodology:** Identical freestanding 9.5 KB ARM64 Linux ELF executed natively on Termux, inside `vroot v2.0` (`--pid1 --upper`), and inside Termux `proot` (seccomp-accelerated `ptrace`).

| Benchmark | Native Termux | `vroot v2.0` + OverlayFS | Termux PRoot | `vroot` vs Native | `vroot` vs PRoot |
|---|---:|---:|---:|---:|---:|
| Hot-Path Pure CPU (20M ops) | `90 ms` | **`81 ms`** | `81 ms` | `0.90×` | `1.00×` *(tied)* |
| Hot-Path `pipe` `read`+`write` (100k) | `2,276 ns/op` | **`2,053 ns/op`** | `1,639 ns/op` | `0.90×` | `1.25× slower` *(both bypass via seccomp)* |
| Hot-Path `mmap`+`munmap` (20k) | `3,085 ns/op` | **`2,493 ns/op`** | `1,872 ns/op` | `0.81×` | `1.33× slower` *(both bypass via seccomp)* |
| Hot-Path `futex` wake (100k) | `588 ns/op` | **`637 ns/op`** | `445 ns/op` | `1.08×` | `1.43× slower` *(both bypass via seccomp)* |
| Trapped `getpid` (`SIGSYS`, 50k) | `292 ns/op` | `9,972 ns/op` | `290 ns/op` | `34.15×` | `34.39× slower` *(PRoot does not virtualize PID 1)* |
| **Trapped `newfstatat` (Path/OverlayFS, 20k)** | `4,675 ns/op` | **`14,955 ns/op`** | `250,566 ns/op` | **`3.20×`** | **`16.75× faster`** *(hits theoretical `SIGSYS`+`stat` floor!)* |

**Verified Adversarial & Production Suite (`python3 test_vroot.py` — 8/8 PASS):**
- **10-Vector Red-Team Exploit vs `--sandbox` / `--no-net`**: Live exploit binary scans `/proc/self/maps`, locates `real_svc6` in memory, and attempts direct raw jumps for host `openat`, host `unlinkat`, RO base `rootfs` tamper, foreign host PID `kill`, symlink escape, `ptrace`, host `execve("/system/bin/sh")`, host `chdir`, forbidden host `AF_UNIX` `connect`, and `--no-net` `AF_INET` socket → **10/10 BLOCKED**, host canary 100% intact.
- **Multithread `SIGSYS` + 500 Hz `SIGALRM` Torture**: 8 concurrent OS threads × 300 OverlayFS ops (`2,400` ops) + hundreds of async `SIGALRM` hits → **0 errors** in **both Fast Mode (`674 ms`) AND `--sandbox` (`3,330 ms`)**.
- **Go Multithread Runtime (`traefik:v3.2.5`)**: Passed in **both Fast Mode AND `--sandbox`**.
- **Production 3-Tier Stack (`docker-compose.yml`)**: `postgres:16-alpine` (`vproc` `PID 1 postgres` + 5 workers, `90 B` `upper/`), `redis:alpine` (`PONG`, `91 B` `upper/`), `nginx:alpine` (`HTTP 200`, `89 B` `upper/`), plus `vrun run --sandbox nginx:alpine` (`HTTP 200`).

---

## Device Compatibility Matrix

Tested on your phone? Run **`vrun bench --markdown`** and open an issue/PR to add your device!

| Device | Android | Kernel | SoC | `vrun doctor` | `--sandbox` 10-Vec Red-Team | MT Torture (8 thr) | Notes |
|---|---|---|---|---|---|---|---|
| `CPH2631` | 16 | `5.15.197-android13` | Snapdragon `bengal` (arm64) | ✅ PASS (`24 ms`) | ✅ 10/10 BLOCKED | ✅ 0 errors (Fast + Sandbox) | Postgres 16 + Redis + Nginx + Traefik 3.2 verified |

---

## CLI Cheat Sheet

```bash
# Container lifecycle, --sandbox / --no-net & resource control
vrun pull postgres:16-alpine
vrun run -d --sandbox --name web -p 8080:80 --cores 0-3 --restart always --mem 128 nginx:alpine
vrun run --no-net --name airgap nginx:alpine /bin/sh -c 'ps -o pid,ppid,comm'
vrun ps && vrun top
vrun exec web ps -o pid,ppid,comm

# Time-travel snapshots, instant clone & OCI commit
vrun snapshot create web before-change
vrun clone web web-staging -s
vrun commit web my-nginx:v1

# Compose, Docker API daemon, Web UI, Phone Swarm, Diagnostics, Tracing & Benchmark
vrun daemon &
vrun compose -f docker-compose.yml up -d
vrun ui -p 9000
vrun swarm init --name phone-1 --port 2377
vrun strace nginx:alpine /bin/sh -c 'cat /etc/hosts >/dev/null'
vrun doctor
vrun bench --markdown
vrun prune
```

---

## Known Limitations

- **Platform & Kernel Requirements**:
  - **Verified on**: Android 16 (`CPH2631`, Snapdragon `bengal`), Linux kernel `5.15.197` (`aarch64`), Termux.
  - **Expected to work on**: ARM64 (`aarch64`) Android/Linux devices with `SECCOMP_MODE_FILTER` (and Linux 5.9+ `SECCOMP_FILTER_FLAG_NEW_LISTENER` + `SECCOMP_IOCTL_NOTIF_ADDFD` for `--sandbox`) — untested on other devices yet.
- **Security Boundaries**: Default Fast Mode is NOT a security sandbox; `--sandbox` enforces kernel-backed filesystem, process, `execve`, and `AF_UNIX` boundaries, but shares host loopback TCP/UDP unless `--no-net` is enabled (see [SECURITY.md](SECURITY.md)).
- **Subset of OCI Spec**: Supports practical Docker Hub v2 ARM64 pulls, `Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`ExposedPorts`, whiteouts, and core Dockerfile instructions; does not yet implement full OCI Runtime `config.json`, `ARG`/`USER`/`HEALTHCHECK` in `vrun build`, or GHCR/private registry auth.
- **Cross-Layer Hardlinks**: `linkat` falls back to copy where Android SELinux forbids hardlinks.
- **ELF Loader Bounds**: Supports up to 256 program headers (`e_phnum <= 256`); does not yet handle `PT_GNU_STACK` or vDSO `AT_SYSINFO_EHDR`.

---

## Contributing & License

Contributions, device reports (`vrun bench --markdown`), and security reports are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)**.  
Licensed under the **[MIT License](LICENSE)**.
