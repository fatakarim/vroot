# vroot — Pocket OCI Container Engine for Non-Root Android

> **Run real ARM64 Linux OCI containers (`postgres`, `redis`, `nginx`, `traefik`) natively on non-root Android — zero root, zero PRoot (`ptrace`), zero QEMU, zero external `pip` dependencies.**

`vroot` combines an **in-process ARM64 ELF loader** and **`SECCOMP_RET_TRAP` userspace virtual kernel** (written in modular C + ARM64 Assembly) with a **zero-dependency Python OCI engine** (`vrun`). Inspired by concepts like gVisor's `systrap`, `vroot` eliminates external `ptrace` process switches on path-virtualized syscalls (**`8.3×` faster than Termux PRoot on `newfstatat` in our single-device benchmark**), while adding True Userspace OverlayFS, Virtual PID 1, and Virtual SysV Shared Memory (`vshm`) for PostgreSQL on non-root Android (Termux).

> **⚠️ Security Boundary Notice:** `vroot` runs inside the same address space as the guest process without Linux kernel namespaces. It is a **compatibility & developer-isolation runtime**, **NOT a security sandbox** for untrusted code. Read **[SECURITY.md](SECURITY.md)** before deploying.

---

## Quickstart (5 Lines in Termux)

```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
vrun doctor                                           # Verify kernel, seccomp, PID 1 & OverlayFS
vrun run -d --name web -p 8080:80 nginx:alpine        # Pull & run real Docker Hub ARM64 image
vrun top                                              # Live CPU%, RSS RAM, threads & OverlayFS delta
vrun bench --markdown                                 # Reproducible Native vs vroot (vs PRoot) report
```

---

## Why `vroot` Exists

| Feature | Docker (Linux Native) | Termux PRoot (`ptrace` + seccomp) | QEMU | **`vroot` / `vrun` v1.4** |
|---|---|---|---|---|
| Root / Kernel Namespaces Required | Yes | No | No | **No** |
| CPU Execution | Native | Native | Emulated / JIT | **Native ARM64** *(near-native; ~1× on single-device microbenchmark)* |
| Path Syscall Interception | Kernel native | External `ptrace` tracer (~760 µs/stat) | Full translation | **In-process `SECCOMP_RET_TRAP` (~91 µs/stat, `8.3×` faster than PRoot)** |
| Hot-Path Syscalls (`read`/`write`/`futex`) | Kernel native | Seccomp bypass (near-native) | Full translation | **Seccomp bypass (near-native)** |
| Filesystem Isolation | Kernel OverlayFS | Path rewrite | Disk image | **True Userspace OverlayFS (CoW + `.wh.*` whiteouts + merged `getdents64`)** |
| SysV Shared Memory (PostgreSQL) | Kernel native | Blocked on Android | Full | **Virtual `vshm` over `MAP_SHARED`** |
| Container Writable Overhead | Delta layer | Copy / bind | Full image | **~90 B – 15 KB delta `upper/`** |
| Security Sandbox (Untrusted Code) | Strong (namespaces) | Weak | Strong (VM) | **No (trusted workloads only)** |

---

## Signature Highlights

1. **In-Process `SECCOMP_RET_TRAP` Virtual Kernel (`~71 KB` binary, 0 warnings)**:
   - Hot-path syscalls (`read`, `write`, `mmap`, `futex`, `epoll_*`, `pthread_create`) bypass trapping via BPF `SECCOMP_RET_ALLOW`.
   - Virtualized syscalls execute inside the same process via `SIGSYS` with per-thread safe stack handling, async-signal shielding (`sigfillset`), and ARM64 atomic spinlocks.
2. **True Userspace OverlayFS (`--upper <dir>`)**:
   - Read-only shared base image rootfs + per-container Copy-on-Write `upper/` delta.
   - Full `.wh.<name>` whiteouts, `.wh..wh..opq` opaque directories, merged `getdents64`, `rewinddir()`, and clean `vrun commit`.
3. **Virtual SysV Shared Memory (`vshm`)**:
   - Android kernels disable SysV IPC (`shmget`), breaking PostgreSQL. `vroot` emulates `shmget`/`shmat`/`shmdt`/`shmctl` cleanly over `MAP_SHARED` backing files.
4. **Built-in Non-Root Syscall Tracer (`vrun strace`)**:
   - Inspect guest syscalls without `ptrace` or root (`vrun strace nginx:alpine /bin/sh -c 'cat /etc/hosts'`).
5. **Reproducible 1-Command Benchmark & Compatibility Reporter (`vrun bench --markdown`)**:
   - Compiles and runs an **identical freestanding ARM64 Linux ELF** on Native Termux, `vroot`, and (if installed) `proot`, plus an 8-thread `SIGSYS` + 500 Hz `SIGALRM` torture test, emitting a copy-paste Markdown report for any device.
6. **Complete Zero-Dependency Server-on-Phone Ecosystem**:
   - `vrun` (OCI `pull`/`build`/`run`/`exec`/`ps`/`top`/`snapshot`/`clone`/`commit`/`prune`/`doctor`/`bench`/`strace`)
   - `vrootd` (Docker Engine API **v1.47** over Unix socket for Traefik v3.2 + `vroot-dns` micro-DNS + `--restart` & `--mem` OOM watchdog)
   - `vcompose` (`docker-compose.yml` with `depends_on`, `healthcheck`, `.env`)
   - `vswarm` (Multi-Node Phone Swarm with Round-Robin Ingress LB + auto-failover)
   - `vrun ui` (Real-time Web Control Panel)

---

## Architecture

```text
Guest ARM64 ELF (musl / glibc / Go / Python)
   │  svc #0
   ▼
Linux Kernel Seccomp-BPF Filter
   ├── PC in [real_svc_start..real_svc_end] ──▶ SECCOMP_RET_ALLOW  (vroot internal syscall)
   ├── CLONE_THREAD / read / write / futex  ──▶ SECCOMP_RET_ALLOW  (near-native hot path)
   └── Virtualized FS / Net / PID1 / vshm   ──▶ SECCOMP_RET_TRAP   ──▶ SIGSYS (same process)
                                                                          │
                                                                          ▼
                                                               vroot_sigsys_handler()
                                                                 • OverlayFS CoW & whiteouts
                                                                 • VNET (127.10.x.y) & DNS
                                                                 • Virtual PID 1 + UID + vshm
                                                                 • calls host via trampoline.S
```

### Modular Source Layout

```text
src/
├── vroot.h         # Shared state structs, freestanding helpers, ARM64 atomic spinlocks
├── trampoline.S    # ARM64 raw svc #0 ABI bridge (real_svc6) & jump_to_guest
├── overlayfs.c     # Path virtualization, CoW copy-up, whiteouts, opaque dirs, merged getdents64
├── elf_loader.c    # In-process ARM64 ELF loader, shebang, de_thread(), /proc/self/fd cloexec
├── vkernel.c       # SIGSYS syscall dispatcher, VNET, vshm, --trace emitter, BPF filter
└── main.c          # CLI parser, PR_SET_CHILD_SUBREAPER, SIGSYS async-signal shield
```

---

## Real Benchmarks & Adversarial Verification

Run `vrun bench` or `python3 test_vroot.py` to reproduce on your own Android device.

**Device (single-device microbenchmark):** `CPH2631` (Android 16, Snapdragon `bengal` `cpu0-3@1.90GHz` + `cpu4-7@2.40GHz`, Kernel `5.15.197`, 7.4 GiB RAM).  
**Methodology:** Identical freestanding 9.5 KB ARM64 Linux ELF executed natively on Termux, inside `vroot --pid1 --upper`, and inside Termux `proot` (seccomp-accelerated `ptrace`). Unpinned big.LITTLE core scheduling (`1.90` vs `2.40 GHz`) introduces ~15–30% run-to-run variance on hot-path rows.

| Benchmark | Native Termux | `vroot` + OverlayFS | Termux PRoot | `vroot` vs Native | `vroot` vs PRoot |
|---|---:|---:|---:|---:|---:|
| Hot-Path Pure CPU (20M ops) | `113 ms` | **`132 ms`** | `112 ms` | `1.17×` | `1.18× slower` *(big.LITTLE variance)* |
| Hot-Path `pipe` `read`+`write` (100k) | `2,679 ns/op` | **`3,064 ns/op`** | `2,334 ns/op` | `1.14×` | `1.31× slower` *(both bypass via seccomp)* |
| Hot-Path `mmap`+`munmap` (20k) | `4,548 ns/op` | **`3,486 ns/op`** | `2,580 ns/op` | `0.77×` | `1.35× slower` *(both bypass via seccomp)* |
| Hot-Path `futex` wake (100k) | `1,105 ns/op` | **`1,503 ns/op`** | `612 ns/op` | `1.36×` | `2.46× slower` *(both bypass via seccomp)* |
| Trapped `getpid` (`SIGSYS`, 50k) | `455 ns/op` | `14,302 ns/op` | `393 ns/op` | `31.43×` | `36.39× slower` *(PRoot does not virtualize PID 1)* |
| **Trapped `newfstatat` (Path/OverlayFS, 20k)** | `10,265 ns/op` | **`91,143 ns/op`** | `759,534 ns/op` | `8.88×` | **`8.33× faster`** *(in-process `SIGSYS` vs `ptrace`)* |

> **Honest Takeaway:** Modern Termux PRoot also uses seccomp acceleration to pass hot-path syscalls (`read`, `write`, `futex`, `getpid`) directly to the kernel. `vroot`'s major speed advantage appears on **path-virtualized filesystem syscalls** (`newfstatat`: **`91 µs` vs `760 µs` = `8.33× faster`** even with full OverlayFS lookup), while `vroot --pid1` incurs a `~14 µs` `SIGSYS` trap cost on `getpid` (which PRoot does not emulate).

**Verified Workloads & Stress Tests (`test_vroot.py`):**
- **Multithread `SIGSYS` + Async Signal Storm**: 8 concurrent OS threads × 300 OverlayFS ops (`2,400` ops) + **507** hits of 500 Hz `SIGALRM` calling `getpid()` inside the signal handler → **0 errors**.
- **Production 3-Tier Stack (`docker-compose.yml`)**: `postgres:16-alpine` (`75 MB` RSS, `90 B` `upper/`), `redis:alpine` (`14 MB` RSS, `91 B` `upper/`), `nginx:alpine` (`18 MB` RSS, `89 B` `upper/`).
- **Go Multithread Runtime**: `traefik:v3.2.5` verified cleanly with per-M `gsignal`.
- **Snapshot & Clone**: `11.6 ms` snapshot (`1.4 KB`), `12.1 ms` clone, `1.38 s` clean `commit`.

---

## Device Compatibility Matrix

Tested on your phone? Run **`vrun bench --markdown`** and open an issue/PR to add your device!

| Device | Android | Kernel | SoC | `vrun doctor` | MT Torture (8 thr) | Notes |
|---|---|---|---|---|---|---|
| `CPH2631` | 16 | `5.15.197-android13` | Snapdragon `bengal` (arm64) | ✅ PASS (`42 ms`) | ✅ 0 errors | Postgres 16 + Redis + Nginx + Traefik 3.2 verified |

---

## CLI Cheat Sheet

```bash
# Container lifecycle & resource control
vrun pull postgres:16-alpine
vrun run -d --name db --cores 0-3 --restart always --mem 256 -e POSTGRES_PASSWORD=dev postgres:16-alpine
vrun ps && vrun top
vrun exec db pg_isready -h db -p 5432
vrun logs -f db

# Time-travel snapshots, instant clone & OCI commit
vrun snapshot create db before-migration
vrun clone db db-staging -s
vrun commit db my-postgres:v1

# Compose, Docker API daemon, Web UI, Phone Swarm, Diagnostics & Tracing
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

- **Not a Security Sandbox**: Shared in-process address space means untrusted guest code can bypass seccomp (see [SECURITY.md](SECURITY.md)).
- **Subset of OCI Spec**: Supports practical Docker Hub v2 ARM64 pulls, `Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`ExposedPorts`, whiteouts, and core Dockerfile instructions; does not yet implement full OCI Runtime `config.json`, `ARG`/`USER`/`HEALTHCHECK` in `vrun build`, or GHCR/private registry auth.
- **Platform & Kernel Requirements**:
  - **Verified on**: Android 16 (`CPH2631`, Snapdragon `bengal`), Linux kernel `5.15.197` (`aarch64`), Termux.
  - **Expected to work on**: ARM64 (`aarch64`) Android/Linux devices whose kernel enables `SECCOMP_MODE_FILTER` (`PR_SET_SECCOMP`) — untested on other devices yet (please run `vrun bench --markdown` and share your report!).
- **Network & Kernel Syscall Gaps**: `sendmmsg`/`recvmmsg` and `getpeername` reverse-port mapping are not yet intercepted; cross-layer hardlinks fall back to copy due to Android SELinux restrictions.
- **ELF Loader Bounds**: Rejects ELF binaries with `e_phnum > 64`; does not yet handle `PT_GNU_STACK` or vDSO `AT_SYSINFO_EHDR`.
- **`vshm` on `SIGKILL`**: If an attached child is killed via `SIGKILL` before `shmdt`, backing files in `/tmp/.vshm-*` remain until container restart/removal.

---

## Contributing & License

Contributions, device reports (`vrun bench --markdown`), and bug reports are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)**.  
Licensed under the **[MIT License](LICENSE)**.
