# vroot — Userspace ARM64 Linux Container Engine for Non-Root Android & Linux

[![CI](https://github.com/fatakarim/vroot/actions/workflows/ci.yml/badge.svg)](https://github.com/fatakarim/vroot/actions/workflows/ci.yml)
![Arch](https://img.shields.io/badge/arch-ARM64%20(aarch64)-blue)
![License](https://img.shields.io/badge/license-MPL--2.0-green)
![Release](https://img.shields.io/badge/release-v4.3.0-blue)

> **100% Non-Root — NOT a VM, NOT QEMU, NOT PRoot `ptrace`.**  
> Run ARM64 Linux OCI containers (`alpine`, `debian`, `ubuntu`, `nginx`, `postgres`, `redis`, `node`, `traefik`) on unrooted Android/Termux or unprivileged Linux without root, Magisk, kernel namespaces, or emulation.

- **In-Process Native Execution:** Loads ARM64 guest ELFs directly and rewrites `svc #0` syscalls at load time (with `SECCOMP_RET_TRAP` via `--no-rewrite`), avoiding QEMU overhead and per-syscall `ptrace` context switches.
- **Broad Kernel & Page-Size Support:** Works on Linux `4.14`–`6.12+` across `4K`, `16K`, and `64K` pages; `--sandbox` uses `SECCOMP_RET_USER_NOTIF` on `5.9+` and falls back automatically to `SECCOMP_RET_TRACE + PTRACE_SEIZE` on `4.14–5.8`.
- **Batteries-Included Rootless CLI:** Built-in OCI registry pull/build, CoW OverlayFS with persistent virtual ownership & hardlinks (`vmeta v3`), Compose, Docker API daemon, plus experimental live checkpointing (`Mini-CRIU v7`, multithread `vtid`, multi-process trees, `savepoint`/`rewind`), `vwake` TCP-hold `--idle-freeze`, opt-in `--anon-exec`, and compute-only Vulkan ICD (`--gpu`) with live VRAM checkpoint/restore.

<p align="center">
  <img src="docs/assets/demo.gif" alt="vroot running sandboxed nginx:alpine on non-root Android Termux" width="680">
  <br>
  <sub><em>Live capture on unrooted Android 16 Termux (ARM64): <code>vrun doctor</code>, sandboxed <code>nginx:alpine</code> (HTTP 200), <code>vrun top</code>, and <code>--sandbox</code> blocking <code>/proc/self/mem</code>.</em></sub>
</p>

---

## What Is `vroot`?

`vroot` pairs a native C + ARM64 assembly virtual kernel (`vroot`) with a zero-dependency Python 3 OCI runner (`vrun`). Features are split between **Core Stable** and **Experimental / Tech Preview** to set clear expectations for a single-maintainer project:

- **Core Stable:** Non-root ARM64 ELF loader (`4K`/`16K`/`64K` pages), `SECCOMP_RET_TRAP` virtual kernel (`--no-rewrite`), Userspace OverlayFS with persistent virtual `chown`/`chmod` metadata and `--read-only` support, guest `seccomp()` VM, virtual `/proc` PID 1, `--pids-limit`, TTY job control, OCI pull/build/Compose/`doctor`, and Unix-socket Docker Engine API daemon (`vrun daemon`).
- **Experimental / Tech Preview (Opt-In):**
  - **Out-of-process `--sandbox` / `--sandbox-strict` / `--no-net`:** Defense-in-depth supervisor (`USER_NOTIF` on `5.9+`, `ptrace` fallback on `4.14–5.8`), host loopback isolation, `/proc/*/maps` sanitization, and strict syscall allowlisting (best-effort, not formally audited).
  - **ARM64 `svc #0` Binary Rewriter (opt-out via `--no-rewrite`) & `--anon-exec`:** Patches load-time `svc #0` sites into branch trampolines to skip the `~13–25 µs` `SIGSYS` signal round-trip; opt-in `--anon-exec` loads ELFs & shared libraries as anonymous `r-xp` mappings (for Android `targetSdk 35+`).
  - **Mini-CRIU v7, `vwake`, `savepoint`/`rewind` & `vswarm`:** Unified `.vckpt v7` format with Virtual TID (`vtid`) persistence, multi-process process-tree (`MTREE`) freeze/restore, atomic `vrun savepoint`/`rewind`, dual-signal `--idle-freeze` + `vwake` TCP connection hold/reattach, incremental page-hash deltas (`--parent`), and private-LAN live migration (`vrun migrate`).
  - **Compute-Only Vulkan ICD (`--gpu --sandbox`):** Zero-libc Khronos Vulkan ICD bridged over an isolated `/run/vgpu.sock` + token channel with `DMA-BUF` zero-copy, VRAM/fence quotas, and live GPU Vulkan/VRAM checkpoint & restore (`ckpt_gpu.img`), while keeping raw `/dev/kgsl-3d0` and `/dev/mali0` blocked.

### At a Glance: `vroot` vs. PRoot vs. Docker

| Capability | **`vroot` (v4.3.0)** | **PRoot / `proot-distro`** | **Docker / `runc`** |
|---|---|---|---|
| **100% Non-Root Android (Termux)** | **Yes** (no root, namespaces, or VM) | **Yes** | No (requires root & kernel namespaces) |
| **Syscall Interception** | In-process `SECCOMP_RET_TRAP` + binary rewriting | Out-of-process `ptrace` (2 context switches/syscall) | Native kernel namespaces |
| **OCI Images, CoW & Compose** | **Built-in** (`pull`/`run`/`build`/`compose`/`daemon`) | Rootfs tarballs only | **Built-in** |
| **Optional Confinement (`--sandbox`)** | **Yes** (`USER_NOTIF` `5.9+` / `ptrace` `4.14–5.8`, best-effort) | No | Kernel namespaces + cgroups + seccomp |
| **Checkpoint / Scale-to-Zero / GPU** | **Experimental** (`Mini-CRIU v7`, `vwake`, `savepoint`, `--gpu` ICD+VRAM ckpt) | No | CRIU (root) / NVIDIA Toolkit |

- **Good fit:** Android/Termux developers and ARM64 Linux users without root who want standard OCI images, fast CoW OverlayFS, and a Docker-like CLI without QEMU or `ptrace` overhead.
- **Not a good fit:** Untrusted multi-tenant production hosting (use a VM or root namespaces/gVisor), x86_64 hosts (ARM64 only), or full Kubernetes/Swarm orchestration.

---

## Install & Quickstart (ARM64)

### Option A: Prebuilt Release (`v4.3.0`, `SHA256SUMS` + SLSA Attestation)

**Android / Termux ARM64 (`.deb`, NDK API 26, 16 KiB aligned):**
```bash
TAG="v4.3.0"
BASE="https://github.com/fatakarim/vroot/releases/download/${TAG}"
curl -fsSLO "${BASE}/vroot-${TAG}-termux-aarch64.deb" && curl -fsSLO "${BASE}/SHA256SUMS"
grep "vroot-${TAG}-termux-aarch64.deb" SHA256SUMS | sha256sum -c -
# Optional: gh attestation verify "vroot-${TAG}-termux-aarch64.deb" --repo fatakarim/vroot
pkg install -y python && dpkg -i "vroot-${TAG}-termux-aarch64.deb"
```

**Linux ARM64 (`.tar.gz`, `-static-pie` musl, 64 KiB aligned):**
```bash
TAG="v4.3.0"
BASE="https://github.com/fatakarim/vroot/releases/download/${TAG}"
curl -fsSLO "${BASE}/vroot-${TAG}-linux-aarch64.tar.gz" && curl -fsSLO "${BASE}/SHA256SUMS"
grep "vroot-${TAG}-linux-aarch64.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "vroot-${TAG}-linux-aarch64.tar.gz" && cd "vroot-${TAG}"
```

### Option B: Build from Source (`clang` + `make` + `python3`)

```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
```

### 4-Line Quickstart

```bash
vrun doctor                                                                          # Check kernel ABI, seccomp & OverlayFS
vrun run --name hello alpine:latest /bin/sh -c 'echo "Hello! uid=$(id -u) pid=$$"'  # Run an OCI container
vrun run -d --sandbox --name web -p 8080:80 nginx:alpine                             # Start sandboxed Nginx on 127.0.0.1:8080
curl -sI http://127.0.0.1:8080/ | head -n 1                                          # Verify HTTP 200 OK
```

---

## Execution Modes & Security Boundary

> **Read [SECURITY.md](SECURITY.md) first:** Default Fast Mode runs in-process for **trusted developer workloads only**. `--sandbox` and `--sandbox-strict` provide **best-effort defense-in-depth confinement** and have **not** been formally audited.

| Mode | Kernel Requirement | Filesystem Isolation | Syscall / Network Filter | Performance Profile |
|---|---|---|---|---|
| **Fast Mode** *(default)* | Linux `4.14+` | None (in-process virtualizer) | `AUDIT_ARCH_AARCH64` only | Fastest (`~1.08–1.13×` native `stat`, `~1.0×` CPU) |
| **Hardened Fast Mode** (`--hardened`) | Linux `4.14+` | **None** (explicitly warned) | `81` kernel hard-denies (`EPERM`); `--no-net` allows `AF_UNIX` + `AF_NETLINK`(`NETLINK_ROUTE`) only | Fast Mode speed (`~1.1×` native) |
| **Full Sandbox** (`--sandbox`) | Linux `5.9+` (`USER_NOTIF`) / `4.14–5.8` (`ptrace`) | Out-of-process `O_NOFOLLOW` + `ADDFD` / `ptrace` mediation + `--read-only` | `81` hard-denies, `openat2`/`clone3` `ENOSYS`, `socket()` domain/`NETLINK_ROUTE` & `get_robust_list` guards, loopback isolation, `--pids-limit`, `--no-net` | `~18.3×` native `stat` on `USER_NOTIF` (`ptrace` slower on path-heavy ops) |
| **Strict Sandbox** (`--sandbox-strict`) | Same as Full Sandbox | Same as Full Sandbox | **Default-deny cBPF allowlist** (`139` allowed + `33` mediated + `81` hard-denied; unknown → `ENOSYS`; `--sandbox-audit` logs misses) | Nearly identical to `--sandbox` (`~18.9×` native `stat`) |

- **Live Syscall Accounting:** **81** kernel hard-denied syscalls + **33** supervisor-mediated syscalls + **139**-syscall `--sandbox-strict` allowlist + `clone3`, `openat2` & `sendto` inline rules = **256** `--sandbox-strict` BPF syscalls; **272** unique across all `vroot` tables — see [docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md).
- **Safe Defaults (`v4.3.0`):** `-p 8080:80` binds `127.0.0.1:8080` by default (pass `-p 0.0.0.0:8080:80` for LAN); `vrun run --sandbox --gpu` keeps raw `/dev/kgsl-3d0` and `/dev/mali0` blocked (`-EACCES`); `vrun ui` defaults to `127.0.0.1:9000` and fails closed on non-loopback `--host` without `--token`.

---

## Benchmarks & Verified Platforms (Highlights)

5-run medians `[min–max]` pinned to big cores (`taskset -c 4-7` @ 2.40 GHz) on Android 16 (`CPH2631`, Linux `5.15.197`):

| Syscall | Native Termux | `vroot v3.0` (Rewritten) | `vroot --no-rewrite` (`SIGSYS`) | Termux PRoot (`ptrace -0`) | Notes |
|---|---:|---:|---:|---:|---|
| **`getuid()`** | `513 ns` `[504–521]` | **`143 ns`** `[141–146]` | `13,427 ns` `[13,060–17,151]` | `292.4 µs` `[223.0–321.8]` | Answered in userspace (no kernel syscall) |
| **`getpid()`** | `519 ns` `[513–521]` | **`841 ns`** `[827–867]` | `15,465 ns` `[13,911–21,651]` | `658 ns` `[651–740]` | Real host `getpid()` + virtual PID 1 remap |
| **`newfstatat`** | `6.86 µs` `[6.61–6.99]` | **`7.79 µs`** `[7.70–7.92]` | `19.57 µs` `[19.11–30.63]` | `384.1 µs` `[367.2–402.6]` | Host `newfstatat` + cached OverlayFS (`1.13×` native, `49.3×` faster than PRoot) |
| **`pipe r+w`** | `2.96 µs` `[2.92–2.99]` | **`3.72 µs`** `[3.71–3.79]` | `2.79 µs` `[2.73–3.63]` | `3.69 µs` `[3.21–3.72]` | Native pass-through (`1.26×` native under rewriter) |

- **Verified Platforms:** Physically tested on **5 Android ARM64 devices** spanning Linux `4.14.186` to `6.12.58` (Snapdragon Adreno 610 + MediaTek Mali-G52/G57), plus GitHub Actions `ubuntu-24.04-arm` (`Ubuntu 24.04`, `Debian 12`, `Alpine 3.21`, `152k` ASan+UBSan fuzz, `262+` security tests via `make test-security`, `make gate`) and headless QEMU ARM64 (`16 KiB` `6.12`, `64 KiB` `6.8`, `5.4`, `4.19`).
- **Verified Workloads:** `alpine:latest` (`apk`), `debian:stable-slim` (`apt-get` + `dpkg`), 3-tier Compose (`postgres:16-alpine` + `redis:alpine` + `nginx:alpine`), `node:alpine`, `python:3-alpine`, `golang:alpine`, `traefik:v3.2`, Termux:X11 GUI, Vulkan Compute (`vulkaninfo` / `llama.cpp-vulkan`), and JVM 21 PaperMC + Geyser/Floodgate.
- See **[docs/COMPATIBILITY_AND_BENCHMARKS.md](docs/COMPATIBILITY_AND_BENCHMARKS.md)** for the full matrix, unpinned variance analysis, and version-by-version speedup history (or open a [Device Compatibility Report](.github/ISSUE_TEMPLATE/device-report.yml)).

---

## Common Commands

```bash
# Container lifecycle, hardening & Compose
vrun run -d --sandbox-strict --read-only --pids-limit 64 --name web -p 8080:80 nginx:alpine
vrun exec web ps -o pid,ppid,comm
vrun daemon & && vrun compose -f docker-compose.yml up -d
vrun snapshot create web before-change && vrun clone web web-staging -s && vrun commit web my-nginx:v1

# GPU Vulkan compute, checkpointing & scale-to-zero
vrun run --gpu --sandbox --name ai alpine:latest /bin/sh -c 'apk add --no-cache vulkan-loader llama.cpp llama.cpp-vulkan && llama-cli --list-devices'
vrun checkpoint web web-ckpt-1 --leave-running
vrun checkpoint web web-ckpt-2 --parent web-ckpt-1
vrun wake web-ckpt-1 --port 8080 --backend-port 18081 --idle 30 --sandbox
```

For Pocket AI server recipes (`vrun wake --image --health-path /health --gpu`), Web Control Panel (`vrun ui`), and LAN live migration (`vrun migrate` / `vswarm`), see **[docs/POCKET_SERVER.md](docs/POCKET_SERVER.md)**.

---

## Key Limitations

- **Security Scope:** Default Fast Mode is not a sandbox; `--sandbox` is best-effort hardening and is not formally audited (see [SECURITY.md](SECURITY.md)).
- **Android Platform Constraints:** Android 12–14+ Phantom Process Killer may terminate idle background processes unless disabled (`vrun doctor` shows the exact ADB setting); SELinux prevents host hardlinks on app data (falling back to copying into `upper/` with `st_nlink == 1`).
- **Binary Rewriter Edge Cases:** Runtime JITs writing `svc #0` into existing RX pages fall back transparently to `SIGSYS`; self-checksumming binaries should pass `--no-rewrite`.
- **Mini-CRIU v6 & OCI Scope:** Checkpointing targets single-process trees (`<= 64` threads, compatible kernel `VA_BITS`, listening/bound sockets rather than active TCP peers). See **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for full details.

---

## Documentation, Contributing & License

| Guide | Contents |
|---|---|
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | ARM64 ABI, binary rewriter, OverlayFS, Mini-CRIU v6, `--sandbox` internals, source map, 11-part suite & constraints |
| **[docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md)** | Live source-generated syscall tables & verified workload compatibility board |
| **[docs/COMPATIBILITY_AND_BENCHMARKS.md](docs/COMPATIBILITY_AND_BENCHMARKS.md)** | Full device/kernel matrix, tested distros, 5-run pinned vs. unpinned benchmarks & `v1.2`–`v3.2` speedup history |
| **[docs/POCKET_SERVER.md](docs/POCKET_SERVER.md)** | Homelab Compose stack, Pocket AI `vwake`, `vrun ui`, `vswarm` LAN migration & VPN/tunnel access |
| **[docs/HOTPATH_WORKLOAD_EXPERIMENTS.md](docs/HOTPATH_WORKLOAD_EXPERIMENTS.md)** | `v3.2.0` hot-path optimization measurements (`python`, `node`, `go`) |
| **[docs/ROADMAP.md](docs/ROADMAP.md)** | `v3.2` → `v4.2` evolution and upcoming R&D candidates |
| **[SECURITY.md](SECURITY.md)** | Detailed threat model, TOCTOU boundaries, `--no-net` & `--gpu` isolation, vulnerability reporting |

Contributions, device reports, and bug reports are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)** and **[CHANGELOG.md](CHANGELOG.md)**.  
Licensed under the **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**.
