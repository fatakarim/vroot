<div align="center">

<!-- 1. Animated Hero Banner (flows into clickable neon badges + description/metrics + live terminal) -->
<img src="docs/assets/hero.svg" width="100%" alt="vroot v4.4.1 — Userspace ARM64 Linux OCI Container Engine" />

<!-- 2. Individual CLICKABLE Animated Neon Badges -->
<p align="center">
  <a href="https://github.com/fatakarim/vroot/actions/workflows/ci.yml"><img src="docs/assets/badge-ci.svg" width="19.2%" alt="CI Passing" /></a>
  <a href="https://github.com/fatakarim/vroot/releases/latest"><img src="docs/assets/badge-release.svg" width="19.2%" alt="Release v4.4.1" /></a>
  <a href="#benchmarks--verified-platforms"><img src="docs/assets/badge-arch.svg" width="19.2%" alt="ARM64 Architecture" /></a>
  <a href="LICENSE"><img src="docs/assets/badge-license.svg" width="19.2%" alt="License MPL-2.0" /></a>
  <a href="https://github.com/fatakarim/vroot/attestations"><img src="docs/assets/badge-slsa.svg" width="19.2%" alt="SLSA v1 4/4 Attested" /></a>
</p>

<!-- 3. Seamless Description Deck + Metrics + Live Framed Terminal -->
<img src="docs/assets/hero-deck.svg" width="100%" alt="Run ARM64 Linux OCI containers on non-root Android & Linux" /><br /><a href="docs/assets/demo.gif"><img src="docs/assets/demo-framed.gif" width="100%" alt="Live terminal demo: vrun doctor, sandboxed nginx:alpine (HTTP 200), vrun top, and --sandbox blocking /proc/self/mem" /></a><br /><img src="docs/assets/demo-footer.svg" width="100%" alt="Live capture on unrooted Android 16 Termux (ARM64)" />

<p>
  <a href="#install--quickstart-arm64"><b><code>Install & Quickstart</code></b></a>
  &nbsp;·&nbsp;
  <a href="#syscall-interception--architecture"><b><code>Architecture</code></b></a>
  &nbsp;·&nbsp;
  <a href="#execution-modes--security-boundary"><b><code>Security</code></b></a>
  &nbsp;·&nbsp;
  <a href="#benchmarks--verified-platforms"><b><code>Benchmarks</code></b></a>
  &nbsp;·&nbsp;
  <a href="docs/POCKET_SERVER.md"><b><code>Pocket AI Server</code></b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/fatakarim/vroot/actions/workflows/ci.yml"><b><code>CI</code></b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/fatakarim/vroot/releases/latest"><b><code>Releases</code></b></a>
  &nbsp;·&nbsp;
  <a href="SECURITY.md"><b><code>SECURITY.md</code></b></a>
</p>

</div>

<img src="docs/assets/divider.svg" width="100%" alt="" />

## Syscall Interception & Architecture

<img src="docs/assets/architecture.svg" width="100%" alt="vroot Zero-SIGSYS Rewriter vs SIGSYS Trap vs PRoot ptrace" />

<img src="docs/assets/subsystems.svg" width="100%" alt="vroot Experimental Subsystems — Sandbox Supervisor, Mini-CRIU v7 + vwake, and Zero-Libc Vulkan ICD" />

`vroot` pairs a native **C + ARM64 assembly virtual kernel** (`vroot`) with a **zero-dependency Python 3 OCI runner** (`vrun`). Unlike `ptrace`-based runners (2 cross-process context switches per syscall) or pure `SECCOMP_RET_TRAP` virtualizers (`SIGSYS` round-trip per syscall), `vroot` rewrites load-time `svc #0` instructions into PC-relative branch islands running on lock-free `256 KiB` private vkernel stacks (`--no-rewrite` keeps pure `SIGSYS`).

### Feature Maturity Split

| Tier | Scope | Key Highlights |
| :--- | :--- | :--- |
| **Core Stable** | `vk=130` · `vmeta v3` | Non-root `4K`/`16K`/`64K` ARM64 ELF loader, `SECCOMP_RET_TRAP` virtual kernel (strict 64-bit `x8` guard), Userspace OverlayFS with virtual `chown`/`chmod` & `.vroot_hl` hardlinks (`vmeta v3` ping-pong crash-atomic store) + `--read-only` rootfs, guest `seccomp()` VM, virtual `/proc` PID 1, `--pids-limit`, TTY job control, OCI pull/build/Compose/`doctor`, cross-image dedup, and Unix-socket Docker Engine API daemon (`vrun daemon`). |
| **Experimental / Opt-In** | `--sandbox` · `--gpu` · `Mini-CRIU v7` | Out-of-process `--sandbox` / `--sandbox-strict` / `--no-net` (`USER_NOTIF` on `5.9+`, cBPF-filtered `ptrace` fallback on `4.14–5.8`), Zero-SIGSYS `svc #0` rewriter (**Fortress Gate 6 ABI isolation**: `-ffixed-x18`, `-ffixed-x28`, `0` NEON clobbers, `0 @plt`), `--anon-exec` (Android `targetSdk 35+`), `Mini-CRIU v7` (HMAC-SHA256 `.vckpt`, `vtid`, multi-process `MTREE`, `savepoint`/`rewind`, `vwake` TCP-hold `--idle-freeze`, `vswarm`), and zero-libc Compute-Only Vulkan ICD (`libvulkan_vroot.so`, `0 DT_NEEDED`/`0 U`, `DMA-BUF` zero-copy, VRAM checkpoint/restore). |

### At a Glance: `vroot` vs. PRoot vs. Docker

| Capability | **`vroot` (v4.4.1)** | **PRoot / `proot-distro`** | **Docker / `runc`** |
| :--- | :---: | :---: | :---: |
| **100% Non-Root Android (Termux)** | **Yes** | **Yes** | No (needs root & namespaces) |
| **Syscall Interception** | In-process `SECCOMP_RET_TRAP` + binary rewriting | Out-of-process `ptrace` (`2×` switches) | Native kernel namespaces |
| **OCI Images, CoW & Compose** | **Built-in** (`pull`/`run`/`build`/`compose`/`daemon`) | Rootfs tarballs only | **Built-in** |
| **Optional Confinement (`--sandbox`)** | **Yes** (`USER_NOTIF` `5.9+` / `ptrace` `4.14–5.8`, best-effort) | No | Namespaces + cgroups + seccomp |
| **Checkpoint / Scale-to-Zero / GPU** | **Experimental** (`Mini-CRIU v7`, `vwake`, `--gpu` VRAM ckpt) | No | CRIU (root) / NVIDIA Toolkit |

> **Good fit:** Android/Termux developers and unprivileged ARM64 Linux users who want standard OCI images, fast CoW OverlayFS, and a Docker-like CLI without QEMU or `ptrace` overhead.  
> **Not a good fit:** Untrusted multi-tenant production hosting (use a VM or root namespaces/gVisor), x86_64 hosts (ARM64 only), or full Kubernetes/Swarm orchestration.

<img src="docs/assets/divider.svg" width="100%" alt="" />

## Install & Quickstart (ARM64)

### 4-Line Quickstart

```bash
vrun doctor                                                                          # Check kernel ABI, seccomp & OverlayFS
vrun run --name hello alpine:latest /bin/sh -c 'echo "Hello! uid=$(id -u) pid=$$"'  # Run an OCI container
vrun run -d --sandbox --name web -p 8080:80 nginx:alpine                             # Start sandboxed Nginx on 127.0.0.1:8080
curl -sI http://127.0.0.1:8080/ | head -n 1                                          # Verify HTTP 200 OK
```

### Prebuilt Verified Releases (`v4.4.1` · `SHA256SUMS` · `4/4` SLSA v1)

**Android / Termux ARM64 (`.deb`, Bionic NDK API 26, `16 KiB` aligned):**
```bash
TAG="v4.4.1"
BASE="https://github.com/fatakarim/vroot/releases/download/${TAG}"
curl -fsSLO "${BASE}/vroot-${TAG}-termux-aarch64.deb" && curl -fsSLO "${BASE}/SHA256SUMS"
grep "vroot-${TAG}-termux-aarch64.deb" SHA256SUMS | sha256sum -c -
# Optional: gh attestation verify "vroot-${TAG}-termux-aarch64.deb" --repo fatakarim/vroot
pkg install -y python && dpkg -i "vroot-${TAG}-termux-aarch64.deb"
```

<details>
<summary><b>Linux ARM64 (<code>.tar.gz</code>, <code>-static-pie</code> musl, 64 KiB aligned) &amp; Build from Source</b></summary>
<br />

**Universal Linux ARM64:**
```bash
TAG="v4.4.1"
BASE="https://github.com/fatakarim/vroot/releases/download/${TAG}"
curl -fsSLO "${BASE}/vroot-${TAG}-linux-aarch64.tar.gz" && curl -fsSLO "${BASE}/SHA256SUMS"
grep "vroot-${TAG}-linux-aarch64.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "vroot-${TAG}-linux-aarch64.tar.gz" && cd "vroot-${TAG}"
```

**Build from Source (`clang` + `make` + `python3`):**
```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
```

</details>

<img src="docs/assets/divider.svg" width="100%" alt="" />

## Execution Modes & Security Boundary

<img src="docs/assets/modes.svg" width="100%" alt="Execution Modes Trade-Off — Fast vs Hardened vs Sandbox vs Strict" />

> **Read [SECURITY.md](SECURITY.md) first:** Default Fast Mode runs in-process for **trusted developer workloads only**. `--sandbox` and `--sandbox-strict` provide **best-effort defense-in-depth confinement** and have **not** been formally audited.

| Mode | Kernel Requirement | Filesystem Isolation | Syscall / Network Filter | Performance Profile |
| :--- | :--- | :--- | :--- | :--- |
| **Fast Mode** *(default)* | Linux `4.14+` | None (in-process virtualizer) | `AUDIT_ARCH_AARCH64` only | Fastest (`~1.08–1.13×` native `stat`, `~1.0×` CPU) |
| **Hardened Fast Mode** (`--hardened`) | Linux `4.14+` | **None** (explicitly warned) | `83` kernel hard-denies (`EPERM`); `--no-net` allows `AF_UNIX` + `AF_NETLINK`(`NETLINK_ROUTE`) only | Fast Mode speed (`~1.1×` native) |
| **Full Sandbox** (`--sandbox`) | Linux `5.9+` (`USER_NOTIF`) / `4.14–5.8` (`ptrace`) | Out-of-process `O_NOFOLLOW` + `ADDFD` / `ptrace` mediation + `--read-only` | `83` hard-denies, `openat2`/`clone3` `ENOSYS`, `socket()` domain/`NETLINK_ROUTE` & `get_robust_list` guards, loopback isolation, `--pids-limit`, `--no-net` | `~18.3×` native `stat` on `USER_NOTIF` (`ptrace` slower on path-heavy ops) |
| **Strict Sandbox** (`--sandbox-strict`) | Same as Full Sandbox | Same as Full Sandbox | **Default-deny cBPF allowlist** (`139` allowed + `33` mediated + `83` hard-denied; unknown → `ENOSYS`; `--sandbox-audit` logs misses) | Nearly identical to `--sandbox` (`~18.9×` native `stat`) |

- **Live Syscall Accounting:** **83** kernel hard-denied syscalls + **33** supervisor-mediated syscalls + **139**-syscall `--sandbox-strict` allowlist + `clone3`, `openat2` & `sendto` inline rules = **258** `--sandbox-strict` BPF syscalls; **272** unique across all `vroot` tables — see [docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md).
- **Safe Defaults (`v4.4.1`):** `-p 8080:80` binds `127.0.0.1:8080` by default (pass `-p 0.0.0.0:8080:80` for LAN); `vrun build` defaults `RUN` steps to `--sandbox`; `vrun run --sandbox --gpu` keeps raw `/dev/kgsl-3d0` and `/dev/mali0` blocked (`-EACCES`); `vswarm init`/`join` and `vrun ui` bind `127.0.0.1` by default (`vrun ui` fails closed on non-loopback `--host` without `--token`); `vcompose` & `vrootd` auto-enable `--idle-freeze` on Android API 31+ for single-TCP-port containers.

<img src="docs/assets/divider.svg" width="100%" alt="" />

## Benchmarks & Verified Platforms

<img src="docs/assets/benchmarks.svg" width="100%" alt="Pinned Syscall Benchmarks — vroot vs Native vs PRoot" />

<img src="docs/assets/matrix.svg" width="100%" alt="Hardware, Kernel, GPU & Verified Workload Matrix" />

<details>
<summary><b>View full 5-run pinned benchmark table (<code>taskset -c 4-7</code> @ 2.40 GHz)</b></summary>
<br />

| Syscall | Native Termux | `vroot v3.0` (Rewritten) | `vroot --no-rewrite` (`SIGSYS`) | Termux PRoot (`ptrace -0`) | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`getuid()`** | `513 ns` `[504–521]` | **`143 ns`** `[141–146]` | `13,427 ns` `[13,060–17,151]` | `292.4 µs` `[223.0–321.8]` | Answered in userspace (no kernel syscall) |
| **`getpid()`** | `519 ns` `[513–521]` | **`841 ns`** `[827–867]` | `15,465 ns` `[13,911–21,651]` | `658 ns` `[651–740]` | Real host `getpid()` + virtual PID 1 remap |
| **`newfstatat`** | `6.86 µs` `[6.61–6.99]` | **`7.79 µs`** `[7.70–7.92]` | `19.57 µs` `[19.11–30.63]` | `384.1 µs` `[367.2–402.6]` | Host `newfstatat` + cached OverlayFS (`1.13×` native, `49.3×` faster than PRoot) |
| **`pipe r+w`** | `2.96 µs` `[2.92–2.99]` | **`3.72 µs`** `[3.71–3.79]` | `2.79 µs` `[2.73–3.63]` | `3.69 µs` `[3.21–3.72]` | Native pass-through (`1.26×` native under rewriter) |

</details>

- **Verified Platforms:** **5 physical Android ARM64 devices** spanning Linux `4.14.186`–`6.12.58` (Snapdragon Adreno 610 & MediaTek Mali-G52/G57, incl. `v4.3.1` full physical pass on `4.19.191` `ptrace` + Mali-G57 MC2), GitHub Actions `ubuntu-24.04-arm` (`Ubuntu 24.04`, `Debian 12`, `Alpine 3.21`, `152k` ASan+UBSan fuzz, `349+` security tests via `make test-security`, `make gate` `6/6`), and headless QEMU ARM64 (`16 KiB` `6.12`, `64 KiB` `6.8`, `5.4`, `4.19`).
- **Verified Workloads:** `alpine:latest` (`apk`), `debian:stable-slim` (`apt-get` + `dpkg`), 3-tier Compose (`postgres:16-alpine` + `redis:alpine` + `nginx:alpine`), `node:alpine`, `python:3-alpine`, `golang:alpine`, `traefik:v3.2`, Termux:X11 GUI, Vulkan Compute (`vulkaninfo` / `llama.cpp-vulkan`), and JVM 21 PaperMC + Geyser/Floodgate.
- See **[docs/COMPATIBILITY_AND_BENCHMARKS.md](docs/COMPATIBILITY_AND_BENCHMARKS.md)** or submit a [Device Compatibility Report](.github/ISSUE_TEMPLATE/device-report.yml).

<img src="docs/assets/divider.svg" width="100%" alt="" />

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

<details>
<summary><b>Key Limitations &amp; Platform Constraints</b></summary>
<br />

- **Security Scope:** Default Fast Mode is not a sandbox; `--sandbox` is best-effort hardening and is not formally audited (see [SECURITY.md](SECURITY.md)).
- **Android Platform Constraints:** Android 12–14+ Phantom Process Killer may terminate idle background processes unless disabled (`vrun doctor` shows the exact ADB setting — or use `vrun wake --idle-freeze` for stateful scale-to-zero); SELinux blocks host `linkat()` on app data, so `vroot` emulates hardlinks via `.vroot_hl/` + `vmeta v3` (preserving `st_nlink > 1` & shared inodes inside containers).
- **Binary Rewriter Edge Cases:** Runtime JITs writing `svc #0` into existing RX pages fall back transparently to `SIGSYS`; self-checksumming binaries should pass `--no-rewrite`.
- **Mini-CRIU v7 & OCI Scope:** Checkpointing supports single-process (`<= 64` threads, `vtid`) and multi-process `MTREE` trees (`<= 16` procs, `vpid`, `socketpair`, `shmanon`), listening/bound sockets + `vwake` held TCP peers, and live GPU VRAM (`--gpu`), requiring compatible kernel `VA_BITS` and matching host page sizes. See **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

</details>

<img src="docs/assets/divider.svg" width="100%" alt="" />

## Documentation & License

| Guide | Contents |
| :--- | :--- |
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | ARM64 ABI, binary rewriter, OverlayFS (`vmeta v3`), Mini-CRIU v7, `--sandbox` internals, source map & constraints |
| **[docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md)** | Live source-generated syscall tables (`vk=130`) & verified workload compatibility board |
| **[docs/COMPATIBILITY_AND_BENCHMARKS.md](docs/COMPATIBILITY_AND_BENCHMARKS.md)** | Device/kernel matrix, tested distros, pinned vs. unpinned benchmarks & `v1.2`–`v4.4.1` history |
| **[docs/POCKET_SERVER.md](docs/POCKET_SERVER.md)** | Homelab Compose stack, Pocket AI `vwake`, `savepoint`/`rewind`, `vrun ui` & `vswarm` LAN migration |
| **[docs/HOTPATH_WORKLOAD_EXPERIMENTS.md](docs/HOTPATH_WORKLOAD_EXPERIMENTS.md)** | `v3.2.0` hot-path optimization measurements (`python`, `node`, `go`) |
| **[docs/ROADMAP.md](docs/ROADMAP.md)** | Completed milestones through `v4.4.1` and upcoming `v4.5.0` R&D backlog |
| **[SECURITY.md](SECURITY.md)** | Threat model, 6 Fortress Gates, `v4.3.1`–`v4.4.1` hardening, `--no-net` & `--gpu` isolation, vulnerability reporting |

<p align="center">
  <sub>Contributions, device reports, and bug reports are welcome — see <a href="CONTRIBUTING.md"><b>CONTRIBUTING.md</b></a> &amp; <a href="CHANGELOG.md"><b>CHANGELOG.md</b></a> · Licensed under <a href="LICENSE"><b>MPL-2.0</b></a></sub>
</p>
