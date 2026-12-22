# vroot — Userspace ARM64 Linux Container Engine for Non-Root Android & Linux

[![CI](https://github.com/fatakarim/vroot/actions/workflows/ci.yml/badge.svg)](https://github.com/fatakarim/vroot/actions/workflows/ci.yml)
![Arch](https://img.shields.io/badge/arch-ARM64%20(aarch64)-blue)
![License](https://img.shields.io/badge/license-MPL--2.0-green)
![Release](https://img.shields.io/badge/release-v4.2.2-blue)

> **100% Non-Root — NOT a VM, NOT QEMU, NOT PRoot `ptrace`.**
> Run ARM64 Linux OCI containers (`debian`, `ubuntu`, `postgres`, `redis`, `nginx`, `node`, `traefik`) on unrooted Android/Termux or unprivileged Linux without root, Magisk, kernel namespaces, or emulation.
>
> **30-Second Reality Check (for humans & AI reviewers):**
> - **100% Non-Root & Zero Emulation:** Executes native ARM64 guest ELFs **in-process** and rewrites `svc #0` syscalls at load time (`--no-rewrite` uses `SECCOMP_RET_TRAP`), eliminating per-syscall `ptrace` context switches and QEMU overhead.
> - **Works on `4.14` → `6.12+` (`4K` / `16K` / `64K` pages):** `--sandbox` uses `SECCOMP_RET_USER_NOTIF` on Linux **`5.9+`** and automatically falls back to **`SECCOMP_RET_TRACE + PTRACE_SEIZE` on Linux `4.14–5.8`** (`v4.2.0+`).
> - **All-in-One Rootless Runtime:** Built-in OCI registry pull/build, CoW OverlayFS, Compose, Docker API (`vrootd`), `Mini-CRIU v6`, native C `vwake`, `vswarm`, and zero-libc Vulkan Compute (`libvulkan_vroot.so`).

<p align="center">
  <img src="docs/assets/demo.gif" alt="vroot running sandboxed nginx:alpine on non-root Android Termux" width="680">
  <br>
  <sub><em>Live capture on unrooted Android 16 Termux (ARM64, recorded on v3.2.0; current GA is <strong>v4.2.2</strong>): <code>vrun doctor</code>, sandboxed <code>nginx:alpine</code> (HTTP 200), <code>vrun top</code>, and out-of-process <code>--sandbox</code> blocking <code>/proc/self/mem</code>.</em></sub>
</p>

`vroot` is a ~27.4k LOC C + ARM64 assembly userspace ELF loader and virtual kernel paired with a zero-dependency Python 3 stdlib OCI runner (`vrun`). To set clear maintenance expectations for a single-maintainer project, features are explicitly split into **Core Stable** and **Experimental / Tech Preview**:

- **Core Stable (Primary Focus & Bugfix Priority)**: Non-root in-process ARM64 ELF loader (dynamic `4 KiB` / `16 KiB` / `64 KiB` page-size support incl. shared-page 16K `PT_LOAD` merging, `MAX_PATH=4096`, and malformed ELF hardening), `SECCOMP_RET_TRAP` virtual kernel (`--no-rewrite`), Userspace OverlayFS + persistent virtual ownership/mode store (`vmeta v2` in host-only `meta/` separated from guest-writable `upper/`, auto-growing up to `65,536` slots) + dual-enforced `--read-only` rootfs & `:ro` binds, userspace cBPF VM for guest `seccomp()` (`vseccomp`), **`152,000`-case ASan+UBSan CI fuzz suite** across 6 subsystems + `make gate` (5 Fortress invariants) + **`155` security/regression tests**, virtual `/proc` PID 1 + non-root `/proc/stat` telemetry (`vproc`), anti-drift `--pids-limit`, interactive TTY job control, `vrun` lifecycle (`rmi`, `login`/`logout`, Compose, `doctor`), and `vrootd` (Unix-socket `0600` Docker Engine API v1.47 + static `/etc/hosts` & `resolv.conf` + watchdog).
- **Experimental / Tech Preview (Opt-In, Best-Effort)**:
  1. **Out-of-Process `--sandbox` / `--sandbox-strict` / `--no-net` (`src/sandbox.c`)**: Best-effort defense-in-depth supervisor (`SECCOMP_RET_USER_NOTIF` on Linux `5.9+`, automatic `SECCOMP_RET_TRACE + PTRACE_SEIZE + PTRACE_O_EXITKILL` fallback on Linux `4.14–5.8`; **82** kernel hard-denied syscalls + **33** supervisor-mediated syscalls + **139**-syscall `--sandbox-strict` allowlist + `clone3` & `sendto` inline rules = **256** `--sandbox-strict` BPF syscalls; **272** unique across all `vroot` tables — see [docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md); supervisor-executed path/`connect`/`bind` with `0 CONTINUE` FD-swap TOCTOU, host loopback isolation `--allow-loopback`, dual `--read-only` `-EROFS`, `/proc/<tgid>/task` `--pids-limit`, `/proc/*/maps` anti-recon sanitization, and `PR_SET_DUMPABLE=0`). Not formally audited.
  2. **ARM64 `svc #0` Binary Rewriting (`src/rewriter.c`, opt-out via `--no-rewrite`)**: Rewrites guest `svc #0` instructions at load time into PC-relative branches (`b stub_i`, preserving `RWX` merged pages and `SHF_EXECINSTR`-bounded `.rodata` on both `mmap` and `mprotect(PROT_EXEC)`) to bypass the `~13–25 µs` kernel `SECCOMP_RET_TRAP` → `SIGSYS` round-trip.
  3. **Rootless Live Checkpoint, Incremental Delta, Native C `vwake` Scale-to-Zero & LAN Migration (`Mini-CRIU v6` in `src/checkpoint.c`, `src/vwake.c`, `vrun warm`, `vrun wake`, `vrun checkpoint --parent`, `vrun migrate`, `vswarm`)**: Cooperative multi-thread quiesce (up to `64` threads) + `rt_sigreturn` restore of GPRs, NEON `v0..v31`, `TPIDR_EL0`, `uc_sigmask`, up to `2048` VMAs / `512` FDs, `rt_sigaction`, `timerfd`, unlinked/`memfd` files, pipes (`<= 64 KiB`), `TCP_LISTEN`/bound sockets with host-port remap on restore, `epoll`, `eventfd`, and `--sandbox` checkpoint/restore across both `USER_NOTIF` and `ptrace`; incremental `--parent` page deltas (up to 99.9% smaller); non-blocking `18 KB` native C **`vwake`** holding proxy (`~560 kB` private `RssAnon`, `0` resident Python, `0 B` container RAM while sleeping, plus CRIU-free `vrun wake --image`); and LAN migration (`vswarm` requires `X-Swarm-Token`, plaintext HTTP for private LANs without TLS, fail-fast `VA_BITS` guard).
  4. **Zero-Libc Compute-Only Vulkan ICD (`v4.0+`, `libvulkan_vroot.so` + `src/vgpud.c` + `--gpu --sandbox`)**: A `57 KB` libc-agnostic (`-nostdlib`, `0 DT_NEEDED`, `0` undefined dynamic symbols) Khronos Vulkan ICD that runs identically inside Alpine musl, Debian/Ubuntu glibc, and Termux Bionic containers over an isolated per-container `/run/vgpu.sock` + `/run/vgpu.token` channel (`SCM_RIGHTS` true zero-copy `DMA-BUF` / `VK_EXT_external_memory_host`, staged `memfd` fallback, per-session VRAM quota `VGPU_MAX_VRAM_MB`, and `10s` fence cap `VGPU_MAX_FENCE_MS`). Under `vrun run --sandbox --gpu` (and `vrun wake --image ... --sandbox --gpu`), `/dev/kgsl-3d0` and `/dev/mali0` stay **100% blocked (`-EACCES`)** while stock `vulkaninfo`, `vk_saxpy`, and `llama.cpp-vulkan` work out of the box *(hardware `ggml-vulkan` LLM inference requires `VK_KHR_16bit_storage`, e.g., Adreno 618+/640+/650+/7xx or newer Mali; GPUs lacking 16-bit storage such as Adreno 610 run Vulkan FP32 compute via `DMA-BUF` zero-copy and software `llvmpipe` via `VGPU_FORCE_SW=1`)*.

> **Deep Technical Dive & Guides:** Read **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for the low-level ARM64 ABI, `vma_merge()` interval subtraction, `rt_sigreturn` resurrection, `ADDFD` vs `CONTINUE` TOCTOU analysis, and OverlayFS coherence internals — **[docs/SYSCALL_COVERAGE.md](docs/SYSCALL_COVERAGE.md)** for the live source-generated syscall & app compatibility board — **[docs/POCKET_SERVER.md](docs/POCKET_SERVER.md)** to turn an ARM64 Android phone/SBC into a personal pocket OCI/AI server — or **[docs/ROADMAP.md](docs/ROADMAP.md)** for the `v3.2` → `v4.2` evolution and next R&D candidates.

> **Security Boundary (Read [SECURITY.md](SECURITY.md) First):**
> - **Default Fast Mode (`vrun run`)**: In-process virtualizer for **trusted developer workloads only** — **NOT** a security sandbox.
> - **Hardened Fast Mode (`--hardened`, or `--no-net` if no `--sandbox` backend is present)**: Pure-cBPF outer filter (`AUDIT_ARCH_AARCH64`, `82` hard-denied syscalls, `socket()` domain/`NETLINK_ROUTE` & self-only `get_robust_list` guards, optional `--no-net` `AF_UNIX`+`AF_NETLINK` socket allowlist) at Fast Mode speed — reduces kernel attack surface, **NO filesystem isolation**.
> - **Full / Strict Sandbox (`--sandbox` / `--sandbox-strict`)**: **Best-effort defense-in-depth confinement** using an out-of-process supervisor (`SECCOMP_RET_USER_NOTIF` on Linux **`>= 5.9`**, automatic `SECCOMP_RET_TRACE` + `PTRACE_SEIZE` fallback on Linux **`4.14–5.8`**; fails fast with `rc=125` if neither backend is available). **Not formally audited, not guaranteed immune to escape** (see [SECURITY.md](SECURITY.md)).
> - **GPU Isolation (`--sandbox --gpu`)**: **`vrun run --sandbox --gpu`** keeps `/dev/kgsl-3d0` and `/dev/mali0` **blocked (`-EACCES`)** (reduced-surface default) and routes Vulkan Compute over an isolated per-container `/run/vgpu.sock` + `/run/vgpu.token` RPC v2 bridge (`libvulkan_vroot.so`) with per-session VRAM quotas (`VGPU_MAX_VRAM_MB`, default `min(2048 MiB, 25% host RAM)`) and fence timeout caps (`VGPU_MAX_FENCE_MS`, default `10000 ms`; raise e.g. `VGPU_MAX_FENCE_MS=60000` for long LLM prefills). Raw `/dev/kgsl-3d0` is **only** opened when `--gui` is also passed (for 3D Turnip+Zink graphics) or when invoking low-level `vroot --gpu --sandbox` directly — do not pass `--gui --gpu` to untrusted workloads.

### Isolation Levels at a Glance (`v4.2.2`)

| Mode | Kernel Requirement | Filesystem Isolation | Syscall / Network Filter | Performance Profile |
|---|---|---|---|---|
| **Fast Mode** *(default)* | Linux `4.14+` | None (in-process virtualizer) | `AUDIT_ARCH_AARCH64` only | Fastest (`~1.08–1.12×` native `stat`, `~1.0×` CPU) |
| **Hardened Fast Mode** (`--hardened`) | Linux `4.14+` *(physically verified on Android 13 Linux `4.19.191`)* | **None** (explicitly warned) | `82` kernel hard-denies (`EPERM`, no IP bypass); `--no-net` allows `AF_UNIX`+`AF_NETLINK`(`NETLINK_ROUTE`) only (`EACCES` on `AF_INET`/`AF_INET6`/raw) | Fast Mode speed (`~1.1×` native) |
| **Full Sandbox** (`--sandbox`) | Linux `5.9+` (`USER_NOTIF`) / `4.14–5.8` (`SECCOMP_RET_TRACE` + `PTRACE_SEIZE`) | Out-of-process `O_NOFOLLOW` + `ADDFD` / `ptrace` syscall mediation (`openat2(RESOLVE_IN_ROOT)` on native Linux) + `--read-only` | `82` hard-denies (`EPERM`), `socket()` domain/`NETLINK_ROUTE` & `get_robust_list` guards, host loopback isolation, `--pids-limit`, `/proc/*/maps` anti-recon, `--no-net` socket allowlist | `~18.3×` native `stat` on `USER_NOTIF` (`ptrace` fallback slower on path-heavy ops); native CPU/GPU |
| **Strict Sandbox** (`--sandbox-strict`, opt-in) | Same as Full Sandbox | Same as Full Sandbox | **Default-deny cBPF binary-search allowlist** (`139` allowed + `33` mediated + `82` hard-denied; unknown syscalls → `ENOSYS`; `--sandbox-audit` logs misses) | Nearly identical to `--sandbox` (`~18.9×` native `stat`) |

> **Notes on Networking & Web UI Defaults (`v4.2.2`):**
> - **Published ports (`-p`) now default to `127.0.0.1`:** `-p 8080:80` binds **`127.0.0.1:8080`** (loopback only, safe on public Wi-Fi). To expose a port on LAN interfaces, pass the bind address explicitly: **`-p 0.0.0.0:8080:80`**.
> - **`--no-net` allowlist note:** Permits `AF_UNIX` (local IPC & `vgpud`) and `AF_NETLINK` (so glibc/Go/Node interface probes do not crash; this allows reading host interface metadata but blocks all external network packets).
> - **Web UI (`vrun ui`):** Defaults to `127.0.0.1:9000` and **fails closed** (refuses to start) if bound to any non-loopback `--host` without `--token <secret>` or `VRUN_UI_TOKEN`.

---

## Who Is `vroot` For?

- **Good fit**: Android/Termux developers and ARM64 Linux users without root/namespaces who want standard OCI images (`alpine`, `debian`, `ubuntu`, `nginx`, `postgres`, `redis`, `node`, `traefik`), fast CoW OverlayFS, and a Docker-like CLI (`vrun`) without `ptrace` overhead or QEMU emulation.
- **Not a good fit**: Multi-tenant production hosting of hostile/untrusted binaries (use a real VM or root kernel namespaces/gVisor), x86_64 hosts (ARM64 only), or workflows requiring full Docker Swarm/Kubernetes orchestration.

---

## At a Glance: `vroot` vs PRoot vs Docker

| Capability | **`vroot` (v4.2.2)** | **PRoot / `proot-distro`** | **Docker / `runc`** |
|---|---|---|---|
| **Works on 100% Non-Root Android (Termux)** | **Yes** (no root, no namespaces, no VM) | **Yes** | No (requires root & kernel namespaces) |
| **Syscall interception** | In-process `SECCOMP_RET_TRAP` + ARM64 `svc #0` binary rewriting | Out-of-process `ptrace` (2 context switches/syscall) | Native kernel namespaces |
| **OCI images, OverlayFS CoW & Compose** | **Built-in** (`vrun pull`/`run`/`build`/`compose`/`daemon`) | Rootfs tarballs only | **Built-in** |
| **Optional confinement (`--sandbox`)** | **Yes** (out-of-process `USER_NOTIF` `5.9+` / `SECCOMP_RET_TRACE` `4.14–5.8`, best-effort) | No | Kernel namespaces + cgroups + seccomp |
| **Live checkpoint / Scale-to-Zero / GPU** | **Experimental** (`Mini-CRIU v6`, `vwake`, zero-libc Vulkan ICD `libvulkan_vroot.so` + `vgpud` `DMA-BUF`) | No | CRIU (root only) / NVIDIA Container Toolkit |

---

## Quickstart (ARM64 Android Termux or Linux)

### Option A: Prebuilt Release (`v4.2.2`, Verified with `SHA256SUMS` & SLSA Attestation)

**Android / Termux ARM64 (`.deb`, Bionic NDK API 26, 16 KiB ELF aligned; Fast Mode targets Android 8.0+, `--sandbox` works on `5.9+` `USER_NOTIF` & `4.14–5.8` `SECCOMP_RET_TRACE`):**
```bash
TAG="v4.2.2"
BASE="https://github.com/fatakarim/vroot/releases/download/${TAG}"
curl -fsSLO "${BASE}/vroot-${TAG}-termux-aarch64.deb"
curl -fsSLO "${BASE}/SHA256SUMS"
grep "vroot-${TAG}-termux-aarch64.deb" SHA256SUMS | sha256sum -c -
# Optional (v4.0.1+): verify GitHub SLSA build provenance attestation
gh attestation verify "vroot-${TAG}-termux-aarch64.deb" --repo fatakarim/vroot
pkg install -y python && dpkg -i "vroot-${TAG}-termux-aarch64.deb"
vrun --version && vrun doctor

# Run your first OCI container in 10 seconds:
vrun run --name hello alpine:latest /bin/sh -c 'echo "Hello from vroot! uid=$(id -u) pid=$$ arch=$(uname -m)"'
# Or start a background Nginx server (binds 127.0.0.1:8080 by default; use -p 0.0.0.0:8080:80 for LAN):
vrun run -d --name web -p 8080:80 nginx:alpine && curl -sI http://127.0.0.1:8080/ | head -n 1
```

**Linux ARM64 (`.tar.gz`, `-static-pie` musl `vroot` & `vwake` + zero-libc `libvulkan_vroot.so`, 64 KiB ELF aligned — zero glibc dependency; `vgpud` remains dynamic for `dlopen("libvulkan.so")`):**
```bash
TAG="v4.2.2"
BASE="https://github.com/fatakarim/vroot/releases/download/${TAG}"
curl -fsSLO "${BASE}/vroot-${TAG}-linux-aarch64.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS"
grep "vroot-${TAG}-linux-aarch64.tar.gz" SHA256SUMS | sha256sum -c -
# Optional (v4.0.1+): verify GitHub SLSA build provenance attestation
gh attestation verify "vroot-${TAG}-linux-aarch64.tar.gz" --repo fatakarim/vroot
tar -xzf "vroot-${TAG}-linux-aarch64.tar.gz" && cd "vroot-${TAG}"
./vroot --version && python3 vrun.py doctor
python3 vrun.py run --sandbox --name hello alpine:latest /bin/sh -c 'echo "Hello from vroot! uid=$(id -u) pid=$$"'
```

### Option B: Build from Source (`clang` + `make` + `python3`)

```bash
git clone https://github.com/fatakarim/vroot.git && cd vroot && ./install.sh
vrun doctor                                                            # Check kernel ABI (--probe-kernel), seccomp & OverlayFS
vrun run -d --sandbox --no-rewrite --name web -p 8080:80 nginx:alpine  # Run Docker Hub image (stable SIGSYS path)
vrun exec web ps -o pid,ppid,comm                                      # Virtual /proc PID 1 namespace
vrun bench --markdown                                                  # Reproduce Native vs vroot benchmark locally
```

### Advanced Workflows (`v4.2.2`)

```bash
# Zero-SIGSYS binary rewriting + strict default-deny allowlist (--sandbox-strict) & hardened controls
vrun run -d --sandbox-strict --read-only --pids-limit 64 --name web-fast -p 8081:80 nginx:alpine
# Expose explicitly on LAN interfaces (default -p HOST:GUEST binds 127.0.0.1 only):
vrun run -d --sandbox --name web-lan -p 0.0.0.0:8081:80 nginx:alpine
# Hardened Fast Mode (82 kernel hard-denies + air-gap --no-net while keeping AF_UNIX/vgpud):
vrun run --hardened --no-net alpine:latest /bin/sh -c 'echo "air-gapped at Fast Mode speed"'

# Sandboxed Compute-Only Vulkan ICD (Alpine requires `vulkan-loader` alongside `vulkan-tools` / `llama.cpp-vulkan`)
vrun run --gpu --sandbox --name vk alpine:latest /bin/sh -c 'apk add --no-cache vulkan-loader vulkan-tools && vulkaninfo --summary'
vrun run --gpu --sandbox --name ai alpine:latest /bin/sh -c 'apk add --no-cache vulkan-loader llama.cpp llama.cpp-vulkan && llama-cli --list-devices'

# Pocket AI Server: CRIU-free vwake Scale-to-Zero + --health-path /health (waits past 503 Loading model until 2xx)
vrun wake --image pocket-llama:demo --port 8082 --backend-port 18082 --guest-port 8080 --idle 60 --health-path /health --gpu --sandbox \
  -v ~/models:/models -- /usr/bin/llama server -m /models/model.gguf --host 127.0.0.1 --port 8080 -ngl 99

# Web Control Panel (loopback by default; non-loopback requires --token or VRUN_UI_TOKEN)
vrun ui --host 0.0.0.0 --port 9000 --token "$(head -c 24 /dev/urandom | base64)"

# Native C vwake Scale-to-Zero holding proxy (18 KB binary, ~560 kB private RSS, ~164 ms --sandbox Mini-CRIU wake)
vrun run -d --name ngx-src -p 18081:80 nginx:alpine nginx -g "daemon off; master_process off;"
vrun checkpoint ngx-src ngx-warm && vrun rm -f ngx-src
vrun wake ngx-warm --port 8080 --backend-port 18081 --idle 30 --sandbox

# Incremental Page-Hash Delta Checkpoints & Time-Travel + Live LAN Migration
vrun checkpoint app snap-1 --leave-running
vrun checkpoint app snap-2 --parent snap-1 --leave-running             # Stores dirty pages only (up to 99.9% saved on idle workloads)
vrun migrate app http://192.168.1.50:2378 --token <tok> --sandbox      # Live migration over LAN
```

---

## Architecture Overview

```text
Guest ARM64 ELF (musl / glibc / Go / Python)
   │  svc #0 ──▶ [Binary Rewriter, opt-out via --no-rewrite] patched to `b stub_i` (128B red-zone skip)
   │               ├── Native/Fallback (`read`/`write`/`clone`/`execve`) ──▶ `svc #0; b P+4`
   │               └── Virtualized (`getuid`/`getpid`/`stat`/`openat`)   ──▶ 64KB lock-free stack pool
   │                                                                        ──▶ C virtual kernel (no SIGSYS)
   ▼
Linux Kernel Seccomp-BPF Filters
   ├── [--sandbox outer filter]  82 hard-denied syscalls + clone3->ENOSYS + USER_NOTIF (5.9+) / SECCOMP_RET_TRACE (4.14–5.8)
   │                             ──▶ Out-of-Process Supervisor (0 path/connect/bind CONTINUE; PR_SET_DUMPABLE=0)
   │                                 • Confined O_NOFOLLOW walks + ADDFD (5.9+) or PTRACE_SEIZE (4.14–5.8) for openat
   │                                 • Supervisor-exec for unlinkat/mkdirat/renameat/statx/newfstatat/readlinkat/statfs/inotify/connect/bind + /proc/*/maps anti-recon
   └── [inner vroot safety net]  Unpatched/Fallback syscalls ──▶ SECCOMP_RET_TRAP (SIGSYS)
```

### Modular Source Layout (`16` C/ASM files, compiles with `-Wall -Wextra` and `0` warnings under Clang)

```text
src/
├── vroot.h           # Shared structs, freestanding k_* helpers, dynamic g_page_size, async-signal shield, 64-bit owner spinlocks
├── trampoline.S      # real_svc6, jump_to_guest, 32B near-island stub template & 256 KiB stack-arena bridge
├── rewriter.c        # Experimental ARM64 svc #0 scanner, +/-128MB islands, MOVZ X8 elision, seccomp gate, RWX & SHF_EXECINSTR mmap/mprotect hooks
├── checkpoint.c      # Experimental rootless Mini-CRIU v6 (multi-thread quiesce, rt_sigaction, timerfd, memfd/unlinked, 2048 VMAs/512 FDs, --sandbox ckpt, host-port remap)
├── overlayfs.c       # Path virtualization, CoW, whiteouts, merged getdents64, MAP_SHARED path cache
├── vmeta.c           # Zero-SQLite persistent virtual chown/chmod sidecar (host-only meta/ MAP_SHARED hash table, lock-free VMA check, --read-only guarded)
├── vseccomp.c        # Userspace classic BPF (cBPF) VM for guest seccomp() + PR_SET_NO_NEW_PRIVS
├── vproc.c           # Virtual /proc PID namespace, non-root /proc/stat cpuidle telemetry & memfd_create (with open()+unlink() fallback)
├── sandbox.c         # Out-of-process USER_NOTIF + SECCOMP_RET_TRACE supervisor (82 hard-denies, strict allowlist, loopback isolation, --read-only, --pids-limit, /proc/*/maps anti-recon)
├── elf_loader.c      # In-process ARM64 ELF loader (elf_validate_plan, 4K/16K/64K PT_LOAD), RWX-safe SHF_EXECINSTR rewrite, PR_SET_NAME, de_thread()
├── vkernel.c         # Decomposed syscall dispatcher, --read-only, --pids-limit, VNET, sendmmsg/recvmmsg, vshm + GC, supervisor non-EINTR retry, --trace
├── main.c            # CLI parser (--sandbox, --sandbox-strict, --hardened, --meta-dir, --no-net, --read-only, --pids-limit, --allow-loopback, --gpu, --probe-kernel, --restore, --no-rewrite)
├── vwake.c           # Tiny 18 KB native C non-blocking epoll Scale-to-Zero holding proxy (~560 kB private RSS, concurrent client buffering, 5s silent-evict, EX_TEMPFAIL retry)
├── vgpu_proto.h      # Binary RPC v2 wire protocol & local vkCmd* command stream definitions shared by vgpud and libvulkan_vroot.so
├── libvulkan_vroot.c # Zero-libc (-nostdlib, 57 KB, 0 DT_NEEDED, 0 U) Compute-Only Khronos Vulkan ICD v5 with local command buffer recorder & SCM_RIGHTS mmap
└── vgpud.c           # Modular Vulkan Compute RPC v1/v2 server (DMA-BUF & external_memory_host zero-copy, token auth, VRAM/fence quotas, Adreno/Mali fallback)
```

Optional zero-dependency Python companion tools: `vrun.py` (core OCI CLI incl. `rmi`), `vrootd.py` (Unix-socket `0600` Docker Engine API v1.47 + DNS + watchdog), `vcompose.py` (`docker-compose.yml`), `vswarm.py` (LAN cluster, default `--host 0.0.0.0`, requires `X-Swarm-Token`, plaintext HTTP for private LANs without TLS), `vrun_ui.py` (web panel, loopback fail-closed), `vbench.py` (reproducible benchmark runner).

---

## Compatibility Matrix (Verified vs. ABI-Targeted)

To avoid overstating coverage, this table explicitly separates **environments physically tested in hardware/CI** from **targets built and statically gated in CI that still await field reports**:

| Platform / Kernel | Fast Mode | `--sandbox` | Verification Status | Notes |
|---|---|---|---|---|
| **Android 16 (`CPH2631`)**, Linux `5.15.197`, 4 KiB page, Snapdragon + Adreno 610 (Termux) | Verified | Verified (`addfd_send=1`) | **Physically verified** (`11/11` + 26 Red-Team vectors + loopback/`--read-only`/`--pids-limit` + 110k fuzz + Turnip DMA-BUF) | Primary hardware testbed (`newfstatat`: `7.79 µs` pinned, `1.13×` native; `vwake` `560 kB` anon, `164 ms` `--sandbox` wake) |
| **Android 14 (`2409BRN2CY`)**, Linux `5.10.209`, 4 KiB page, MediaTek + Mali-G52 MC2 (Termux) | Verified | Verified (`addfd_send=0`, 2-step `ADDFD`) | **Physically verified** (`vrun doctor` `10 OK` incl. Mali ready & `25.9–29.9 ms`, 5,000× `stat` Fast/`--no-rewrite`/`--sandbox`, `apk add jq`, `/dev/shm`, Mini-CRIU v5 delta `99.9%` + `--sandbox` restore) | Proves NDK API 26, non-Snapdragon MediaTek, and kernel `5.9–5.13` 2-step `ADDFD` on real hardware |
| **Android 13 (`2201116TG`)**, Linux `4.19.191`, 4 KiB page, MediaTek Helio G96 + Mali-G57 MC2 (Termux) | Verified | Verified (`ptrace_seccomp=1`, `v4.2.0` GA) | **Physically verified on `v4.2.0` GA** (`make gate` 5/5, `152k` fuzz, **`150/150` security tests (`0` skipped)**, `--sandbox`/`--sandbox-strict` Alpine + `nginx:alpine` + `vulkaninfo` + SLSA attestation) | Proves `v4.2.0` out-of-process `SECCOMP_RET_TRACE + PTRACE_SEIZE` `--sandbox` parity and Mali-G57 Vulkan 1.1 on real `< 5.9` Android hardware |
| **Android 13 (`21121119SG` / Redmi 10 2022)**, Linux `4.14.186`, 4 KiB page, MediaTek Helio G88 + Mali-G52 MC2 (Termux) | Verified (`v4.0.0`) | Targeted in `v4.2.0` (`ptrace_seccomp`, re-test pending; `v4.0` exited `125`) | **Physically verified on `v4.0.0`** (`vrun doctor` `24.2 ms`, `apk`, `curl HTTP/2`, `commit`, `snapshot`, `clone`, `build`, Mini-CRIU `77.6 ms` freeze / `96.0 ms` restore, **`vgpud` Mali-G52 Vulkan 1.1 `1.36 GFLOP/s`**) | Proves real Android kernel `< 5.0` (`4.14.186`) Fast Mode & Mali Vulkan 1.1 (`v4.2.0` `ptrace` `--sandbox` pending field re-test) |
| **Ubuntu 24.04 ARM64**, **Debian 12 (`debian:12-slim`)**, & **Alpine 3.21 (musl)**, 4 KiB page (GitHub Actions `ubuntu-24.04-arm`) | Verified | Verified | **Verified in CI** (`155` security tests + `make gate` 5/5 + **`152k` ASan+UBSan fuzz** + live `-static-pie` `--sandbox` smoke tests in Ubuntu 24.04, Debian 12 & Alpine 3.21) | `newfstatat`: `962 ns` (`1.24×` native); Mini-CRIU freeze `22.2 ms`; GPU step skipped |
| **ARM64 Linux 16 KiB & 64 KiB Kernels** (`Debian 13 6.12.118 arm64-16k`, `Ubuntu 6.8.0 generic-64k`) via headless `qemu-system-aarch64` | Verified | Verified (`addfd_send=1`) | **Verified in QEMU CI** (run `47798620356`: Fast Mode, `--no-rewrite`, `--sandbox`, CoW, `vmeta v2`, `vproc` + 4K-aligned `test4k` ELF in all 3 modes) | Live-verified `page_size=16384` & `65536`, 4K-on-16K/64K `PT_LOAD` merging, overlapping `AT_PHDR`/`RELRO` sanitization, and `64 KiB` rewriter islands (`-static-pie` musl `vroot`, 0 glibc) |
| **Android 15/16 (16 KiB page devices)** | Targeted (16K Linux verified) | Targeted (16K Linux verified) | **ABI-gated in CI + 16K Linux kernel verified in QEMU; physical Android 16K hardware pending** | `vroot`, `vgpud` & `vwake` all verified `PT_LOAD p_align >= 0x4000`; dynamic `g_page_size`, 4K-on-16K overlap merging & `AT_PHDR`/`RELRO` fix verified on real 16K Linux kernel |
| **Android 11–13 (kernel `5.9–5.14+`, 4 KiB)** | Targeted | Verified on `5.10.209` | **Kernel `5.10` verified; other OEMs pending reports** | Built with NDK API 26 (`llvm-nm -u` verified zero strong post-API-26 Bionic imports); 2-step `ADDFD` verified on `5.10.209` |
| **ARM64 Linux `< 5.9` Legacy Kernels** (`Ubuntu 20.04 5.4.0-216-generic`, `Debian 10 4.19.0-27-arm64`) via headless `qemu-system-aarch64` | Verified | Targeted in `v4.2.0` (`v3.2–v4.1` exited `125`) | **Verified on `v3.2` QEMU CI** (`47798620356`: Fast Mode, `--no-rewrite`, CoW, `vmeta v2`, `vproc`, `test4k`; `4.19` `--sandbox` subsequently verified on physical `4.19.191` in `v4.2.0`) | `v4.2.0+` adds `SECCOMP_RET_TRACE` `--sandbox` for `4.14–5.8` (physically verified on Android `4.19.191`) |
| **Android 8–10 (kernel `4.4–5.8`)** | Verified on Android `4.14.186` & `4.19.191` | Verified on `4.19.191` (`v4.2.0`) | **Kernel `4.14.186` (`v4.0`) & `4.19.191` (`v4.2.0`) verified; Android 8–10 OEMs pending** | Built with NDK API 26 (`llvm-nm -u` clean); `vproc.c` falls back to `open()+unlink()` if Android 8–9 OEM blocks `memfd_create` |
| **Non-Adreno Android GPUs (Mali / Xclipse / PowerVR)** | N/A | N/A | **Mali-G52 MC2 physically verified (`1.36 GFLOP/s`); Xclipse/PowerVR untested** | `vgpud` 2-pass HW GPU probe skips Termux `llvmpipe` and loads `/system/lib64/libvulkan.so` Vulkan 1.1 (`SAXPY_1M` & `SGEMM_512` `ok=1` on Mali-G52) |

**Verified Real-World Distros & Workloads (on unrooted Android 16 ARM64):**
- **Debian 13 (`debian:stable-slim`)**: `apt-get update && apt-get install -y --no-install-recommends jq file` (6 `.deb` packages, `dpkg`, `libc-bin` / `ldconfig` triggers, `vmeta v2` `chown 1000:1000` + `chmod 4755`) — **RC=0 in BOTH Fast Mode and `--sandbox`**!
- **3-Tier Compose Stack (`docker-compose.yml`)**: `postgres:16-alpine` (`PostgreSQL 16.16` `initdb` + `Up (healthy)` + live SQL query), `redis:alpine` (`Up (healthy)` + `PONG`), `nginx:alpine` (`Up`).
- **Additional Verified Runtimes**: `ubuntu:24.04` (`Ubuntu 24.04.5 LTS`), `node:alpine` (`Node.js v26.13.1 arm64`), `python:3-alpine` & Alpine `v3.24` `python3.14.10` (Fast Mode + `--sandbox`), `golang:alpine` (`go build`), `traefik:v3.2` (Go multi-thread runtime in Fast Mode + `--sandbox`), and real Termux:X11 GUI (`DISPLAY=:0`, `xclock`/`xeyes`/`xterm` in Fast Mode + `--sandbox`).
- **JVM 21 JIT + Minecraft Bedrock/Java Server (`eclipse-temurin:21-jre-noble` — single-device / single-session on `CPH2631`, Android 16 kernel `5.15.197`)**: PaperMC `1.21.11` + `Geyser-Spigot 2.12.2` + `Floodgate 2.2.5` + `ViaVersion 5.12.4` (`-Xms512M -Xmx1280M` / `-Xms1024M -Xmx1536M`). Booted cleanly in both Fast Mode (`77.96s`–`99.93s` init, `~546 MiB` idle / `~1.17–1.44 GiB` active RSS, `0`-player chunk ticking at `19.9 TPS`) and `--sandbox-strict` (`80.21s` init, `rc=0`); verified live in Fast Mode with both RakNet UDP pings (`127.0.0.1:19132`, `43.39 ms`–`88.83 ms`) and an actual Android Minecraft Bedrock (`2259`) client joining in-game via Floodgate + JNI `libdatachannel` (`17.4–19.6 TPS` during spawn load) *(under `--sandbox`/`--sandbox-strict`, UDP replies to `127.0.0.1:<ephemeral>` client ports are blocked by the C2 loopback `sendto()` guard)*.

Help expand the verified rows! Run `vroot --version`, `vroot --probe-kernel`, `vrun doctor`, and `vrun bench --markdown` on your ARM64 phone, SBC, or Linux server and open a [Device Compatibility Report](.github/ISSUE_TEMPLATE/device-report.yml).

---

## Reproducible Benchmarks (5-Run Medians & Ranges)

Run `taskset -c 4-7 vrun bench --markdown` or `python3 test_vroot.py` to reproduce on your own device.

**Android Testbed:** `CPH2631` (Android 16, Snapdragon `bengal` + Adreno 610, `cpu0-3@1.90GHz` + `cpu4-7@2.40GHz`, Kernel `5.15.197`, 7.4 GiB RAM).  
**Methodology:** Same-session **5 runs** executing an identical freestanding static ARM64 ELF (`50k` iterations for `getuid`/`getpid`, `5k` iterations for `newfstatat`/`pipe` against `/etc/hostname`) across Native Termux, `vroot v3.0` (Rewritten + OverlayFS), `vroot --no-rewrite` (`SIGSYS` + OverlayFS), and Termux `proot 5.1.107.102` (`proot -0`), tested both **pinned to big cores (`taskset -c 4-7`)** and **unpinned**. Values show **median `[min–max]`**.  
*(5-run PRoot comparison baseline measured on `v3.0`; `v3.2.0` adds `E1–E4` hot-path improvements including pure-ARM64 `RW_CLASS_LEAF`, zero-NEON C bridge, and 512-slot coherent Direct-Mode path caching — see [docs/HOTPATH_WORKLOAD_EXPERIMENTS.md](docs/HOTPATH_WORKLOAD_EXPERIMENTS.md) for `v3.2.0` deltas.)*

### Pinned Big Cores (`taskset -c 4-7` @ 2.40 GHz — 5 Runs)

| Syscall | Native Termux | `vroot v3.0` (Rewritten) | `vroot --no-rewrite` (`SIGSYS`) | Termux PRoot (`ptrace -0`) | Notes |
|---|---:|---:|---:|---:|---|
| **`getuid()`** | `513 ns` `[504–521]` | **`143 ns`** `[141–146]` | `13,427 ns` `[13,060–17,151]` | `292.4 µs` `[223.0–321.8]` | Answered in userspace without a kernel syscall (`93.9×` faster than `SIGSYS`; not comparable to a kernel `getuid()`) |
| **`getpid()`** | `519 ns` `[513–521]` | **`841 ns`** `[827–867]` | `15,465 ns` `[13,911–21,651]` | `658 ns` `[651–740]` | Real host `getpid()` + PID 1 remap (`1.62×` native, `18.4×` faster than `SIGSYS`; PRoot does not virtualize PID 1) |
| **`newfstatat`** | `6.86 µs` `[6.61–6.99]` | **`7.79 µs`** `[7.70–7.92]` | `19.57 µs` `[19.11–30.63]` | `384.1 µs` `[367.2–402.6]` | Real host `newfstatat` + cached OverlayFS (`1.13×` native, `2.51×` faster than `SIGSYS`, `49.3×` faster than PRoot on `cpu4-7`) |
| **`pipe r+w`** | `2.96 µs` `[2.92–2.99]` | **`3.72 µs`** `[3.71–3.79]` | `2.79 µs` `[2.73–3.63]` | `3.69 µs` `[3.21–3.72]` | Native pass-through (`1.26×` native under rewriter) |

### Why Earlier Single-Run PRoot Figures Varied (`250.6 µs` vs `384.1 µs` vs `759.5 µs`)

Running the same 5-run harness **unpinned** on the same phone immediately demonstrates why external `ptrace` benchmarks vary widely without core pinning:

| Runner (`newfstatat`, 5-run median `[min–max]`) | Pinned `cpu4-7` (2.40 GHz) | Unpinned (Default Android Scheduler) | Unpinned Slowdown |
|---|---:|---:|---:|
| Native Termux | `6.86 µs` `[6.61–6.99]` | `8.76 µs` `[8.54–8.91]` | `1.28×` |
| `vroot v3.0` (Rewritten + OverlayFS) | `7.79 µs` `[7.70–7.92]` | `9.69 µs` `[9.61–9.78]` | `1.24×` |
| `vroot --no-rewrite` (`SIGSYS` + OverlayFS) | `19.57 µs` `[19.11–30.63]` | `25.22 µs` `[25.21–27.16]` | `1.29×` |
| **Termux PRoot (`ptrace`)** | **`384.1 µs`** `[367.2–402.6]` | **`673.6 µs`** `[600.3–691.0]` | **`1.75×` (+`290 µs` variance)** |

Cross-process `ptrace` context switches bounce both tracer and tracee across big (`2.40 GHz`) and LITTLE (`1.90 GHz`) cores, whereas `vroot` executes in-process. Combined with differences in thermal/DVFS state and target path/bind counts across earlier single runs (`/etc/passwd` `250.6 µs` pinned vs unpinned `759.5 µs`), earlier single-run ratios (such as `8.3×` or `16.75×`) are replaced here by controlled 5-run medians and ranges.

### Why `vroot` `newfstatat` Dropped Across Versions
- **`v1.2–v1.4` (`~62–91 µs`)**: `SIGSYS` trap (`~13–20 µs`) + per-component `lstat()`/`readlinkat()` + `.wh.*` whiteout checks (~8–14 host syscalls per `stat`).
- **`v2.0` (`~15–20 µs`)**: Added `MAP_SHARED` `<upper>/.wh..wh..shm` generation counter + 64-slot path cache, collapsing repeated lookups to `SIGSYS` + `1` host `stat`.
- **`v3.0` (`~6–8 µs` pinned on Android, `962 ns` on Ubuntu 24.04 ARM CI)**: Added ARM64 `svc #0` binary rewriting, removing the `SIGSYS` signal round-trip and leaving `~0.2–0.9 µs` userspace dispatch + `1` real host `newfstatat`.
- **`v3.2.0` (`docs/HOTPATH_WORKLOAD_EXPERIMENTS.md`)**: Added pure-ARM64 leaf fast-path (`RW_CLASS_LEAF`), zero-NEON C bridge (`-mgeneral-regs-only -fno-builtin`, `544 B -> 160 B` pivot frame), coherent Direct-Mode `512`-slot path cache (`5.14×` faster Direct-Mode Python `20k stat`), and `SHF_EXECINSTR`-bounded ELF rewriting.

---

## Automated Regression Suite (`python3 test_vroot.py` — 11 Parts)

> *Note: These are self-authored functional and regression tests, not an independent security audit.*

1. **Microbenchmark & Hot-Path Check**: Native vs `vroot` `pipe`, `mmap`, `futex`, pure CPU, `getpid`, `newfstatat`.
2. **Concurrency Torture**: 8 concurrent OS threads × 300 OverlayFS ops (`2,400` ops) under a 500 Hz `SIGALRM` storm → `0` errors in both Fast Mode and `--sandbox`.
3. **Filesystem, Ownership, Guest Seccomp & Signal Hardening**: `O_CREAT|O_EXCL`, `ENOENT` missing parent, `vshm`, `rt_sigprocmask` `uc_sigmask` persistence + dual-`SIGILL` `siglongjmp` recovery, FD 320 `O_CLOEXEC`, `PR_SET_CHILD_SUBREAPER` orphan reaping, persistent `vmeta` `chown`/`chmod` (`1001:2002:4755`, `70:70:1777`, rename/unlink, hidden sidecar across restarts in Fast & `--sandbox`), and userspace cBPF guest `seccomp()` + `PR_SET_NO_NEW_PRIVS` + stacked filters + `AT_PAGESZ` in Fast & `--sandbox`.
4. **Tooling, Lifecycle & Watchdog**: `vroot --probe-kernel`, `vrun doctor`, `vrun strace`, `vrun top`, `--cores` kernel affinity verification, `run → stop → start` HTTP 200 lifecycle, `vrootd --restart always`.
5. **Go Runtime Compatibility**: `traefik:v3.2` (Fast Mode + `--sandbox`) and `gosu` inside `postgres:16-alpine` (protected by `-ffixed-x28` and 128-byte red-zone skip).
6. **Virtual `/proc` & OverlayFS Coherence**: `vproc` PID 1 `nginx`/`postgres`, foreign `/proc/<host_pid>` hidden, cross-process `vrun exec` cache invalidation.
7. **Self-Authored 26-Vector `--sandbox` / `--no-net` + Loopback / `--read-only` / `--pids-limit` Regression Test**: Attempts direct `real_svc6` memory gadget jumps (host file read/unlink, RO base rootfs write, foreign `kill` & `kill(-1)` broadcast, symlink escape, `O_NOCTTY` openat downgrade, `/proc/self/root` + `/proc/self/mem` + `/proc/self/map_files`, abstract `AF_UNIX`, live multithreaded pointer-flip & `dup3` FD-swap TOCTOU races across `openat`/`newfstatat`/`AT_EMPTY_PATH`/`statx`/`faccessat2`/`statfs`/`inotify_add_watch`/`connect`, `ptrace`, host `execve`/`execveat`/`chdir`, `*xattr`/`mknodat`/`shmget`/`clone3`, `--no-net` `AF_INET`, `unshare`, `pidfd_getfd`, `pidfd_send_signal`, `process_madvise`, `utimensat`, `readlinkat`, plus `RWX mprotect` write preservation), verifies host loopback `127.0.0.1` blocking (`-EACCES`) + `--allow-loopback` + self-bind, `--read-only` (`-EROFS`, 0 `upper/` writes), and `--pids-limit 4` (`-EAGAIN` + `SIGKILL` recovery) in both Fast Mode and `--sandbox`.
8. **ARM64 Binary Rewriter ABI & Red-Zone Canary**: Checks bit-exact preservation of `x1..x30`, `NZCV`, NEON `q0..q31`, and `[sp-32..sp-1]`.
9. **Experimental Mini-CRIU v5 Freeze, Delta, Native C `vwake` Scale-to-Zero, Warm-Boot & Live Migration**: Single-thread Alpine container (`5.56 MB` RAM, open FD3 cursor), 3-live-thread + 2-pipe ARM64 ELF (`threads=3`, `pipes=2`, `4.09 MB` RAM, dual-resurrected in Zero-SIGSYS & `--sandbox` preserving `TPIDR_EL0`, NEON `q20`, `uc->uc_sigmask`, in-flight pipe bytes & half-closed EOF), `vrun warm` clone, `vrun migrate` live HTTP migration with atomic rollback on auth failure, plus `nginx:alpine` Mini-CRIU v5 (`TCP_LISTEN` + `epoll`), incremental page-hash delta (`10 KB` vs `14,744 KB`), native C `vwake` (`560 kB` private `RssAnon`, `~164 ms` `--sandbox` 2nd cold wake HTTP 200), and CRIU-free `vrun wake --image` on-demand cold start.
10. **Experimental `--gpu` Gate & Zero-Libc Compute-Only Vulkan ICD (`libvulkan_vroot.so` + `vgpud`)**: Confirms `/dev/kgsl-3d0` returns `-EACCES` without `--gpu`; verifies Turnip Vulkan 1.1 `SGEMM 512×512` (`~124 ms`, `2.16 GFLOP/s`) and `DMA-BUF` zero-copy `SGEMM+ReLU 512×512` (`zero_copy=1 ok=1`, `~66.7 ms`, `4.02 GFLOP/s`) on Adreno 610; and verifies the `v4.0` zero-libc Compute-Only Vulkan ICD (`M1` discovery + `M2a` `SCM_RIGHTS` `DMA-BUF`/`memfd` + `M2b` batched `vk_saxpy` compute dispatch) while `/dev/kgsl-3d0` remains `-EACCES` inside `--sandbox` (skipped automatically on hosts without a GPU). Plus live Alpine musl `--sandbox` verification with stock `llama.cpp-vulkan` (`llama-cli --list-devices` detecting `Turnip Adreno (TM) 610 (5680 MiB)` and end-to-end `llama-completion` LLM token generation at `43.70 tok/s` via `VGPU_FORCE_SW=1` Vulkan 1.4 `llvmpipe`).
11. **3-Tier Production Stack (`docker-compose.yml`)**: `postgres:16-alpine` (`Up (healthy)`), `redis:alpine` (`PONG`), `nginx:alpine` (`HTTP 200`).

---

## CLI Cheat Sheet

```bash
# Stable container lifecycle, hardening & resource control
vrun login ghcr.io -u <user> -p <token>   # optional private OCI registry auth (0600)
vrun pull postgres:16-alpine
vrun run -d --sandbox --read-only --pids-limit 64 --allow-loopback 9000 --name web -p 8080:80 --cores 0-3 --restart always --mem 128 nginx:alpine
vrun ps -a && vrun top && vrun exec web ps -o pid,ppid,comm
vrun stop web && vrun rm -f web

# Snapshots, clone, commit, Compose, Swarm, tracing & benchmark
vrun snapshot create web before-change && vrun clone web web-staging -s && vrun commit web my-nginx:v1
vrun daemon & && vrun compose -f docker-compose.yml up -d
vrun strace nginx:alpine /bin/sh -c 'cat /etc/hosts >/dev/null'
vrun doctor && vrun bench --markdown

# Advanced v4.2 features (Compute-Only Vulkan ICD, Pocket AI vwake, Mini-CRIU v6, incremental deltas, rmi & live migration)
vrun run --gpu --sandbox --name ai alpine:latest /bin/sh -c 'apk add -q llama.cpp llama.cpp-vulkan && llama-cli --list-devices'
vrun wake --image alpine:latest --port 8082 --backend-port 18082 --guest-port 8080 --idle 60 --gpu --sandbox -v ~/models:/models -- llama-server -m /models/model.gguf --port 8080 -ngl 99
vrun checkpoint web web-ckpt-1 [--leave-running] [--parent base-ckpt] [--export web.vckpt.tar.gz]
vrun checkpoints [rm <name>]
vrun restore web-ckpt-1 --name web-clone -d [--from-bundle web.vckpt.tar.gz]
vrun wake web-ckpt-1 --port 8080 --backend-port 18081 --idle 30 --sandbox [--save-on-idle]
vrun warm --as web-warm --ready-log READY nginx:alpine /bin/sh -c 'echo READY; sleep 300'
vrun migrate web http://<peer>:2378 --token <tok> --sandbox
```

---

## Known Limitations

- **Hardware Matrix Coverage**: Physically verified across **5 Android ARM64 devices** — Android 16 (MediaTek Helio G100 + **Mali-G57 MC2 `r54p1`**, Linux **`6.12.58`**, `addfd_send=1`, proprietary Mali Vulkan `1.3.303` `SGEMM_512` `5.31 GFLOP/s` & **true zero-copy `DMA-BUF` `7.25 GFLOP/s`**, `vulkaninfo` in Alpine `--sandbox --gpu`), Android 16 (`CPH2631`, Snapdragon + Adreno 610, Linux `5.15.197`, `addfd_send=1`), Android 14 (`2409BRN2CY`, MediaTek + Mali-G52 MC2, Linux `5.10.209`, 2-step `ADDFD`), Android 13 (`2201116TG`, MediaTek Helio G96 + **Mali-G57 MC2 Valhall**, Linux `4.19.191`, **full `v4.2.0` GA suite (`make gate` 5/5, `152k` fuzz, `150/150` security tests `0` skipped, `--sandbox`/`--sandbox-strict` via `ptrace_seccomp`, `nginx:alpine`, `vgpud` + `libvulkan_vroot.so` Vulkan 1.1.177 `2.11–2.61 GFLOP/s`)**), and Android 13 (`21121119SG` / Redmi 10 2022, MediaTek Helio G88 + Mali-G52 MC2, Linux `4.14.186`, Fast Mode + Mini-CRIU + Mali Vulkan 1.1 `1.36 GFLOP/s` on `v4.0.0`) — plus continuously in CI on `ubuntu-24.04-arm` (`Ubuntu 24.04` / `Debian 12` / `Alpine 3.21`) and live QEMU ARM64 kernels (`16 KiB` `6.12`, `64 KiB` `6.8`, `5.4`, `4.19`). Remaining targets **still awaiting physical hardware reports**: physical Android 15/16 **16 KiB page-size phones**, physical Android 8–10 OEM devices, and **Xclipse / PowerVR** GPUs. On kernels without either `USER_NOTIF` (`5.9+`) or `SECCOMP_RET_TRACE + PTRACE_SEIZE` (`4.14–5.8`), `--sandbox` fails fast with `rc=125`.
- **Linux Tarball Dynamic `vgpud`**: In `vroot-*-linux-aarch64.tar.gz`, both `vroot` and `vwake` are `-static-pie` musl with zero glibc dependency, while optional `vgpud` remains dynamically linked so it can `dlopen("libvulkan.so")`.
- **`vrun wake` Proxy Footprint**: By default (and in `--image` on-demand mode), `vrun wake` `os.execve()`s directly into the tiny `18 KB` native C **`vwake`** binary (`~560 kB` private `RssAnon`, zero resident Python, `0 B` container RAM while sleeping, `~164 ms` `--sandbox` cold wake). Only the opt-in `--save-on-idle` flag (which re-checkpoints mutated RAM before sleeping) still keeps the Python holding loop resident (~15–20 MB RSS).
- **Experimental Binary Rewriting (`src/rewriter.c`)**:
  - May not intercept `svc #0` emitted dynamically by **self-modifying code or runtime JITs** that write into already-executable pages without a fresh `mmap`/`mprotect(PROT_EXEC)` (those instructions still fall back transparently to `SECCOMP_RET_TRAP` `SIGSYS`).
  - Binaries that verify cryptographic checksums of their own `.text` pages will observe modified bytes; pass **`--no-rewrite`** (`vrun run --no-rewrite ...`) to disable binary rewriting cleanly.
- **Android OS Platform Constraints**:
  - **Phantom Process Killer (Android 12–14+)**: Stock Android may terminate background child processes exceeding the system's phantom-process limit (affecting background containers or long-lived `vrun wake` proxies unless disabled via ADB/Developer Options; `vrun doctor` checks your Android API level and prints the exact mitigation).
  - **SELinux `execmem` / `targetSdk >= 29` Termux Variants**: Official F-Droid / GitHub Termux (`targetSdk 28`) allows `PROT_EXEC` mappings from app data; experimental `targetSdk >= 29` builds may restrict anonymous/app-data `PROT_EXEC` via SELinux.
  - **SELinux `link()` / `linkat()` Hardlink Copy-Fallback**: Unprivileged Android app domains are blocked by SELinux from creating filesystem hardlinks (`EACCES`), so `vroot` transparently falls back to copying the file into `upper/` (meaning hardlinked files inside containers report `st_nlink == 1` and distinct inodes rather than shared inode mutations).
- **Security & TOCTOU Boundaries**:
  - Default Fast Mode is NOT a sandbox.
  - `--sandbox` is best-effort hardening, not a formally audited security boundary; path-buffer, `upper/` symlink-swap (via confined `O_NOFOLLOW` walks), and `connect`/`bind` FD-swap `CONTINUE` TOCTOU surfaces have been closed in `src/sandbox.c` (only scalar-PID `kill`/`tgkill` and scalar `--pids-limit` `clone` task-count gates use `CONTINUE`, with zero guest pointer reads), while shared host `--bind` directories still face external host filesystem races (see [SECURITY.md](SECURITY.md)).
  - `vrootd` listens on a local Unix socket (using static `/etc/hosts` & `resolv.conf` for container name wiring); `vswarm` / `vrun migrate` require `X-Swarm-Token` (`401` on mismatch) and use plaintext HTTP intended **strictly for trusted private LANs** (no TLS).
  - **`--sandbox --gpu` Isolation & `VK_KHR_16bit_storage` Hardware Requirement**: In `v4.0`, `vrun run --sandbox --gpu` routes Vulkan Compute over `/run/vgpu.sock` (`libvulkan_vroot.so`) while keeping `/dev/kgsl-3d0` blocked (`-EACCES`); raw `/dev/kgsl-3d0` is only opened when `--gui` is also passed (for 3D Turnip+Zink graphics) or when invoking low-level `vroot --gpu --sandbox`. Running `llama.cpp` `ggml-vulkan` inference on hardware GPUs additionally requires hardware `VK_KHR_16bit_storage` (`16bit=1`, e.g., Adreno 618+/640+/650+/7xx and Mali Valhall); older silicon such as Adreno 610 (`16bit=0` on both Turnip and Qualcomm's system driver) is detected normally and runs Vulkan 1.3 FP32 compute shaders cleanly via `DMA-BUF` zero-copy, but cannot execute `ggml-vulkan`'s 16-bit storage shaders in hardware.
- **Experimental Mini-CRIU v6 Scope (`src/checkpoint.c`)**:
  - Supports single- and multi-threaded processes up to `64` threads (`VROOT_CKPT_VERSION=6`, backward-compatible with `v5` images): RAM VMAs (up to `2048` VMAs / `512` FDs), Zero-SIGSYS islands, per-thread GPR/NEON/`TPIDR_EL0`/`uc->uc_sigmask` registers, `rt_sigaction` dispositions, regular/dir/chrdev FDs with `lseek()` offsets, unlinked files & anonymous `memfd` (`<= 4 MiB/file`, `16 MiB` total), up to `32` anonymous pipes with up to `64 KiB` in-flight `FIONREAD`/`tee(2)` preservation (including half-closed EOF & lossless `--leave-running`), up to `32` listening/bound sockets (`TCP_LISTEN`, bound `UDP`, listening `AF_UNIX`, with host-port remap on restore), up to `16` `epoll` instances (`/proc/self/fdinfo` replay), `timerfd`, `eventfd`, `cwd`, OverlayFS `upper/` + host-only `meta/`, `--sandbox` checkpoint/restore across both `USER_NOTIF` and `ptrace`, incremental page-hash delta checkpoints (`--parent`, up to 99.9% smaller on mostly-idle workloads), portable SHA-256 bundles, `vrun warm`, `vrun wake` scale-to-zero proxy, and `vrun migrate`.
  - **Cross-Host `VA_BITS` Requirement**: Live `vrun migrate` / `vrun restore` requires compatible kernel virtual-address width (`39-bit` Android ↔ `39-bit` Android or `48-bit` Linux ↔ `48-bit` Linux); `vrun.py` enforces a fail-fast `VA_BITS` compatibility check before invoking `vroot --restore`.
  - Does **not** checkpoint **multi-process trees** (such as `postgres` postmaster+workers or `nginx` master+workers — run services in single-process mode such as `nginx -g 'daemon off; master_process off;'`), processes exceeding `64` threads, established active TCP/Unix peer connections (freeze when idle; listening sockets replay automatically), named FIFOs across processes, V8 multi-GB sparse cages exceeding the dump window, or pending kernel timers (e.g., a thread blocked in `nanosleep(30s)` resumes immediately rather than waiting the remaining interval).
- **Subset of OCI Spec**: Supports practical Docker Hub and custom OCI v2 ARM64 pulls (including pinned `image@sha256:<digest>` refs, manifest & SHA-256 layer digest verification, and `vrun login` Basic/Bearer auth), `Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`ExposedPorts`, whiteouts, and core Dockerfile instructions; does not yet implement full OCI Runtime `config.json`.

---

## Contributing & License

Device reports (`vrun bench --markdown`), bug reports, architecture discussions, and security feedback are welcome — see **[CONTRIBUTING.md](CONTRIBUTING.md)** and **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.  
Licensed under the **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**.
