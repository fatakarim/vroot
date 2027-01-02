<p align="center">
  <a href="../README.md"><b><code>← README</code></b></a> ·
  <a href="ARCHITECTURE.md"><code>Architecture</code></a> ·
  <a href="SYSCALL_COVERAGE.md"><code>Syscalls</code></a> ·
  <b><code>Benchmarks</code></b> ·
  <a href="POCKET_SERVER.md"><code>Pocket Server</code></a> ·
  <a href="ROADMAP.md"><code>Roadmap</code></a>
</p>

<img src="assets/divider.svg" width="100%" alt="" />

# Compatibility Matrix & Benchmarks (`v4.4.2`)

This document tracks the hardware/OS verification matrix, tested real-world workloads, and reproducible 5-run benchmark methodology for `vroot`. For architectural background and security boundaries, see [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](../SECURITY.md).

---

## 1. Compatibility Matrix & Architecture Boundary (Verified vs. ABI-Targeted)

Two execution distinctions matter across the table below:
- **Sandbox Path (`>= 5.9` vs `< 5.9`):** On Linux `5.9+`, `--sandbox` uses `SECCOMP_RET_USER_NOTIF` (`0%` `ptrace` overhead). On Linux `4.14–5.8`, `--sandbox` falls back automatically to a **cBPF-filtered `SECCOMP_RET_TRACE + PTRACE_SEIZE` supervisor** (`PTRACE_O_EXITKILL` + `64 KiB` guarded scratch pool) so only mediated syscalls trap to `ptrace`.
- **Guest ABI vs Host Binary Targets:** Guest containers are **100% free of Android Bionic assumptions** (running stock Alpine musl, Debian/Ubuntu glibc, or static ARM64 ELFs unmodified). On the host side, Termux packages target Android Bionic NDK API 26 (`16 KiB` aligned, 0 strong post-API-26 Bionic imports), whereas `libvulkan_vroot.so` (`0 DT_NEEDED` / `0 UND`) and Universal Linux `vroot`/`vwake` release tarballs (`-static-pie` musl) are completely free of Bionic.

To avoid overstating coverage, this table explicitly separates **environments physically tested in hardware/CI** from **targets built and statically gated in CI that still await field reports**:

| Platform / Kernel | Fast Mode | `--sandbox` | Verification Status | Notes |
|---|---|---|---|---|
| **Android 16 (MediaTek Helio G100 + Mali-G57 MC2 `r54p1`)**, Linux `6.12.58` (Termux) | Verified | Verified (`addfd_send=1`) | **Physically verified** (proprietary Mali Vulkan `1.3.303` `SGEMM_512` `5.31 GFLOP/s` & true zero-copy `DMA-BUF` `7.25 GFLOP/s`, `vulkaninfo` in Alpine `--sandbox --gpu`) | Proves modern `6.12` Android kernel & proprietary Mali `DMA-BUF` zero-copy |
| **Android 16 (`CPH2631`)**, Linux `5.15.197`, 4 KiB page, Snapdragon + Adreno 610 (Termux) | Verified | Verified (`addfd_send=1`) | **Physically verified (`v4.4.0`)** (`make gate` 6/6, `152k` fuzz, `make oracle` `0` drift lintas 6 mode, `343` security tests `w/ 1 Android SELinux hardlink skip`, `make test-419` `14/14`, Turnip DMA-BUF) | Primary hardware testbed (`newfstatat`: `7.79 µs` pinned, `1.13×` native; `vwake` `560 kB` anon, `164 ms` `--sandbox` wake) |
| **Android 14 (`2409BRN2CY`)**, Linux `5.10.209`, 4 KiB page, MediaTek + Mali-G52 MC2 (Termux) | Verified | Verified (`addfd_send=0`, 2-step `ADDFD`) | **Physically verified** (`vrun doctor` `10 OK` incl. Mali ready & `25.9–29.9 ms`, 5,000× `stat` Fast/`--no-rewrite`/`--sandbox`, `apk add jq`, `/dev/shm`, Mini-CRIU v5 delta `99.9%` + `--sandbox` restore) | Proves NDK API 26, non-Snapdragon MediaTek, and kernel `5.9–5.13` 2-step `ADDFD` on real hardware |
| **Android 13 (`2201116TG`)**, Linux `4.19.191`, 4 KiB page, MediaTek Helio G96 + Mali-G57 MC2 (Termux) | Verified | Verified (`ptrace_seccomp=1`, `v4.4.0`) | **Physically verified (`v4.4.0`)** (`make oracle` `0` drift across 5 `< 5.9` modes, `test_storage_dedup_compact` `10/10` (`4.87 MiB` peak `store+tmp` w/ `VROOT_TEST_COMPACT=1`), `make gate` **6/6**, `make fuzz` `6/6` `152k`, Mali-G57 Path 3) | Proves `< 5.9` `ptrace` parity, sub-`5 MiB` compact testing, & Mali-G57 Vulkan (`2.11–2.61 GFLOP/s`) on real hardware |
| **Android 13 (`21121119SG` / Redmi 10 2022)**, Linux `4.14.186`, 4 KiB page, MediaTek Helio G88 + Mali-G52 MC2 (Termux) | Verified (`v4.0.0`) | Targeted in `v4.2.0+` (`ptrace_seccomp`, re-test pending; `v4.0` exited `125`) | **Physically verified on `v4.0.0`** (`vrun doctor` `24.2 ms`, `apk`, `curl HTTP/2`, `commit`, `snapshot`, `clone`, `build`, Mini-CRIU `77.6 ms` freeze / `96.0 ms` restore, **`vgpud` Mali-G52 Vulkan 1.1 `1.36 GFLOP/s`**) | Proves real Android kernel `< 5.0` (`4.14.186`) Fast Mode & Mali Vulkan 1.1 (`v4.2.0+` `ptrace` `--sandbox` pending field re-test) |
| **Ubuntu 24.04 ARM64**, **Debian 12 (`debian:12-slim`)**, & **Alpine 3.21 (musl)**, 4 KiB page (GitHub Actions `ubuntu-24.04-arm`) | Verified | Verified | **Verified in CI** (`369+` security tests via `make test-security` + `make gate` **6/6** + **`152k` ASan+UBSan fuzz** + live `-static-pie` `--sandbox` smoke tests in Ubuntu 24.04, Debian 12 & Alpine 3.21) | `newfstatat`: `962 ns` (`1.24×` native); Mini-CRIU freeze `22.2 ms`; GPU step skipped |
| **ARM64 Linux 16 KiB & 64 KiB Kernels** (`Debian 13 6.12.118 arm64-16k`, `Ubuntu 6.8.0 generic-64k`) via headless `qemu-system-aarch64` | Verified | Verified (`addfd_send=1`) | **Verified in QEMU CI** (run `47798620356`: Fast Mode, `--no-rewrite`, `--sandbox`, CoW, `vmeta v2`, `vproc` + 4K-aligned `test4k` ELF in all 3 modes) | Live-verified `page_size=16384` & `65536`, 4K-on-16K/64K `PT_LOAD` merging, overlapping `AT_PHDR`/`RELRO` sanitization, and `64 KiB` rewriter islands (`-static-pie` musl `vroot`, 0 glibc) |
| **Android 15/16 (16 KiB page devices)** | Targeted (16K Linux verified) | Targeted (16K Linux verified) | **ABI-gated in CI + 16K Linux kernel verified in QEMU; physical Android 16K hardware pending** | `vroot`, `vgpud` & `vwake` all verified `PT_LOAD p_align >= 0x4000`; dynamic `g_page_size`, 4K-on-16K overlap merging & `AT_PHDR`/`RELRO` fix verified on real 16K Linux kernel |
| **Android 11–13 (kernel `5.9–5.14+`, 4 KiB)** | Targeted | Verified on `5.10.209` | **Kernel `5.10` verified; other OEMs pending reports** | Built with NDK API 26 (`llvm-nm -u` verified zero strong post-API-26 Bionic imports); 2-step `ADDFD` verified on `5.10.209` |
| **ARM64 Linux `< 5.9` Legacy Kernels** (`Ubuntu 20.04 5.4.0-216-generic`, `Debian 10 4.19.0-27-arm64`) via headless `qemu-system-aarch64` | Verified | Targeted in `v4.2.0` (`v3.2–v4.1` exited `125`) | **Verified on `v3.2` QEMU CI** (`47798620356`: Fast Mode, `--no-rewrite`, CoW, `vmeta v2`, `vproc`, `test4k`; `4.19` `--sandbox` subsequently verified on physical `4.19.191` in `v4.2.0`) | `v4.2.0+` adds `SECCOMP_RET_TRACE` `--sandbox` for `4.14–5.8` (physically verified on Android `4.19.191`) |
| **Android 8–10 (kernel `4.4–5.8`)** | Verified on Android `4.14.186` & `4.19.191` | Verified on `4.19.191` (`v4.2.0`) | **Kernel `4.14.186` (`v4.0`) & `4.19.191` (`v4.2.0`) verified; Android 8–10 OEMs pending** | Built with NDK API 26 (`llvm-nm -u` clean); `vproc.c` falls back to `open()+unlink()` if Android 8–9 OEM blocks `memfd_create` |
| **Non-Adreno Android GPUs (Mali / Xclipse / PowerVR)** | N/A | N/A | **Mali-G52 MC2 & Mali-G57 MC2 physically verified; Xclipse/PowerVR untested** | `vgpud` 2-pass HW GPU probe skips Termux `llvmpipe` and loads `/system/lib64/libvulkan.so` Vulkan 1.1/1.3 (`SAXPY_1M` & `SGEMM_512` `ok=1` on Mali-G52/G57) |

---

## 2. Verified Real-World Distros & Workloads (Unrooted Android 16 ARM64)

- **Debian 13 (`debian:stable-slim`)**: `apt-get update && apt-get install -y --no-install-recommends jq file` (6 `.deb` packages, `dpkg`, `libc-bin` / `ldconfig` triggers, `vmeta v2` `chown 1000:1000` + `chmod 4755`) — **RC=0 in BOTH Fast Mode and `--sandbox`**!
- **3-Tier Compose Stack (`docker-compose.yml`)**: `postgres:16-alpine` (`PostgreSQL 16.16` `initdb` + `Up (healthy)` + live SQL query), `redis:alpine` (`Up (healthy)` + `PONG`), `nginx:alpine` (`Up`).
- **Additional Verified Runtimes**: `ubuntu:24.04` (`Ubuntu 24.04.5 LTS`), `node:alpine` (`Node.js v26.13.1 arm64`), `python:3-alpine` & Alpine `v3.24` `python3.14.10` (Fast Mode + `--sandbox`), `golang:alpine` (`go build`), `traefik:v3.2` (Go multi-thread runtime in Fast Mode + `--sandbox`), and real Termux:X11 GUI (`DISPLAY=:0`, `xclock`/`xeyes`/`xterm` in Fast Mode + `--sandbox`).
- **JVM 21 JIT + Minecraft Bedrock/Java Server (`eclipse-temurin:21-jre-noble` — single-device / single-session on `CPH2631`, Android 16 kernel `5.15.197`)**: PaperMC `1.21.11` + `Geyser-Spigot 2.12.2` + `Floodgate 2.2.5` + `ViaVersion 5.12.4` (`-Xms512M -Xmx1280M` / `-Xms1024M -Xmx1536M`). Booted cleanly in both Fast Mode (`77.96s`–`99.93s` init, `~546 MiB` idle / `~1.17–1.44 GiB` active RSS, `0`-player chunk ticking at `19.9 TPS`) and `--sandbox-strict` (`80.21s` init, `rc=0`); verified live in Fast Mode with both RakNet UDP pings (`127.0.0.1:19132`, `43.39 ms`–`88.83 ms`) and an actual Android Minecraft Bedrock (`2259`) client joining in-game via Floodgate + JNI `libdatachannel` (`17.4–19.6 TPS` during spawn load) *(under `--sandbox`/`--sandbox-strict`, UDP replies to `127.0.0.1:<ephemeral>` client ports are blocked by the loopback `sendto()` guard)*.

Help expand the verified rows! Run `vroot --version`, `vroot --probe-kernel`, `vrun doctor`, and `vrun bench --markdown` on your ARM64 phone, SBC, or Linux server and open a [Device Compatibility Report](../.github/ISSUE_TEMPLATE/device-report.yml).

---

## 3. Reproducible Benchmarks (5-Run Medians & Ranges)

Run `taskset -c 4-7 vrun bench --markdown` or `python3 test_vroot.py` to reproduce on your own device.

**Android Testbed:** `CPH2631` (Android 16, Snapdragon `bengal` + Adreno 610, `cpu0-3@1.90GHz` + `cpu4-7@2.40GHz`, Kernel `5.15.197`, 7.4 GiB RAM).  
**Methodology:** Same-session **5 runs** executing an identical freestanding static ARM64 ELF (`50k` iterations for `getuid`/`getpid`, `5k` iterations for `newfstatat`/`pipe` against `/etc/hostname`) across Native Termux, `vroot v3.0` (Rewritten + OverlayFS), `vroot --no-rewrite` (`SIGSYS` + OverlayFS), and Termux `proot 5.1.107.102` (`proot -0`), tested both **pinned to big cores (`taskset -c 4-7`)** and **unpinned**. Values show **median `[min–max]`**.  
*(5-run PRoot comparison baseline measured on `v3.0`; `v3.2.0` adds `E1–E4` hot-path improvements including pure-ARM64 `RW_CLASS_LEAF`, zero-NEON C bridge, and 512-slot coherent Direct-Mode path caching — see [HOTPATH_WORKLOAD_EXPERIMENTS.md](HOTPATH_WORKLOAD_EXPERIMENTS.md) for `v3.2.0` deltas.)*

### Pinned Big Cores (`taskset -c 4-7` @ 2.40 GHz — 5 Runs)

*(On `v4.3.2`, relative efficiency vs Native remains preserved — e.g., `1.00×` Pure CPU, `~1.48–1.70×` `getpid`, `~1.46–1.69×` `newfstatat` depending on thermal state — while the controlled cold-CPU 5-run baseline below is retained for fair cross-version comparison.)*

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
- **`v3.2.0` ([HOTPATH_WORKLOAD_EXPERIMENTS.md](HOTPATH_WORKLOAD_EXPERIMENTS.md))**: Added pure-ARM64 leaf fast-path (`RW_CLASS_LEAF`), zero-NEON C bridge (`-mgeneral-regs-only -fno-builtin`, `544 B -> 160 B` pivot frame), coherent Direct-Mode `512`-slot path cache (`5.14×` faster Direct-Mode Python `20k stat`), and `SHF_EXECINSTR`-bounded ELF rewriting.

### Pre-`5.9` `--sandbox-strict` (`ptrace`) Optimization — Xiaomi `2201116TG` (`Linux 4.19.191`, PR #46)

5-run interleaved median across identical cold-start `cpu6/7` (`scaling_max_freq = 1860000` before & after, 60 s cool-down) comparing `main` (`9e1594c`) vs PR #46 (`upper_fd` generation-versioned `sup_ro_cache` + `ptrace` `openat` wiring, single-task zero-rewrite `PTRACE_CONT` `openat`, cBPF `mprotect`/`munmap` disjoint-range fast-path, `vk_finish_open_resolved()` redundant `ovl_lstat_exists` removal, and `O(1)` `pt_task_find()`):

| Workload (`--sandbox-strict`, `ptrace`) | `main` (`9e1594c`, Pinned `cpu6-7`) | PR #46 (Pinned `cpu6-7`) | Pinned Speedup | PR #46 Unpinned | Unpinned Speedup |
|---|---:|---:|---:|---:|---:|
| **`mmap + mprotect + munmap`** (`1k`) | `79.11 µs` | **`7.03 µs`** | **`11.25×` (`-91.1%`)** (`2.59×` native) | **`7.02 µs`** | **`16.93×` (`-94.1%`)** (`2.68×` native) |
| **`openat` upperfile read** (`2k`) | `359.56 µs` | **`70.60 µs`** | **`5.09×` (`-80.4%`)** | **`108.84 µs`** | **`4.55×` (`-78.0%`)** |
| **`openat` rootfs read** (`2k`) | `207.58 µs` | **`58.56 µs`** | **`3.54×` (`-71.8%`)** | **`146.09 µs`** | **`2.49×` (`-59.8%`)** |
| **`newfstatat` upperfile** (`2k`) | `96.38 µs` | **`73.74 µs`** | **`1.31×` (`-23.5%`)** | **`119.51 µs`** | **`1.37×` (`-26.7%`)** |
| **`mixed_io`** (`stat_ro + open_ro + open_up + mm_prot_unmap`) | `767.08 µs` | **`241.39 µs`** | **`3.18×` (`-68.5%`)** | **`281.15 µs`** | **`3.91×` (`-74.4%`)** |
| **`newfstatat` / `faccessat` rootfs** (`2k`) | `60.97` / `45.69 µs` | `66.90` / `58.21 µs` | `0.91×` / `0.78×` (within `ptrace` wakeup jitter) | `95.28` / `97.13 µs` | `0.88×` / `0.80×` (within `ptrace` wakeup jitter) |
