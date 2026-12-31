<p align="center">
  <a href="../README.md"><b><code>← README</code></b></a> ·
  <a href="ARCHITECTURE.md"><code>Architecture</code></a> ·
  <a href="SYSCALL_COVERAGE.md"><code>Syscalls</code></a> ·
  <a href="COMPATIBILITY_AND_BENCHMARKS.md"><code>Benchmarks</code></a> ·
  <b><code>Hotpath Exp</code></b> ·
  <a href="ROADMAP.md"><code>Roadmap</code></a>
</p>

<img src="assets/divider.svg" width="100%" alt="" />

# `vroot` Hot-Path Optimization & Workload Bug-Hunt Log

**Device:** `CPH2631` (Android 16, Snapdragon `bengal`, `cpu0-3@1.90GHz` + `cpu4-7@2.40GHz`, Linux `5.15.197`, 4 KiB page)  
**Toolchain:** Android Termux `clang` (`-O2 -fno-stack-protector -ffixed-x28 -Wall -Wextra -Wl,-z,max-page-size=16384`)  
**Methodology:** All microbenchmarks and heavy workloads below are pinned to the 4 big cores (`taskset -c 4-7` @ `2.40 GHz`) unless noted, using fresh temporary `--upper` directories per run so `.pyc` / CoW artifacts never pollute subsequent measurements.

---

## 1. Baseline Measurements (Commit `0e3c930`)

### 1.1 `vbench.py --json` (Pinned `taskset -c 4-7`, Direct Mode without `--upper`)

| Metric | Native Termux | `vroot` Zero-SIGSYS | `vroot --no-rewrite` (`SIGSYS`) | Notes |
|---|---:|---:|---:|---|
| Hot-Path `pipe` r/w | `2943 ns/op` | `3754 ns/op` | `3717 ns/op` | Rewriter keeps `read`/`write` native via `MOVZ X8` elision |
| Hot-Path `mmap+munmap` | `3237 ns/op` | `4788 ns/op` | `4756 ns/op` | Bridge passes `!(prot & PROT_EXEC)` in fast ASM check |
| Hot-Path `futex` wake | `891 ns/op` | `1019 ns/op` | `993 ns/op` | Native |
| Hot-Path pure CPU (20M) | `167 ms` | `149 ms` | `149 ms` | Parity |
| Zero-SIGSYS `getpid` (PID 1) | `525 ns/op` | **`943 ns/op`** | `18233 ns/op` | `+418 ns` bridge + `9.5 KB` C frame + 384B NEON save/restore |
| Zero-SIGSYS `stat` | `8373 ns/op` | `9086 ns/op` | `27123 ns/op` | Direct mode (`g_ovl_shm == NULL`, path cache inactive) |
| MT Torture (8 thr, 2400 ops) | — | `1630 ms` (`0` err, `729` SIGALRM) | — | Clean |

### 1.2 Real Container Workloads (Pinned `taskset -c 4-7`, Clean Per-Run `--upper`)

| Workload | Direct Zero-SIGSYS | Upper Zero-SIGSYS | Upper `--no-rewrite` | Key Bottleneck / Observation |
|---|---:|---:|---:|---|
| **`python:3-alpine`** `20k` `getpid+getuid` | `38.0 ms` | `37.9 ms` | `864.0 ms` | Rewriter `22.8×` faster than `SIGSYS` |
| **`python:3-alpine`** `20k` `os.stat("/etc/os-release")` | **`1402.7 ms`** | **`284.3 ms`** | `828.0 ms` | Direct mode was **4.9× slower** than `--upper` (`g_pcache` disabled when `g_ovl_shm == NULL`) |
| **`python:3-alpine`** `5k` `open+read(16)+close` | `945.7 ms` | `631.0 ms` | `1026.3 ms` | Uncached/C-bridge + `resolve_path()` per op |
| **`python:3-alpine`** cold startup (compiles `.pyc`) | — | `2815.2 ms` | `2973.9 ms` | Rewriter faster on cold start (earlier `3.3s vs 0.68s` was `.pyc` reuse artifact caught via `cProfile`!) |
| **`python:3-alpine`** warm startup (`.pyc` in `upper`) | — | `640.7 ms` | `630.7 ms` | Startup includes `libpython` + `.so` scanning |
| **`node:alpine`** (`141 MB` binary) `-e` hello | — | `218.9 ms` | `173.2 ms` | `+45.7 ms` scanning 141 MB `.text` (`node` executable) |
| **`node:alpine`** `5k` `fs.statSync` + startup | — | `stat=136 ms` | `stat=227 ms` | Steady-state stat `1.67×` faster under Zero-SIGSYS |
| **`golang:alpine`** `go 1.27.4 build` | — | `23213.4 ms` | `21799.7 ms` | `+1413.7 ms` startup/ELF rewrite across dozens of ~20 MB Go toolchain sub-processes |

---

## 2. Workload Bugs Uncovered & Fixed

### Bug #1 — Inverted `get_dirfd_guest_path()` Check Broke `fchmod` / `fchown` / `fchownat(AT_EMPTY_PATH)`
- **Symptom:** `tar -xpf` inside `debian:stable-slim` and Python `os.fchown()`/`os.fchmod()` silently dropped non-root `uid:gid` and `04755` setuid bits (`0:0:755` instead of `1000:1000:4755` / `1234:5678:04755`).
- **Root Cause:** `get_dirfd_guest_path()` (`src/overlayfs.c`) returns `1` on success and `0` on failure, but `__NR_fchmod`, `__NR_fchownat` (`AT_EMPTY_PATH`), and `__NR_fchown` in `src/vkernel.c` checked `if (get_dirfd_guest_path(...) == 0)`.
- **Fix (`src/vkernel.c`):** Changed all three checks to `if (get_dirfd_guest_path(...) != 0)` (truthy).
- **Verified:** Debian `tar -xpf` -> `1000:1000:4755`, Python `os.fchown`+`os.fchmod` -> `1234:5678:0o4755`.

### Bug #2 — `/dev/shm` Bypassed `--upper` OverlayFS CoW Isolation and Failed Under `--sandbox`
- **Symptom:** Writing `/dev/shm/shm_cow_probe` under `--pid1 --upper <dir>` bypassed `upper/` and wrote directly into `<rootfs>/tmp/shm_cow_probe` (`HOST_LOWER_LEAK=True`), mutating shared base images and failing with `-EACCES` under `--sandbox`.
- **Root Cause:** `guest_to_host()` (`src/overlayfs.c`) hardcoded `/dev/shm` -> `g_rootfs + "/tmp"`, bypassing `--upper`, `--bind`, and `resolve_path()` CoW logic.
- **Fix (`src/overlayfs.c`):** Aliased `/dev/shm[/...]` -> `/tmp[/...]` inside `guest_to_host()` and `resolve_path()` (preserving `/dev/shm/..` safety).
- **Verified:** `/dev/shm/shm_cow_probe` succeeds (`rc=0`, `leak=False`) in **both** Fast Mode (`--upper`) and `--sandbox`.

### Bug #3 — `linkat` Fallback Copy Lost POSIX Mode (Termux `umask 0077`) & `vmeta` Ownership/Mode
- **Symptom:** Running `chown 1001:1002 && chmod 2755 && ln src dst` on `ubuntu:24.04` produced `0:0:700` on the linked file `dst`.
- **Root Cause:** On Android SELinux (`linkat` -> `EACCES`), the regular-file copy fallback passed `(st.st_mode & 0777) | 0600` to `openat(O_CREAT)`, which host `umask 0077` masked to `0700`; neither native hardlinks nor the copy fallback copied `vmeta` `uid`/`gid`/`mode` metadata from `src` to `dst`.
- **Fix (`src/vkernel.c`):** Resolved `g1` for the source path, added `fchmod(dfd, fmode)` on the fallback copy before close, and propagated `vmeta` owner + mode bits from `g1` to `g2` whenever `linkat` succeeds.
- **Verified:** Ubuntu `mv` + `ln` -> `1001:1002:2755` on both `new_u2` and `new_u3`.

### Bug #4 — `--sandbox` Broke `libxcb`/`libX11` `DISPLAY=:0` Fallback on Bind-Mounted `/tmp/.X11-unix/X0`
- **Symptom:** Running real X11 apps (`xdpyinfo`, `xeyes`, `xclock`, `xterm`) inside `vrun run --gui --sandbox` (`DISPLAY=:0`, `/tmp/.X11-unix` bind-mounted from Termux:X11) failed immediately with `connect(AF_UNIX@abstract) -> -EACCES` (`Can't open display: :0`), whereas `DISPLAY=/tmp/.X11-unix/X0` succeeded.
- **Root Cause:** Disassembling `libxcb.so` (`xcb_connect_to_display_with_auth_info`) confirmed X11 probes abstract socket `@/tmp/.X11-unix/X0` first and **only** falls back to filesystem `/tmp/.X11-unix/X0` when `connect()` fails with `ENOENT` or `ECONNREFUSED` (`0x6f`), aborting immediately on `EACCES`.
- **Fix (`src/sandbox.c`):** Kept all abstract `AF_UNIX` (`sun_path[0] == '\0'`) strictly blocked (`bind()` still returns `-EACCES`), but returned `-ECONNREFUSED` for `connect(AF_UNIX@abstract)` (matching an isolated Linux network namespace) and suppressed noisy non-debug `[vroot-sandbox BLOCKED]` logs specifically on `@/tmp/.X11-unix/X*` probes.
- **Verified:** Real GUI `vrun run --gui --sandbox` on Termux:X11 (`DISPLAY=:0`) mapped live `xclock` (`0x120000a`), `xeyes`, and `xterm` (`X.Org 21.1.99`) with zero stderr block noise; Red-Team Vector 23 confirms `-ECONNREFUSED` and 0 host bytes transferred.

### Bug #5 — `--sandbox` `kill()` / `tgkill()` Returned `-EPERM` & Spammed `BLOCKED` on Dead/Reaped Child PIDs
- **Symptom:** Routine shell cleanup (`kill $XP 2>/dev/null || true` after child `$XP` exited) in `--sandbox` triggered `[vroot-sandbox BLOCKED] pid=... kill("pid=... sig=15") -> -EACCES` and returned `-EPERM` instead of `-ESRCH`.
- **Root Cause:** `sup_pid_in_sandbox()` returned `0` when `/proc/<pid>/stat` did not exist (`ENOENT`), conflating already-reaped sandbox children with live foreign host processes.
- **Fix (`src/sandbox.c`):** Added `sup_signal_deny()`: when an unverified target (`target > 1 || target < -1`, never `-1` or `1`) fails `kill(chk_id, 0)` with `ESRCH`, return `-ESRCH` cleanly without false `BLOCKED` logs; live foreign PIDs, `pid <= 1`, and `kill(-1)` still log `[vroot-sandbox BLOCKED]` and return `-EPERM`.
- **Verified:** `kill $XC` after `wait $XC` exits silently with `ESRCH`; Red-Team Vectors 4 (`kill(hpid)`) & 22 (`kill(-1)`, `kill(1)`) remain `-EPERM`.

### Bug #6 — Python `3.14` Frozen Module Crash (`libpython3.14.so` Merged `R+E` `.rodata` Rewritten)
- **Symptom:** Running `python3` (`3.14.10`, Alpine `v3.24`) under default Zero-SIGSYS mode crashed on startup (`ImportError: Frozen object named 'site' is invalid`), while `--no-rewrite` succeeded (`123`).
- **Root Cause:** `readelf` confirmed `libpython3.14.so.1.0` merges `.init`, `.plt`, `.text`, `.fini`, **`.rodata` (`0x2c0600..0x3ca015`)**, and `.eh_frame` into a single `R E` `PT_LOAD`, containing literal bytes `0xd4000001` at `0x32ec18` inside `.rodata` (`_Py_M__site` frozen bytecode). `rewrite_mapped_exec()` (`src/rewriter.c`) scanned the whole `PF_X` `PT_LOAD`, corrupting frozen bytecode.
- **Fix (`src/rewriter.c`, `src/elf_loader.c`):** Added `rw_rewrite_elf_shdr_exec()` to intersect mapped ELF ranges strictly with `SHF_EXECINSTR | SHF_ALLOC` sections via `pread64()` (chunked `32` headers up to `4096` sections, never touching `.rodata`, falling back to `PF_X` `PT_LOAD` only for section-stripped ELFs), and removed the 128-section cap in `src/elf_loader.c`.
- **Verified:** Alpine `3.24` `python3.14.10` passes in both Fast Mode (`PY314_FAST_OK`) and `--sandbox` (`PY314_SBX_OK`), plus merged `R+E` `0xd4000001` `.rodata` canary test in `[5/11]`.

### Bug #7 — Port Forwarding Broken Across `vrun stop` -> `vrun start` (`Orphan Child Process`)
- **Symptom:** Container with child server (`nc -l -p 8080`) and `-p 18081:8080` succeeded before `stop`, but failed after `vrun stop` -> `vrun start` (`nc: bind: Address in use` / `CURL_NC_ERR`).
- **Root Cause:** `cmd_stop()` (`vrun.py`) exited its wait loop as soon as `PID 1` died on `SIGTERM`, skipping `SIGKILL` for surviving child/grandchild processes still bound to the mapped host port.
- **Fix (`vrun.py`):** Added `_collect_container_pids()` (full `/proc` descendant tree before signal + exact container `upper`/`ckpt.ctl` match) and updated `cmd_stop()` to signal and wait on the **entire** tree, sending `SIGKILL` cleanly to any survivor before returning.
- **Verified:** `vt-nc-fix` (`-p 18085:8080`) survives `stop -> start -> curl HTTP 200`, verified in `[5/11]`.

### Bug #8 — `.deb` Missing `test_vroot` for `vrun bench` & `vgpud --help` Ignored
- **Root Cause:** `.github/workflows/release.yml` omitted `test_vroot.py` needed by `vbench.py`, and `src/vgpud.c` had no `-h`/`--help` handler before `init_vulkan_adreno()`.
- **Fix (`.github/workflows/release.yml`, `src/vgpud.c`):** Packaged `test_vroot.py` into release tarballs + `.deb`, and added `-h`/`--help` usage exit (`rc=0`) in `src/vgpud.c`.

---

## 3. Hot-Path Optimization Experiments

### Experiment E1 — Pure-ARM64 Leaf Fast-Path in `src/trampoline.S` (`RW_CLASS_LEAF`)
- **Hypothesis:** `getpid`, `getuid`, `geteuid`, `getgid`, `getegid`, `brk`, `setgroups`, `capset`, `mount`, `umount2`, `chroot` currently pay a 64 KB lock-free stack pivot (`ldaxrb`/`stlxrb`), 384 B NEON `q0..q31` save/restore, 18 GPR saves/restores, and a `9.5 KB` `vroot_dispatch_core()` frame. Handling them directly in ~5–12 ARM64 instructions inside `vroot_rewriter_bridge` (when `!vseccomp_active()` and `!trace`, automatically promoted back to `RW_CLASS_FAST` if guest installs `seccomp()`) should slash `getpid`/`getuid` latency close to native kernel speed while keeping 100% of `x1..x30`, `sp`, `NZCV`, and `q0..q31` intact.
- **Changes (`src/vroot.h`, `src/main.c`, `src/rewriter.c`, `src/trampoline.S`):**
  - Added `RW_CLASS_LEAF = 2` (guarded by `_Static_assert(offsetof(struct vkernel_state, init_pid) == 68)`).
  - Implemented `.L_leaf_asm` in `src/trampoline.S` using only scratch `x14`/`x15`/`x17` (zero stack pivot, zero atomic slot scan, zero NEON spill; `__NR_getpid` invokes `real_svc_start` returning via `x17`).
  - `vroot_rewriter_on_guest_seccomp()` atomically promotes `RW_CLASS_LEAF -> RW_CLASS_FAST` when a guest installs cBPF seccomp filters.
- **Result (`vbench.py --json`, pinned `taskset -c 4-7`):**
  - `getpid` ratio vs Native dropped from **`1.80×`** (`943 / 525 ns` at Baseline) down to **`1.29×`** (`896 / 692 ns`, thermal `cpu_ms=199`), cutting bridge overhead in half.
  - MT Torture (8 thr, 2400 ops): `1454 ms` (`0` err).

---

### Experiment E2 — Zero-NEON Freestanding C Hot-Path (`-mgeneral-regs-only -fno-builtin`)
- **Discovery during Audit (`nm -u` & `objdump -d`):** Simply passing `-mgeneral-regs-only` was **NOT** enough — Clang's loop-idiom pass converted `k_memset`/`k_memcpy`/`k_strlen` into calls to host `libc.so` (`memset`, `memcpy`, `strlen`, which clobber NEON `q0..q31`!), and even with `-fno-builtin`, `src/vmeta.c:119` (`ns[pos] = g_vmeta_slots[i];` 144-byte struct copy) still emitted a `memcpy@PLT` call!
- **Changes (`Makefile`, `src/vmeta.c`, `src/trampoline.S`, `.github/workflows/release.yml`, `.github/workflows/kernel-pagesize-matrix.yml`):**
  - Replaced the 144-byte struct assignment in `src/vmeta.c` with `k_memcpy(&ns[pos], &g_vmeta_slots[i], sizeof(ns[pos]))`.
  - Verified with `nm -u` across all 6 hot-path C modules (`vkernel`, `overlayfs`, `vmeta`, `vproc`, `vseccomp`, `rewriter`) under `-mgeneral-regs-only -fno-builtin` -> **zero `mem*`/`str*` host imports** and **zero SIMD instructions**.
  - Removed all 48 NEON `stp`/`ldp q0..q31` instructions (`384 B` store + `384 B` load per C-handled syscall) from `vroot_rewriter_bridge` and shrank the pivot stack frame from `544 B` to **`160 B`**.
- **Result (`vbench.py --json`, pinned `taskset -c 4-7`):**
  - MT Torture improved to **`1332 ms`** (`0` err); `getpid` held **`1.30×`** (`904 / 694 ns`), `stat` **`1.13×`** (`11708 / 10388 ns`), with 100% bit-exact NEON `q0..q31` preservation confirmed in `[9/11]`.

---

### Experiment E3 — Coherent Direct-Mode Path Cache, 8× Cache Capacity & Redundant `openat` `fstat` Elimination
- **Hypothesis:** Direct Mode (`--upper` omitted, e.g. `vbench.py` and `vroot <rootfs>`) left `g_ovl_shm == NULL`, completely disabling `g_pcache` (`5×` slower `stat20k`); `OVL_PCACHE_SZ = 64` thrashed under Python/Go/Node workloads; and `openat()` ran an extra `fstat()` on every regular file opened read-only even when resolved `p1` came from lower `g_rootfs` (`p1 != up`).
- **Changes (`src/vroot.h`, `src/main.c`, `src/overlayfs.c`, `src/vkernel.c`):**
  - Embedded `struct ovl_shm_state direct_ovl_shm` inside `MAP_SHARED` `g_vstate` so Direct Mode shares cross-process coherent path invalidation (`ovl_bump_gen()` wired into Direct-Mode `mkdirat`/`unlinkat`/`symlinkat`/`linkat`/`renameat`).
  - Expanded `OVL_PCACHE_SZ` from `64` -> **`512`** (`hash`-tagged) and split `resolve_path_slow()` into an `__attribute__((noinline))` cold function so `g_pcache` hits never allocate an 8 KB path-walk frame.
  - Skipped redundant `fstat()` in `openat()` whenever `want_write != 0` or `p1 != up` (lower-layer opens cannot need merged upper+lower `ovl_dir_track()`).
- **Result (`taskset -c 4-7`):**
  - **Direct Zero-SIGSYS Python `20k stat`:** `1792.5 ms` -> **`348.9 ms`** (**`5.14× FASTER`**!).
  - **Direct Zero-SIGSYS Python `5k open+read+close`:** `1168.8 ms` -> **`764.5 ms`** (**`1.53× FASTER`**!).
  - **Direct Zero-SIGSYS Python total wall:** `3175.9 ms` -> **`1341.1 ms`** (**`2.37× FASTER`**!).
  - **`vbench.py` `stat` vs Native:** dropped from `1.13×` (`11708 / 10388 ns`) to **`1.10×`** (`11299 / 10256 ns`, `1.088×` in E4).

---

### Experiment E4 — Shrinking `vroot_dispatch_core()` Stack Frame & 32-Byte Batch `.text` Pre-Scan
- **Changes (`src/vkernel.c`, `src/rewriter.c`):**
  - Extracted large-buffer cold handlers (`vk_handle_getdents64`, `vk_linkat_copy_fallback`, `vk_handle_sendmmsg`) into `__attribute__((noinline))` helpers so `vroot_dispatch_core()` drops `cbuf[4096]`, `tmp[4096]`, and `mmsghdr copy[32]` from its hot-path stack frame.
  - Added a 32-byte (8-instruction) fast batch pre-scan inside `vroot_rewrite_region_prot()` (`src/rewriter.c`) before entering per-instruction handling, accelerating ELF `.text` and JIT `mprotect(RX)` scanning.
- **Result (`taskset -c 4-7`):**
  - **`vbench.py` (`cpu_ms=190`, `stat`):** `11349 / 10426 ns` = **`1.088×` Native** (`+923 ns` total overhead over native kernel `newfstatat`); `getpid` `890 / 663 ns` = **`1.34×` Native**.
  - **Direct Python Workload (`20k pid/uid + 20k stat + 5k open`):** further trimmed wall time to **`1237.4 ms`** (`open5k=723.7 ms`, down **`2.01×`** vs unthrottled Baseline `2486.2 ms`).
  - **Full Workload Compatibility (`GO_BUILD_OK`, `NODE0_OK`, Debian `tar`, Ubuntu `ln`, Python, `--sandbox`):** 100% pass across all experiments.
