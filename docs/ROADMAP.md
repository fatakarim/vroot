# `vroot` Roadmap

`vroot` is maintained as a focused, single-maintainer systems project. To keep **Core Stable** reliable while advancing experimental capabilities, each release targets one well-scoped architectural theme with strict regression gates (`11/11` adversarial suite, 50k cBPF fuzzing, live QEMU 4-kernel matrix, and physical Android hardware checks).

---

## Current Baseline — `v3.2.0` (Released)

- **Core Stable:** Dynamic `4K`/`16K`/`64K` ARM64 ELF loader (with 4K-on-16K/64K `AT_PHDR`/`PT_GNU_RELRO` sanitization), `SECCOMP_RET_TRAP` virtual kernel, Userspace OverlayFS + auto-growing `vmeta v2`, userspace cBPF `vseccomp`, virtual `/proc` PID 1 (`vproc`), `vrun` OCI/Compose CLI, and `vrootd`.
- **Verified Matrix:** Physically verified across 3 ARM64 Android devices (`4.14.186` Mali, `5.10.209` Mali 2-step `ADDFD`, `5.15.197` Adreno 610 DMA-BUF), CI ARM64 Linux (`Ubuntu 24.04`, `Debian 12`, `Alpine 3.21`), and live QEMU ARM64 kernels (`16 KiB 6.12`, `64 KiB 6.8`, `5.4`, `4.19`).
- **Experimental / Tech Preview:** Zero-SIGSYS `svc #0` binary rewriter (`E1–E4` leaf/zero-NEON/512-slot path cache + `SHF_EXECINSTR`-bounded rewriting), out-of-process `--sandbox` `SECCOMP_RET_USER_NOTIF` supervisor, Mini-CRIU v5 (`checkpoint`/`restore`/`warm`/`wake`/`migrate`), and `vgpud` Vulkan 1.1 compute bridge (Adreno Turnip DMA-BUF & Mali-G52).

---

## `v3.2.1` — Field Feedback, Distro Compatibility & CLI Ergonomics

**Goal:** Smooth out everyday usability and compatibility gaps reported during real-world testing without expanding architectural risk.

- **Non-Root `/proc/stat` CPU Telemetry (`src/vproc.c`):** Synthesize per-core CPU busy/idle counters from `/sys/devices/system/cpu/cpu*/cpuidle/state*/time` + `CLOCK_MONOTONIC` when Android SELinux blocks host `/proc/stat`, so `htop` and `top` display live per-core load inside containers.
- **`mprotect(PROT_EXEC)` `.rodata` Guard (`src/rewriter.c`):** Extend section-bounded `SHF_EXECINSTR` tracking beyond `mmap(PROT_EXEC)` so `glibc` loaders or runtimes that apply `mprotect(PROT_READ | PROT_EXEC)` on merged `R+E` segments never patch literal `0xd4000001` bytes in `.rodata`.
- **Docker-Compatible CLI Ergonomics (`vrun.py`):**
  - Multi-container arguments for `vrun stop` and `vrun rm` (`vrun rm -f c1 c2 ...`).
  - Common aliases (`vrun ps -a`, `vrun checkpoints rm <name>`).
  - Optional private OCI registry authentication (`vrun login`).
- **Expanded Field Matrix:** Incorporate fixes and regression tests from community device reports (physical Android 15/16 `16 KiB` devices, Android 8–10 OEMs, Samsung Xclipse / other Mali generations, and heavy `glibc` workloads).

---

## `v3.3.0` — Native `vwake` Scale-to-Zero Proxy & Loopback Hardening

**Goal:** Eliminate resident Python overhead on idle/standby Pocket Servers and harden network/sandbox isolation without rewriting the entire OCI CLI.

- **Tiny Native C Holding Proxy (`src/vwake.c`, `< 1 MB` RSS):**
  - `vrun wake` uses Python **once** during setup to prepare container paths, environment, and `vroot` argv, then `execv()`s directly into the native C `vwake` binary.
  - On first incoming TCP/HTTP request, `vwake` directly `fork()` + `execve()`s `vroot` in milliseconds — eliminating both the `~15–20 MB` idle Python RSS (reducing Android LMK / Phantom Process Killer pressure) and the `~0.8 s` Python cold-start delay.
  - Add an **on-demand start/stop mode** (alongside Mini-CRIU restore) for GPU/AI workloads such as `llama-server`, scaling cleanly down to `0 B` container RAM and `0 B` VRAM when idle.
- **Stronger `--sandbox` Controls (`src/sandbox.c`, `vrun.py`):**
  - Tighten host loopback isolation inside `--sandbox` so sandboxed containers cannot unintentionally probe unrelated local host services.
  - Add `--read-only` rootfs and `--pids-limit` controls.
  - Expand adversarial fuzzing (`tests/fuzz_vroot.c`) to cover `elf_loader.c`, `checkpoint.c`, and `canonicalize_host_path()` in `sandbox.c`.

---

## `v4.0` — Compute-Only Vulkan ICD (`llama.cpp` / Local AI on Adreno & Mali)

**Goal:** Run real GPU-accelerated local AI containers (`llama.cpp` `ggml-vulkan`, `whisper.cpp`) inside `--sandbox --gpu` on non-root Android phones across **both Adreno and Mali**, without exposing raw kernel GPU device ioctls to guests.

- **Explicit Non-Goal (Scope Discipline):** `vroot` will **not** build a full 3D/gaming Vulkan ICD (graphics pipelines, render passes, swapchains/WSI) from scratch. Practical 3D graphics remain served by opt-in `/dev/kgsl-3d0` + Mesa Turnip/Zink on Adreno and `--gui` + VirGL (`virpipe`) on non-Adreno hosts.
- **Compute-Only Guest Vulkan ICD (`libvulkan_vroot.so`) over `/run/vgpu.sock`:**
  - Implement only the ~45–50 Vulkan 1.1/1.2 compute entry points required by `ggml-vulkan` (instance/device enumeration, memory allocation, buffer binding, SPIR-V shader modules, compute pipelines, command buffers, queue submit, and fences).
  - Preserve full `--sandbox` confinement: neither `/dev/kgsl-3d0` nor `/dev/mali0` needs to be exposed inside the container.
- **Zero-Copy & Mali-Safe Memory Transport:**
  - Fast path: `DMA-BUF` / `VK_EXT_external_memory_host` zero-copy FD sharing (`SCM_RIGHTS`) where supported by the host driver.
  - Universal fallback for older Mali Vulkan 1.1 drivers lacking external-memory extensions: pass `memfd` via `SCM_RIGHTS`, `mmap()` in `vgpud`, and perform a single staging upload when model weights load — keeping per-token dispatch to tiny shared-memory ring-buffer command submissions.
- **Honest Device Capability Pass-Through:** Forward exact host `VkPhysicalDevice` properties, features, subgroup sizes, and quantization extensions (`VK_KHR_16bit_storage`, `VK_KHR_8bit_storage`, `VK_KHR_shader_float16_int8`) verbatim so `ggml-vulkan` selects valid shaders on every mid-range and flagship mobile GPU.
- **Pocket AI Server Integration:** Pair `v4.0` Compute-Only Vulkan ICD with `v3.3.0` `vwake` on-demand scale-to-zero so an old non-root Android phone can serve an OpenAI-compatible `llama-server` endpoint on LAN while sleeping at `< 1 MB` host RSS when idle.

---

## Longer-Term Exploration (Post-`v4.0`)

- Optional `x86_64` backend (`trampoline.S`, `rewriter.c`, `checkpoint.c`) for unprivileged Linux servers, WSL, and Chromebooks.
- Optional Termux APT repository hosting (GitHub Pages) alongside signed `.deb` releases.
