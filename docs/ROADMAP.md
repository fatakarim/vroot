# `vroot` Roadmap

`vroot` is maintained as a focused, single-maintainer systems project. To keep **Core Stable** reliable while advancing experimental capabilities, each release targets one well-scoped architectural theme with strict regression gates (`11/11` adversarial suite, 110k ASan+UBSan fuzzing, live QEMU 4-kernel matrix, and physical Android hardware checks).

---

## Current Baseline — `v3.3.0` (Released)

- **Core Stable:** Dynamic `4K`/`16K`/`64K` ARM64 ELF loader (with 4K-on-16K/64K `AT_PHDR`/`PT_GNU_RELRO` sanitization and `elf_validate_plan()` guards), `SECCOMP_RET_TRAP` virtual kernel, Userspace OverlayFS + auto-growing `vmeta v2` + dual-enforced `--read-only` rootfs, userspace cBPF `vseccomp`, virtual `/proc` PID 1 + non-root `/proc/stat` `cpuidle` telemetry (`vproc`), anti-drift `--pids-limit` (without `RLIMIT_NPROC`), `vrun` OCI/Compose CLI (`login`/`logout`, multi-arg `stop`/`rm`, `ps -a -q`, `checkpoints rm`), and `vrootd`.
- **Verified Matrix:** Physically verified across 3 ARM64 Android devices (`4.14.186` Mali, `5.10.209` Mali 2-step `ADDFD`, `5.15.197` Adreno 610 DMA-BUF), CI ARM64 Linux (`Ubuntu 24.04`, `Debian 12`, `Alpine 3.21`, 110k ASan+UBSan fuzzing), and live QEMU ARM64 kernels (`16 KiB 6.12`, `64 KiB 6.8`, `5.4`, `4.19`).
- **Experimental / Tech Preview:** Zero-SIGSYS `svc #0` binary rewriter (`E1–E4` leaf/zero-NEON/512-slot path cache + `SHF_EXECINSTR`-bounded `mmap` & `mprotect` rewriting), out-of-process `--sandbox` supervisor (loopback isolation + `--allow-loopback`, `--read-only`, `--pids-limit`), Mini-CRIU v5 + **`18 KB` native C `vwake` proxy** (`~560 kB` private `RssAnon`, `~164 ms` `--sandbox` wake, plus `--image` on-demand cold start), and `vgpud` Vulkan 1.1 compute bridge (Adreno Turnip DMA-BUF & Mali-G52).

### Completed Milestones
- **`v3.2.0` (Released):** Hardened `--sandbox`, real 16K/64K/5.4/4.19 QEMU kernel matrix, 3-device physical verification, and `E1–E4` hot-path optimizations.
- **`v3.2.1` (Released):** Non-root `/proc/stat` CPU telemetry (`src/vproc.c`), `mprotect(PROT_EXEC)` `.rodata` guard (`src/rewriter.c`), and Docker-compatible CLI ergonomics + `vrun login`/`logout`.
- **`v3.3.0` (Released):** Tiny `18 KB` native C `vwake` Scale-to-Zero proxy (`src/vwake.c`) + `--image` on-demand mode, `--sandbox` host loopback isolation (`--allow-loopback`), dual-enforced `--read-only` rootfs, anti-drift `--pids-limit`, and 110k ASan+UBSan fuzzers (`fuzz_vroot`, `fuzz_elf`, `fuzz_sandbox`).

---

## Next Active Target — `v4.0`: Compute-Only Vulkan ICD (`llama.cpp` / Local AI on Adreno & Mali)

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
