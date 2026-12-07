# `vroot` Roadmap

`vroot` is maintained as a focused, single-maintainer systems project. To keep **Core Stable** reliable while advancing experimental capabilities, each release targets one well-scoped architectural theme with strict regression gates (`11/11` adversarial suite, 110k ASan+UBSan fuzzing, live QEMU 4-kernel matrix, and physical Android hardware checks).

---

## Current Baseline — `v4.0.0` (Released)

- **Core Stable:** Dynamic `4K`/`16K`/`64K` ARM64 ELF loader (with 4K-on-16K/64K `AT_PHDR`/`PT_GNU_RELRO` sanitization and `elf_validate_plan()` guards), `SECCOMP_RET_TRAP` virtual kernel, Userspace OverlayFS + auto-growing `vmeta v2` + dual-enforced `--read-only` rootfs, userspace cBPF `vseccomp`, virtual `/proc` PID 1 + non-root `/proc/stat` `cpuidle` telemetry (`vproc`), anti-drift `--pids-limit` (without `RLIMIT_NPROC`), `vrun` OCI/Compose CLI (`login`/`logout`, multi-arg `stop`/`rm`, `ps -a -q`, `checkpoints rm`), and `vrootd`.
- **Verified Matrix:** Physically verified across 3 ARM64 Android devices (`4.14.186` Mali, `5.10.209` Mali 2-step `ADDFD`, `5.15.197` Adreno 610 `DMA-BUF`), CI ARM64 Linux (`Ubuntu 24.04`, `Debian 12`, `Alpine 3.21`, 110k ASan+UBSan fuzzing), and live QEMU ARM64 kernels (`16 KiB 6.12`, `64 KiB 6.8`, `5.4`, `4.19`).
- **Experimental / Tech Preview:** Zero-SIGSYS `svc #0` binary rewriter (`E1–E4` leaf/zero-NEON/512-slot path cache + `SHF_EXECINSTR`-bounded `mmap` & `mprotect` rewriting), out-of-process `--sandbox` supervisor (loopback isolation + `--allow-loopback`, `--read-only`, `--pids-limit`), Mini-CRIU v5 + **`18 KB` native C `vwake` proxy** (`~560 kB` private `RssAnon`, `~164 ms` `--sandbox` wake, plus `--image` on-demand cold start), and **`v4.0` Zero-Libc Compute-Only Vulkan ICD (`57 KB` `libvulkan_vroot.so`, `0 DT_NEEDED`/`0 U`, true zero-copy `DMA-BUF`/`VK_EXT_external_memory_host`, safe `--sandbox --gpu` without `/dev/kgsl-3d0`, verified with `vulkaninfo`, `vk_saxpy`, and stock Alpine `llama.cpp-vulkan`)**.

### Completed Milestones
- **`v3.2.0` (Released):** Hardened `--sandbox`, real 16K/64K/5.4/4.19 QEMU kernel matrix, 3-device physical verification, and `E1–E4` hot-path optimizations.
- **`v3.2.1` (Released):** Non-root `/proc/stat` CPU telemetry (`src/vproc.c`), `mprotect(PROT_EXEC)` `.rodata` guard (`src/rewriter.c`), and Docker-compatible CLI ergonomics + `vrun login`/`logout`.
- **`v3.3.0` (Released):** Tiny `18 KB` native C `vwake` Scale-to-Zero proxy (`src/vwake.c`) + `--image` on-demand mode, `--sandbox` host loopback isolation (`--allow-loopback`), dual-enforced `--read-only` rootfs, anti-drift `--pids-limit`, and 110k ASan+UBSan fuzzers (`fuzz_vroot`, `fuzz_elf`, `fuzz_sandbox`).
- **`v4.0.0` (Released):** Zero-libc (`0 DT_NEEDED`, `0 U`) Compute-Only Khronos Vulkan ICD v5 (`src/libvulkan_vroot.c`, `src/vgpu_proto.h`, `src/vgpud.c`) with zero-RPC local command buffer recorder, true zero-copy `DMA-BUF` / `VK_EXT_external_memory_host` (`SCM_RIGHTS`), safe `vrun --sandbox --gpu` auto-wiring (`/dev/kgsl-3d0` stays `-EACCES`), and end-to-end stock Alpine `llama.cpp-vulkan` inference + `vwake --image --gpu --sandbox` Pocket AI Server readiness.

---

## Longer-Term Exploration (Post-`v4.0`)

- Field verification & profiling (`tok/s`) of `llama.cpp` `ggml-vulkan` on hardware GPUs with `VK_KHR_16bit_storage` (`Adreno 618+/640+/650+/7xx` & `Mali Valhall` / `Immortalis`) and physical Android 15/16 `16 KiB` page-size phones.
- Optional `x86_64` backend (`trampoline.S`, `rewriter.c`, `checkpoint.c`) for unprivileged Linux servers, WSL, and Chromebooks.
- Optional Termux APT repository hosting (GitHub Pages) alongside signed `.deb` releases.
