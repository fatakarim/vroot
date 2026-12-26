# `vroot` Roadmap

`vroot` is a single-maintainer ARM64 userspace OCI container engine. Every release focuses on one well-scoped architectural theme gated by `make gate` (5 Fortress static/ELF/ABI invariants), `make fuzz` (152,000 ASan+UBSan iterations across 6 subsystems), `make test-security` (`262+` security/regression tests), GitHub Actions CI, and physical Android hardware checks.

> **Quick Reality Check (Read This Before Reviewing):**
> - **100% Non-Root — NOT a VM, NOT QEMU, NOT PRoot `ptrace`:** Fast Mode runs native ARM64 guest ELFs **in-process** via `SECCOMP_RET_TRAP` + ARM64 `svc #0` binary rewriting — no root, no Magisk, no kernel modules, no emulation, no Linux namespaces.
> - **`--sandbox` IS supported on `< 5.9` kernels (`v4.2.0+`):** `SECCOMP_RET_USER_NOTIF` (`5.9+`) with automatic `SECCOMP_RET_TRACE` + `PTRACE_SEIZE` fallback (`4.14–5.8`), best-effort out-of-process confinement (still **not** a multi-tenant VM boundary; see [SECURITY.md](../SECURITY.md)).

---

## Current Baseline — `v4.2.6` GA (Sandbox `O_PATH` Pinning & Audit Hardening)

- **Core Stable:** Dynamic `4K`/`16K`/`64K` ARM64 ELF loader (`elf_validate_plan()`, sorted `PT_LOAD`/`PT_PHDR` containment, `AT_PHDR`/`PT_GNU_RELRO` overlap sanitization, `MAX_PATH=4096` / `NAME_MAX=255`, dynamic `execve` staging), `SECCOMP_RET_TRAP` virtual kernel (`--no-rewrite` + strict 64-bit `x8` high-bit rejection) + zero-SIGSYS `svc #0` binary rewriter, Userspace OverlayFS + host-only `meta/` (`vmeta v2` with zombie lock recovery, moved out of guest-writable `upper/`, raw `copy_file_range` `#285` copy-up) + dual-enforced `--read-only` rootfs & fail-closed `:ro`/`:rw` bind mounts, userspace cBPF `vseccomp`, virtual `/proc` PID 1 (`/proc/{self,thread-self,<pid>}[/task/<tid>]/*`) + non-root `/proc/stat` telemetry, anti-drift `--pids-limit`, interactive TTY job control, `vrun` CLI (`rmi`, `login`/`logout`, `compose`, `doctor`, `daemon`/`vrootd` with `0600` socket & DNS watchdog), and `vrun_ui.py` (loopback fail-closed, XSS/JSON hardened).
- **Out-of-Process Confinement (`--sandbox` / `--sandbox-strict`):** Dual backend (`USER_NOTIF` on `5.9+` and `SECCOMP_RET_TRACE` + `PTRACE_SEIZE` + `PTRACE_O_EXITKILL` on `4.14–5.8`), `81` cBPF hard-denied syscalls + `139`-syscall `--sandbox-strict` allowlist (`256` `--sandbox-strict` BPF syscalls; `272` unique across all tables), host loopback isolation (`--allow-loopback`), runtime `/proc/*/maps` anti-recon sanitization, supervisor POSIX non-`EINTR` retry allowlist, and non-blocking FIFO / `AF_UNIX` confinement.
- **Experimental / Tech Preview:** `Mini-CRIU v6` (`rt_sigaction`, `timerfd`, unlinked/`memfd`, 2048 VMAs / 512 FDs, `--sandbox` checkpointing across both backends, checkpoint host-port remap, RO/copy-up & `/dev/std*` FD preservation, incremental `--parent` page deltas), non-blocking `18 KB` native C `vwake` scale-to-zero proxy, `vswarm` multi-device LAN clustering (`X-Swarm-Token`, Ingress SSRF guard), and zero-libc `libvulkan_vroot.so` (`0 DT_NEEDED` / `0 U`) + `vgpud` (`DMA-BUF` / `VK_EXT_external_memory_host` / staged `memfd`, `--sandbox --gpu` without exposing `/dev/kgsl-3d0`, Vulkan schema/fence state-machine validation).
- **Verified Matrix (Physical + CI):** Android 13 `4.19.191` Mali-G57 (`v4.2.0` GA: `make gate` 5/5, 152k fuzz, `150/150` security tests `0 skipped`, `--sandbox`/`--sandbox-strict` `ptrace`, Vulkan 1.1, `nginx:alpine`), Android 14 `5.10.209` Mali-G52 (2-step `ADDFD`), Android 16 `5.15.197` Adreno 610 (`DMA-BUF`), Android 13 `4.14.186` Mali-G52, CI `ubuntu-24.04-arm` (`262+` security tests across `USER_NOTIF` & `ptrace`, `Ubuntu 24.04`, `Debian 12`, `Alpine 3.21`), and live QEMU 4-kernel page-size matrix (`16K 6.12`, `64K 6.8`, `5.4`, `4.19`).

### Completed Milestones
- **`v4.2.6` (2026-12-25):** PR #27 / Issue #26 (`ptrace` `fchmod`/`utimensat(fd, NULL)` `O_PATH` FD pinning + dual-backend `CLONE_FILES` race tests) and audit hardening F-01..F-05 (`fchmodat` `O_PATH | O_NOFOLLOW` target pinning against shared-bind races, `fchmodat2(..., AT_EMPTY_PATH)` FD handling, Fast Mode lower-layer FD `ovl_copy_up()`, `openat` `O_PATH` `ADDFD` `O_CLOEXEC` fix, `vgpud` dynamic descriptor offset bounds checks, `USER_NOTIF` `sendmmsg` `SCM_RIGHTS` parity, and `205+` security tests).
- **`v4.2.5` (2026-12-25):** Issue #23 hotfix (`ptrace` `AT_EMPTY_PATH` immutable NUL scratch pinning, `ptrace` `AF_UNIX @abstract` `-ECONNREFUSED` parity, `USER_NOTIF` `dup_guest_fd()` -> `/proc/self/fd/<sfd>` ordering for `fchmod`/`utimensat`, `test_vroot.py` `< 5.9` assertion fixes, and transparent `SECURITY.md` documentation of residual `< 5.9` `ptrace` `CLONE_FILES` FD-swap scope).
- **`v4.2.4` (2026-12-25):** 3-Wave security audit remediation (`x8` upper-bit rejection, ELF/OverlayFS/rewriter/`vproc`/`vseccomp`/`vmeta`/`--bind`/CI workflow hardening, `vgpud` layout/memory/fence invariants, `vwake` `EPOLLHUP` busy-spin fix, `libvulkan_vroot` dynamic cmdbuf list, Python control-plane & Issue #21 input/XSS/DoS hardening, and `make docs-check`).
- **`v4.2.3` (2026-12-23):** Seccomp hardening (`socket()` domains/`NETLINK_ROUTE`, target-PID syscalls, `openat2` `-ENOSYS`), Mini-CRIU v6 Batch 1 + Batch 2 + `/dev/std*` FD preservation + `fuzz_checkpoint.c` expansion, Mali `vkUnmapMemory` partial flush, and docs streamlining.
- **`v4.2.2` (2026-12-22):** Multi-device non-PII `vrun doctor [--json]` diagnostics and fast `copy_file_range` (`#285`) OverlayFS copy-up with 5-layer legacy fallback.
- **`v4.2.1` (2026-12-20):** PR #15 static security audit hardening (`sendmsg` bounded `cmsg_len`, `AF_UNIX` `O_NOFOLLOW` TOCTOU pinning, `/proc/*/maps` raw-open denial, checkpoint socket validation, `vgpud` descriptor/UAF guards).
- **`v4.2.0` (2026-12-19):** Automatic `SECCOMP_RET_TRACE` + `PTRACE_SEIZE` `--sandbox` fallback (`4.14–5.8`), Fortress Stage 2A/2B (`make gate`, 152k fuzz, host-only `meta/`, dispatcher decomposition, `/proc/*/maps` anti-recon, non-blocking `vwake`), `Mini-CRIU v6`, supervisor non-`EINTR` retry, `vrun rmi`, UI/Swarm polish, and Issue #9/#12 hardening fixes.
- **`v4.1.0` (2026-12-14):** Hardened `--hardened` & `< 5.9` `--no-net` pure-cBPF mode, `--sandbox-strict` binary-search allowlist, Issue #1–#4 deep POSIX & security waves (`107` security tests), TTY job control, and Vulkan 1.2/1.3 timeline/staged `memfd` async fixes.
- **`v4.0.1` – `v4.0.2` (2026-12-09):** Per-container `vgpud` token auth & VRAM/fence quotas, SLSA build provenance attestation, `AUDIT_ARCH_AARCH64` BPF guard, OCI/bundle tar extraction hardening, and Mali-G57 field verification.
- **`v4.0.0` (2026-12-08):** Zero-libc Compute-Only Vulkan ICD (`libvulkan_vroot.so` + `vgpud` `DMA-BUF`) and `llama.cpp-vulkan` inside Alpine `--sandbox`.
- **`v3.2.0` – `v3.3.0` (2026-12-07):** Leaf/Zero-NEON rewriter (`E1–E4`), 4K-on-16K/64K ELF overlap sanitization, non-root `/proc/stat`, native C `vwake`, loopback isolation, `--read-only`, `--pids-limit`, and 110k fuzzers.

---

## Next Up — `v4.3.0` Candidates (Active R&D in `vroot-lab`)

- **Virtual TID Table (`lab/exp1-virtual-tid`):** Persistent `vtid <-> host_tid` mapping across `clone(CLONE_THREAD)`, `tgkill`, `/proc/self/task`, and `Mini-CRIU v6` multithread checkpoint/restore without TID drift (rebase to `v4.2.0` `main` + CI verification).
- **Live GPU VRAM Checkpoint & Restore (`lab/exp2-vgpud-ckpt`):** `vgpud` quiesce-and-replay (`VGCKPT01` binary image with CRC-32, zero-page skipping, LZ4 block codec, ref-counted shaders/pipelines, and Mali-G57 + Adreno verification).
- **Multi-Process CRIU & TCP Hold:** Coordinated process-tree freeze/restore (e.g. multi-worker `nginx`/`postgres`) and TCP connection-hold research.
- **`vswarm` Security Hardening:** Optional TLS/encrypted transport warning & hardening for default `--host 0.0.0.0` multi-phone LAN clusters on untrusted Wi-Fi.

## Longer-Term Exploration

- Field profiling (`tok/s`) of `llama.cpp` `ggml-vulkan` on hardware GPUs with `VK_KHR_16bit_storage` (`Adreno 618+/640+/650+/7xx` & newer Mali) and physical Android 15/16 `16 KiB` page-size phones.
- Optional `x86_64` backend (`trampoline.S`, `rewriter.c`, `checkpoint.c`) for unprivileged Linux servers, WSL, and Chromebooks.
- Optional Termux APT repository hosting (GitHub Pages) alongside signed `.deb` releases.
