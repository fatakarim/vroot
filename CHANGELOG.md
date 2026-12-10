# Changelog

All notable changes to `vroot` / `vrun` are documented in this file.

## [Unreleased] (Queued for `v4.1.0`)
### Behavior Change
- **Loopback-by-Default Published Ports (`src/vroot.h`, `src/main.c`, `src/vkernel.c`, `vrun.py`)**: `-p HOST:GUEST` (e.g., `-p 8080:80`) now binds **`127.0.0.1`** (and loopback `::1` / `::ffff:127.0.0.1` for IPv6) by default instead of `0.0.0.0`, preventing accidental container exposure on public Wi-Fi. Users who intentionally want LAN access can pass an explicit bind address: **`-p 0.0.0.0:8080:80`**.

### Security
- **Opt-In `--sandbox-strict` Default-Deny Allowlist & `--sandbox-audit` (`src/sandbox.c`, `src/main.c`, `src/vroot.h`, `vrun.py`)**:
  - Added `--sandbox-strict`, backed by an $O(\log N)$ chunked cBPF binary-search matcher (chunks `<= 64`, jump offsets `<= 128`) covering 62 hard-denied escape syscalls (`EPERM`), 22 supervisor `USER_NOTIF` syscalls, and a field-verified ARM64 allowlist (`ALLOW`) — denying all unallowlisted/future kernel syscalls (`futex_waitv`, `cachestat`, `mseal`, `pidfd_open`, `tkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, etc.) with `ENOSYS` so libc/Go/Node fall back cleanly without crashing. Verified across 9 real OCI images (`alpine`, `debian`, `ubuntu`, `python`, `node`, `golang` `go run`, `nginx`, `redis`, `postgres initdb`).
  - Added `--sandbox-audit` (dev/profiling mode only): routes unallowlisted syscalls to `USER_NOTIF`, logs deduplicated `nr + name` to `stderr`, and continues (locked strictly to `SANDBOX_MODE_AUDIT`; production `--sandbox`/`--sandbox-strict` never continues unexpected notifications).
- **Hardened Fast Mode (`src/sandbox.c`, `src/main.c`, `vrun.py`)**:
  - Added `--hardened` (pure-cBPF outer filter without `USER_NOTIF` or `real_svc_start` IP bypass: enforces `AUDIT_ARCH_AARCH64` and blocks 62 dangerous syscalls at Fast Mode speed, **no filesystem isolation**).
  - Passing `--no-net` alone on `< 5.9` kernels now activates Hardened Fast Mode with a clear one-line warning that filesystem isolation is inactive (explicit `--sandbox`/`--sandbox-strict` still fails fast with `rc=125`). *Note: verified on Android 16 Linux `5.15` and CI Linux `7.0` ARM64; physical `< 5.9` (`4.19`) device verification is scheduled before tagging `v4.1.0`.*
- **`--no-net` Socket-Domain Allowlist (`src/sandbox.c`)**: Switched `--no-net` in both `--sandbox` and Hardened Fast Mode from an `AF_INET`/`AF_INET6` denylist to an explicit `AF_UNIX` + `AF_NETLINK` allowlist (denying `AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_VSOCK`, `AF_ALG`, etc. with `EACCES` while keeping local IPC and `vgpud` working; `AF_NETLINK` permits host interface metadata reads for libc/Go/Node without allowing outbound packets).
- **Checkpoint Bundle Runtime State Sanitization (`vrun.py`, V13)**: Stripped untrusted `vgpud_pid`, `vgpu_dir`, `pid`, and `watch_pid` handles from imported `.vckpt.tar.gz` bundles in `unpack_checkpoint_bundle()` and `cmd_restore()`, and guarded `_cleanup_container_vgpu()` with `_safe_vgpu_dir()` (non-symlink `vg-*` under host runtime roots) and `_is_vgpud_process()` (`/proc/<pid>/exe` or `comm == vgpud`).
- **Fail-Closed Non-Loopback Auth Guard for `vrun_ui.py` (`vrun_ui.py`, `vrun.py`, V9)**: Refuses startup (`exit 2`) if `--host` is non-loopback without `--token` / `VRUN_UI_TOKEN`, and enforces constant-time (`hmac.compare_digest`) auth across all GET/POST routes (`Authorization: Bearer`, `X-Vrun-Token`, or `HttpOnly; SameSite=Strict` cookie).
- **SHA-Pinned GitHub Actions (`.github/workflows/`, V12)**: Pinned `actions/checkout`, `actions/upload-artifact`, and `actions/download-artifact` across all workflows to 40-character commit SHAs with version comments.

### Performance & Added
- **Supervisor `--sandbox` & OverlayFS Optimizations (`src/sandbox.c`, `src/overlayfs.c`)**:
  - Added isolated `probe_openat2_fn()` probing `openat2(RESOLVE_IN_ROOT)` relative to `/dev` dirfd (live-verified `openat2: 1` on `ubuntu-24.04-arm` Linux `7.0.0` CI, clean `openat2: 0` fallback on Android where Zygote seccomp sends `SIGSYS`) and exposed `"openat2"` in `--probe-kernel`.
  - Added 64-entry supervisor-private verified read-only `rootfs` LRU cache (`pol->ro_cache_gen`, invalidated in $O(1)$ on any mutating syscall) + cross-process coherent top-level `upper/` index in `overlayfs.c` (`g_ovl_shm->gen`). Reduced pinned `--sandbox` `stat50k` ratio on `CPH2631` from `27.52×` to `18.32×` native (~33% faster; `--sandbox-strict` `18.95×`).
- **`vwake --health-path <PATH>` (`src/vwake.c`, `vrun.py`)**: Added HTTP `2xx` readiness probing to native C `vwake` and `vrun wake --health-path /health`, holding the waiting client request past transient `503 Loading model` responses (e.g., `llama-server`) until the backend reports healthy.

### Fixed
- **Issue #1 Compatibility & Syscall Fixes (reported by `@wahyuzero` on Debian 12 / Android 14 Linux `5.10`, `#1`)**:
  - **`execve` Dynamic Staging & `-E2BIG` (`src/vroot.h`, `src/elf_loader.c`, `src/main.c`)**: Replaced fixed `255` argv/envp and `64 KiB` string buffers (which previously truncated silently) with dynamic `mmap`-backed staging up to `16384` argv / `4096` envp / `2 MiB` strings (freed before jumping to guest, zero loader-stack growth), returning `-E2BIG` cleanly when limits are exceeded.
  - **`execve` Format Validation (`-ENOEXEC`, `src/elf_loader.c`)**: Validated ELF64 AArch64 headers and `#!` shebang chains (up to 4 hops) inside `stage_execve()` *before* committing the trampoline, returning `-ENOEXEC` cleanly on scripts without `#!` or 0-byte files (fixing `/bin/sh` script fallback and eliminating host path leaks on failed loads).
  - **Path-Based `*xattr` Translation & SELinux Masking (`src/vkernel.c`, `src/rewriter.c`)**: Trapped and path-translated `getxattr`/`lgetxattr`/`setxattr`/`lsetxattr`/`listxattr`/`llistxattr`/`removexattr`/`lremovexattr`, suppressing Android host `security.*` labels (`-ENODATA` / `0` / `-EOPNOTSUPP`) so Debian `ls -l` (`libselinux.so.1`) produces zero stderr noise and never leaks host `security.selinux` contexts.
  - **`inotify_add_watch` in Fast Mode (`src/vkernel.c`, `src/rewriter.c`)**: Added Fast Mode path translation for `__NR_inotify_add_watch` (matching `--sandbox`), unblocking Node `fs.watch`/`chokidar`/Vite and Go `fsnotify` on absolute container paths.
  - **`mknodat` Named Pipe (`S_IFIFO`) Support (`src/vkernel.c`, `src/rewriter.c`, `src/sandbox.c`)**: Path-translated `__NR_mknodat` in Fast Mode (with OverlayFS + `vmeta`) and allowed `S_IFIFO` (`mkfifo`, GNU Make jobserver) in `--hardened` and `--sandbox` while still denying `S_IFCHR`/`S_IFBLK` device nodes with `-EPERM`.
  - **Container `umask 0022` & POSIX `/` / `/tmp` Modes (`src/main.c`, `README.md`)**: Normalized container startup `umask` to `0022` (instead of inheriting Termux host `0077`) and seeded `vmeta` defaults `/` (`0755`) and `/tmp` (`1777`), fixing Debian `dpkg-deb -b`; documented Android SELinux `link()`/`linkat()` copy-fallback (`st_nlink == 1`) in `README.md`.
- **Issue #2 Deep POSIX Compatibility Fixes (reported by `@wahyuzero` on Debian 12 / Android 14 Linux `5.10`, `#2`)**:
  - **`MAX_PATH = 4096` & `NAME_MAX = 255` Strict `-ENAMETOOLONG` (`src/vroot.h`, `src/overlayfs.c`, `src/checkpoint.c`, C1/C2)**: Raised path capacity from `1024` to Linux `PATH_MAX` (`4096`, preserving `CKPT_MAX_PATH = 1024` binary compatibility for `.vckpt` v5) and returned `-ENAMETOOLONG` cleanly on `> 255`-byte filename components or `> 4096`-byte resolved paths instead of silently truncating.
  - **`execve` Execute-Bit Enforcement (`src/elf_loader.c`, C3)**: Enforced `(effective_mode & 0111) != 0` (honoring `vmeta` overrides) on both targets and `#!` interpreters inside `stage_execve()` / `validate_exec_format()`, returning `-EACCES` for `0644` non-executable scripts/ELFs.
  - **Virtual `/proc/self/cmdline` & `/proc/<pid>/cmdline` (`src/vproc.c`, `src/elf_loader.c`, `src/vkernel.c`, `src/vroot.h`, H1)**: Virtualized NUL-delimited `/proc/self/cmdline`, `/proc/thread-self/cmdline`, and `/proc/<pid>/cmdline` across `execve()` and `fork()`, eliminating host `vroot` argument leaks.
  - **POSIX Trailing Slash `/` Semantics (`src/overlayfs.c`, `src/vkernel.c`, H2)**: Preserved trailing `/` in `resolve_path()` so `symdir/` dereferences symlinks to directories, `reg.txt/` returns `-ENOTDIR`, and `open("new/", O_CREAT)` returns `-EISDIR`.
  - **`AF_UNIX SOCK_DGRAM` `sendto()`/`sendmsg()` & Reverse-Mapping (`src/vkernel.c`, `src/vroot.h`, H3)**: Translated non-abstract `AF_UNIX` `sun_path` in `sendto()`/`sendmsg()` and added a shared container reverse-map table so `getsockname()`, `getpeername()`, `recvfrom()`, and `recvmsg()` return virtual container paths instead of host `vr-*.sock` paths.
  - **`fchmodat`/`fchmodat2(AT_SYMLINK_NOFOLLOW)`, `chroot()`, `/dev/full`, & `link(symlink)` (`src/vkernel.c`, `src/rewriter.c`, `src/trampoline.S`, `src/sandbox.c`, M1–M4)**: Returned `-EOPNOTSUPP` without modifying symlink targets on `fchmodat`/`fchmodat2(AT_SYMLINK_NOFOLLOW)`; changed `chroot()` from no-op `0` to `-EPERM`; added lazy zero-overhead `/dev/full` virtualization on Android SELinux (`read()` yields zeros, `write*()` including across `dup`/`dup3`/`fcntl` returns `-ENOSPC`); and handled symlink cloning (`readlinkat` + `symlinkat`) in `vk_linkat_copy_fallback()`.

### Testing
- Expanded `make test-security` from `39` to **`60` regression tests** (`tests/test_checkpoint_state.py`, `tests/test_sandbox_strict.py`, `tests/test_v410_hardening.py`, `tests/test_issue1_regressions.py`, `tests/test_issue2_regressions.py`).

## [4.0.2] - 2026-12-09 (Host Python Extraction Security Hardening & v4.0.1 Regression Fixes)
### Security
- **OCI Layer Extraction Hardening (`vrun.py`)**: Replaced `lstrip("./")` with component-based `PurePosixPath` normalization (`_safe_tar_rel()` / `_path_within()`) so root dotfiles (`.bashrc`) and root whiteouts (`.wh..wh..opq`) are preserved cleanly, while blocking whiteout path traversal (`V1`), hardlink escapes outside rootfs (`V2`, keeping Android/Termux `hasattr(os, "link")` copy fallback), and preserving setuid/setgid/sticky mode bits `0o7777` (`V5`).
- **Checkpoint Bundle Extraction & Environment Sanitization (`vrun.py`)**: Replaced `tf.extractall()` in `unpack_checkpoint_bundle()` with ordered `_safe_extract_tar()` (directories → regular files → deepest links last), rejected special files and symlinked control files (`state.json`, `ckpt.json`, `ckpt.img`, `upper`, `rw`), confined bundle `rootfs` to `IMAGES_DIR`, dropped untrusted host bind volumes (`V3`), and stripped host-injection environment variables (`LD_PRELOAD`, `LD_AUDIT`, `GLIBC_TUNABLES`, `PYTHONPATH`, `TMPDIR`, etc.) on import (`V8`).
- **Dockerfile Build Containment (`vrun.py`)**: Confined `COPY` source/destination and `WORKDIR` strictly inside build context/stage/rootfs without dereferencing source symlinks, and errored cleanly on unknown `COPY --from=<stage>` references (`V7`).
- **`vrootd` Socket Permissions (`vrootd.py`)**: Tightened `vroot.sock` permissions from `0666` to `0600` (`V6`).

### Fixed
- **Pinned Digest Stop/Start & Restore (`vrun.py`)**: Persisted image references in `state.json` using `format_image_ref()` (`repo@sha256:...` instead of `repo:sha256:...`) so `vrun stop`/`start` and checkpoint restore work cleanly on digest-pinned containers (`R1`).
- **`vrun prune` GPU Cleanup (`vrun.py`)**: Added shared `_cleanup_container_vgpu()` helper used by `stop`, `rm`, and `prune` so stopped detached `--gpu` containers never leak `vgpud` processes, sockets, or token dirs (`R2`).
- **Installer Version Consistency (`install.sh`, `.github/workflows/release.yml`)**: Updated `install.sh` banner to `v4.0.2` and extended the CI release version gate to verify `install.sh` alongside `vroot --version` and `vrun.py` (`R3`).
- **`test_vroot.py` `< 5.9` Kernel Probe Guard (`test_vroot.py`)**: Guarded `user_notif`/`pidfd_getfd`/`addfd` assertions on `has_sandbox` so unmodified `test_vroot.py` passes 11/11 on `< 5.9` kernels (verified on `Xiaomi 2201116TG`, Linux `4.19.191`, Mali-G57 MC2).

### Testing
- Added `make test-security` (`tests/test_security_extract.py`, `tests/test_build_paths.py`, `tests/test_v401_regressions.py` — **39 unit/security regression tests** including symlink & POSIX mode cases) gated in GitHub Actions CI (`.github/workflows/ci.yml`).

## [4.0.1] - 2026-12-09 (Hardening, Mali-G57 Verification & Supply-Chain Polish)
### Security
- **`AUDIT_ARCH_AARCH64` Seccomp ABI Guard (`src/sandbox.c`, `src/vkernel.c`)**: Added `seccomp_data.arch == AUDIT_ARCH_AARCH64` as the very first BPF check in both `--sandbox` and Fast Mode filters (`SECCOMP_RET_KILL_PROCESS`, falling back to `SECCOMP_RET_KILL` only on kernels `< 4.14`), preventing 32-bit ARM compat syscalls (`CONFIG_COMPAT=y`) from bypassing ARM64 syscall tables.
- **`vgpud` Resource Limits & Per-Container Isolation (`src/vgpud.c`, `src/libvulkan_vroot.c`, `src/vgpu_proto.h`, `vrun.py`)**:
  - Enforced per-session GPU memory quotas (`--max-vram-mb` / `VGPU_MAX_VRAM_MB`, default `min(2048 MiB, 25% host RAM)` to avoid triggering Android LMK on shared-RAM devices).
  - Capped `vkWaitForFences` waits (`--max-fence-ms` / `VGPU_MAX_FENCE_MS`, default `10000 ms`; raise for long LLM prefills) and added immediate session teardown on `VK_ERROR_DEVICE_LOST`.
  - Switched `vrun --gpu` to a dedicated per-container `vgpud` socket (`0600`, auto-cleaned via `--watch-pid`) plus a 32-byte random token file (`/run/vgpu.token`, constant-time verified during `HELLO`, never passed via environment variables), verified with cross-container isolation tests under a shared Termux UID. *Compatibility note: `HELLO` now carries a 32-byte token when `--token-file` is enabled; older `v4.0.0` `libvulkan_vroot.so` builds require updating alongside `vgpud` when token auth is active (standalone `vgpud` without `--token-file` remains backward-compatible).*
- **SLSA Provenance & Private Vulnerability Reporting (`.github/workflows/release.yml`, `SECURITY.md`)**: Added SHA-pinned `actions/attest-build-provenance` (`v2`) for release artifacts (verifiable via `gh attestation verify`), added a CI tag-vs-`VROOT_VERSION` hard gate, linked GitHub Private Vulnerability Reporting, and documented the unauthenticated `.vckpt` restore threat model.

### Added & Fixed
- **Pinned OCI Digest Pulls (`vrun.py`)**: `vrun pull` now accepts `image@sha256:<digest>` (and `registry/repo:tag@sha256:<digest>`) and verifies downloaded manifest and index-child SHA-256 digests.
- **Android Platform & Restore Diagnostics (`vrun.py`)**: `vrun doctor` surfaces non-alarming `[INFO]` Android 12+ Phantom Process Killer guidance, live `PROT_EXEC` / `targetSdk` status, and explicit `NONE — Fast Mode only` isolation status on `< 5.9` kernels; `vrun restore` prints `attempts=N` to distinguish settle waits from ASLR retries (`rc=75`).
- **`getdents64` Bind-Mount Visibility (`src/vkernel.c`, `src/overlayfs.c`)**: Synthesized direct child `--bind` / `-v` mounts (including single-file binds such as `/run/vgpu.sock` and `/run/vgpu.token`) into parent directory `getdents64` listings.
- **Mali & `< 5.9` Kernel Test Matrix (`test_vroot.py`)**: Enabled `vgpud` + `libvulkan_vroot.so` + hardening tests on Mali devices (`/dev/mali0` / `/system/lib64/libvulkan.so`) and auto-gated `--sandbox` checks via `vroot --probe-kernel` (asserting clean `rc=125` fail-fast on `< 5.9` kernels).

### Verified
- **Physical Hardware #4 (`Xiaomi 2201116TG`, MediaTek Helio G96 + Mali-G57 MC2 Valhall, Android 13, Linux `4.19.191`)**: Verified clean build, 110k fuzzers, 8-thread + SIGALRM torture, `vbench`, OverlayFS, `vmeta v2`, `--read-only`, Mini-CRIU v5 delta (`2.9 KB` vs `5.58 MB`) + restore, `--sandbox` fail-fast (`rc=125`), and **`vgpud` + zero-libc `libvulkan_vroot.so` (token auth) on Mali-G57 MC2 Vulkan 1.1.177 (`SGEMM_512: 2.11 GFLOP/s`, `MALI_ICD_SAXPY_OK`)**.
- **Documentation**: Added **"Who Is `vroot` For?"** to `README.md`, explicitly documented single-process vs multi-process Mini-CRIU v5 limits (`postgres`/`nginx` workers) and `< 5.9` Fast-Mode-only isolation, and tightened framing (*"Reduced-Surface `--sandbox --gpu`"*).

## [4.0.0] - 2026-12-08 (Zero-Libc Compute-Only Vulkan ICD, True Zero-Copy `DMA-BUF`, Reduced-Surface `--sandbox --gpu` & `llama.cpp` `ggml-vulkan` via `llvmpipe`)
### Added
- **Zero-Libc Compute-Only Khronos Vulkan ICD v5 (`src/libvulkan_vroot.c`, `src/vgpu_proto.h`, `Makefile`, `install.sh`, `.github/workflows/release.yml`)**:
  - Built with `-nostdlib -fno-stack-protector -fno-builtin -mno-outline-atomics` (`57 KB` shared library, hard-gated at **`0 DT_NEEDED`** and **`0` undefined dynamic symbols (`U`)** in CI and Release workflows), allowing the exact same `.so` to load seamlessly under Alpine musl, Debian/Ubuntu glibc, and Termux Bionic `libvulkan.so.1`.
  - Implements full compute Vulkan 1.1/1.2/1.3 entrypoints required by `vulkaninfo` and `llama.cpp` (`ggml-vulkan` / `vulkan.hpp`): instance/device discovery with honest host capability pass-through (`VK_KHR_16bit_storage`, `VK_KHR_8bit_storage`, `VK_KHR_shader_float16_int8`, `VK_EXT_memory_budget`, `Maintenance3`/`4`, `Vulkan11`/`12`/`13` properties), device/queue/buffer/memory allocation, shaders, descriptor sets, compute pipelines (incl. `VkSpecializationInfo`), zero-RPC local command buffer recorder (`vkCmdBindPipeline`, `vkCmdBindDescriptorSets`, `vkCmdPushConstants`, `vkCmdDispatch`, `vkCmdPipelineBarrier`/`2`, `vkCmdCopyBuffer`/`2`, `vkCmdFillBuffer`, `vkCmdUpdateBuffer`), fences, timeline/binary semaphores, pipeline cache, events, query pools, and batched `vkQueueSubmit`/`2`.
- **Multi-Client `vgpud` RPC v2 & True Zero-Copy Memory (`src/vgpud.c`)**:
  - Added multi-client per-session Vulkan resource tables (up to `2048` shaders/pipelines/buffers/memory allocations/descriptor sets, `16 MiB` max payload) with automatic leak-free teardown on client disconnect or `SIGKILL`, while keeping `vgpud` RPC v1 (`--self-test`) 100% backward-compatible.
  - Added three-tier `SCM_RIGHTS` memory transport: (1) true zero-copy kernel **`DMA-BUF`** (`/dev/dma_heap/system` + `VkImportMemoryFdInfoKHR` + `DMA_BUF_IOCTL_SYNC` on Adreno Turnip), (2) true zero-copy **`VK_EXT_external_memory_host`** over `memfd` (Mesa `llvmpipe` / desktop Vulkan), and (3) universal staged `memfd` fallback (with pure `DEVICE_LOCAL` allocations skipping `memfd`/staging completely).
  - Added `VGPU_FORCE_SW=1` (opt-in software Vulkan testing), `VGPU_TRACE_RPC=1`, and `VGPU_TRACE_MISSING=1` diagnostics.
- **Safe `--sandbox --gpu` Auto-Wiring (`vrun.py`)**:
  - `vrun run --gpu --sandbox` and `vrun wake --image ... --gpu --sandbox` now auto-start `vgpud`, stage `/run/vgpu-icd/vroot_icd.json` + `libvulkan_vroot.so`, inject `VK_DRIVER_FILES` / `VK_ICD_FILENAMES` / `VROOT_VGPU_SOCK`, and keep raw **`/dev/kgsl-3d0` blocked (`-EACCES`)** (opening `/dev/kgsl-3d0` only when `--gui` is also passed for 3D Turnip+Zink graphics or via low-level `vroot --gpu`).

### Verified
- **Hardware Adreno 610 (Android 16 `CPH2631`, Alpine musl `--sandbox`, `/dev/kgsl-3d0` blocked `-EACCES`)**:
  - Stock Alpine `vulkaninfo --summary` and `llama-cli --list-devices` detect `Turnip Adreno (TM) 610 (5680 MiB)` cleanly over `/run/vgpu.sock`.
  - Real `vk_saxpy` (`N=65536`, 2 passes + `vkCmdPipelineBarrier` + `vkCmdCopyBuffer` + `vkResetFences`) passes with **`max_err=0`** over true zero-copy `DMA-BUF` (`DMA_BUF_IOCTL_SYNC`).
- **End-to-End `llama.cpp` (`ggml-vulkan`) inside Alpine musl `vrun run --gpu --sandbox`**:
  - Stock `apk add llama.cpp llama.cpp-vulkan llama.cpp-extras` running `llama-completion -m stories260K.gguf -ngl 99 --device Vulkan0` generates coherent tokens (`", there was a little girl named Lily. She loved to play outsid"`, `43.70 tok/s`) with `/dev/kgsl-3d0` blocked `-EACCES` (verified via `VGPU_FORCE_SW=1` Vulkan 1.4 `llvmpipe`, since Adreno 610 silicon lacks hardware `VK_KHR_16bit_storage`).

## [3.3.0] - 2026-12-07 (Native C `vwake` Scale-to-Zero, Loopback Hardening, `--read-only`, `--pids-limit` & 110k ASan/UBSan Fuzzing)
### Security & Hardening
- **`--sandbox` Host Loopback Isolation (`src/sandbox.c`, `src/main.c`, `vrun.py`)**: Enforced out-of-process loopback connect filtering in `SECCOMP_RET_USER_NOTIF` (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::`, `::ffff:127.0.0.0/104`) so sandboxed containers cannot probe unrelated local host services (`vrun_ui`, `vswarm`, Termux daemons) — returning `-EACCES` while automatically allowing container self-bound ports (recorded on `bind()` via `getsockname()`), published `--map-port` ports, `127.0.0.53:53` systemd-resolved DNS, and explicit `--allow-loopback <port>` allowlists.
- **Dual-Enforced `--read-only` Rootfs (`src/vkernel.c`, `src/sandbox.c`, `src/vmeta.c`, `vrun.py`)**: Locks container rootfs and `upper/` read-only (`-EROFS`) across all mutating syscalls (`openat` write/create/trunc/append, `mkdirat`, `unlinkat`, `symlinkat`, `linkat`, `renameat`/`renameat2`, `fchmod`/`fchmodat`, `fchown`/`fchownat`, `utimensat`, `truncate`, plus `vmeta v2` sidecar suppression) in both Fast Mode and out-of-process `--sandbox`, while keeping explicit `--bind` mounts and `/dev/null`..`/dev/pts/*` writable.
- **Anti-Drift `--pids-limit <N>` Without `RLIMIT_NPROC` (`src/vkernel.c`, `src/sandbox.c`, `vrun.py`)**: Enforces per-container live task limits without touching shared-UID `RLIMIT_NPROC` (preventing Termux host starvation) via `SIGKILL`-resilient pruning in Fast Mode and exact kernel `/proc/<pid>/task` counting in `--sandbox` (`clone` + `CLONE_THREAD`, returning `-EAGAIN` at quota and recovering cleanly after child exits).
- **Expanded Adversarial Fuzzing (`tests/fuzz_elf.c`, `tests/fuzz_sandbox.c`, `Makefile`, `ci.yml`)**: Added 60,000 deterministic fuzz tests (30k `elf_validate_plan()` across `4K`/`16K`/`64K` pages + 30k `sandbox.c` truncated loopback `sockaddr` & path-boundary / `--read-only` fuzzing) alongside 50k cBPF fuzzing — totaling **110,000 fuzz cases** gated under **ASan + UBSan** in GitHub Actions CI.

### Added
- **Native C `vwake` Scale-to-Zero Proxy (`src/vwake.c`, `vrun.py`, `Makefile`, `release.yml`)**: Replaced the resident Python holding loop in `vrun wake` (when `--save-on-idle` is off) with an `18 KB` single-threaded non-blocking `epoll` C binary (`< 1 MB` RSS) launched via `os.execve()` — eliminating resident Python RAM and `~0.8 s` Python cold-start delay on every wake (with automatic `EX_TEMPFAIL` ASLR retry).
- **On-Demand Cold-Start Mode (`vrun wake --image <IMG> ...`)**: Added CRIU-free on-demand container wake/sleep directly inside `vwake` (with `--gpu`, `--sandbox`, `--guest-port`, `--ready-timeout`), enabling zero-idle-RAM / zero-idle-VRAM Pocket AI (`llama-server`) and HTTP services.

## [3.2.1] - 2026-12-07 (Field Ergonomics, Non-Root `/proc/stat` & `mprotect` `.rodata` Guard)
### Added
- **Non-Root `/proc/stat` CPU Telemetry (`src/vproc.c`, `src/vkernel.c`)**: Automatically prefers real kernel `/proc/stat` when readable (native Linux/CI) and synthesizes per-core `USER_HZ=100` busy/idle jiffies from `/sys/devices/system/cpu/cpu*/cpuidle/state*/time` + `CLOCK_MONOTONIC` when Android SELinux blocks `/proc/stat` with `-EACCES` (including `faccessat`/`newfstatat`/`statx` fallbacks so `htop`, `top`, `procps`, and `psutil` work in both Fast Mode and `--sandbox`).
- **Docker-Compatible CLI Ergonomics & Private Registry Auth (`vrun.py`)**:
  - Multi-container arguments for `vrun stop name [name ...]` and `vrun rm [-f] name [name ...]`.
  - Added `vrun ps [-a|--all] [-q|--quiet]` and `vrun checkpoints rm <name> [name ...]` (alongside `--rm`).
  - Added `vrun login [registry] -u <user> [-p <pass> | --password-stdin]` and `vrun logout [registry]`, storing credentials with `0600` permissions in `oci-store/auth.json` and wiring Basic/Bearer `WWW-Authenticate` + custom registry prefixes (e.g. `ghcr.io/org/app:tag`) into `vrun pull`.

### Fixed
- **`mprotect(PROT_EXEC)` `.rodata` Guard (`src/rewriter.c`)**: Added cold `noinline` helper `rw_rewrite_mprotect_exec()` that resolves file-backed ELF VMAs via `/proc/self/maps` and delegates to section-bounded `rw_rewrite_elf_shdr_exec()` (`SHF_EXECINSTR | SHF_ALLOC`), preventing `mprotect(PROT_READ | PROT_EXEC)` on merged `R+E` ELFs from patching literal `0xd4000001` bytes in `.rodata` while keeping anonymous JIT buffers unaffected.

## [3.2.0] - 2026-12-07 (Stable Release — Hardened, Multi-Kernel & Multi-Device Verified)
### Performance
- **Hot-Path Optimizations (`docs/HOTPATH_WORKLOAD_EXPERIMENTS.md`)**:
  - **Pure-ARM64 Leaf Fast-Path (`src/trampoline.S`, `src/rewriter.c`, `src/vroot.h`)**: Added `RW_CLASS_LEAF` (`getpid`, `getuid`, `geteuid`, `getgid`, `getegid`, `brk`, `setgroups`, `capset`, `mount`, `umount2`, `chroot`) directly inside `vroot_rewriter_bridge` with zero 64 KB stack pivot, zero atomic slot scan, and zero C stack frame (automatically promoted to `RW_CLASS_FAST` if a guest installs `seccomp()`; cuts `getpid` bridge ratio from `1.80×` to `1.28–1.35×` Native).
  - **Zero-NEON Freestanding C Bridge (`Makefile`, `src/vmeta.c`, `src/trampoline.S`, workflows)**: Compiled `vroot` with `-mgeneral-regs-only -fno-builtin` and replaced the 144-byte struct copy in `vmeta.c` with `k_memcpy()` after `nm -u` auditing revealed `memcpy`/`memset`/`strlen` libc emissions; removed all 48 NEON `q0..q31` `stp`/`ldp` instructions (`384 B` store + `384 B` load per syscall) and shrank the bridge pivot frame `544 B -> 160 B`.
  - **Coherent Direct-Mode Path Cache & `openat` `fstat` Skip (`src/overlayfs.c`, `src/vkernel.c`, `src/main.c`)**: Embedded `direct_ovl_shm` inside `MAP_SHARED` `g_vstate`, expanded `OVL_PCACHE_SZ` `64 -> 512` with an `__attribute__((noinline))` `resolve_path_slow()` split (`5.14×` faster Direct-Mode Python `20k stat`, `1.07–1.10×` `vbench stat`), and skipped redundant `fstat()` calls on non-upper/write `openat()` opens.
  - **Dispatcher Stack Shrink & 32B Batch `.text` Scan (`src/vkernel.c`, `src/rewriter.c`)**: Extracted large-buffer cold handlers (`getdents64`, `linkat` fallback copy, `sendmmsg`) into `noinline` helpers and added a 32-byte (8-instruction) pre-scan in `vroot_rewrite_region_prot()`.

### Fixed
- **Inverted `get_dirfd_guest_path()` Check (`src/vkernel.c`)**: Fixed `== 0` -> `!= 0` in `__NR_fchmod`, `__NR_fchownat` (`AT_EMPTY_PATH`), and `__NR_fchown` so `tar -xpf` and `os.fchmod`/`os.fchown` preserve non-root `uid:gid` and `04755` setuid bits instead of reverting to `0:0:755`.
- **`/dev/shm` OverlayFS CoW Leak & `--sandbox` Compatibility (`src/overlayfs.c`)**: Aliased `/dev/shm[/...]` -> `/tmp[/...]` in `guest_to_host()` and `resolve_path()` so POSIX shared memory writes stay isolated inside `--upper`/`--bind` without mutating lower base rootfs images and work inside `--sandbox`.
- **`linkat` Fallback Mode & `vmeta` Inheritance (`src/vkernel.c`)**: Restored explicit `fchmod()` on Android SELinux hardlink-copy fallbacks (preventing host `umask 0077` from stripping permissions) and propagated source `vmeta` `uid`/`gid`/`mode` metadata to the destination link.
- **`--sandbox` `DISPLAY=:0` Abstract `AF_UNIX` Fallback (`src/sandbox.c`)**: Returned `-ECONNREFUSED` (instead of `-EACCES`) on blocked `connect(AF_UNIX@abstract)` probes and suppressed routine non-debug `BLOCKED` logs for `@/tmp/.X11-unix/X*` so `libxcb`/`libX11` cleanly fall back to bind-mounted filesystem `/tmp/.X11-unix/X0` (verified live on Termux:X11 `DISPLAY=:0` with `xclock`, `xeyes`, `xterm`, `xdpyinfo`) while keeping abstract sockets 100% blocked.
- **`--sandbox` Dead-PID `kill`/`tgkill` `-ESRCH` Handling (`src/sandbox.c`)**: Added `sup_signal_deny()` to return `-ESRCH` cleanly without false `BLOCKED` logs on reaped/non-existent PIDs/PGIDs (`pid > 1` or `pgid > 1`) while preserving `-EPERM` + `BLOCKED` logging for `kill(-1)`, `pid <= 1`, and live foreign host processes.
- **Python `3.14` Frozen `.rodata` Safety in Binary Rewriter (`src/rewriter.c`, `src/elf_loader.c`)**: Added `rw_rewrite_elf_shdr_exec()` (`SHF_EXECINSTR | SHF_ALLOC` section intersection, chunked up to 4096 sections) so `mmap(PROT_EXEC)` on `libpython3.14.so` and other merged `R+E` ELFs never overwrites literal `0xd4000001` bytes inside `.rodata` frozen bytecode; removed the 128-section cap in `src/elf_loader.c`.
- **Clean Process-Tree Shutdown on `vrun stop` (`vrun.py`)**: Added `_collect_container_pids()` and updated `cmd_stop()` so child/grandchild processes holding published `-p` host ports are never orphaned when PID 1 exits on `SIGTERM`, fixing `vrun stop` -> `vrun start` port-forwarding reuse.
- **Release Packaging & `vgpud --help` (`.github/workflows/release.yml`, `src/vgpud.c`)**: Included `test_vroot.py` in `.deb`/tarball artifacts so `vrun bench` works out of the box, and added `-h`/`--help` support to `vgpud`.
- **Pre-Release Security & Packaging Audit Fixes (`vrun.py`, `vrootd.py`, `src/sandbox.c`, `src/overlayfs.c`)**:
  - Persisted & inherited `sandbox`, `no_net`, `gpu`, and `gui` flags across `state.json`, `vrun start`, `vrun exec`, `vrun restore`, and `vrootd` `--restart always` (closing a security downgrade where restarted/exec'd sandboxed containers silently dropped `--sandbox`/`--no-net`).
  - Added strict identifier validation (`is_safe_name`/`validate_safe_name`) rejecting `..`, `/`, and unsafe characters for container/snapshot/checkpoint names in `vrun.py` and `vrootd.py` `/containers/create`.
  - Added `VROOT_STORE_DIR` override and automatic read-only `BASE_DIR` fallback (`~/.local/share/vroot/oci-store`) shared across all Python CLIs, unified `VROOT_VERSION` across `vrun`/`vrootd`/`vbench`, bounded `--sandbox` `connect_worker_thread` concurrency (`MAX_CONNECT_WORKERS=64`, `64 KiB` stack), and tightened `/dev/shm` prefix boundary checks in `src/overlayfs.c`.
- **`--sandbox` Fail-Fast Probe on Linux `5.0–5.8` Kernels (`src/sandbox.c`)**: Added an upfront `user_notif` + `ADDFD` + `pidfd_getfd` capability check in `enter_sandbox_supervisor()` when `uname().release < 5.9`, so Linux `5.0–5.8` kernels (which accept `SECCOMP_FILTER_FLAG_NEW_LISTENER` but lack `ADDFD`/`pidfd_getfd`) exit cleanly with `rc=125` and an actionable `Linux 5.9+` message instead of entering the supervisor.
- **4K-Aligned Guest ELFs on Real 16 KiB & 64 KiB Kernels (`src/elf_loader.c`)**: When a 4K-aligned guest binary (`-z max-page-size=4096`) shares a 16 KiB/64 KiB host page across `PT_LOAD` segments (`has_page_overlap == 1`), `load_elf_file()` now sanitizes its private in-memory `AT_PHDR` copy so `musl`'s `reclaim_gaps()` never donates shared `.text`/`.dynstr` bytes to `malloc()` and `PT_GNU_RELRO` never strips `PROT_EXEC`/`.text` or `PROT_WRITE`/`.data` on the shared page (zero effect on 4K hosts or 16K/64K-aligned binaries).
- **64 KiB Trampoline Island Alignment (`src/rewriter.c`)**: Raised `RW_ISLAND_SZ` from `16384U` to `65536U` (universal multiple of 4K, 16K, and 64K; `2,047` stubs/island) so `overlaps_protected()`, `mprotect()`, and Mini-CRIU v5 island save/restore cover full 64 KiB pages.
- **`vgpud` Hardware GPU Selection on Mali/Non-Adreno (`src/vgpud.c`)**: Switched Vulkan loader probing to a 2-pass strategy that prefers real hardware GPUs (`VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU` / `DISCRETE_GPU`) before CPU software rasterizers (`llvmpipe`), so Mali/Xclipse Termux environments skip Termux `llvmpipe` and load `/system/lib64/libvulkan.so` directly (preserving Adreno Turnip + DMA-BUF zero-copy).
- **`vrun doctor` Mali GPU Detection (`vrun.py`)**: Detects `/dev/mali0` and `/system/lib64/libvulkan.so` in addition to `/dev/kgsl-3d0` so Mali devices report `[OK]` for Vulkan 1.1 fallback instead of a false `/dev/kgsl-3d0` warning.

### Verified
- **Real 16 KiB, 64 KiB & Legacy `< 5.9` ARM64 Linux Kernels (`.github/workflows/kernel-pagesize-matrix.yml`, run `47798620356`)**: Live-booted official Debian 13 `6.12.118+deb13-arm64-16k` (`"page_size":16384`), Ubuntu `6.8.0-151-generic-64k` (`"page_size":65536`), Ubuntu `5.4.0-216-generic` (`user_notif=1, addfd=0`), and Debian 10 `4.19.0-27-arm64` (`user_notif=0, pidfd=0`) in headless `qemu-system-aarch64` on `ubuntu-24.04-arm`, passing Fast Mode, `--no-rewrite`, OverlayFS CoW, `vmeta v2`, `vproc`, and `test4k` on all 4 kernels — plus `--sandbox` on 16K/64K and clean `rc=125` fail-fast on `5.4`/`4.19` (`README.md`).
- **Physical Hardware #2 (`2409BRN2CY`, Android 14, Linux `5.10.209`, MediaTek + Mali-G52 MC2, 4 KiB)**: Verified NDK API 26 `.deb`, `vrun doctor` (`10 OK` incl. Mali Vulkan ready), Fast Mode, `--no-rewrite`, `--sandbox` 2-step `ADDFD` (`addfd_send=0`), `apk add --no-cache jq`, `/dev/shm`, and Mini-CRIU v5 incremental delta (`99.9%` saved) + `--sandbox` restore (`README.md`).
- **Physical Hardware #3 (`21121119SG` / Redmi 10 2022, Android 13, Linux `4.14.186`, MediaTek Helio G88 + Mali-G52 MC2, 4 KiB)**: Verified real Android `< 5.0` kernel Fast Mode (`vrun doctor` `24.2 ms`), `apk`, `curl HTTP/2`, `commit`, `snapshot`, `clone`, `Dockerfile build`, Mini-CRIU v5 (`77.6 ms` freeze / `96.0 ms` restore), `warm`, `daemon`, clean `--sandbox` fail-fast (`rc=125`), and hardware Mali-G52 Vulkan 1.1 compute (`SAXPY_1M rc=0 ok=1`, `SGEMM_512 rc=0 ok=1`, `1.36 GFLOP/s`) (`README.md`).

## [3.2.0-rc3] - 2026-12-02 (Release Candidate — Security Hardening & Multi-Distro Verified)
### Security & Hardening
- **`--sandbox` P0 Hardening (`src/sandbox.c`)**: Isolated sandbox root process group (`setpgid(0, 0)` + `PR_SET_PDEATHSIG(SIGKILL)` + `SIGTERM`/`SIGINT` group forwarding), blocked `kill(-1, ...)` and foreign process groups, blocked abstract namespace `AF_UNIX` (`sun_path[0] == '\0'`) and autobind sockets, eliminated `SECCOMP_USER_NOTIF_FLAG_CONTINUE` FD-swap TOCTOU on `connect`/`bind` across all domains (offloading blocking TCP `connect()` to detached supervisor worker threads), expanded outer BPF hard-denies to **62 syscalls** (`*xattr`, `fchownat`, `mknodat`, `fanotify_*`, `mq_*`, `quotactl`, `acct`, `shmget`/`shmctl`/`shmat`/`shmdt`) + `clone3 -> ENOSYS`, closed `upper/` symlink-swap races via confined component-by-component `O_NOFOLLOW` walks (avoiding Android-blocked `openat2`), added `prctl(PR_SET_DUMPABLE, 0)` on the supervisor, blocked `/proc/*/mem` & `/proc/*/map_files`, and expanded the Red-Team suite to **26 vectors**.
- **16 KiB Merged-Page `RWX` Preservation (`src/rewriter.c`, `src/elf_loader.c`)**: Added `vroot_rewrite_region_prot()` so 16 KiB/64 KiB pages shared between `PF_X` (`.text`) and `PF_W` (`.data`/`.got`) — as well as `RWX` `mmap`/`mprotect` pages — never have `PROT_WRITE` stripped after `svc #0` patching.

### Added
- **Android 8–9 `vproc` Fallback (`src/vproc.c`)**: Automatically falls back to an immediately-unlinked private temp file under `g_sock_dir` (`vr-vproc-*`) or `g_upper` if `memfd_create()` returns `-EPERM`/`-ENOSYS`.
- **Fail-Fast `VA_BITS` Guard (`vrun.py`)**: `check_ckpt_va_compat()` verifies checkpoint VMA addresses against the host kernel's `VA_BITS` (39-bit Android vs 48-bit Linux) before invoking `vroot --restore`.
- **Multi-Distro `-static-pie` CI Verification (`.github/workflows/release.yml`)**: Live-verifies the released `-static-pie` musl `vroot` binary inside `alpine:3.21` (musl, zero glibc) and `debian:12-slim` (glibc 2.36) containers in addition to `ubuntu-24.04-arm`.

## [3.2.0-rc2] - 2026-12-02 (Release Candidate — Broader ARM64 Portability)
### Added
- **Linux ARM64 `-static-pie` `vroot` (musl, 64 KiB ELF aligned)**: Release workflow now builds `vroot` as a `DYN` `-static-pie` musl binary with zero `PT_INTERP` and `-Wl,-z,max-page-size=65536` (targeting ARM64 Linux distros on 4K/16K/64K kernels without glibc symbol coupling, avoiding `0x400000` static-guest collisions, and reducing host VMAs during Mini-CRIU restore; verified in CI on `ubuntu-24.04-arm` + Alpine 3.21 musl; 16K/64K kernels await field reports; optional `vgpud` remains dynamically linked for `dlopen("libvulkan.so")`).
- **Broader Android Target (NDK API 26 / Android 8.0+ & 16 KiB ELF Alignment)**: Lowered Android release target to `aarch64-linux-android26-clang` with `-Wl,-z,max-page-size=16384` (and `Makefile` default `LDFLAGS`), backed by automated CI hard-gates verifying every `LOAD` segment alignment (`>= 0x4000` Android, `>= 0x10000` Linux) and zero strong (`U`) post-API-26 Bionic imports (`llvm-nm -u`). Physically verified on Android 16 (4K); Android 8–14 and 16K devices await field reports.
- **Best-Effort Vulkan 1.1 & Vendor Loader Fallback (`src/vgpud.c`)**: Lowered Vulkan instance `apiVersion` to `1.1` (matching SPIR-V 1.0 compute shaders) with automatic fallback from Termux Turnip to system `/system/lib64/libvulkan.so` / `libvulkan.so.1` while dynamically querying DMA-BUF extensions so GPUs lacking DMA-BUF degrade to staged copy buffers without `VK_ERROR_EXTENSION_NOT_PRESENT` (verified on Adreno 610 + Turnip; non-Adreno GPUs untested on hardware).

### Fixed
- **`--sandbox` 2-Step `ADDFD` Fallback & Older-Kernel Diagnostics (`src/sandbox.c`)**: Preserved `errno` before `close(sfd)` in `inject_open_fd()`, atomically cached `g_has_addfd_send` so Linux 5.9–5.13 kernels avoid repeated `EINVAL` probes on every `openat` (untested on 5.9–5.13 hardware; micro signal-race between the two ioctls is isolation-safe but may leak 1 FD if interrupted), and printed an actionable message when kernels `< 5.9` lack `SECCOMP_FILTER_FLAG_NEW_LISTENER` (Fast Mode only).
- **Musl Compatibility (`src/vroot.h`, `src/checkpoint.c`, `src/vkernel.c`)**: Guarded `<linux/stat.h>` / `<asm/sigcontext.h>` against musl header conflicts and avoided `unsigned long long *` aliasing on `uc_mcontext.regs`.

## [3.2.0-rc1] - 2026-12-02 (Release Candidate)
### Added
- **Mini-CRIU v5 — `TCP_LISTEN`, `epoll` & `eventfd` Replay (`src/checkpoint.c`, `VROOT_CKPT_VERSION=5`)**:
  - Introspects live listening/bound sockets (`TCP_LISTEN`, bound `UDP`, listening `AF_UNIX`) at freeze time via `getsockopt(SO_DOMAIN/SO_TYPE/SO_PROTOCOL/SO_ACCEPTCONN/SO_REUSEADDR/SO_REUSEPORT/IPV6_V6ONLY)` + `getsockname()` without touching hot-path `vkernel.c`.
  - Captures `anon_inode:[eventpoll]` registrations (`tfd`, `events`, 64-bit `data`) and `anon_inode:[eventfd]` counters/flags from `/proc/self/fdinfo/<fd>`, restoring sockets/files/pipes/eventfds in Pass 1 and recreating `epoll` instances + `epoll_ctl(EPOLL_CTL_ADD)` in Pass 2 before `rt_sigreturn`.
  - Verified live on `nginx:alpine` (including dual-stack IPv4+IPv6 `socks=2 epolls=1` in CI) and `python:3-alpine` HTTP servers across full process death (`0 B` RAM) and `--sandbox` resurrection.
- **Serverless Scale-to-Zero Holding Proxy (`vrun wake` in `vrun.py`)**:
  - Holds incoming TCP/HTTP connections while a container sleeps at `0 B` RAM, resurrects the Mini-CRIU v5 snapshot (supporting `--sandbox` and fast `--ready-port` settle), forwards full bidirectional traffic with zero `ECONNREFUSED`, and auto-scales back to `0 B` RAM after `--idle` seconds (with optional `--save-on-idle` to persist mutated in-memory state).
  - Verified live on real `nginx:alpine` inside `--sandbox`: Cold Wake #1 in `202.6 ms`, auto-scale to `0 B` RAM, Cold Wake #2 in `160.7 ms` — `HTTP 200 OK` on every request.
- **Incremental Page-Hash Delta Checkpoints & Time-Travel Branching (`vrun checkpoint --parent` in `vrun.py`)**:
  - Computes page-level (`g_page_size`: 4K/16K/64K) dirty-page diffs post-freeze with 0% runtime overhead and zero signal conflicts, supporting chained deltas (`base -> d1 -> d2`), parent-deletion guards in `vrun checkpoints --rm`, and bit-exact materialization validated by `vroot`'s native whole-image CRC-32.
  - Verified live: `nginx:alpine` delta compressed `14,744 KB -> 10 KB` (`99.9% saved`); `python:3-alpine` stateful server compressed `31.80 MB -> 190.5 KB` (`99.4% saved`) and chained `155.4 KB` (`99.5% saved`) with verified backwards/forwards Time-Travel inside `--sandbox`.
- **`vgpud v2` — True Zero-Copy Kernel `DMA-BUF` Vulkan 1.3 Compute (`src/vgpud.c`)**:
  - Probes and enables `VK_KHR_external_memory`, `VK_KHR_external_memory_fd`, and `VK_EXT_external_memory_dma_buf` plus `/dev/dma_heap/system` (`DMA_HEAP_IOCTL_ALLOC` + `DMA_BUF_IOCTL_SYNC`), with automatic `memfd` zero-socket-copy fallback.
  - Added `SCM_RIGHTS` FD RPC ops `VGPU_OP_ALLOC_DMABUF (5)`, `VGPU_OP_SGEMM_FD (6)`, and `VGPU_OP_SGEMM_RELU_FD (7)` (hand-assembled SPIR-V 1.0 Neural Dense Layer `C = ReLU(A x B)`).
  - Verified on Adreno 610 Turnip: `DMABUF_ZERO_COPY_SGEMM_RELU_512` (`zero_copy=1 ok=1`) runs in `66.42–68.34 ms` (`3.93–4.04 GFLOP/s`, ~2× faster than copy-buffer `SGEMM_512`), and executes end-to-end from inside `python:3-alpine --gpu --sandbox` (`N=256`, `25.76 ms` GPU / `32.39 ms` e2e).

## [3.1.0-rc1] - 2026-12-01 (Release Candidate)
### Added
- **Production-Ready Hardening & Scale (`src/vmeta.c`, `src/vseccomp.c`, `src/elf_loader.c`, `tests/fuzz_vroot.c`, `.github/workflows/release.yml`)**:
  - **Dynamic Auto-Growing `vmeta` v2 (`src/vmeta.c`)**: Upgraded `upper/.vroot_meta` to a two-region `MAP_SHARED` hash table (`VMETA_SLOTS_OFF=65536` for 4K/16K/64K portability) that auto-grows dynamically (`2048 -> 4096 -> ... -> 65536` slots) with tombstone reclamation and cross-process auto-remap, keeping its internal FD (`>= 300`) excluded from `execve` `FD_CLOEXEC` and Mini-CRIU FD dumps.
  - **Virtualized `rt_sigaction(SIGSYS)` & Real `SECCOMP_RET_TRAP` Delivery (`src/vseccomp.c`, `src/vkernel.c`, `src/elf_loader.c`)**: Protects `vroot`'s internal `SIGSYS` handler while storing the guest's `SIGSYS` action (reset on `execve`) and delivering ABI-exact `siginfo_t` (`SYS_SECCOMP`, `si_syscall`, `si_arch`, `si_errno`) + editable `uc->uc_mcontext.regs[0]` on `SECCOMP_RET_TRAP`.
  - **ELF Loader Hardening & Adversarial Fuzz Gate (`src/elf_loader.c`, `tests/fuzz_vroot.c`, `Makefile`, `.github/workflows/ci.yml`)**: Added 64-bit `p_vaddr + p_memsz` wraparound, `p_filesz > p_memsz`, `ET_EXEC` null-page, `PT_INTERP` truncation, and cBPF 32-bit `BPF_JA` wraparound checks; added `make fuzz` (50,000 mutated/structured cBPF programs) plus malformed ELF and forged-CRC checkpoint rejection gates in `test_vroot.py` and CI.
  - **Version CLI & Multi-Target Automated Release Pipeline (`--version`, `.github/workflows/release.yml`)**: Added `vroot --version` / `vrun --version` (`3.1.0-rc1`) and tag-triggered GitHub Release builds for **Linux ARM64 (glibc `.tar.gz`)** and **Android/Termux ARM64 (Bionic NDK API 29 `.tar.gz` + Termux `.deb`)** with unified `SHA256SUMS` verification.
- **OS-Grade ARM64 Compatibility Triad (`g_page_size`, `src/vseccomp.c`, `src/vmeta.c`)**:
  - **Dynamic `4 KiB` / `16 KiB` / `64 KiB` Page-Size Support**: Replaced hardcoded 4K page constants across `src/main.c`, `src/elf_loader.c` (incl. shared-page `PT_LOAD` overlap merging for legacy 4K ELFs on 16K/64K kernels and dynamic `AT_PAGESZ`), `src/rewriter.c`, `src/overlayfs.c`, `src/checkpoint.c`, `src/sandbox.c`, and `src/vkernel.c`; exposed `"page_size"` in `vroot --probe-kernel` and `vrun doctor`.
  - **Userspace cBPF VM for Guest `seccomp()` & `PR_SET_NO_NEW_PRIVS` (`src/vseccomp.c`)**: Virtualizes `prctl(PR_SET/GET_NO_NEW_PRIVS, PR_SET/GET_SECCOMP)` and `seccomp(SET_MODE_STRICT/FILTER, GET_ACTION_AVAIL)` with full classic BPF validation, stacked filter evaluation (exact Linux lowest-action precedence), and dynamic `RW_CLASS_SECCOMP_GATE` activation in `src/rewriter.c` so both virtualized and native rewritten syscalls enforce guest filters with zero overhead when unused.
  - **Zero-SQLite Persistent Virtual Ownership & Mode (`src/vmeta.c`)**: Stores `fchown`/`fchownat`/`fchmod`/`fchmodat` metadata (non-root UID/GID + `07777` suid/sgid/sticky bits) in a `MAP_SHARED` hash table at `upper/.vroot_meta` (hidden from guest `getdents64`, excluded from guest VMAs), projected into `newfstatat`/`fstat`/`statx` and kept consistent across `unlinkat`/`renameat`, restarts, and migrations; verified in `test_vroot.py` `[4/11]` & `[5/11]` in both Fast Mode and `--sandbox`.
- **Mini-CRIU v4 Anonymous Pipe Preservation, Warm-Boot & Live Cross-Host Migration (`src/checkpoint.c`, `vrun.py`, `vswarm.py`)**:
  - Upgraded checkpoint format to `VROOT_CKPT_VERSION=4` (`MAX_CKPT_PIPES=32`, `MAX_PIPE_BUF=65536`): groups open `pipe:[ino]` FDs by kernel `pipefs` inode, captures exact unread in-flight bytes non-destructively via `FIONREAD` + `tee(2)` (with drain/re-inject fallback, preserving even half-closed EOF pipes across `--leave-running` and atomic-rollback migration), recreates pipes at collision-free high FDs (`>= 256` via `F_DUPFD_CLOEXEC`), re-injects payloads, preserves `O_NONBLOCK`/`FD_CLOEXEC`, and closes unused write-ends for exact half-closed `EOF` semantics.
  - Added portable SHA-256 `.vckpt.tar.gz` checkpoint bundles (`vrun checkpoint --export` / `vrun restore --from-bundle` with automatic local OCI `rootfs` resolution), sub-100 ms instant warm-boot snapshots (`vrun warm` + live-output early settle in `cmd_restore`), and live cross-host container migration over HTTP (`vrun migrate`, `vrun swarm migrate`, `/agent/migrate-receive`, `/swarm/migrate`) with atomic rollback when transfer or remote resurrection fails.
  - Expanded `test_vroot.py` `[10/11]` to verify 3-thread + 2-pipe (`in-flight` + `half-closed EOF`) dual restore, `vrun warm` instant clone, and end-to-end `vrun migrate` into `--sandbox` (including wrong-token atomic rollback).
- **Multi-Thread Mini-CRIU v3 (`src/checkpoint.c`, `VROOT_CKPT_VERSION=3`)**:
  - Added cooperative lock-free sibling quiescing across `/proc/self/task` (`MT_PREPARE` / `MT_CAPTURE` / `MT_RELEASE` / `MT_ABORT`, distinguishing self-`tgkill` via `SI_TKILL`, aborting to `RETRY` on mid-`vroot` PC or concurrent thread spawn, up to `64` threads).
  - Captures and atomically restores per-thread ARM64 GPRs, `sp`, `pc`, `pstate`, `TPIDR_EL0`, NEON `v0..v31`, and 8-byte `uc->uc_sigmask` via raw `clone(CLONE_THREAD)` onto dedicated static `g_restore_stacks` slots followed by per-thread `rt_sigreturn`.
  - Added a 3-live-thread ARM64 ELF dual-restore test (Fast Zero-SIGSYS + `--sandbox`) in `test_vroot.py` `[10/11]` verifying `threads=3`, `TPIDR_EL0`, NEON `q20`, `uc_sigmask`, and continued atomic worker counters.
- **Host Kernel Compatibility Diagnostics (`--probe-kernel`, `vrun doctor`)**:
  - Added `vroot --probe-kernel` (`src/sandbox.c`, `src/main.c`, `src/vroot.h`) using fork-isolated checks to emit JSON capability telemetry (`trap`, `memfd`, `user_notif`, `pidfd_open`, `pidfd_getfd`, `addfd`, `addfd_send`, `statx`, `faccessat2`), wired into `vrun doctor` (`Kernel Core/Fast Mode` & `Kernel --sandbox`) and asserted in `test_vroot.py` `[5/11]`.

### Security
- **Closed `SECCOMP_USER_NOTIF_FLAG_CONTINUE` TOCTOU & `/proc/self/root` Gaps in `src/sandbox.c`**:
  - Moved `execve`, `execveat`, and `chdir` into BPF `deny_syscalls[]` (**42** kernel hard-denied syscalls); `vroot` executes `execve`/`execveat` 100% in-process and lowers `chdir` via `k_chdir_path()` (`src/vroot.h`, `src/vkernel.c`, `src/checkpoint.c`) to TOCTOU-free `openat(O_RDONLY|O_DIRECTORY)+fchdir()`.
  - Eliminated path-buffer & `sockaddr_un` `CONTINUE` TOCTOU across `openat` (removed `O_NOCTTY` downgrade, translated `/proc/self*` inside supervisor, added Linux 5.15 `O_PATH` `ADDFD` retry), `newfstatat` (incl. `AT_EMPTY_PATH`), `statx` (incl. `AT_EMPTY_PATH`), `faccessat`/`faccessat2` (safely emulated via `newfstatat` + `__NR_faccessat`), `readlinkat`, `statfs`, `utimensat`, `inotify_add_watch`, and `AF_UNIX` `connect`/`bind` using `lookup_tgid()` + `pidfd_open(tgid)` + `pidfd_getfd()` + `process_vm_readv`/`process_vm_writev`.
  - Hardened `canonicalize_host_path()` on `/proc/...` paths to force magic symlinks (`/root`, `/cwd`, `/exe`, `/fd/<N>` subpaths) through `realpath()` instead of lexical-only handling, blocking `/proc/self/root/...` escapes.
  - Expanded Part `[8/11]` in `test_vroot.py` to **21 Red-Team exploit vectors** including live multithread pointer-flip TOCTOU races (`openat(O_NOCTTY)`, `newfstatat`, `AT_EMPTY_PATH`, `statx`, `faccessat2`, `statfs`, `inotify_add_watch`, `AF_UNIX connect`) and `/proc/self/root` escape checks.

### Fixed
- **Musl `popen()` / `posix_spawn(attr=NULL)` `uc->uc_stack` Altstack Restoration (`src/vkernel.c`)**: Updated `uc->uc_stack` alongside `sigaltstack()` in `CLONE_VFORK` children so Linux ARM64 `sys_rt_sigreturn()` (`restore_altstack(&uc->uc_stack)`) preserves the `128 KiB` private alternate signal stack instead of resetting `SS_DISABLE` and overflowing musl's 5.7 KiB spawn stack into `zero_attr->__fn` (fixing `postgres:16-alpine` `initdb` and musl `popen()`).
- **`--sandbox` `__NR_fchmodat` 3-Arg ARM64 ABI & `__NR_fchmodat2` Supervision (`src/sandbox.c`)**: Invoked raw 3-arg `syscall(__NR_fchmodat, AT_FDCWD, canon, mode)` instead of passing undefined register `a[3]` as libc `flags` (fixing `EINVAL` in Debian 13 `ldconfig`/`dpkg`/`apt` inside `--sandbox`), and added safe `__NR_fchmodat2` supervision + clean 4-arg/5-arg `__NR_renameat`/`__NR_renameat2` dispatch; added regression tests for both in `test_vroot.py`.
- **Zero-SIGSYS `--sandbox` `USER_NOTIF` + `SA_RESTART` Double-Execution Race**: Added lightweight native `rt_sigprocmask` async-signal shielding (`k_async_sig_shield_enter`/`exit` in `src/vroot.h`, `src/rewriter.c`, `src/overlayfs.c`, `src/main.c`) around sandboxed `USER_NOTIF` calls and `g_ovl_lock` directory tracking, plus `check_notif_valid()` pre-mutation guards in `src/sandbox.c`, preventing async signals (e.g. 500 Hz `SIGALRM` with `SA_RESTART`) from aborting a completed supervisor `unlinkat`/`mkdirat`/`openat`/`renameat` and replaying it into spurious `-ENOENT`/`-EEXIST`; kept per-error `err_detail` forensics in `test_vroot.py` (`vtorture`).
- **`vrun restore` ASLR Retry Window (`rc=75`)**: Moved `EX_TEMPFAIL` (`75`) host ASLR collision retries inside the settle window (`0.8 s`, up to 8 retries) in `vrun.py` so whole-image CRC-32 validation taking `> 50 ms` no longer skips automatic retry.
- **`vkernel.c` `rt_sigprocmask` Mask Persistence (`node:alpine` `SIGILL` crash)**: Read and update 8-byte kernel signal mask directly in `uc->uc_sigmask` across `SIGSYS` so `rt_sigreturn` preserves `SIG_BLOCK`/`SIG_UNBLOCK`/`SIG_SETMASK` edits and OpenSSL `sigsetjmp`/`siglongjmp` CPU feature probing (`SM3`/`SM4` probes); added `--debug` crash inspection (`insn=`) for unhandled `SIGILL`/`SIGBUS` and a dual-`SIGILL` `UDF #0` regression check in `test_vroot.py`.

### Changed
- **License**: Relicensed repository from MIT to **Mozilla Public License 2.0 (MPL-2.0)** (`LICENSE` + Exhibit A / SPDX headers across source files).

## [3.0.0-experimental] - 2026-11-28 (Pre-release)
### Added
- **Zero-SIGSYS ARM64 Dynamic Binary Syscall Rewriting (`src/rewriter.c`, `src/trampoline.S`)**:
  - Scans loaded `SHF_EXECINSTR` ELF sections and dynamically mapped `PROT_EXEC` shared libraries (`mmap`/`mprotect` hooks clamped to `fstat(fd).st_size` with ELF `PT_LOAD` `PF_X` parsing to prevent `SIGBUS`), rewriting `svc #0` (`0xd4000001`) in-place into PC-relative `b stub_i` branches into ±128 MB near trampoline islands.
  - Per-site 32-byte stubs with **128-byte red-zone skip** (`stp x16, x17, [sp, #-144]!`), lock-free 64 KB stack pool (`ldaxrb`/`stlxrb` with `PROT_NONE` guard pages), `-ffixed-x28` (protecting Go's `g` register), and static `MOVZ X8, #imm` elision for zero-overhead native syscalls.
  - Preserves 100% of `x1..x30`, `sp`, `NZCV`, NEON `q0..q31`, and 32-byte Go red-zone `[sp-32..sp-1]` (`['0','0','0']` canary).
  - Controlled 5-run pinned `cpu4-7@2.40GHz` medians (`[min–max]`): **`getuid()` = `143 ns`** `[141–146]` (answered in userspace without a kernel syscall; `93.9×` faster than `SIGSYS`), **`getpid()` = `841 ns`** `[827–867]` (`18.4×` faster than `SIGSYS`), and **OverlayFS `newfstatat` = `7.79 µs`** `[7.70–7.92]` (`1.13×` native, `2.51×` faster than `SIGSYS`, `49.3×` faster than pinned PRoot `384.1 µs` `[367.2–402.6]`).
  - Added `--no-rewrite` flag to both `vroot` and `vrun run`/`exec` (for stable `SIGSYS`-only mode and apples-to-apples comparisons in `vrun bench`).
- **Rootless Live Process Checkpoint & Restore (`Mini-CRIU` in `src/checkpoint.c`, `vrun checkpoint` / `vrun restore` / `vrun checkpoints`)**:
  - Cooperative in-process freeze via `VROOT_CKPT_SIG (63)` requiring zero root, zero `CAP_SYS_ADMIN`, and zero kernel `CONFIG_CHECKPOINT_RESTORE`.
  - Captures & restores full ARM64 CPU state (`x0..x30`, `sp`, `pc`, `pstate`, `TPIDR_EL0` TLS, 32 NEON registers `v0..v31`, `fpsr`, `fpcr`), all guest VMAs (with interval subtraction against `vma_merge()`), Zero-SIGSYS trampoline islands (automatically re-binding `+8` bridge pointers to the new process), open FDs with exact `lseek()` cursors & flags, `cwd`, and OverlayFS `upper/`.
  - Atomic EL1 hardware context resurrection via self-`tgkill(63)` + `rt_sigreturn`; pre-opens checkpoint image before entering `--sandbox` so `vrun restore --sandbox` works seamlessly.
  - Verified live: `36.3 ms` freeze → original PID killed (`0 B` RAM) → `58.8 ms` dual multiverse restore (Fast Mode + `--sandbox`) with 100% bit-exact RAM, NEON `double`, `TPIDR_EL0`, and FD cursor continuity.
- **Bare-Metal Adreno GPU Passthrough & Turnip Vulkan 1.3 Compute (`--gpu` + `src/vgpud.c`)**:
  - Denies `/dev/kgsl-3d0` (`-EACCES`) by default in both Fast Mode and `--sandbox`; unlocks bare-metal KGSL hardware access under `--gpu` (including via `SECCOMP_IOCTL_NOTIF_ADDFD` inside `--sandbox`!).
  - Added standalone zero-SDK-header Turnip Vulkan 1.3 Compute server `vgpud` (`src/vgpud.c`) with hand-assembled SPIR-V 1.0 Compute Shaders (`SAXPY` 1M FP32 in `6.57 ms`, `SGEMM` 512×512 = 268.4M FLOPs in `123.56 ms` / `2.17 GFLOP/s`), auto-mounted as `/run/vgpu.sock` inside `vrun run --gpu` containers.
- **Verification & Diagnostics**:
  - Expanded `test_vroot.py` to an **11-part adversarial verification suite** covering Zero-SIGSYS ABI+Red-Zone canary, Rootless Mini-CRIU dual restore, and Adreno `--gpu --sandbox` + Vulkan 1.3 Compute.
  - Upgraded `vrun bench` to compare Native vs `vroot v3.0` Zero-SIGSYS vs `vroot --no-rewrite` SIGSYS (and optional PRoot), and added GPU/`vgpud` diagnostics to `vrun doctor`.

## [2.0.0] - 2026-11-28
### Added
- **Out-of-Process Security Sandbox (`--sandbox` & `--no-net`) in `src/sandbox.c`**:
  - Stacked kernel-enforced `SECCOMP_RET_USER_NOTIF` supervisor running in a separate OS process with **zero IP-range bypass**.
  - TOCTOU-free `openat` via `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND` and supervisor-executed `unlinkat`/`mkdirat`/`symlinkat`/`linkat`/`renameat`/`truncate`/`fchmodat`.
  - Blocks host file reads/deletes, read-only base rootfs tampering, symlink escapes, foreign host PID `kill`/`tgkill`, host `execve`/`chdir`/`statx`/`readlinkat`, foreign `AF_UNIX` socket `connect`/`bind`, and hard-denies `ptrace`/`process_vm_*`/`bpf`/`userfaultfd`/`openat2`.
  - `--no-net` air-gap mode hard-blocks `socket(AF_INET/AF_INET6)` in kernel BPF.
  - Verified against a live **10-vector ARM64 Red-Team exploit** (which locates and jumps directly to `real_svc6` in memory) — **10/10 attacks blocked**, plus 8-thread `SIGSYS` torture & Traefik Go 3.2.5 passing inside `--sandbox`.
- **Virtual `/proc` PID Namespace (`src/vproc.c`)**:
  - Filters `getdents64("/proc")` to container processes only (mapping container `init_pid` → `1` and hiding all host processes), blocks direct access to foreign `/proc/<host_pid>` (`-ENOENT`), and synthesizes `/proc/<pid>/stat`, `/proc/<pid>/status`, and `/proc/sys/kernel/hostname` via `memfd_create`.
  - Sets kernel `PR_SET_NAME` task comm on in-process `execve` so `ps` shows real process names (`nginx`, `postgres`, `redis-server`, `busybox`) instead of `vroot`.
  - Added `--init-pid <PID>` wiring in `vrun exec`.
- **OverlayFS Fast-Path & Cross-Process Coherence (`src/overlayfs.c`)**:
  - Added `MAP_SHARED` `<upper>/.wh..wh..shm` coherence page (`gen` counter + `has_whiteouts` flag) shared across `fork()` and separate `vrun exec` processes.
  - Added 64-slot spinlocked resolved-path cache + single-pass `lstat` walk — cutting `newfstatat` OverlayFS latency from `~62–91 µs` down to **`~15 µs`** (`~3×` native, hitting the theoretical `SIGSYS` + 1 host syscall floor!).
- **Core Engine Syscall Completeness**:
  - Added `__NR_sendmmsg`, `__NR_recvmmsg`, and `__NR_getpeername` port remapping in `src/vkernel.c`.
  - Added dead-PID automatic garbage collection for orphaned `IPC_RMID` `vshm` segments after `SIGKILL`.
  - Raised ELF program header limit `e_phnum` from `64` → `256` in `src/elf_loader.c`.
  - Expanded `test_vroot.py` to an 8-part adversarial suite including `vproc`, cross-process OverlayFS coherence, 10-vector `--sandbox`/`--no-net` Red-Team exploit, and sandboxed 8-thread + Go Traefik torture tests.

## [1.4.0] - 2026-11-28
### Added
- **Modular C Architecture (`src/`)**: Split monolithic `vroot.c` into `src/vroot.h`, `src/main.c`, `src/vkernel.c`, `src/overlayfs.c`, `src/elf_loader.c`, and `src/trampoline.S` (0 warnings).
- **`vrun bench [--markdown|--json]`**: Reproducible Native vs `vroot` vs PRoot microbenchmark & multi-device Markdown report generator.
- **Open-Source Release Pack**: `README.md`, `LICENSE` (MIT), `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `.gitignore`, `install.sh`, and portable `BASE_DIR`/`$TMPDIR` resolution.

## [1.3.0] - 2026-11-28
### Added
- Multithread `SIGSYS` stack hardening, async nested-signal shield (`sigfillset`), ARM64 atomic spinlocks, `/proc/self/fd` unlimited `FD_CLOEXEC`, `PR_SET_CHILD_SUBREAPER`, OverlayFS `rewinddir()`, `vrun top`, `--cores`, `--restart`, `--mem` watchdog, `vrun doctor`, `vrun strace`, and `test_vroot.py`.

## [1.2.0] - 2026-11-28
### Added
- True Userspace OverlayFS (`--upper <dir>`) with CoW copy-up, `.wh.<name>` whiteouts, `.wh..wh..opq` opaque dirs, merged `getdents64`, clean `vrun commit`, and `vrun prune`.

## [1.1.0] - 2026-11-27
### Added
- Multi-Node Phone Swarm (`vswarm.py`) with Round-Robin Ingress Load Balancer + automatic failover.

## [1.0.0] - 2026-11-27
### Added
- Instant Snapshot, Time-Travel Restore, Clone & Commit (`vrun snapshot`, `vrun clone`, `vrun commit`).

## [0.1.0 - 0.9.0] - 2026-11-27
### Added
- Initial `vroot` ARM64 ELF loader + `SECCOMP_RET_TRAP` virtual kernel, VNET, `vshm` for PostgreSQL, OCI `pull`/`build`/`run`/`exec`, `vrootd.py` (Docker API v1.47 + `vroot-dns`), `vcompose.py`, and `vrun_ui.py`.
