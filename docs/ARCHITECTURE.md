# vroot Architecture & Design Notes

This document explains *why* `vroot` is built the way it is. Everything here is grounded in the source under `src/`. Claims about security are deliberately conservative; read [SECURITY.md](../SECURITY.md) alongside this file.

## 0. The Problem

Non-root Android gives an app no user/mount/PID namespaces, no `chroot`, no cgroups v2, and no `ptrace` of arbitrary processes beyond its own children. PRoot works around this with `ptrace`, paying a cross-process context switch on *every* syscall. `vroot` instead loads the guest ELF **inside its own process** and virtualizes syscalls in-process.

```text
vrun (Python) ──▶ vroot (C, non-root in-process ELF loader + virtual kernel) ──▶ guest ARM64 ELF
                        │
                        ├── inner seccomp-BPF: SECCOMP_RET_TRAP (SIGSYS) safety net
                        └── optional outer seccomp-BPF: USER_NOTIF (5.9+) / SECCOMP_RET_TRACE (4.14–5.8) (--sandbox)
                                 └── separate supervisor process (src/sandbox.c)
```

## 1. Syscall Interception: SIGSYS vs Binary Rewriting

**Baseline (`--no-rewrite`, stable):** an inner seccomp filter returns `SECCOMP_RET_TRAP` for guest syscalls. The kernel delivers `SIGSYS`; `vroot_sigsys_handler()` (`src/vkernel.c`) emulates the syscall. This costs a kernel signal round-trip (~13–25 µs measured on the reference phone) and the handler must be **freestanding** (no libc, no `errno`) because it can interrupt arbitrary guest code.

**Experimental rewriter (`src/rewriter.c`, `src/trampoline.S`):** at load time, executable sections and later `PROT_EXEC` mappings are scanned for the AArch64 `svc #0` encoding (`0xD4000001`). Each hit is overwritten in place with a PC-relative `b stub_i` into a nearby trampoline *island* (branch range is ±128 MB; the code keeps a ±112 MB safety margin).

Key design points (see `src/trampoline.S`):

- **32-byte per-site stub.** It saves `x16/x17` with `stp x16, x17, [sp, #-144]!`. The 144-byte drop deliberately skips the **128-byte AArch64 red zone**, because Go's `runtime.clone` keeps live data below `sp`.
- **Fast fallback.** The shared bridge (`vroot_rewriter_bridge`) indexes a 512-entry `g_syscall_class` table by syscall number. Syscalls not marked as virtualized (and `mmap`/`mprotect` without `PROT_EXEC`) jump straight back to a real `svc #0` placed *outside* `real_svc_start..real_svc_end`, so the inner BPF still sees them as guest syscalls.
- **Private vkernel stacks.** Virtualized syscalls pivot onto one of 64 × 64 KB slots claimed lock-free with `ldaxrb/stlxrb`, so the C dispatcher never runs on a (possibly tiny) goroutine stack. Slots are released with `stlrb` *after* switching back to the guest `sp`.
- **State preservation.** The bridge saves/restores `x0–x9, x18–x23, x29, x30`, `NZCV`, and NEON `q0–q7, q16–q31`. The test suite (`[9/11]`) checks `x1–x30`, `NZCV`, `q0–q31`, and the red zone bit-exactly across the rewritten call.
- **`-ffixed-x28`.** `vroot` is compiled so C code never clobbers `x28`, which Go uses for its `g` register.
- **Deliberate fallbacks.** `clone`, `clone3`, `execve`, `execveat`, `rt_sigreturn`, `rt_sigaction`, `rt_sigprocmask`, `getdents64` and SysV shm calls stay on the SIGSYS path, which keeps their `sp`/`ucontext` semantics untouched. On `CLONE_VFORK` (used by musl `posix_spawn`/`popen`), the child updates both `sigaltstack()` and `uc->uc_stack` so Linux ARM64 `sys_rt_sigreturn()` preserves the 128 KiB alternate stack instead of overflowing small spawn stacks.
- **Guard pages.** The stack arena is bracketed by `PROT_NONE` pages so Linux `vma_merge()` can never fuse a guest stack/heap into it (this matters for checkpointing, §3).

**Known limits.** Self-modifying code and JITs that write `svc #0` into already-executable pages are not patched (they transparently use SIGSYS). Programs that checksum their own `.text` see the rewritten bytes; use `--no-rewrite`.

**What the benchmark numbers mean.** `getuid()` is answered entirely in userspace, so its ~143 ns figure is *not* a claim that `vroot` beats the kernel. The fairer comparison is `newfstatat` (real host syscall + overlay lookup): ~1.13× native on the reference phone.

## 2. Userspace OverlayFS (`src/overlayfs.c`)

Copy-on-write layering without kernel overlayfs: read-only image `rootfs/` plus a per-container `upper/`. Features include copy-up, `.wh.*` whiteouts, opaque directories, and a merged `getdents64`.

Cross-process coherence (e.g. `vrun exec` into a running container) uses a `MAP_SHARED` generation counter file (placed in host-only `meta/` in `v4.2.0+`, falling back cleanly on legacy `upper/`) plus a 512-slot Direct-Mode path cache: a writer bumps the counter, readers invalidate their cache when it changes. This is what collapsed `newfstatat` from tens of µs to a single host `stat`.

## 3. Rootless Checkpoint/Restore ("Mini-CRIU v6", `src/checkpoint.c`, experimental)

Real CRIU needs `CAP_SYS_ADMIN`/`CONFIG_CHECKPOINT_RESTORE`. `vroot` can instead cooperate with itself because it owns the guest's address space:

1. **Freeze:** a control path signals the guest with `VROOT_CKPT_SIG` (63) — or coordinates via the `--sandbox` supervisor in `v4.2.0+` across both `USER_NOTIF` and `ptrace`; the handler runs a cooperative quiesce barrier across all live guest threads under `/proc/self/task` (`MT_PREPARE` → `MT_CAPTURE`, distinguishing internal `tgkill` via `SI_TKILL`, aborting cleanly to `RETRY` if any thread is mid-`vroot` C code or spawns concurrently), captures per-thread `ucontext` (GPRs, `sp`, `pc`, `pstate`, `TPIDR_EL0`, FP/NEON `v0..v31`, 8-byte `uc_sigmask`) into up to `64` slots (`MAX_CKPT_THREADS`), captures non-default `rt_sigaction` dispositions, groups anonymous `pipe:[ino]` FDs (`MAX_CKPT_PIPES = 32`) with non-destructive `FIONREAD` + `tee(2)` peeking (up to `64 KiB` per pipe), introspects listening/bound sockets (`MAX_CKPT_SOCKS = 32`, including `VRGP` guest-port metadata for host-port remap on restore), parses `anon_inode:[eventpoll]` (`MAX_CKPT_EPOLLS = 16`), `anon_inode:[eventfd]`, and `anon_inode:[timerfd]` from `/proc/self/fdinfo/<fd>`, captures unlinked regular files & anonymous `memfd`s (bounded to `4 MiB`/file, `16 MiB` total), and dumps up to `2048` guest VMAs and `512` FDs (`lseek` offsets, `cwd`, virtual IDs).
2. **VMA hygiene & Incremental Page-Hash Deltas:** vroot's own mappings (including the stack arena, `ptrace` scratch pool, and `g_restore_stacks` in `.bss`) can be merged by the kernel with neighbouring guest VMAs; `vroot_snapshot_host_vmas()` subtracts vroot-owned intervals so only guest memory is saved. `vrun checkpoint --parent <base>` computes post-freeze page-level (`g_page_size`: 4K/16K/64K) diffs with 0% runtime overhead and zero signal conflicts, compressing incremental snapshots up to 99.9% and materializing bit-exact v6/v5 images on restore.
3. **Integrity (format v6, v5-compatible):** a whole-image reflected CRC-32 (poly `0xEDB88320`) covers the header, `ckpt_v6_ext`, thread/pipe/socket/epoll/FD/VMA tables, pipe/memfd payloads, and raw pages before anything is trusted. Portable `.vckpt.tar.gz` migration bundles add a SHA-256 digest checked on receive. This catches truncation/corruption; it is *not* authentication against a malicious writer.
4. **Two-Pass FD Restore, Scale-to-Zero & Live Migration:** a fresh `vroot` validates CRC-32, recreates anonymous pipes, `memfd`s, `timerfd`s, and listening/bound sockets (`socket()` → `setsockopt()` → `bind()` → `listen()`, remapped through `g_vstate->port_maps` when `-p` changes) at collision-free high FDs (`>= 512`), maps VMAs, re-binds rewriter island bridge pointers, restores `rt_sigaction` and Pass-1 FDs, then creates `epoll` FDs and replays `epoll_ctl(EPOLL_CTL_ADD)` with exact `events` & 64-bit `data` in Pass 2 before spawning sibling slots `1..N-1` (`clone(CLONE_THREAD)`) and firing atomic `rt_sigreturn`. `vrun wake` `execve`s a tiny `18 KB` native C `vwake` non-blocking holding proxy (`0 B` container RAM while sleeping, `0` resident Python, concurrent client buffering + 5s silent-evict), and `vrun migrate` / `vrun swarm migrate` streams `.vckpt.tar.gz` bundles over HTTP `/agent/migrate-receive` with atomic rollback.
5. **Resume PC subtlety:** with `SA_RESTART`, the saved `pc` of an interrupted syscall can point at the `svc #0` itself or at its stub; `resolve_dump_pc()` decodes the branch target from both offsets.

**Limits:** supports up to `64` threads, `2048` VMAs, `512` FDs, `32` anonymous pipes (`<= 64 KiB` buffered each), `32` listening/bound sockets, and `16` `epoll` instances; does not checkpoint multi-process trees, established active TCP peer connections, or raw `nanosleep()` wall-clock sleeps (whereas `timerfd` intervals/expirations are restored).

## 4. `--sandbox`: Out-of-Process Supervisor (`USER_NOTIF` `5.9+` / `SECCOMP_RET_TRACE` `4.14–5.8`, `src/sandbox.c`)

In Fast Mode the guest shares an address space with the virtual kernel, so a malicious guest can bypass it — Fast Mode is **not** a sandbox. `--sandbox` forks a supervisor process (separate address space) and installs an outer kernel filter *before* the inner one, with no IP-range exemption:

| Class | Mechanism | Race exposure |
|---|---|---|
| `80` hard-denied syscalls (`ptrace`, `io_uring_*`, `mount`-family, `unshare`, `pidfd_getfd`, `execve(at)`, `chdir`, `*xattr`, `fchownat`, `mknodat` non-FIFO, `fanotify_*`, `mq_*`, `quotactl`, `acct`, `shm*`, `msg*`, `sem*`, Linux 6.x `statmount`/`listmount`, …) + `clone3 -> ENOSYS` (+ `139`-syscall `--sandbox-strict` binary-search allowlist) | `SECCOMP_RET_ERRNO` in cBPF (`execve` runs in-process; `chdir` lowers to `openat`+`fchdir`; `fchownat`/`shm*` emulated in higher-priority inner `RET_TRAP`) | none |
| All path syscalls (`openat`, `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `renameat(2)`, `truncate`, `fchmodat(2)`, `utimensat`, `newfstatat`, `statx`, `faccessat(2)`, `readlinkat`, `statfs`, `inotify_add_watch`) + `connect`/`bind`/unconnected `send*` (abstract `AF_UNIX` & loopback blocked) | supervisor runs with `PR_SET_DUMPABLE=0`, walks anchor `dirfd`s component-by-component with `O_DIRECTORY\|O_NOFOLLOW`, executes directly (`ADDFD`, `pidfd_open(tgid)` + `pidfd_getfd()`, `process_vm_writev`, or `SECCOMP_RET_TRACE` + `PTRACE_SEIZE` + `PTRACE_O_EXITKILL` with 64 KiB cBPF-guarded scratch pool on `< 5.9`), plus `/proc/*/maps` anti-recon sanitization | path-buffer, `upper/` symlink-swap & `connect`/`bind` FD-swap TOCTOU closed |
| `kill`, `tgkill`, task-limit `clone` | scalar PID/pgrp lineage check (`kill(-1)` hard-blocked; child isolated via `setpgid(0,0)` + `PR_SET_PDEATHSIG(SIGKILL)`), then `CONTINUE` | none (scalar values only) |

Four subtle Linux 5.15 Android behaviors shaped this design: (1) `pidfd_open()` rejects non-leader worker TIDs (`-EINVAL`), so `dup_guest_fd()` always resolves `tgid` from `/proc/<tid>/status` first; (2) `SECCOMP_IOCTL_NOTIF_ADDFD` uses `fget()` (which rejects `O_PATH` FDs with `-EBADF`), so `k_chdir_path()` uses `O_RDONLY | O_DIRECTORY` and `openat` retries `O_PATH` requests on allowed targets when `ADDFD` returns `-EBADF`; (3) Android app seccomp kills `__NR_faccessat2` (`439`), so the supervisor emulates `AT_SYMLINK_NOFOLLOW` via `newfstatat` + `__NR_faccessat` (`48`); and (4) raw Linux ARM64 `__NR_fchmodat` takes only 3 arguments (leaving `a[3]` undefined), so the supervisor invokes 3-arg `syscall(__NR_fchmodat)` directly and safely emulates `__NR_fchmodat2` (`452`). On kernels `5.9–5.13` lacking atomic `SECCOMP_ADDFD_FLAG_SEND` (`-EINVAL`), `inject_open_fd()` caches `g_has_addfd_send = 0` and falls back to 2-step `ADDFD` + `NOTIF_SEND`. Before `v4.2.0`, kernels `< 5.9` were Fast Mode only; **`v4.2.0+` automatically falls back to `SECCOMP_RET_TRACE + PTRACE_SEIZE + PTRACE_O_TRACESECCOMP + PTRACE_O_EXITKILL` on Linux `4.14–5.8`** (verified across all `150` security tests on physical Android 13 Linux `4.19.191`), failing fast (`rc=125`) if neither backend is supported. The automated suite is self-authored regression coverage, not an independent audit.

## 5. GPU Passthrough & Zero-Libc Vulkan Compute (`--gpu`, `src/vgpud.c` + `libvulkan_vroot.so`)

`/dev/kgsl-3d0` and `/dev/mali0` are denied by default. Passing `vrun --gpu --sandbox` keeps those raw kernel device nodes blocked (`-EACCES`) and routes Vulkan Compute over an isolated per-container `/run/vgpu.sock` + 32-byte `/run/vgpu.token` RPC v2 channel (`libvulkan_vroot.so`, `0 DT_NEEDED` / `0 U`, with VRAM and fence quotas); raw `/dev/kgsl-3d0` passthrough is only enabled if `--gui` is also passed. `vgpud` supports `DMA-BUF` (`/dev/dma_heap/system` + `VK_EXT_external_memory_dma_buf`), `VK_EXT_external_memory_host`, and staged `memfd` fallback, probing Turnip and Android vendor Vulkan (`/system/lib64/libvulkan.so`, verified on Adreno 610 and Mali-G52/G57).

## 6. Supply Chain, Dynamic Page Size, Persistent Ownership & Guest Seccomp

- **Supply chain:** `vrun pull` recomputes the SHA-256 of every layer blob and rejects mismatches before extraction; release artifacts publish `SHA256SUMS` and SLSA v1 provenance.
- **Dynamic `4 KiB` / `16 KiB` / `64 KiB` page size (`g_page_size`):** probed at startup via `sysconf(_SC_PAGESIZE)` and propagated into `AT_PAGESZ`, ELF `PT_LOAD` alignment (with shared-page overlap preservation so 4K-aligned ELFs load cleanly on 16K/64K kernels), rewriter guard/patch pages, `ovl_init_shm`, `vshm`, `checkpoint.c` page dumps, and `--probe-kernel`.
- **Persistent virtual ownership & mode (`src/vmeta.c`):** `fchown`/`fchownat`/`fchmod`/`fchmodat` (including setuid/setgid/sticky `07777` bits and non-root UID/GIDs) persist in a zero-SQLite two-region `MAP_SHARED` open-addressing hash table in host-only `containers/<name>/meta/` (via `--meta-dir` in `v4.2.0+`, isolated from guest-writable `upper/`, auto-growing up to `65536` slots with lock-free `vmeta_is_internal_vma()` range checks, 64 KiB slot offset portable across 4K/16K/64K kernels, excluded from guest VMAs & `FD_CLOEXEC`), projected into `newfstatat`/`fstat`/`statx` and kept coherent across `unlinkat`/`renameat`, restarts, snapshots, clones, and live migrations.
- **Userspace cBPF VM for guest `seccomp()` (`src/vseccomp.c`):** virtualizes `prctl(PR_SET/GET_NO_NEW_PRIVS, PR_SET/GET_SECCOMP)`, `rt_sigaction(SIGSYS)`, and `seccomp(SECCOMP_SET_MODE_STRICT/FILTER, SECCOMP_GET_ACTION_AVAIL)` with 64-bit jump-validated cBPF, stacked filter precedence, real `SECCOMP_RET_TRAP` `SIGSYS` handler delivery (`SYS_SECCOMP` `siginfo_t` + editable `regs[0]`), and zero overhead when unused; once installed, `vroot_rewriter_on_guest_seccomp()` activates `RW_CLASS_SECCOMP_GATE` so both virtualized and native rewritten syscalls enforce the guest's filter without `ptrace` or weakening `vroot`'s outer `--sandbox`.

## 7. Testing, Fuzzing & Release CI

`make gate` enforces 5 static/ABI/ELF Fortress gates, `make fuzz` runs **152,000 ASan+UBSan iterations** across 6 subsystems (`fuzz_vroot` 50k cBPF, `fuzz_elf` 30k, `fuzz_sandbox` 30k, `fuzz_checkpoint` 20k, `fuzz_vproc` 20k, `fuzz_vgpud` 2k), `make test-security` executes **`150` security/regression tests** across `tests/test_*.py`, and `python3 test_vroot.py` runs the 11-part end-to-end suite. Tag pushes (`v*`) build, checksum, SLSA-attest, and publish Linux ARM64 `-static-pie` (`>= 0x10000` `LOAD` align) and Android/Termux Bionic NDK API 26 (`>= 0x4000` `LOAD` align, `.tar.gz` & `.deb`) artifacts.
