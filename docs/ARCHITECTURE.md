# vroot Architecture & Design Notes

This document explains *why* `vroot` is built the way it is. Everything here is grounded in the source under `src/`. Claims about security are deliberately conservative; read [SECURITY.md](../SECURITY.md) alongside this file.

## 0. The Problem

Non-root Android gives an app no user/mount/PID namespaces, no `chroot`, no cgroups v2, and no `ptrace` of arbitrary processes beyond its own children. PRoot works around this with `ptrace`, paying a cross-process context switch on *every* syscall. `vroot` instead loads the guest ELF **inside its own process** and virtualizes syscalls in-process.

```text
vrun (Python) ──▶ vroot (C, in-process ELF loader + virtual kernel) ──▶ guest ARM64 ELF
                        │
                        ├── inner seccomp-BPF: SECCOMP_RET_TRAP (SIGSYS) safety net
                        └── optional outer seccomp-BPF: SECCOMP_RET_USER_NOTIF (--sandbox)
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

Cross-process coherence (e.g. `vrun exec` into a running container) uses a `MAP_SHARED` generation counter file in `upper/` plus a 64-slot path cache: a writer bumps the counter, readers invalidate their cache when it changes. This is what collapsed `newfstatat` from tens of µs to a single host `stat` in v2.0.

## 3. Rootless Checkpoint/Restore ("Mini-CRIU v5", `src/checkpoint.c`, experimental)

Real CRIU needs `CAP_SYS_ADMIN`/`CONFIG_CHECKPOINT_RESTORE`. `vroot` can instead cooperate with itself because it owns the guest's address space:

1. **Freeze:** a control path signals the guest with `VROOT_CKPT_SIG` (63); the handler runs a cooperative quiesce barrier across all live guest threads under `/proc/self/task` (`MT_PREPARE` → `MT_CAPTURE`, distinguishing internal `tgkill` via `SI_TKILL`, aborting cleanly to `RETRY` if any thread is mid-`vroot` C code or spawns concurrently), captures per-thread `ucontext` (GPRs, `sp`, `pc`, `pstate`, `TPIDR_EL0`, FP/NEON `v0..v31`, 8-byte `uc_sigmask`) into up to `64` slots (`MAX_CKPT_THREADS`), groups anonymous `pipe:[ino]` FDs (`MAX_CKPT_PIPES = 32`) with non-destructive `FIONREAD` + `tee(2)` peeking (up to `64 KiB` per pipe), introspects listening/bound sockets (`MAX_CKPT_SOCKS = 32`, via `getsockopt(SO_DOMAIN/SO_TYPE/SO_PROTOCOL/SO_ACCEPTCONN/SO_REUSEADDR/SO_REUSEPORT/IPV6_V6ONLY)` + `getsockname()`), parses `anon_inode:[eventpoll]` (`MAX_CKPT_EPOLLS = 16`, up to `64` items each) and `anon_inode:[eventfd]` from `/proc/self/fdinfo/<fd>`, and dumps guest VMAs, open regular/dir/chrdev FDs with their `lseek` offsets, `cwd`, and virtual IDs.
2. **VMA hygiene & Incremental Page-Hash Deltas:** vroot's own mappings (including the stack arena and `g_restore_stacks` in `.bss`) can be merged by the kernel with neighbouring guest VMAs; `vroot_snapshot_host_vmas()` subtracts vroot-owned intervals so only guest memory is saved. `vrun checkpoint --parent <base>` computes post-freeze page-level (`g_page_size`: 4K/16K/64K) diffs with 0% runtime overhead and zero signal conflicts, compressing incremental snapshots up to 99.9% and materializing bit-exact v5 images on restore.
3. **Integrity (format v5):** a whole-image reflected CRC-32 (poly `0xEDB88320`) covers the 2184-byte header, thread table, pipe/socket/epoll/FD/VMA tables, pipe payloads, and raw pages before anything is trusted. Portable `.vckpt.tar.gz` migration bundles add a SHA-256 digest checked on receive. This catches truncation/corruption; it is *not* authentication against a malicious writer.
4. **Two-Pass FD Restore, Scale-to-Zero & Live Migration:** a fresh `vroot` validates CRC-32, recreates anonymous pipes and listening/bound sockets (`socket()` → `setsockopt()` → `bind()` → `listen()`) at collision-free high FDs (`>= 256`), maps VMAs, re-binds rewriter island bridge pointers, restores files/pipes/sockets/`eventfd`s in Pass 1, then creates `epoll` FDs and replays `epoll_ctl(EPOLL_CTL_ADD)` with exact `events` & 64-bit `data` in Pass 2 before spawning sibling slots `1..N-1` (`clone(CLONE_THREAD)`) and firing atomic `rt_sigreturn`. `vrun wake` adds a zero-dependency Python TCP/HTTP holding proxy for container scale-to-zero (`0 B` container RAM while sleeping; proxy stays resident → `~160–200 ms` `--sandbox` wake on testbed → HTTP 200 → auto-sleep), and `vrun migrate` / `vrun swarm migrate` streams `.vckpt.tar.gz` bundles over HTTP `/agent/migrate-receive` with atomic rollback.
5. **Resume PC subtlety:** with `SA_RESTART`, the saved `pc` of an interrupted syscall can point at the `svc #0` itself or at its stub; `resolve_dump_pc()` decodes the branch target from both offsets.

**Limits:** supports up to `64` threads, `32` anonymous pipes (`<= 64 KiB` buffered each), `32` listening/bound sockets, and `16` `epoll` instances; does not checkpoint established active TCP peer connections or pending kernel timers (a thread blocked in `nanosleep(30s)` resumes immediately).

## 4. `--sandbox`: Out-of-Process `SECCOMP_RET_USER_NOTIF` (`src/sandbox.c`)

In Fast Mode the guest shares an address space with the virtual kernel, so a malicious guest can bypass it — Fast Mode is **not** a sandbox. `--sandbox` forks a supervisor process (separate address space) and installs an outer kernel filter *before* the inner one, with no IP-range exemption:

| Class | Mechanism | Race exposure |
|---|---|---|
| 62 hard-denied syscalls (`ptrace`, `io_uring_*`, `mount`-family, `unshare`, `pidfd_getfd`, `execve(at)`, `chdir`, `*xattr`, `fchownat`, `mknodat`, `fanotify_*`, `mq_*`, `quotactl`, `acct`, `shm*`, …) + `clone3 -> ENOSYS` | `SECCOMP_RET_ERRNO` in BPF (`execve` runs in-process; `chdir` lowers to `openat`+`fchdir`; `fchownat`/`shm*` emulated in higher-priority inner `RET_TRAP`) | none |
| All path syscalls (`openat`, `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `renameat(2)`, `truncate`, `fchmodat(2)`, `utimensat`, `newfstatat`, `statx`, `faccessat(2)`, `readlinkat`, `statfs`, `inotify_add_watch`) + ALL `connect`/`bind` (all domains; abstract `AF_UNIX` blocked) | supervisor runs with `PR_SET_DUMPABLE=0`, walks anchor `dirfd`s component-by-component with `O_DIRECTORY\|O_NOFOLLOW`, executes directly (`ADDFD`, `pidfd_open(tgid)` + `pidfd_getfd()`, `process_vm_writev`, detached worker for blocking TCP `connect`) | path-buffer, `upper/` symlink-swap & `connect`/`bind` FD-swap TOCTOU closed |
| `kill`, `tgkill` | scalar PID/pgrp lineage check (`kill(-1)` hard-blocked; child isolated via `setpgid(0,0)` + `PR_SET_PDEATHSIG(SIGKILL)`), then `CONTINUE` | none (scalar PIDs only) |

Four subtle Linux 5.15 Android behaviors shaped this design: (1) `pidfd_open()` rejects non-leader worker TIDs (`-EINVAL`), so `dup_guest_fd()` always resolves `tgid` from `/proc/<tid>/status` first; (2) `SECCOMP_IOCTL_NOTIF_ADDFD` uses `fget()` (which rejects `O_PATH` FDs with `-EBADF`), so `k_chdir_path()` uses `O_RDONLY | O_DIRECTORY` and `openat` retries `O_PATH` requests on allowed targets when `ADDFD` returns `-EBADF`; (3) Android app seccomp kills `__NR_faccessat2` (`439`), so the supervisor emulates `AT_SYMLINK_NOFOLLOW` via `newfstatat` + `__NR_faccessat` (`48`); and (4) raw Linux ARM64 `__NR_fchmodat` takes only 3 arguments (leaving `a[3]` undefined), so the supervisor invokes 3-arg `syscall(__NR_fchmodat)` directly and safely emulates `__NR_fchmodat2` (`452`). On kernels `5.9–5.13` lacking atomic `SECCOMP_ADDFD_FLAG_SEND` (`-EINVAL`), `inject_open_fd()` caches `g_has_addfd_send = 0` and falls back to 2-step `ADDFD` + `NOTIF_SEND` (isolation-safe, though a signal interrupting between the two ioctls can leak 1 FD; untested on 5.9–5.13 hardware). Kernels `< 5.9` lack `SECCOMP_FILTER_FLAG_NEW_LISTENER` and support Fast Mode only. The 21-vector test in `test_vroot.py` is a regression suite, not an independent audit.

## 5. GPU Passthrough & Experimental Vulkan 1.1 / `DMA-BUF` Compute (`--gpu`, `src/vgpud.c`, experimental)

`/dev/kgsl-3d0` is denied by default. `--gpu` allows it, which exposes the vendor KGSL ioctl surface to the guest and weakens `--sandbox`. `vgpud v2` is a standalone Vulkan 1.1 compute server reachable at `/run/vgpu.sock` supporting `OP_SAXPY`, `OP_SGEMM`, and host-to-GPU zero-copy kernel `DMA-BUF` (`OP_ALLOC_DMABUF` allocating from `/dev/dma_heap/system` on the host and passing the FD into the container via `SCM_RIGHTS`, plus `OP_SGEMM_FD` / `OP_SGEMM_RELU_FD` importing the DMA-BUF directly into a single `VkBuffer` via `VK_EXT_external_memory_dma_buf` + `DMA_BUF_IOCTL_SYNC`, with automatic `memfd` / host-staged buffer fallback). It probes Turnip (`$PREFIX/lib/libvulkan_freedreno.so`) first and falls back to `/system/lib64/libvulkan.so` / `libvulkan.so.1` / `libvulkan.so` while querying `vkEnumerateDeviceExtensionProperties` dynamically before requesting DMA-BUF extensions (verified on Adreno 610 + Mesa Turnip; non-Adreno Mali/Xclipse/PowerVR fallback is best-effort and untested on physical devices).

## 6. Supply Chain, Dynamic Page Size, Persistent Ownership & Guest Seccomp

- **Supply chain:** `vrun pull` recomputes the SHA-256 of every layer blob and rejects mismatches before extraction.
- **Dynamic `4 KiB` / `16 KiB` / `64 KiB` page size (`g_page_size`):** probed at startup via `sysconf(_SC_PAGESIZE)` and propagated into `AT_PAGESZ`, ELF `PT_LOAD` alignment (with shared-page overlap preservation so 4K-aligned ELFs load cleanly on 16K/64K kernels), rewriter guard/patch pages, `ovl_init_shm`, `vshm`, `checkpoint.c` page dumps, and `--probe-kernel`.
- **Persistent virtual ownership & mode (`src/vmeta.c`):** `fchown`/`fchownat`/`fchmod`/`fchmodat` (including setuid/setgid/sticky `07777` bits and non-root UID/GIDs) persist in a zero-SQLite two-region `MAP_SHARED` open-addressing hash table at `upper/.vroot_meta` (auto-growing `2048 → 4096 → … → 65536` slots with cross-process remap, 64 KiB slot offset portable across 4K/16K/64K kernels, hidden from guest `getdents64`, excluded from guest VMAs & `FD_CLOEXEC`), projected into `newfstatat`/`fstat`/`statx` and kept coherent across `unlinkat`/`renameat`, restarts, snapshots, clones, and live migrations.
- **Userspace cBPF VM for guest `seccomp()` (`src/vseccomp.c`):** virtualizes `prctl(PR_SET/GET_NO_NEW_PRIVS, PR_SET/GET_SECCOMP)`, `rt_sigaction(SIGSYS)`, and `seccomp(SECCOMP_SET_MODE_STRICT/FILTER, SECCOMP_GET_ACTION_AVAIL)` with 64-bit jump-validated cBPF, stacked filter precedence, real `SECCOMP_RET_TRAP` `SIGSYS` handler delivery (`SYS_SECCOMP` `siginfo_t` + editable `regs[0]`), and zero overhead when unused; once installed, `vroot_rewriter_on_guest_seccomp()` activates `RW_CLASS_SECCOMP_GATE` so both virtualized and native rewritten syscalls enforce the guest's filter without `ptrace` or weakening `vroot`'s outer `--sandbox`. Continuous fuzzing (`make fuzz` / `tests/fuzz_vroot.c`) exercises 50,000 mutated/structured cBPF programs alongside malformed ELF and forged-CRC checkpoint rejection tests.

## 7. Testing, Fuzzing & Release CI

`python3 test_vroot.py` runs 11 parts (microbench, 8-thread + 500 Hz `SIGALRM` torture, FS/IPC/sigmask+SIGILL/`vmeta v2`/`vseccomp` + 50k structured+mutation cBPF fuzz + malformed ELF/checkpoint gate, lifecycle + `vroot --version` + `vroot --probe-kernel` + `vrun doctor` + musl `popen`/`--sandbox fchmodat` ABI regressions, Go/Traefik, vproc, 26-vector sandbox + MT FD-swap/TOCTOU race + RWX preserve regression, rewriter ABI canary, single- & 3-thread + 2-pipe Mini-CRIU v5 dual restore + `TCP_LISTEN`/`epoll` + incremental delta + `vrun wake` + `vrun warm` + `vrun migrate` with `VA_BITS` guard, GPU gate & DMA-BUF compute, compose stack). CI runs the build, 50,000-program cBPF fuzz gate, `pyflakes`/`py_compile` gate, and the suite on `ubuntu-24.04-arm` (GPU self-skips without `/dev/kgsl-3d0`). Tag pushes (`v*`) build and hard-gate Linux ARM64 `-static-pie` musl `vroot` (`ET_DYN`, zero `PT_INTERP`, `>= 0x10000` `LOAD` alignment + dynamic 64K `vgpud` + live `--sandbox` smoke tests in Ubuntu 24.04, Debian 12 & Alpine 3.21), Android/Termux Bionic NDK API 26 (`>= 0x4000` `LOAD` alignment + `llvm-nm -u` strong-symbol audit + `.tar.gz` & `.deb`), and unified `SHA256SUMS`.
