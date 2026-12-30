#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""
scripts/gen_syscall_board.py - Generate and verify docs/SYSCALL_COVERAGE.md directly from C sources.

Single source of truth:
  - src/vroot.h    (VROOT_VERSION)
  - src/vkernel.c  (vroot_dispatch_core -> vk_ops_*, install_vroot_seccomp)
  - src/rewriter.c (vroot_rewriter_init -> leaf_syscalls, fast_syscalls, hooks)
  - src/sandbox.c  (g_sandbox_deny_syscalls, notif_syscalls, strict_allow_syscalls, build_sandbox_bpf_filter)

Usage:
  python3 scripts/gen_syscall_board.py          # Generate/update docs/SYSCALL_COVERAGE.md
  python3 scripts/gen_syscall_board.py --check  # Verify docs/SYSCALL_COVERAGE.md and README.md are in sync
"""
import argparse
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DOC = ROOT / "docs" / "SYSCALL_COVERAGE.md"
README_PATH = ROOT / "README.md"
SECURITY_PATH = ROOT / "SECURITY.md"
CONTRIBUTING_PATH = ROOT / "CONTRIBUTING.md"
ARCH_PATH = ROOT / "docs" / "ARCHITECTURE.md"
ROADMAP_PATH = ROOT / "docs" / "ROADMAP.md"
COMPAT_PATH = ROOT / "docs" / "COMPATIBILITY_AND_BENCHMARKS.md"


def count_security_tests() -> int:
    suite = unittest.TestLoader().discover(str(ROOT / "tests"), pattern="test_*.py")
    return suite.countTestCases()


def strip_c_comments(text: str) -> str:
    return re.sub(
        r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/',
        lambda m: m.group(0) if m.group(0).startswith('"') else "",
        text,
        flags=re.S,
    )


def dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_c_array(src: str, array_name: str) -> list[str]:
    m = re.search(rf"{re.escape(array_name)}\[\]\s*=\s*\{{(.*?)\}};", src, re.S)
    if not m:
        raise RuntimeError(f"Could not find array '{array_name}[]'")
    body = strip_c_comments(m.group(1))
    return dedup_preserve(re.findall(r"__NR_([A-Za-z0-9_]+)", body))


def extract_function_body(src: str, sig_regex: str) -> str:
    m = re.search(sig_regex, src, re.S)
    if not m:
        raise RuntimeError(f"Could not find function matching {sig_regex!r}")
    start = m.end() - 1  # opening '{'
    depth = 0
    for idx in range(start, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    raise RuntimeError(f"Unbalanced braces for {sig_regex!r}")


def parse_sources() -> dict:
    vroot_h = (ROOT / "src" / "vroot.h").read_text(encoding="utf-8")
    vkernel_c = (ROOT / "src" / "vkernel.c").read_text(encoding="utf-8")
    rewriter_c = (ROOT / "src" / "rewriter.c").read_text(encoding="utf-8")
    sandbox_c = (ROOT / "src" / "sandbox.c").read_text(encoding="utf-8")

    ver_m = re.search(r'#define\s+VROOT_VERSION\s+"([^"]+)"', vroot_h)
    version = ver_m.group(1) if ver_m else "unknown"

    # 1. Virtualized syscalls in vkernel.c (vk_ops_* inside vroot_dispatch_core)
    vk_groups_meta = [
        ("vk_ops_fs_read_fd", "FS Read / FD"),
        ("vk_ops_fs_mutate", "FS Mutate / Metadata"),
        ("vk_ops_proc_sig", "Process / Signals / IDs"),
        ("vk_ops_net", "Networking"),
        ("vk_ops_ipc_shm", "SysV SHM (`vshm`)"),
    ]
    vk_by_group: dict[str, list[str]] = {}
    vk_domain: dict[str, str] = {}
    for fn_name, label in vk_groups_meta:
        fn_body = strip_c_comments(extract_function_body(vkernel_c, rf"\b{fn_name}\s*\([^{{]*\{{"))
        cases = dedup_preserve(re.findall(r"case\s+__NR_([A-Za-z0-9_]+)\s*:", fn_body))
        vk_by_group[label] = cases
        for nr in cases:
            vk_domain[nr] = label
    vk_all = dedup_preserve([nr for _, label in vk_groups_meta for nr in vk_by_group[label]])

    # 2. Inner seccomp (--no-rewrite)
    trapped = extract_c_array(vkernel_c, "trapped_syscalls")
    seccomp_fn = strip_c_comments(extract_function_body(vkernel_c, r"int\s+install_vroot_seccomp\s*\([^)]*\)\s*\{"))
    seccomp_fn_no_arr = re.sub(r"static const uint32_t trapped_syscalls\[\]\s*=\s*\{.*?\};", "", seccomp_fn, flags=re.S)
    seccomp_cond = [
        nr for nr in dedup_preserve(re.findall(r"__NR_([A-Za-z0-9_]+)", seccomp_fn_no_arr))
        if nr != "rt_sigreturn"
    ]

    # 3. Binary rewriter (src/rewriter.c)
    rw_leaf = extract_c_array(rewriter_c, "leaf_syscalls")
    rw_fast = extract_c_array(rewriter_c, "fast_syscalls")
    rw_init = strip_c_comments(extract_function_body(rewriter_c, r"void\s+vroot_rewriter_init\s*\([^)]*\)\s*\{"))
    rw_cond_matches = re.findall(r"g_syscall_class\[__NR_([A-Za-z0-9_]+)\]\s*=\s*(RW_CLASS_[A-Z_]+)", rw_init)
    rw_cond = {nr: cls for nr, cls in rw_cond_matches}

    # 4. Sandbox outer BPF & supervisor tables (src/sandbox.c)
    sb_deny = extract_c_array(sandbox_c, "g_sandbox_deny_syscalls")
    sb_notif = extract_c_array(sandbox_c, "notif_syscalls")
    sb_strict_allow = extract_c_array(sandbox_c, "strict_allow_syscalls")

    bpf_fn = strip_c_comments(extract_function_body(sandbox_c, r"static int build_sandbox_bpf_filter\s*\([^{]*\{"))
    bpf_fn_no_arrays = re.sub(r"static const uint32_t\s+[a-zA-Z0-9_]+\[\]\s*=\s*\{.*?\};", "", bpf_fn, flags=re.S)
    sb_inline_all = dedup_preserve(re.findall(r"__NR_([A-Za-z0-9_]+)", bpf_fn_no_arrays))

    sb_tables_union = set(sb_deny) | set(sb_notif) | set(sb_strict_allow)
    sb_bpf_covered = sb_tables_union | set(sb_inline_all)
    sb_inline_extra = sorted(set(sb_inline_all) - sb_tables_union)

    all_explicit_union = (
        set(vk_all)
        | set(trapped)
        | set(seccomp_cond)
        | set(rw_leaf)
        | set(rw_fast)
        | set(rw_cond.keys())
        | sb_bpf_covered
    )

    return {
        "version": version,
        "vk_groups_meta": vk_groups_meta,
        "vk_by_group": vk_by_group,
        "vk_domain": vk_domain,
        "vk_all": vk_all,
        "trapped": trapped,
        "seccomp_cond": seccomp_cond,
        "rw_leaf": rw_leaf,
        "rw_fast": rw_fast,
        "rw_cond": rw_cond,
        "sb_deny": sb_deny,
        "sb_notif": sb_notif,
        "sb_strict_allow": sb_strict_allow,
        "sb_inline_all": sb_inline_all,
        "sb_inline_extra": sb_inline_extra,
        "sb_bpf_covered": sorted(sb_bpf_covered),
        "all_explicit_union": sorted(all_explicit_union),
    }


def classify_rewriter(nr: str, data: dict) -> str:
    if nr in data["rw_leaf"]:
        return "`LEAF` (pure ASM/direct leaf)"
    if nr in data["rw_fast"]:
        return "`FAST` (256 KiB vkernel stack)"
    if nr in data["rw_cond"]:
        return f"`CONDITIONAL` (`{data['rw_cond'][nr]}`)"
    return "`SIGSYS_FALLBACK` (`SECCOMP_RET_TRAP`)"


def classify_norewrite(nr: str, data: dict) -> str:
    in_t = nr in data["trapped"]
    in_c = nr in data["seccomp_cond"]
    if in_t and in_c:
        return "`trapped_syscalls` + conditional"
    if in_t:
        return "`trapped_syscalls`"
    if in_c:
        return "Conditional trap"
    return "Rewriter / Fast only (conditional)"


def classify_sandbox(nr: str, data: dict) -> str:
    if nr in data["sb_deny"]:
        if nr in {"execve", "execveat", "chdir", "shmget", "shmat", "shmdt", "shmctl", "fchownat"}:
            return "`HARD_DENIED` in kernel BPF (emulated in-process)"
        return "`HARD_DENIED` (`EPERM` in kernel BPF)"
    if nr in data["sb_notif"]:
        if nr in {"kill", "tgkill"}:
            return "`MEDIATED` (scalar PID lineage check)"
        return "`MEDIATED` (`USER_NOTIF` / `ptrace` supervisor)"
    if nr in data["sb_strict_allow"]:
        notes = []
        if nr == "clone":
            notes.append("flags `0x7e028000` denied; `--pids-limit` checked")
        elif nr == "prctl":
            notes.append("`PR_SET_MM`/`PTRACER` & unsafe `PDEATHSIG` denied")
        elif nr == "ioctl":
            notes.append("`TIOCSTI`/`TIOCLINUX` denied")
        elif nr == "socket":
            notes.append("`AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK`(`NETLINK_ROUTE`); `--no-net` blocks `AF_INET`/`AF_INET6`")
        elif nr == "get_robust_list":
            notes.append("`args[0] == 0` self-only")
        elif nr in {"mmap", "mprotect", "munmap", "mremap"}:
            notes.append("`ptrace` guards scratch pool")
        suffix = f" ({'; '.join(notes)})" if notes else ""
        return f"`STRICT_ALLOW`{suffix}"
    if nr in data["sb_inline_extra"]:
        if nr == "clone3":
            return "`INLINE_ENOSYS` (triggers glibc/Go `clone` fallback)"
        if nr == "openat2":
            return "`INLINE_MEDIATED` (`USER_NOTIF` / `ptrace` supervisor)"
        if nr == "sendto":
            return "`INLINE_CONDITIONAL` (non-NULL `dest_addr` mediated)"
        return "`INLINE_BPF`"
    return "`IN_PROCESS_ONLY` (not in `--sandbox-strict` raw BPF allowlist)"


def group_strict_allow(allow_list: list[str], vk_set: set[str]) -> list[tuple[str, list[str]]]:
    groups_def = [
        ("File, FD & I/O", {
            "read", "write", "readv", "writev", "pread64", "pwrite64", "preadv", "pwritev",
            "preadv2", "pwritev2", "lseek", "close", "close_range", "dup", "dup3", "fcntl",
            "flock", "fsync", "fdatasync", "sync_file_range", "ftruncate", "fallocate",
            "fadvise64", "readahead", "sendfile", "splice", "tee", "copy_file_range",
            "getdents64", "fstat", "fstatfs", "getcwd", "fchdir", "fchown", "ioctl",
            "umask", "inotify_init1", "inotify_rm_watch",
        }),
        ("Memory Management & VM", {
            "brk", "mmap", "munmap", "mprotect", "mremap", "msync", "madvise", "mincore",
            "mlock", "mlock2", "munlock", "membarrier", "memfd_create",
        }),
        ("Threads, Scheduling & Synchronization", {
            "clone", "exit", "exit_group", "wait4", "waitid", "futex", "set_tid_address",
            "set_robust_list", "get_robust_list", "rseq", "sched_yield", "sched_getaffinity",
            "sched_getparam", "sched_getscheduler", "sched_get_priority_max",
            "sched_get_priority_min", "sched_rr_get_interval", "getcpu", "restart_syscall",
        }),
        ("Time, Clocks, Timers & Event Multiplexing", {
            "clock_gettime", "clock_getres", "clock_nanosleep", "gettimeofday", "nanosleep",
            "times", "getitimer", "setitimer", "timer_create", "timer_gettime",
            "timer_getoverrun", "timer_settime", "timer_delete", "timerfd_create",
            "timerfd_gettime", "timerfd_settime", "epoll_create1", "epoll_ctl",
            "epoll_pwait", "epoll_pwait2", "eventfd2", "pipe2", "ppoll", "pselect6",
            "signalfd4",
        }),
        ("Signals, Process Info, Random & Limits", {
            "rt_sigaction", "rt_sigprocmask", "rt_sigpending", "rt_sigsuspend",
            "rt_sigtimedwait", "rt_sigreturn", "sigaltstack", "getpid", "getppid", "gettid",
            "getpgid", "setpgid", "getsid", "setsid", "getuid", "geteuid", "getgid",
            "getegid", "getresuid", "getresgid", "getgroups", "getpriority", "getrlimit",
            "setrlimit", "getrusage", "capget", "uname", "sysinfo", "prctl", "seccomp",
            "getrandom",
        }),
        ("Sockets & Networking (Control / Stream I/O)", {
            "socket", "socketpair", "listen", "accept", "accept4", "getsockname",
            "getpeername", "setsockopt", "getsockopt", "shutdown", "recvfrom", "recvmsg",
            "recvmmsg",
        }),
    ]
    assigned = set()
    result: list[tuple[str, list[str]]] = []
    allow_set = set(allow_list)
    for title, members in groups_def:
        present = sorted(members & allow_set)
        if present:
            result.append((title, present))
            assigned.update(present)
    leftover = sorted(allow_set - assigned)
    if leftover:
        result.append(("Other Allowlisted Syscalls", leftover))
    return result


def group_deny_syscalls(deny_list: list[str]) -> list[tuple[str, str, list[str]]]:
    cats = [
        (
            "Process Inspection, Kernel Modules & Tracing",
            "`-EPERM` (blocks cross-process memory/fd reading, BPF, perf, userfaultfd)",
            {
                "ptrace", "process_vm_readv", "process_vm_writev", "bpf", "kexec_load",
                "init_module", "finit_module", "delete_module", "perf_event_open",
                "open_by_handle_at", "name_to_handle_at", "userfaultfd",
                "pidfd_getfd", "pidfd_send_signal", "process_madvise", "kcmp",
                "migrate_pages", "move_pages",
            },
        ),
        (
            "Mount, Namespace & Rootfs Escapes",
            "`-EPERM` (blocks host namespace/mount manipulation and raw host chdir)",
            {
                "mount", "umount2", "pivot_root", "chroot", "setns", "unshare", "open_tree",
                "move_mount", "mount_setattr", "fsopen", "fsconfig", "fsmount", "fspick",
                "chdir", "statmount", "listmount",
            },
        ),
        (
            "In-Process-Only Exec, Host IPC & Async Rings",
            "`-EPERM` (guest exec runs in `elf_loader.c`; SysV SHM runs in `vshm`; `io_uring` bypasses seccomp)",
            {
                "execve", "execveat", "io_uring_setup", "io_uring_enter", "io_uring_register",
                "shmget", "shmctl", "shmat", "shmdt", "msgget", "msgctl", "msgrcv", "msgsnd",
                "semget", "semctl", "semtimedop", "semop", "mq_open", "mq_unlink",
            },
        ),
        (
            "Extended Attributes, Host Ownership, Fanotify & Privileged Admin",
            "`-EPERM` (blocks host xattrs, raw `fchownat`, fanotify, keyrings, quotas, reboots)",
            {
                "setxattr", "lsetxattr", "fsetxattr", "getxattr", "lgetxattr", "listxattr", "llistxattr",
                "removexattr", "lremovexattr", "fremovexattr", "setxattrat", "getxattrat", "listxattrat",
                "removexattrat", "fchownat", "file_getattr", "file_setattr",
                "fanotify_init", "fanotify_mark", "keyctl", "add_key", "request_key",
                "quotactl", "acct", "reboot", "swapon", "swapoff", "tkill",
                "rt_sigqueueinfo", "rt_tgsigqueueinfo",
            },
        ),
    ]
    assigned = set()
    deny_set = set(deny_list)
    out: list[tuple[str, str, list[str]]] = []
    for title, policy, members in cats:
        present = sorted(members & deny_set)
        if present:
            out.append((title, policy, present))
            assigned.update(present)
    leftover = sorted(deny_set - assigned)
    if leftover:
        out.append(("Other Hard-Denied Syscalls", "`-EPERM`", leftover))
    return out


def render_markdown(data: dict) -> str:
    vk_count = len(data["vk_all"])
    rw_leaf_count = len(data["rw_leaf"])
    rw_fast_count = len(data["rw_fast"])
    trapped_count = len(data["trapped"])
    deny_count = len(data["sb_deny"])
    notif_count = len(data["sb_notif"])
    allow_count = len(data["sb_strict_allow"])
    strict_bpf_count = len(data["sb_bpf_covered"])
    union_count = len(data["all_explicit_union"])
    vk_set = set(data["vk_all"])

    lines: list[str] = []
    lines.append(f"# Syscall Coverage & App Compatibility Board (`v{data['version']}`)")
    lines.append("")
    lines.append("> **Auto-generated from C sources** (`src/vkernel.c`, `src/rewriter.c`, `src/sandbox.c`) by [`scripts/gen_syscall_board.py`](../scripts/gen_syscall_board.py).")
    lines.append("> Do not edit this file manually; run `python3 scripts/gen_syscall_board.py` to regenerate or `python3 scripts/gen_syscall_board.py --check` to verify sync.")
    lines.append("")
    lines.append("## How to Read These Numbers (Reality Check)")
    lines.append("")
    lines.append("- **`vroot` is a fast userspace ARM64 container & isolation runtime — NOT a VM, NOT PRoot `ptrace` for Fast Mode, and NOT a \"Termux v2\".**")
    lines.append(f"- **Virtualized (`{vk_count}` syscalls) != Total Supported Syscalls:** In default **Fast Mode** (and standard `--sandbox`), standard POSIX syscalls that do not touch paths, virtual UID/GID/PIDs, `/proc`, or `vshm` (`read`, `write`, `mmap`, `futex`, `epoll_*`, `timerfd_*`, `getrandom`, `pthread` primitives, etc.) **pass straight through to the host Linux kernel** natively.")
    lines.append("- Where real apps hit walls is almost always one of three places: **(1)** missing entries in the opt-in **`--sandbox-strict` allowlist**, **(2)** **non-root Android/SELinux/kernel privilege limits** (no `CAP_SYS_ADMIN`, no namespaces, no ICMP raw sockets), or **(3)** **specific flags/semantics** inside virtualized handlers (e.g., multi-process `Mini-CRIU`, `FUTEX_LOCK_PI`, or `--sandbox` loopback isolation).")
    lines.append("- Found an app blocked by `--sandbox-strict`? Run `vrun run --sandbox-audit ...` and open a **[Sandbox Strict Audit Report](../.github/ISSUE_TEMPLATE/sandbox-audit-report.yml)** — no C edits needed.")
    lines.append("")
    lines.append("## 1. Live Source-Derived Summary Metrics")
    lines.append("")
    lines.append("| Subsystem / Table | Source Location | Unique Syscalls | Meaning |")
    lines.append("|---|---|---:|---|")
    lines.append(f"| **Virtualized Userspace Kernel** | `src/vkernel.c` (`vroot_dispatch_core` -> 5 `vk_ops_*`) | **{vk_count}** | Emulated/translated in userspace (OverlayFS, `vmeta`, virtual IDs/PIDs, `vproc`, `vshm`, loopback/VNET) |")
    lines.append(f"| **Binary Rewriter (`RW_CLASS_LEAF`)** | `src/rewriter.c` (`leaf_syscalls[]`) | **{rw_leaf_count}** | Pure ASM/C fast-path leaf syscalls without full signal/frame pivot |")
    lines.append(f"| **Binary Rewriter (`RW_CLASS_FAST`)** | `src/rewriter.c` (`fast_syscalls[]` + 4 FD hooks) | **{rw_fast_count}** (+4 hooks) | Rewritten in-place to 256 KiB stack pool (`0` `SIGSYS` round-trips) |")
    lines.append(f"| **`--no-rewrite` Inner Seccomp** | `src/vkernel.c` (`trapped_syscalls[]` + cond.) | **{trapped_count}** (+cond.) | Baseline `SECCOMP_RET_TRAP` path |")
    lines.append(f"| **`--sandbox` / `--hardened` Hard-Denied** | `src/sandbox.c` (`g_sandbox_deny_syscalls[]`) | **{deny_count}** | Blocked unconditionally in kernel cBPF (`-EPERM`, zero userspace race) |")
    lines.append(f"| **`--sandbox` Supervisor-Mediated** | `src/sandbox.c` (`notif_syscalls[]`) | **{notif_count}** | Out-of-process `USER_NOTIF` (`5.9+`) or `SECCOMP_RET_TRACE` (`4.14–5.8`) mediation |")
    lines.append(f"| **`--sandbox-strict` Allowlist** | `src/sandbox.c` (`strict_allow_syscalls[]`) | **{allow_count}** | Explicitly permitted native passthrough & in-process syscalls (`ENOSYS` on misses) |")
    lines.append(f"| **`--sandbox-strict` Outer BPF Total** | `src/sandbox.c` (`build_sandbox_bpf_filter()`) | **{strict_bpf_count}** | Union of `{deny_count}` denied + `{notif_count}` mediated + `{allow_count}` allowed + `{len(data['sb_inline_extra'])}` inline (`{', '.join(data['sb_inline_extra'])}`) |")
    lines.append(f"| **All Explicit Engine Tables (Union)** | `src/vkernel.c` + `src/rewriter.c` + `src/sandbox.c` | **{union_count}** | Total distinct ARM64 syscalls enumerated across all `vroot` virtualizer, rewriter & sandbox tables |")
    lines.append("")
    lines.append("## 2. Category A — Virtualized & Rewritten Syscalls (`src/vkernel.c` + `src/rewriter.c`)")
    lines.append("")
    lines.append(f"All **{vk_count}** syscalls dispatched by `vroot_dispatch_core()` across its 5 `noinline` domain handlers (`vk_ops_fs_read_fd`: {len(data['vk_by_group']['FS Read / FD'])}, `vk_ops_fs_mutate`: {len(data['vk_by_group']['FS Mutate / Metadata'])}, `vk_ops_proc_sig`: {len(data['vk_by_group']['Process / Signals / IDs'])}, `vk_ops_net`: {len(data['vk_by_group']['Networking'])}, `vk_ops_ipc_shm`: {len(data['vk_by_group']['SysV SHM (`vshm`)'])}):")
    lines.append("")
    lines.append("| Syscall (`__NR_*`) | `vkernel.c` Domain | Rewriter Class (`src/rewriter.c`) | `--no-rewrite` | `--sandbox` / `--sandbox-strict` Outer Policy |")
    lines.append("|---|---|---|---|---|")
    for _, label in data["vk_groups_meta"]:
        for nr in sorted(data["vk_by_group"][label]):
            lines.append(
                f"| `{nr}` | {label} | {classify_rewriter(nr, data)} | {classify_norewrite(nr, data)} | {classify_sandbox(nr, data)} |"
            )
    lines.append("")
    lines.append("## 3. Category B — Strict-Allow / Native Passthrough (`--sandbox-strict`)")
    lines.append("")
    lines.append(f"Under default **Fast Mode** and standard **`--sandbox`**, any standard Linux syscall not listed in `g_sandbox_deny_syscalls[]` runs directly on the host kernel. Under opt-in **`--sandbox-strict`**, only the **{allow_count}** syscalls in `strict_allow_syscalls[]` (plus **{notif_count}** mediated `notif_syscalls[]`, inline `clone3 -> ENOSYS`, inline mediated `openat2`, and conditional `sendto`) are allowed; any other ARM64 syscall returns `-ENOSYS` so libc/Go/Node fall back cleanly instead of crashing.")
    lines.append("")
    lines.append("| Functional Area | Count | Strict-Allow Syscalls (`*` = also has `vkernel.c` hook) |")
    lines.append("|---|---:|---|")
    for title, members in group_strict_allow(data["sb_strict_allow"], vk_set):
        formatted = ", ".join(f"`{nr}*`" if nr in vk_set else f"`{nr}`" for nr in members)
        lines.append(f"| **{title}** | {len(members)} | {formatted} |")
    lines.append("")
    lines.append("> **Conditional Inline BPF Rules (`build_sandbox_bpf_filter`):** `clone3` (`-ENOSYS`), `openat2` (mediated via `USER_NOTIF` / `ptrace`), `clone` (blocks `0x7e028000U`, gates `CLONE_THREAD` on `--pids-limit`), `prctl` (blocks `PR_SET_MM`/`PR_SET_PTRACER` and non-fatal `PR_SET_PDEATHSIG`), `ioctl` (blocks `TIOCSTI`/`TIOCLINUX`, traps `TIOCGPTN` on `ptrace`), `mknodat` (`S_IFIFO` allowed, device nodes `-EPERM`), `sendto` (`args[4] != 0` mediated), `socket` (allows `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK`+`NETLINK_ROUTE` only; `--no-net` drops `AF_INET`/`AF_INET6` with `-EACCES`), `get_robust_list` (`arg0 == 0` self-only, `-EPERM` otherwise), and `mmap`/`mprotect`/`munmap`/`mremap` (`ptrace` scratch protection).")
    lines.append("")
    lines.append("## 4. Category C — Hard-Denied in Sandbox & Hardened Fast Mode (`g_sandbox_deny_syscalls[]`)")
    lines.append("")
    lines.append(f"These **{deny_count}** syscalls are rejected immediately inside kernel cBPF (`SECCOMP_RET_ERRNO | EPERM`) in `--sandbox`, `--sandbox-strict`, and `--hardened` (`--no-net` fallback) with **zero userspace race window**:")
    lines.append("")
    lines.append("| Risk Group | Action / Note | Syscalls (`__NR_*`) |")
    lines.append("|---|---|---|")
    for title, policy, members in group_deny_syscalls(data["sb_deny"]):
        formatted = ", ".join(f"`{nr}`" for nr in members)
        lines.append(f"| **{title}** | {policy} | {formatted} |")
    lines.append("")
    lines.append("## 5. Category D — Non-Root & Android Kernel Limits (True Boundaries)")
    lines.append("")
    lines.append("Even in Fast Mode (`--sandbox` disabled), an unprivileged Android / Linux process cannot grant kernel privileges it does not hold:")
    lines.append("")
    lines.append("| Limit / Syscall Behavior | Why It Happens | `vroot` Handling / Workaround |")
    lines.append("|---|---|---|")
    lines.append("| Real namespaces & mounts (`unshare`, `setns`, `mount`, `umount2`, `pivot_root`, `chroot`) | Kernel requires `CAP_SYS_ADMIN` / user namespaces (unavailable on stock non-root Android) | Virtualized in userspace (`vproc` PID 1, `overlayfs.c` CoW + `--bind`); `mount`/`chroot` return `-EPERM` |")
    lines.append("| Real UID/GID changes & Linux capabilities (`setuid`, `capset`, `TFD_IOC_SET_TICKS`) | Unprivileged processes cannot assume root UID `0` or kernel caps | Virtual UID/GID stored in `vmeta v2` (`meta/`), returned by `getuid`/`stat`; host kernel still enforces real UID permissions |")
    lines.append("| Raw network sockets (`AF_PACKET`, ICMP `ping`, privileged host ports `< 1024`) | Non-root Android/Linux denies `CAP_NET_RAW` and ports `< 1024` | TCP/UDP unprivileged sockets work; use `-p 127.0.0.1:8080:80` (mapped via `g_vstate->port_maps`) for `< 1024` guest ports |")
    lines.append("| Android SELinux `link()` / `linkat()` hardlinks | Stock Android app SELinux policy denies `link()` on app data (`EACCES`) | `overlayfs.c` transparently copies up into `upper/` (`st_nlink == 1` reported) |")
    lines.append("| Android Zygote seccomp (`openat2`) | Host Android seccomp kills/blocks `openat2()` (`SIGSYS` on some OEM builds) | `sandbox.c` probes `openat2` safely in a fork (`probe_openat2_fn`), and `vroot` emulates `openat2` in userspace for guests |")
    lines.append("| Cross-process Priority-Inheritance futex (`FUTEX_LOCK_PI`) | Kernel-level owner TID check uses host kernel TID rather than virtualized TIDs | Standard `FUTEX_WAIT`/`FUTEX_WAKE` mutexes work normally; PI futexes across checkpoint/restore remain out of scope without root |")
    lines.append("| Dynamic JIT / self-checksumming `.text` | Runtime JITs emit `svc #0` after initial load without `mprotect(PROT_EXEC)` | Unpatched sites fall back transparently to `SECCOMP_RET_TRAP`; self-checksumming binaries should pass `--no-rewrite` |")
    lines.append("")
    lines.append("## 6. Workload & App Compatibility Board (Verified Only)")
    lines.append("")
    lines.append("> Only workloads **directly executed in CI, `test_vroot.py`, or documented physical hardware tests** are listed below. Untested applications are deliberately omitted — use `vrun run --sandbox-audit` and submit a [Sandbox Strict Audit Report](../.github/ISSUE_TEMPLATE/sandbox-audit-report.yml) to expand this table honestly.")
    lines.append("")
    lines.append("| Workload / Image | Fast Mode | `--sandbox` | `--sandbox-strict` | Verification Evidence & Honest Caveats |")
    lines.append("|---|---|---|---|---|")
    lines.append("| **`alpine:latest`** (`apk`, BusyBox shell) | PASS | PASS (`USER_NOTIF` + `ptrace`) | PASS (`USER_NOTIF` + `ptrace`) | Verified across CI (`Ubuntu 24.04` ARM64), `4.19.191`, `5.10.209` (`apk add jq`), `5.15.197`, and QEMU `16K`/`64K`/`5.4`/`4.19` |")
    lines.append("| **`debian:12-slim` / `debian:stable-slim`** (`apt-get`, `dpkg`, `ldconfig`) | PASS | PASS | Verified baseline (`init`/shell) | `apt-get install -y jq file` (6 `.deb` pkgs, `vmeta v2` perms) verified `rc=0` in Fast & `--sandbox` on Android 16 `5.15.197`; `debian:12-slim` smoke-tested in CI |")
    lines.append("| **`ubuntu:24.04`** | PASS | PASS | PASS (`v4.1.0` 9-image check) | Verified in `v4.1.0` strict allowlist check & Ubuntu 24.04 ARM64 CI |")
    lines.append("| **`nginx:alpine`** (HTTP web server) | PASS | PASS (`USER_NOTIF` + `ptrace`) | PASS | Core suite `nginx:alpine` HTTP 200 in `test_vroot.py` & `4.19.191` physical test; `Mini-CRIU` & `vwake` require single-worker `master_process off;` |")
    lines.append("| **`postgres:16-alpine`** (`initdb`, `gosu`, SQL queries) | PASS | PASS (`vshm` + `PDEATHSIG`) | PASS (`initdb` verified `v4.1.0`) | Verified healthy in 3-tier Compose stack (`test_vroot.py`); multi-process postmaster+workers cannot be Mini-CRIU checkpointed |")
    lines.append("| **`redis:alpine`** (in-memory store) | PASS | PASS | PASS (`v4.1.0` check) | Verified `PONG` + `Up (healthy)` in 3-tier Compose stack (`test_vroot.py`) |")
    lines.append("| **`python:3-alpine`** (Python 3.14, `pip` / stdlib) | PASS | PASS | PASS (`v4.1.0` check) | Verified `libpython` `R+E` `.rodata` safety + `SHF_EXECINSTR` rewriting (`test_vroot.py`) on `5.15.197` & CI |")
    lines.append("| **`node:alpine`** (`Node.js` ARM64 / V8) | PASS | PASS | PASS (`v4.1.0` check) | Verified runtime & `node` strict allowlist; V8 multi-GB sparse memory cages may exceed Mini-CRIU dump window |")
    lines.append("| **`golang:alpine` & `traefik:v3.2`** (Go runtime) | PASS | PASS | PASS (`go run` verified `v4.1.0`) | Protected by `-ffixed-x28` (`g` register) and 128B red-zone trampoline skip (`test_vroot.py` + `Ubuntu 24.04` CI) |")
    lines.append("| **`vulkan-tools` (`vulkaninfo`) & `llama.cpp-vulkan`** (inside Alpine `--gpu --sandbox`) | N/A (needs `--gpu`) | PASS (`--gpu --sandbox`) | Not benchmarked separately | Zero-libc `libvulkan_vroot.so` over `/run/vgpu.sock` (`DMA-BUF` / staged `memfd`, `/dev/kgsl-3d0` blocked); HW LLM inference requires `VK_KHR_16bit_storage` (`VGPU_FORCE_SW=1` `llvmpipe` works everywhere) |")
    lines.append("| **`eclipse-temurin:21-jre-noble`** (PaperMC `1.21.11` + Geyser/Floodgate) | PASS (live Bedrock join) | Boot PASS (`rc=0`), UDP reply blocked | Boot PASS (`rc=0`), UDP reply blocked | Single-device test on Android 16 `5.15.197`; under `--sandbox`, loopback guard blocks UDP replies to `127.0.0.1:<ephemeral>` client ports |")
    lines.append("| **Termux:X11 GUI (`xclock`, `xeyes`, `xterm`)** | PASS | PASS | Untested | Verified with `DISPLAY=:0` X11 Unix socket forwarding |")
    lines.append("")
    return "\n".join(lines)


def check_readme_sync(data: dict) -> list[str]:
    errors: list[str] = []
    if not README_PATH.exists():
        return [f"Missing {README_PATH}"]
    readme = README_PATH.read_text(encoding="utf-8")

    deny_n = len(data["sb_deny"])
    notif_n = len(data["sb_notif"])
    allow_n = len(data["sb_strict_allow"])
    strict_n = len(data["sb_bpf_covered"])
    union_n = len(data["all_explicit_union"])

    line26_pat = (
        rf"\*\*{deny_n}\*\* kernel hard-denied syscalls \+ \*\*{notif_n}\*\* supervisor-mediated syscalls "
        rf"\+ \*\*{allow_n}\*\*-syscall `--sandbox-strict` allowlist \+ `clone3`, `openat2` & `sendto` inline rules = "
        rf"\*\*{strict_n}\*\* `--sandbox-strict` BPF syscalls; \*\*{union_n}\*\* unique across all `vroot` tables"
    )
    if not re.search(line26_pat, readme):
        errors.append(
            f"README.md out of sync with C sources (expected counts: deny={deny_n}, notif={notif_n}, "
            f"allow={allow_n}, strict_bpf={strict_n}, all_tables_union={union_n})"
        )

    row46_pat = rf"`{allow_n}` allowed \+ `{notif_n}` mediated \+ `{deny_n}` hard-denied"
    if not re.search(row46_pat, readme):
        errors.append(
            f"README.md Strict Sandbox table row out of sync (expected `{allow_n}` allowed + `{notif_n}` mediated + `{deny_n}` hard-denied)"
        )
    return errors


def check_docs_sync(data: dict, sec_n: int) -> list[str]:
    errors = check_readme_sync(data)
    sec_tok = f"{sec_n}+"

    if README_PATH.exists():
        rd = README_PATH.read_text(encoding="utf-8")
        if f"`{sec_tok}` security tests via `make test-security`" not in rd:
            errors.append(f"README.md out of sync: expected `{sec_tok}` security tests via `make test-security`")

    for doc_path, pat_desc in (
        (SECURITY_PATH, rf"`{re.escape(sec_tok)}` automated security & regression tests"),
        (ARCH_PATH, rf"\*\*{re.escape(sec_tok)} automated security/regression tests\*\*"),
        (ROADMAP_PATH, rf"make test-security` \(`{re.escape(sec_tok)}` security/regression tests\)"),
        (COMPAT_PATH, rf"\(`{re.escape(sec_tok)}` security tests via `make test-security`"),
    ):
        if not doc_path.exists():
            errors.append(f"Missing {doc_path.relative_to(ROOT)}")
            continue
        txt = doc_path.read_text(encoding="utf-8")
        if not re.search(pat_desc, txt):
            errors.append(
                f"{doc_path.relative_to(ROOT)} out of sync: expected `{sec_tok}` security test count"
            )

    if not CONTRIBUTING_PATH.exists():
        errors.append("Missing CONTRIBUTING.md")
    else:
        ct = CONTRIBUTING_PATH.read_text(encoding="utf-8")
        if "make test-security" not in ct or "make docs-check" not in ct:
            errors.append("CONTRIBUTING.md must reference both `make test-security` and `make docs-check`")

    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate or verify docs/SYSCALL_COVERAGE.md and doc counts from sources")
    ap.add_argument("--check", action="store_true", help="Fail if docs/SYSCALL_COVERAGE.md or synced docs are out of sync")
    args = ap.parse_args()

    data = parse_sources()
    content = render_markdown(data)

    if args.check:
        sec_n = count_security_tests()
        errs: list[str] = []
        if not OUT_DOC.exists():
            errs.append(f"Missing {OUT_DOC.relative_to(ROOT)} (run: python3 scripts/gen_syscall_board.py)")
        elif OUT_DOC.read_text(encoding="utf-8") != content:
            errs.append(f"{OUT_DOC.relative_to(ROOT)} is stale (run: python3 scripts/gen_syscall_board.py)")
        errs.extend(check_docs_sync(data, sec_n))
        if errs:
            for e in errs:
                print(f"[SYSCALL BOARD CHECK FAIL] {e}", file=sys.stderr)
            return 1
        print(
            f"[SYSCALL BOARD OK] v{data['version']}: vk={len(data['vk_all'])}, deny={len(data['sb_deny'])}, "
            f"notif={len(data['sb_notif'])}, strict_allow={len(data['sb_strict_allow'])}, "
            f"strict_bpf={len(data['sb_bpf_covered'])}, union={len(data['all_explicit_union'])}, "
            f"sec_tests={sec_n}"
        )
        return 0

    OUT_DOC.write_text(content, encoding="utf-8")
    print(
        f"Wrote {OUT_DOC.relative_to(ROOT)} (v{data['version']}: vk={len(data['vk_all'])}, "
        f"deny={len(data['sb_deny'])}, notif={len(data['sb_notif'])}, "
        f"strict_allow={len(data['sb_strict_allow'])}, strict_bpf={len(data['sb_bpf_covered'])}, "
        f"union={len(data['all_explicit_union'])})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
