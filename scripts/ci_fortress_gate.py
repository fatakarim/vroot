#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""
scripts/ci_fortress_gate.py - Automated Static, ABI, Stack, Lock & ELF Invariant Gate for vroot.

Runs 5 fail-closed engineering gates before code can merge:
  1. ABI & Struct Layout Gate (offsetof init_pid==68, 64B lock separation, 256 KiB vkernel stack)
  2. Stack-Frame Budget Gate (-Wframe-larger-than per module)
  3. Async-Signal & Lock Hygiene Gate (0 fopen/malloc in checkpoint.c, PID-owned g_vstate locks, lock-free vmeta VMA check)
  4. Syscall & cBPF Security Coverage Gate (AUDIT_ARCH_AARCH64, PTRACE_O_EXITKILL, critical deny/trap syscalls)
  5. ELF, Zero-Libc Vulkan ICD & Android API-26 Gate
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

ROOT = Path(__file__).resolve().parent.parent
CC = os.environ.get("CC", "clang")

BASE_VK_FLAGS = [
    "-O2", "-fno-stack-protector", "-ffixed-x18", "-ffixed-x28",
    "-mgeneral-regs-only", "-fno-builtin", "-I" + str(ROOT / "src"),
]

POST_API26_SYMS = {
    "getrandom", "memfd_create", "pidfd_open", "pidfd_getfd",
    "statx", "close_range", "copy_file_range", "faccessat2", "fchmodat2",
}


def fail(msg: str) -> NoReturn:
    print(f"[FORTRESS GATE FAIL] {msg}", file=sys.stderr)
    sys.exit(1)


def gate_1_abi_layout() -> None:
    td = Path(tempfile.mkdtemp(prefix="vroot_gate_abi_"))
    try:
        probe = td / "abi_check.c"
        probe.write_text(r'''
#include <stddef.h>
#include "vroot.h"

_Static_assert(offsetof(struct vkernel_state, init_pid) == 68,
               "vkernel_state.init_pid ABI offset drifted from 68!");
_Static_assert(RW_VK_STACK_USABLE >= 262144U,
               "RW_VK_STACK_USABLE dropped below 256 KiB safety floor!");

#define LOCK_DIST(a, b) \
    ((offsetof(struct vkernel_state, a) > offsetof(struct vkernel_state, b)) \
        ? (offsetof(struct vkernel_state, a) - offsetof(struct vkernel_state, b)) \
        : (offsetof(struct vkernel_state, b) - offsetof(struct vkernel_state, a)))

_Static_assert(LOCK_DIST(unix_lock, vnet_lock) >= 64, "unix_lock/vnet_lock false sharing!");
_Static_assert(LOCK_DIST(vnet_lock, shm_lock)  >= 64, "vnet_lock/shm_lock false sharing!");
_Static_assert(LOCK_DIST(shm_lock,  cmd_lock)   >= 64, "shm_lock/cmd_lock false sharing!");
_Static_assert(LOCK_DIST(cmd_lock,  pids_lock)  >= 64, "cmd_lock/pids_lock false sharing!");
_Static_assert(LOCK_DIST(vnet_lock, vpid_lock)  >= 64, "vnet_lock/vpid_lock false sharing!");
_Static_assert(LOCK_DIST(vpid_lock, spair_lock) >= 64, "vpid_lock/spair_lock false sharing!");

int main(void) { return 0; }
''')
        r = subprocess.run(
            [CC, "-O2", "-fsyntax-only", "-I" + str(ROOT / "src"), str(probe)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            fail(f"Gate 1 (ABI/Layout) failed:\n{r.stderr}")
        print("[GATE 1 PASS] ABI & Struct Layout (init_pid==68, 64B lock padding, stack>=256KiB)")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def gate_2_stack_frames() -> None:
    budgets = {
        "src/vmeta.c": 8192,
        "src/vseccomp.c": 8192,
        "src/vtid.c": 8192,
        "src/rewriter.c": 8192,
        "src/checkpoint.c": 8192,
        "src/vproc.c": 12288,
        "src/overlayfs.c": 24576,
        "src/vkernel.c": 28672,
        "src/elf_loader.c": 36864,
    }
    worst = {}
    for rel, cap in budgets.items():
        fpath = ROOT / rel
        r = subprocess.run(
            [CC, *BASE_VK_FLAGS, "-Wframe-larger-than=1", "-c", str(fpath), "-o", os.devnull],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            fail(f"Gate 2 (Stack Frame) failed to compile {rel}:\n{r.stderr}")
        offenders = []
        max_sz = 0
        for m in re.finditer(r"stack frame size \((\d+)\) exceeds limit.*?in '([^']+)'", r.stderr, flags=re.S):
            sz = int(m.group(1))
            fn = m.group(2)
            if sz > max_sz:
                max_sz = sz
            fn_cap = 2048 if fn == "vroot_dispatch_core" else cap
            if sz > fn_cap:
                offenders.append(f"{fn}={sz}B>{fn_cap}B")
        if offenders:
            fail(f"Gate 2 (Stack Frame) {rel} exceeded {cap}B ceiling: {', '.join(offenders)}")
        worst[rel] = max_sz
    summary = ", ".join(f"{Path(k).name}={v}B" for k, v in worst.items())
    print(f"[GATE 2 PASS] Stack-Frame Budgets OK ({summary})")


def _strip_c_lexer(src: str, *, strip_strings: bool = False, strip_preproc: bool = False) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        elif ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif ch == '"' or ch == "'":
            quote = ch
            j = i + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if src[j] == quote:
                    j += 1
                    break
                j += 1
            out.append('""' if (strip_strings and quote == '"') else src[i:j])
            i = j
        else:
            out.append(ch)
            i += 1
    res = "".join(out)
    if strip_preproc:
        res = re.sub(r"(?m)^[ \t]*#\s*(?:ifndef|define|undef|ifdef|endif|else|elif|if)\b[^\n]*(?:\\\n[^\n]*)*", "", res)
    return res


def _strip_c_comments(src: str) -> str:
    return _strip_c_lexer(src, strip_strings=False, strip_preproc=False)


def gate_3_signal_and_lock_hygiene() -> None:
    # 3a. checkpoint.c must NEVER call fopen/malloc/calloc/realloc/free (async-signal & VMA snapshot safety)
    ckpt = _strip_c_comments((ROOT / "src/checkpoint.c").read_text())
    bad_ckpt = re.findall(r"\b(fopen|malloc|calloc|realloc|free|opendir|readdir)\s*\(", ckpt)
    if bad_ckpt:
        fail(f"Gate 3a: forbidden heap/stdio call(s) in src/checkpoint.c: {sorted(set(bad_ckpt))}")

    # 3b. Every MAP_SHARED g_vstate lock must use k_lock_shared* (never raw k_lock / k_lock_shield)
    for rel in ("src/vkernel.c", "src/vproc.c", "src/overlayfs.c", "src/elf_loader.c", "src/checkpoint.c"):
        txt = _strip_c_comments((ROOT / rel).read_text())
        m = re.findall(r"\bk_lock(?:_shield)?\s*\(\s*&g_vstate->\w+lock\b", txt)
        if m:
            fail(f"Gate 3b: non-resilient raw spinlock on MAP_SHARED g_vstate in {rel}: {m}")

    # 3c. vmeta_is_internal_vma() must stay 100% lock-free (never call vmeta_lock)
    vmeta = _strip_c_comments((ROOT / "src/vmeta.c").read_text())
    m_vma = re.search(r"int\s+vmeta_is_internal_vma\s*\([^)]*\)\s*\{(.*?)\n\}", vmeta, flags=re.S)
    if not m_vma:
        fail("Gate 3c: could not locate vmeta_is_internal_vma() in src/vmeta.c")
    if "vmeta_lock" in m_vma.group(1):
        fail("Gate 3c: vmeta_is_internal_vma() calls vmeta_lock() (async-signal deadlock risk!)")

    print("[GATE 3 PASS] Async-Signal & Lock Hygiene (0 heap/stdio in checkpoint.c, resilient g_vstate locks, lock-free vmeta VMA check)")


def _strip_c_comments_and_strings(src: str) -> str:
    return _strip_c_lexer(src, strip_strings=True, strip_preproc=True)


def _extract_c_fn_body(src: str, fn_name: str) -> str:
    m = re.search(rf"\b{re.escape(fn_name)}\s*\([^;{{}}]*\)\s*\{{", src)
    if not m:
        return ""
    i = m.end() - 1
    depth = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[m.start():i + 1]
        i += 1
    return ""


def gate_4_syscall_cbpf_coverage() -> None:
    sbx_raw = (ROOT / "src/sandbox.c").read_text()
    vk_raw = (ROOT / "src/vkernel.c").read_text()
    sbx = _strip_c_comments_and_strings(sbx_raw)
    vk = _strip_c_comments_and_strings(vk_raw)

    seccomp_fns = (
        ("src/sandbox.c", "build_sandbox_bpf_filter", _extract_c_fn_body(sbx, "build_sandbox_bpf_filter")),
        ("src/sandbox.c", "install_hardened_fast_filter", _extract_c_fn_body(sbx, "install_hardened_fast_filter")),
        ("src/vkernel.c", "install_vroot_seccomp", _extract_c_fn_body(vk, "install_vroot_seccomp")),
    )
    for fname, fn_name, body in seccomp_fns:
        if not body:
            fail(f"Gate 4: could not locate {fn_name}() in {fname}")
        if not re.search(r"BPF_STMT\s*\(\s*BPF_LD\s*\|\s*BPF_W\s*\|\s*BPF_ABS\s*,\s*offsetof\s*\(\s*struct\s+seccomp_data\s*,\s*arch\s*\)", body):
            fail(f"Gate 4: missing seccomp_data.arch load in {fname}:{fn_name}()")
        if not re.search(r"BPF_JUMP\s*\(\s*BPF_JMP\s*\|\s*BPF_JEQ\s*\|\s*BPF_K\s*,\s*AUDIT_ARCH_AARCH64\b", body):
            fail(f"Gate 4: missing BPF_JUMP AUDIT_ARCH_AARCH64 guard in {fname}:{fn_name}()")
        if not re.search(r"BPF_STMT\s*\(\s*BPF_RET\s*\|\s*BPF_K\s*,\s*SECCOMP_RET_KILL(?:_PROCESS)?\b", body):
            fail(f"Gate 4: missing SECCOMP_RET_KILL fail-closed branch in {fname}:{fn_name}()")

    if not re.search(r"(?:popts\s*=[^;]*\bPTRACE_O_EXITKILL\b|ptrace\s*\(\s*PTRACE_SEIZE\b[^;]*\bPTRACE_O_EXITKILL\b)", sbx):
        fail("Gate 4: missing live PTRACE_O_EXITKILL option on PTRACE_SEIZE in src/sandbox.c")

    deny_arr_m = re.search(r"g_sandbox_deny_syscalls\s*\[\s*\]\s*=\s*\{(.*?)\};", sbx, flags=re.S)
    deny_arr = deny_arr_m.group(1) if deny_arr_m else ""
    bpf_filter_body = seccomp_fns[0][2]
    hardened_body = seccomp_fns[1][2]
    policy_surface = "\n".join((deny_arr, bpf_filter_body, hardened_body, sbx))

    array_syscalls = [
        "__NR_io_uring_setup", "__NR_bpf", "__NR_ptrace", "__NR_userfaultfd",
        "__NR_tkill", "__NR_mount", "__NR_statmount", "__NR_listmount",
        "__NR_rseq", "__NR_close_range",
    ]
    filter_surface = "\n".join((deny_arr, bpf_filter_body, hardened_body))
    missing = [s for s in array_syscalls if not re.search(rf"\b{re.escape(s)}\b", filter_surface)]
    if not re.search(r"BPF_JUMP\s*\([^;]*\b__NR_openat2\b", bpf_filter_body) or \
       not re.search(r"BPF_JUMP\s*\([^;]*\b__NR_openat2\b", hardened_body):
        missing.append("__NR_openat2")
    if not re.search(r"\bsyscall\s*\(\s*__NR_pidfd_open\b", policy_surface):
        missing.append("__NR_pidfd_open")
    if missing:
        fail(f"Gate 4: critical syscall(s) missing from active policy/seccomp in src/sandbox.c: {missing}")
    print("[GATE 4 PASS] Syscall & cBPF Coverage (comment-stripped semantic AUDIT_ARCH_AARCH64, PTRACE_O_EXITKILL, 12/12 critical syscalls)")


def gate_5_elf_and_api26() -> None:
    targets = ["vroot", "vgpud", "vwake", "libvulkan_vroot.so"]
    for t in targets:
        p = ROOT / t
        if not p.exists():
            fail(f"Gate 5: missing compiled binary {t} (run make first)")
        ph = subprocess.check_output(["readelf", "-lW", str(p)], text=True)
        loads = [int(m.group(1), 16) for m in re.finditer(r"^\s*LOAD\s+.*?0x([0-9a-f]+)\s*$", ph, re.M)]
        if not loads or any(a < 0x4000 for a in loads):
            fail(f"Gate 5: {t} PT_LOAD alignment < 16K: {[hex(a) for a in loads]}")
        dyn = subprocess.check_output(["readelf", "-Ws", "--dyn-syms", str(p)], text=True)
        dyn_sec = subprocess.check_output(["readelf", "-d", str(p)], text=True)
        if t == "libvulkan_vroot.so":
            if "(NEEDED)" in dyn_sec:
                fail(f"Gate 5: libvulkan_vroot.so has DT_NEEDED:\n{dyn_sec}")
            unds = [l for l in dyn.splitlines() if len(l.split()) >= 8 and l.split()[6] == "UND"]
            if unds:
                fail("Gate 5: libvulkan_vroot.so has UND dyn-syms:\n" + "\n".join(unds))
        else:
            # Check Android/Bionic post-API-26 strong imports (when linked against Bionic libc.so)
            is_bionic = bool(re.search(r"\(NEEDED\).*\[libc\.so\]", dyn_sec))
            if is_bionic:
                bad = []
                for line in dyn.splitlines():
                    parts = line.split()
                    if len(parts) >= 8 and parts[6] == "UND" and parts[4] != "WEAK":
                        sym = parts[7].split("@")[0]
                        if sym in POST_API26_SYMS:
                            bad.append(sym)
                if bad:
                    fail(f"Gate 5: {t} has strong post-API-26 Bionic imports: {bad}")
    print("[GATE 5 PASS] ELF Hard-Gates (4/4 16K aligned, libvulkan_vroot.so 0 DT_NEEDED & 0 UND, 0 post-API-26 strong Bionic imports)")


def gate_6_runtime_abi_isolation() -> None:
    # 6a. Ensure -ffixed-x18 and -ffixed-x28 are present in Makefile and release/kernel CI workflows
    for rel in ("Makefile", ".github/workflows/release.yml", ".github/workflows/kernel-pagesize-matrix.yml"):
        txt = (ROOT / rel).read_text()
        if "-ffixed-x18" not in txt or "-ffixed-x28" not in txt:
            fail(f"Gate 6a: missing -ffixed-x18 / -ffixed-x28 in {rel}")

    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    if not objdump:
        fail("Gate 6: missing llvm-objdump / objdump")

    # 6b. Verify post-guest C modules never touch guest platform reg (x18), Go g reg (x28), or NEON/FP regs
    runtime_mods = [
        "src/vkernel.c", "src/overlayfs.c", "src/vproc.c", "src/vmeta.c",
        "src/vseccomp.c", "src/vtid.c", "src/rewriter.c", "src/checkpoint.c",
        "src/elf_loader.c",
    ]
    x18_x28_re = re.compile(r"(?:^|[\s,\[\{])([xw](?:18|28))(?=$|[\s,\]\}!])")
    neon_re = re.compile(r"(?:^|[\s,\[\{])([qdsvb](?:[0-9]|[12][0-9]|3[01]))(?=$|[\s,\]\}\.])")
    runtime_text_syms = set()
    td = Path(tempfile.mkdtemp(prefix="vroot_gate6_"))
    try:
        for rel in runtime_mods:
            obj_p = td / (Path(rel).stem + ".o")
            rc = subprocess.run([CC, *BASE_VK_FLAGS, "-c", str(ROOT / rel), "-o", str(obj_p)],
                                capture_output=True, text=True)
            if rc.returncode != 0:
                fail(f"Gate 6b: failed compiling {rel}:\n{rc.stderr}")
            dis = subprocess.check_output([objdump, "-d", str(obj_p)], text=True)
            cur_fn = ""
            for line in dis.splitlines():
                fm = re.match(r"^[0-9a-f]+\s+<([^>]+)>:\s*$", line)
                if fm:
                    cur_fn = fm.group(1)
                    runtime_text_syms.add(cur_fn)
                    continue
                im = re.match(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2,8}\s+)+([a-z][a-z0-9_.]*)(?:\s+(.*))?$", line)
                if not im:
                    continue
                ops = re.sub(r"\b(?:0x)?[0-9a-f]+\s*<[^>]*>", "", im.group(2) or "")
                mx = x18_x28_re.search(ops)
                if mx:
                    fail(f"Gate 6b: forbidden register {mx.group(1)} in {rel} {cur_fn}: {line.strip()}")
                mn = neon_re.search(ops)
                if mn:
                    fail(f"Gate 6b: forbidden NEON/FP register {mn.group(1)} in {rel} {cur_fn}: {line.strip()}")
    finally:
        shutil.rmtree(td, ignore_errors=True)

    # 6c. Disassemble vroot binary and ensure zero @plt calls in any post-jump_to_guest runtime function
    pre_guest_init_syms = {
        "ovl_init_shm", "vmeta_init", "vmeta_init_ro", "vmeta_migrate_legacy_once",
        "vmeta_upgrade_v2_to_v3_locked", "vroot_rewriter_init", "vroot_init_self_bounds",
        "init_self_bounds", "install_vroot_seccomp", "vroot_snapshot_host_vmas",
        "load_elf_file", "debug_segv_handler",
    }
    post_guest_syms = runtime_text_syms - pre_guest_init_syms
    dis_bin = subprocess.check_output([objdump, "-d", str(ROOT / "vroot")], text=True)
    cur_fn = ""
    plt_hits = []
    for line in dis_bin.splitlines():
        fm = re.match(r"^[0-9a-f]+\s+<([^>]+)>:\s*$", line)
        if fm:
            cur_fn = fm.group(1)
            continue
        if "@plt>" in line and cur_fn in post_guest_syms:
            plt_hits.append(f"{cur_fn}: {line.strip()}")
    if plt_hits:
        fail("Gate 6c: forbidden post-guest @plt call(s) in vroot:\n" + "\n".join(plt_hits[:10]))
    print(f"[GATE 6 PASS] Runtime ABI Isolation (-ffixed-x18/-ffixed-x28 verified, 0 x18/x28/NEON in {len(runtime_mods)} runtime modules, 0 @plt across {len(post_guest_syms)} post-guest functions)")


def main() -> None:
    gate_1_abi_layout()
    gate_2_stack_frames()
    gate_3_signal_and_lock_hygiene()
    gate_4_syscall_cbpf_coverage()
    gate_5_elf_and_api26()
    gate_6_runtime_abi_isolation()
    print("ALL 6 VROOT FORTRESS GATES PASSED!")


if __name__ == "__main__":
    main()
