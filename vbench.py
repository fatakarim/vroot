#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
vbench.py - Signature Reproducible Benchmark & Device Compatibility Report Generator (`vrun bench`)!
Compiles & runs an IDENTICAL freestanding ARM64 Linux ELF binary across:
  1. Native Termux (baseline)
  2. vroot (Zero-SIGSYS ARM64 Binary Rewriting + True Userspace OverlayFS)
  3. PRoot (auto-detected if installed in PATH!)
Plus runs the 8-thread SIGSYS + 500Hz SIGALRM concurrency torture check and optionally emits
a ready-to-paste GitHub Markdown report (`--markdown`) for multi-device compatibility matrices!
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VROOT_BIN = BASE_DIR / "vroot"
sys.path.insert(0, str(BASE_DIR))
from vrun import STORE_DIR, VROOT_VERSION  # noqa: E402
IMAGES_DIR = STORE_DIR / "images"

# Reuse the exact standalone ARM64 benchmark & torture source from test_vroot.py!
import test_vroot  # noqa: E402


def getprop(key: str) -> str:
    try:
        r = subprocess.run(["getprop", key], capture_output=True, text=True, timeout=3)
        return r.stdout.strip()
    except Exception:
        return ""


def get_device_info():
    freqs: dict[str, list[int]] = {}
    for cpu_idx in range(os.cpu_count() or 1):
        fp = Path(f"/sys/devices/system/cpu/cpu{cpu_idx}/cpufreq/cpuinfo_max_freq")
        if fp.exists():
            try:
                ghz = int(fp.read_text().strip()) / 1_000_000.0
                freqs.setdefault(f"{ghz:.2f}GHz", []).append(cpu_idx)
            except Exception:
                pass
    topo = ", ".join(f"cpu{min(v)}-{max(v)}@{k}" for k, v in sorted(freqs.items())) if freqs else f"{os.cpu_count()} cores"
    mem_mb = 0
    try:
        for ln in Path("/proc/meminfo").read_text().splitlines():
            if ln.startswith("MemTotal:"):
                mem_mb = int(ln.split()[1]) // 1024
                break
    except Exception:
        pass
    return {
        "model": getprop("ro.product.model") or platform.node(),
        "android": getprop("ro.build.version.release") or "Linux",
        "soc": getprop("ro.board.platform") or platform.machine(),
        "kernel": os.uname().release if hasattr(os, "uname") else platform.release(),
        "arch": platform.machine(),
        "cpu_topo": topo,
        "ram_mb": mem_mb,
    }


def pick_sample_rootfs() -> Path | None:
    if IMAGES_DIR.exists():
        for d in sorted(IMAGES_DIR.iterdir()):
            rf = d / "rootfs"
            if (rf / "etc" / "passwd").exists():
                return rf
    # Fallback minimal rootfs if user hasn't pulled any image yet
    return None


def main():
    ap = argparse.ArgumentParser(prog="vrun bench", description="Reproducible Native vs vroot (vs PRoot) microbenchmark & device report")
    ap.add_argument("--markdown", action="store_true", help="Emit ready-to-paste GitHub Markdown compatibility report")
    ap.add_argument("--json", action="store_true", help="Emit raw JSON results")
    args = ap.parse_args()

    if not shutil.which("clang"):
        print("vrun bench: clang is required (pkg install clang)", file=sys.stderr)
        sys.exit(1)
    if not VROOT_BIN.exists():
        print(f"vrun bench: vroot binary missing at {VROOT_BIN} (run make)", file=sys.stderr)
        sys.exit(1)

    info = get_device_info()
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="vbench-", dir=str(STORE_DIR)))
    try:
        bin_path = tmp / "vbench_elf"
        test_vroot.compile_standalone_elf(bin_path)

        sample_rf = pick_sample_rootfs()
        if sample_rf is None:
            # Create minimal synthetic rootfs so `vrun bench` works even on a brand-new Termux install before `vrun pull`!
            sample_rf = tmp / "mini_rootfs"
            (sample_rf / "etc").mkdir(parents=True)
            (sample_rf / "tmp").mkdir(parents=True)
            (sample_rf / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")

        host_stat_target = str(sample_rf / "etc" / "passwd")
        run_tmp = tmp / "run_tmp"
        run_tmp.mkdir()
        shutil.copy2(bin_path, run_tmp / "vbench_elf")
        up_dir = tmp / "upper"
        up_dir.mkdir()

        # 1. Native baseline
        nat = json.loads(subprocess.check_output([str(bin_path), "bench", host_stat_target], text=True).strip())

        # 2. vroot v3.0 (Zero-SIGSYS ARM64 Binary Rewriting + True OverlayFS)
        vr = json.loads(subprocess.check_output([
            str(VROOT_BIN), "--pid1", "--upper", str(up_dir),
            "--bind", f"{run_tmp}:/tmp",
            str(sample_rf), "/tmp/vbench_elf", "bench", "/etc/passwd"
        ], text=True).strip())

        # 2b. vroot SIGSYS-only baseline (--no-rewrite) for apples-to-apples Zero-SIGSYS speedup!
        vr_sig = json.loads(subprocess.check_output([
            str(VROOT_BIN), "--pid1", "--no-rewrite", "--upper", str(up_dir),
            "--bind", f"{run_tmp}:/tmp",
            str(sample_rf), "/tmp/vbench_elf", "bench", "/etc/passwd"
        ], text=True).strip())

        # 3. Optional PRoot 3-way comparison (if installed on the user's device!)
        pr = None
        proot_bin = shutil.which("proot")
        if proot_bin:
            try:
                pr_out = subprocess.check_output([
                    proot_bin, "-0", "-r", str(sample_rf), "-b", f"{run_tmp}:/tmp",
                    "/tmp/vbench_elf", "bench", "/etc/passwd"
                ], text=True, stderr=subprocess.DEVNULL, timeout=45).strip()
                pr = json.loads(pr_out)
            except Exception:
                pr = None

        # 4. Multithread SIGSYS + 500Hz SIGALRM torture check
        up_mt = tmp / "up_mt"
        up_mt.mkdir()
        mt = json.loads(subprocess.check_output([
            str(VROOT_BIN), "--pid1", "--upper", str(up_mt),
            "--bind", f"{run_tmp}:/tmp",
            str(sample_rf), "/tmp/vbench_elf", "mt"
        ], text=True, timeout=60).strip())

        payload = {"device": info, "native": nat, "vroot_v3_zero_sigsys": vr, "vroot_sigsys": vr_sig, "proot": pr, "mt_torture": mt}
        if args.json:
            print(json.dumps(payload, indent=2))
            return

        rows = [
            ("Hot-Path Pure CPU (20M)", "cpu_ms", "ms"),
            ("Hot-Path pipe read+write (100k)", "pipe_rw_ns_per_op", "ns/op"),
            ("Hot-Path mmap+munmap (20k)", "mmap_unmap_ns_per_op", "ns/op"),
            ("Hot-Path futex wake (100k)", "futex_ns_per_op", "ns/op"),
            ("Virtualized getpid (PID 1 ns, 50k)", "getpid_ns_per_op", "ns/op"),
            ("Virtualized newfstatat (OverlayFS, 20k)", "stat_ns_per_op", "ns/op"),
        ]

        if args.markdown:
            print(f"### `vroot v{VROOT_VERSION}` Benchmark & Compatibility Report — `{info['model']}`")
            print(f"- **OS / Kernel**: Android {info['android']} | `{info['kernel']}` (`{info['arch']}`)")
            print(f"- **SoC / CPU**: `{info['soc']}` ({info['cpu_topo']}) | **RAM**: `{info['ram_mb']} MB`")
            print(f"- **Multithread Torture** (8 threads + 500Hz `SIGALRM` + 2,400 OverlayFS ops): "
                  f"**{'PASS' if mt['errors'] == 0 else 'FAIL'}** ({mt['errors']} errors, {mt['sigalrm_hits']} signal hits, {mt['elapsed_ms']} ms)")
            print("")
            if pr:
                print(f"| Benchmark | Native Termux | `vroot v{VROOT_VERSION}` Zero-SIGSYS | `vroot` SIGSYS | PRoot (`ptrace`) | vroot vs Native | vroot vs PRoot |")
                print("|---|---:|---:|---:|---:|---:|---:|")
                for label, k, unit in rows:
                    nv, vv, sv, pv = nat[k], vr[k], vr_sig[k], pr[k]
                    r_nat = f"{vv / nv:.2f}x" if nv else "-"
                    r_pr = f"{pv / vv:.2f}x faster" if vv and pv > vv else (f"{vv / pv:.2f}x slower" if pv else "-")
                    print(f"| {label} | `{nv} {unit}` | **`{vv} {unit}`** | `{sv} {unit}` | `{pv} {unit}` | `{r_nat}` | **{r_pr}** |")
            else:
                print(f"| Benchmark | Native Termux | `vroot v{VROOT_VERSION}` Zero-SIGSYS | `vroot` SIGSYS (`--no-rewrite`) | vroot vs SIGSYS | vroot vs Native |")
                print("|---|---:|---:|---:|---:|---:|")
                for label, k, unit in rows:
                    nv, vv, sv = nat[k], vr[k], vr_sig[k]
                    r_nat = f"{vv / nv:.2f}x" if nv else "-"
                    r_sig = f"{sv / vv:.2f}x faster" if vv and sv > vv else f"{vv / sv:.2f}x"
                    print(f"| {label} | `{nv} {unit}` | **`{vv} {unit}`** | `{sv} {unit}` | **{r_sig}** | `{r_nat}` |")
                print("\n> *Tip: install `proot` (`pkg install proot`) and re-run `vrun bench --markdown` for automatic 4-way comparison.*")
            return

        print(f"=== vrun bench v{VROOT_VERSION} ({info['model']} | Android {info['android']} | {info['soc']} | {info['cpu_topo']}) ===")
        if pr:
            print(f"  {'Benchmark':39s} | {'Native':12s} | {'v3 Zero-SIG':12s} | {'SIGSYS':12s} | {'PRoot':12s} | {'v3/Nat'}")
            print("  " + "-" * 106)
            for label, k, unit in rows:
                nv, vv, sv, pv = nat[k], vr[k], vr_sig[k], pr[k]
                r_nat = f"{vv / nv:.2f}x" if nv else "-"
                print(f"  {label:39s} | {str(nv)+' '+unit:12s} | {str(vv)+' '+unit:12s} | {str(sv)+' '+unit:12s} | {str(pv)+' '+unit:12s} | {r_nat}")
        else:
            print(f"  {'Benchmark':39s} | {'Native':12s} | {'v3 Zero-SIG':12s} | {'SIGSYS':12s} | {'v3 vs SIG':10s} | {'v3/Nat'}")
            print("  " + "-" * 104)
            for label, k, unit in rows:
                nv, vv, sv = nat[k], vr[k], vr_sig[k]
                r_nat = f"{vv / nv:.2f}x" if nv else "-"
                r_sig = f"{sv / vv:.2f}x" if vv else "-"
                print(f"  {label:39s} | {str(nv)+' '+unit:12s} | {str(vv)+' '+unit:12s} | {str(sv)+' '+unit:12s} | {r_sig:10s} | {r_nat}")
        print(f"  MT SIGSYS + 500Hz SIGALRM Torture   : {'PASS' if mt['errors']==0 else 'FAIL'} "
              f"({mt['threads']} thr, {mt['ops']} ops, {mt['sigalrm_hits']} hits, {mt['errors']} err, {mt['elapsed_ms']} ms)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
