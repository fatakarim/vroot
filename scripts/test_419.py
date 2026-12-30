#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Compact kernel-<5.9 (4.19/ptrace + low-storage) test runner helper."""

import argparse
import gc
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Curated subset of tests compatible with Linux < 5.9 (ptrace fallback, no USER_NOTIF required).
TEST_419_MODULES: tuple[str, ...] = (
    "tests.test_storage_dedup_compact",
    "tests.test_auto_idle_freeze",
    "tests.test_ptrace_sandbox",
    "tests.test_ptrace_mem_fastpath",
    "tests.test_ptrace_sub3x_opt",
    "tests.test_openat2_close_range",
    "tests.test_lab_exp8_virtual_hardlink",
    "tests.test_v410_hardening",
    "tests.test_v424_security_hardening",
    "tests.test_security_extract",
    "tests.test_build_paths",
    "tests.test_checkpoint_state",
    "tests.test_doc_sync_guard",
    "tests.test_doctor",
)


def resolve_test_modules(
    *,
    explicit_modules: list[str] | None = None,
    run_all: bool = False,
) -> list[str]:
    if explicit_modules:
        return list(explicit_modules)
    if run_all:
        tests_dir = ROOT / "tests"
        return [
            f"tests.{p.stem}"
            for p in sorted(tests_dir.glob("test_*.py"))
            if p.is_file()
        ]
    return list(TEST_419_MODULES)


def _compact_sweep_dir(path: Path) -> None:
    """Best-effort cleanup of per-module temp/store scratch without touching caller's store."""
    if not path.exists():
        return
    for child in list(path.iterdir()):
        try:
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        except OSError:
            pass


def build_module_env(
    base_env: dict[str, str],
    *,
    mod_tmp: Path,
    compact_store: Path | None,
) -> dict[str, str]:
    """Construct isolated subprocess env while preserving caller's VROOT_STORE_DIR & ALPINE_ROOTFS."""
    env = dict(base_env)
    env["TMPDIR"] = str(mod_tmp)
    env["TEMP"] = str(mod_tmp)
    env["TMP"] = str(mod_tmp)
    if compact_store is not None and not base_env.get("VROOT_STORE_DIR"):
        env["VROOT_STORE_DIR"] = str(compact_store)
    if compact_store is not None:
        env["VROOT_TEST_COMPACT"] = "1"
    return env


def _make_short_work_root() -> Path:
    """Create a short working directory (t4_<4hex>) to avoid AF_UNIX 108-byte sun_path overflows."""
    base = Path(tempfile.gettempdir())
    for _ in range(16):
        cand = base / f"t4_{secrets.token_hex(2)}"
        try:
            cand.mkdir(mode=0o700)
            return cand
        except FileExistsError:
            continue
    return Path(tempfile.mkdtemp(prefix="t4_"))


def run_suite(
    modules: list[str],
    *,
    compact: bool = True,
    dry_run: bool = False,
    verbose: bool = False,
) -> int:
    work_root = _make_short_work_root() if compact else None
    compact_store = (work_root / "s") if work_root is not None else None
    if compact_store is not None:
        compact_store.mkdir(parents=True, exist_ok=True)
    caller_store = os.environ.get("VROOT_STORE_DIR", "")
    failed: list[str] = []
    t_start = time.monotonic()

    try:
        for idx, mod in enumerate(modules, 1):
            if dry_run:
                print(f"[test-419 DRY-RUN {idx}/{len(modules)}] {mod}")
                continue
            mod_tmp = (work_root / str(idx)) if work_root is not None else Path(tempfile.mkdtemp(prefix="t4m_"))
            mod_tmp.mkdir(parents=True, exist_ok=True)
            env = build_module_env(
                dict(os.environ),
                mod_tmp=mod_tmp,
                compact_store=compact_store if compact else None,
            )
            cmd = [sys.executable, "-m", "unittest", mod]
            if verbose:
                cmd.append("-v")
            t0 = time.monotonic()
            proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=not verbose, text=True)
            dt = time.monotonic() - t0
            status = "OK" if proc.returncode == 0 else f"FAIL(rc={proc.returncode})"
            print(f"[test-419 {idx}/{len(modules)}] {mod}: {status} ({dt:.1f}s)")
            if proc.returncode != 0:
                failed.append(mod)
                if not verbose:
                    if proc.stdout:
                        sys.stdout.write(proc.stdout[-2000:])
                    if proc.stderr:
                        sys.stderr.write(proc.stderr[-2000:])
            if compact:
                shutil.rmtree(mod_tmp, ignore_errors=True)
                if compact_store is not None and not caller_store:
                    for sub in ("containers", "blobs", "snapshots"):
                        _compact_sweep_dir(compact_store / sub)
                gc.collect()
            elif work_root is None:
                shutil.rmtree(mod_tmp, ignore_errors=True)
    finally:
        if work_root is not None:
            shutil.rmtree(work_root, ignore_errors=True)

    elapsed = time.monotonic() - t_start
    if dry_run:
        return 0
    if failed:
        print(f"[test-419] FAILED ({len(failed)}/{len(modules)} modules in {elapsed:.1f}s): {', '.join(failed)}", file=sys.stderr)
        return 1
    print(f"[test-419] PASS ({len(modules)}/{len(modules)} modules in {elapsed:.1f}s, compact={int(compact)})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Compact kernel-<5.9 (4.19/ptrace) test runner")
    ap.add_argument("--list", action="store_true", help="List modules and exit")
    ap.add_argument("--dry-run", action="store_true", help="Print resolved modules without running")
    ap.add_argument("--compact", action="store_true", default=os.environ.get("VROOT_TEST_COMPACT", "1") == "1",
                    help="Enable compact per-module cleanup (default via VROOT_TEST_COMPACT=1)")
    ap.add_argument("--no-compact", action="store_true", help="Disable compact per-module cleanup")
    ap.add_argument("--all", action="store_true", help="Run all tests/test_*.py modules instead of curated 4.19 subset")
    ap.add_argument("--module", action="append", help="Specific unittest module to run (repeatable)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    args = ap.parse_args()

    modules = resolve_test_modules(explicit_modules=args.module, run_all=args.all)
    if args.list:
        for m in modules:
            print(m)
        return 0
    compact = False if args.no_compact else bool(args.compact)
    return run_suite(modules, compact=compact, dry_run=args.dry_run, verbose=args.verbose)


if __name__ == "__main__":
    raise SystemExit(main())
