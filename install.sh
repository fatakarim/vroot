#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
# install.sh - 1-line Termux installer for vroot / vrun (ARM64 Android non-root)
set -euo pipefail

ARCH="$(uname -m)"
if [[ "$ARCH" != "aarch64" && "$ARCH" != "arm64" ]]; then
    echo "[vroot install] Error: vroot currently requires ARM64 (aarch64), detected: $ARCH" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX_DIR="${PREFIX:-/usr/local}"
BIN_DIR="$PREFIX_DIR/bin"

echo "=========================================="
echo "  vroot v4.1.0-rc1 Installer (Non-Root ARM64)"
echo "=========================================="

# 1. Ensure build & runtime tools exist (Termux pkg auto-install if missing)
MISSING=()
for tool in clang make python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        MISSING+=("$tool")
    fi
done

if [[ ${#MISSING[@]} -gt 0 ]]; then
    if command -v pkg >/dev/null 2>&1; then
        echo "[vroot install] Installing missing Termux packages: ${MISSING[*]}"
        PKGS=()
        for m in "${MISSING[@]}"; do
            [[ "$m" == "python3" ]] && PKGS+=("python") || PKGS+=("$m")
        done
        pkg update -y && pkg install -y "${PKGS[@]}"
    else
        echo "[vroot install] Missing required tools: ${MISSING[*]}. Please install them first." >&2
        exit 1
    fi
fi

# 2. Build modular vroot binary
echo "[vroot install] Compiling vroot from $SCRIPT_DIR/src/ ..."
make -C "$SCRIPT_DIR" clean
make -C "$SCRIPT_DIR"

# 3. Install executable permissions & `vrun` CLI symlink
chmod +x "$SCRIPT_DIR/vroot" "$SCRIPT_DIR/vgpud" "$SCRIPT_DIR/vwake" "$SCRIPT_DIR/libvulkan_vroot.so" \
         "$SCRIPT_DIR/vrun.py" "$SCRIPT_DIR/vrootd.py" \
         "$SCRIPT_DIR/vcompose.py" "$SCRIPT_DIR/vswarm.py" "$SCRIPT_DIR/vrun_ui.py" \
         "$SCRIPT_DIR/vbench.py" "$SCRIPT_DIR/test_vroot.py"

mkdir -p "$BIN_DIR"
ln -sf "$SCRIPT_DIR/vrun.py" "$BIN_DIR/vrun"
echo "[vroot install] Linked CLI: $BIN_DIR/vrun -> $SCRIPT_DIR/vrun.py"

# 4. Run live self-diagnostics
echo ""
"$BIN_DIR/vrun" doctor
echo ""
echo "[vroot install] Done! Try:"
echo "  vrun bench --markdown"
echo "  vrun run -d --name web -p 8080:80 nginx:alpine"
