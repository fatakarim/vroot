#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
vrun.py - Zero-dependency OCI Container Engine CLI on top of vroot!
Supports: pull, images, run (-d, -p, -v, -e, --name, --ip), ps, logs, stop, rm.
Runs real ARM64 Linux Docker Hub images natively without root, PRoot, or QEMU.
"""
import argparse
import base64
import contextlib
import errno
import fcntl
import getpass
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Iterator, Mapping
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Optional, overload

BASE_DIR = Path(__file__).resolve().parent
VROOT_BIN = BASE_DIR / "vroot"
VWAKE_BIN = BASE_DIR / "vwake"
VROOT_VERSION = "4.4.2"


def resolve_store_dir(base_dir: Path) -> Path:
    env_dir = os.environ.get("VROOT_STORE_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    local = base_dir / "oci-store"
    if (local.exists() and os.access(local, os.W_OK)) or (not local.exists() and os.access(base_dir, os.W_OK)):
        return local
    return Path.home() / ".local" / "share" / "vroot" / "oci-store"


def is_safe_name(name: str) -> bool:
    if not name or len(name) > 128 or name in (".", "..") or ".." in name or "/" in name or "\\" in name or "\x00" in name:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name))


def validate_safe_name(name: str, kind: str = "name") -> str:
    if not is_safe_name(name):
        print(f"vrun: invalid {kind} '{name}' (allowed: A-Za-z0-9_.-, no path separators or '..')", file=sys.stderr)
        sys.exit(1)
    return name


STORE_DIR = resolve_store_dir(BASE_DIR)
BLOBS_DIR = STORE_DIR / "blobs"
IMAGES_DIR = STORE_DIR / "images"
CONTAINERS_DIR = STORE_DIR / "containers"
SNAPSHOTS_DIR = STORE_DIR / "snapshots"
DEDUP_DIR = STORE_DIR / "dedup"
AUTH_FILE = STORE_DIR / "auth.json"
DEFAULT_REGISTRY = "registry-1.docker.io"
DEDUP_MIN_BYTES: int = 4096
DEDUP_SYMLINK_PREFIX: str = "/.vroot_dedup/"
_DEDUP_KEY_RE = re.compile(r"^([0-9a-f]{2})/([0-9a-f]{64})_([0-7]{4})$")

ANDROID_PPK_MIN_SDK: int = 31
DEFAULT_AUTO_IDLE_FREEZE_SEC: int = 30
IDLE_FREEZE_MIN_SEC: int = 1
IDLE_FREEZE_MAX_SEC: int = 86400
_PROBED_ANDROID_SDK: Optional[int] = None


def detect_android_sdk(env: Optional[Mapping[str, str]] = None) -> int:
    """Detect Android API level via VROOT_ANDROID_SDK override or getprop/build.prop."""
    global _PROBED_ANDROID_SDK
    src_env = env if env is not None else os.environ
    override = src_env.get("VROOT_ANDROID_SDK")
    if override is not None:
        s = override.strip()
        if s:
            if s.isascii() and s.isdigit():
                return int(s)
            return 0
    if env is None and _PROBED_ANDROID_SDK is not None:
        return _PROBED_ANDROID_SDK

    sdk = 0
    getprop = shutil.which("getprop") or ("/system/bin/getprop" if Path("/system/bin/getprop").exists() else None)
    has_android_markers = (
        getprop is not None
        or Path("/system/build.prop").exists()
        or bool(src_env.get("ANDROID_ROOT") or src_env.get("TERMUX_VERSION"))
    )
    if has_android_markers and getprop is not None:
        try:
            r = subprocess.run([getprop, "ro.build.version.sdk"], capture_output=True, text=True, timeout=2)
            out = r.stdout.strip()
            if r.returncode == 0 and out.isascii() and out.isdigit():
                sdk = int(out)
        except Exception:
            sdk = 0
    if sdk <= 0 and Path("/system/build.prop").exists():
        try:
            for ln in Path("/system/build.prop").read_text(encoding="utf-8", errors="ignore").splitlines():
                if ln.startswith("ro.build.version.sdk="):
                    val = ln.split("=", 1)[1].strip()
                    if val.isascii() and val.isdigit():
                        sdk = int(val)
                        break
        except OSError:
            pass
    if env is None:
        _PROBED_ANDROID_SDK = sdk
    return sdk


def is_android_ppk_restricted(env: Optional[Mapping[str, str]] = None) -> bool:
    """Return True on Android API 31+ where PhantomProcessKiller enforces the 32-process cap."""
    return detect_android_sdk(env) >= ANDROID_PPK_MIN_SDK


def parse_idle_timeout(val: Any, field: str = "idle_timeout") -> int:
    """Validate an idle-freeze timeout in integer seconds (1..86400), rejecting bool/NUL/floats."""
    if isinstance(val, bool):
        raise ValueError(f"invalid {field}: boolean is not a valid timeout")
    if isinstance(val, int):
        n = val
    elif isinstance(val, str):
        if "\x00" in val:
            raise ValueError(f"invalid {field}: NUL byte not allowed")
        s = val.strip()
        if not s or not s.isascii() or not s.isdigit():
            raise ValueError(f"invalid {field}: expected integer seconds ({IDLE_FREEZE_MIN_SEC}..{IDLE_FREEZE_MAX_SEC})")
        n = int(s)
    else:
        raise ValueError(f"invalid {field}: expected integer seconds ({IDLE_FREEZE_MIN_SEC}..{IDLE_FREEZE_MAX_SEC})")
    if not (IDLE_FREEZE_MIN_SEC <= n <= IDLE_FREEZE_MAX_SEC):
        raise ValueError(f"invalid {field}: {n} out of range ({IDLE_FREEZE_MIN_SEC}..{IDLE_FREEZE_MAX_SEC})")
    return n


def parse_idle_freeze_toggle(
    val: Any,
    field: str = "idle_freeze",
    allow_timeout_int: bool = False,
) -> tuple[Optional[bool], Optional[int]]:
    """Parse idle_freeze toggle (bool/auto/true/false, plus optional integer seconds)."""
    if val is None:
        return None, None
    if isinstance(val, bool):
        return val, None
    if isinstance(val, int):
        if val == 0:
            return False, None
        if allow_timeout_int:
            return True, parse_idle_timeout(val, field)
        raise ValueError(f"invalid {field}: integer {val} not allowed")
    if isinstance(val, str):
        if "\x00" in val:
            raise ValueError(f"invalid {field}: NUL byte not allowed")
        s = val.strip().lower()
        if s in ("true", "1", "yes", "on"):
            return True, None
        if s in ("false", "0", "no", "off"):
            return False, None
        if s == "auto":
            return None, None
        if allow_timeout_int and s and s.isascii() and s.isdigit():
            return True, parse_idle_timeout(s, field)
        raise ValueError(f"invalid {field}: {val!r}")
    raise ValueError(f"invalid {field}: unexpected type {type(val).__name__}")


def parse_wakeable_tcp_port(spec: Any) -> Optional[tuple[str, int, int]]:
    """Parse a published port spec and return (bind_ip, host_port, guest_port) iff wakeable TCP."""
    if not isinstance(spec, str) or "\x00" in spec:
        return None
    raw = spec.strip()
    if not raw:
        return None
    if "/" in raw:
        port_part, proto = raw.rsplit("/", 1)
        if proto.strip().lower() != "tcp":
            return None
    else:
        port_part = raw
    parts = port_part.split(":")
    if len(parts) == 2:
        bip = "127.0.0.1"
        hp_s, gp_s = parts[0].strip(), parts[1].strip()
    elif len(parts) == 3:
        bip = parts[0].strip() or "127.0.0.1"
        hp_s, gp_s = parts[1].strip(), parts[2].strip()
    else:
        return None
    if not (hp_s.isascii() and hp_s.isdigit() and gp_s.isascii() and gp_s.isdigit()):
        return None
    hp = int(hp_s)
    gp = int(gp_s)
    if not (1 <= hp <= 65535 and 1 <= gp <= 65535):
        return None
    try:
        socket.inet_pton(socket.AF_INET, bip)
    except OSError:
        return None
    return (bip, hp, gp)


def count_wakeable_tcp_ports(ports: Any) -> int:
    """Count valid wakeable TCP port mappings in ports."""
    if not isinstance(ports, (list, tuple)):
        return 0
    return sum(1 for p in ports if parse_wakeable_tcp_port(p) is not None)


def has_wakeable_tcp_ports(ports: Any) -> bool:
    """Return True if ports contains at least one valid wakeable TCP port mapping."""
    return count_wakeable_tcp_ports(ports) > 0


def resolve_idle_freeze_policy(
    *,
    has_tcp_ports: bool = False,
    tcp_port_count: Optional[int] = None,
    has_gpu: bool = False,
    explicit_enable: Optional[bool] = None,
    explicit_timeout: Optional[int] = None,
    default_policy: str = "auto",
    default_timeout: int = DEFAULT_AUTO_IDLE_FREEZE_SEC,
    android_ppk: Optional[bool] = None,
) -> Optional[int]:
    """Resolve effective --idle-freeze timeout (seconds) or None, preventing blind worker freezes."""
    if default_policy not in ("auto", "on", "off"):
        raise ValueError(f"invalid default idle-freeze policy: {default_policy!r}")
    base_timeout = parse_idle_timeout(default_timeout, "default_timeout")
    eff_timeout = parse_idle_timeout(explicit_timeout, "idle_timeout") if explicit_timeout is not None else base_timeout
    n_tcp = tcp_port_count if tcp_port_count is not None else (1 if has_tcp_ports else 0)
    if explicit_enable is False:
        return None
    if explicit_enable is True:
        if has_gpu:
            raise ValueError("idle_freeze is not supported together with GPU passthrough")
        if n_tcp <= 0:
            raise ValueError("idle_freeze requires at least one wakeable TCP port")
        if n_tcp > 1:
            raise ValueError("idle_freeze only supports a single wakeable TCP port")
        return eff_timeout
    if default_policy == "off":
        return None
    if has_gpu or n_tcp != 1:
        return None
    if default_policy == "on":
        return eff_timeout
    ppk = is_android_ppk_restricted() if android_ppk is None else bool(android_ppk)
    return eff_timeout if ppk else None


def _normalize_registry(reg: str) -> str:
    r = (reg or "").strip()
    if "://" in r:
        r = r.split("://", 1)[1]
    r = r.strip("/").lower()
    if not r or r in ("docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"):
        return DEFAULT_REGISTRY
    if any(ch in r for ch in "@?#\\/ \t\r\n") or any(ord(ch) < 32 or ord(ch) == 127 for ch in r) or ".." in r:
        raise ValueError(f"vrun: invalid registry host {reg!r}")
    host_part = r
    if r.startswith("["):
        end_br = r.find("]")
        if end_br < 0:
            raise ValueError(f"vrun: invalid registry host {reg!r}")
        ip_str = r[1:end_br]
        try:
            ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError(f"vrun: invalid registry host {reg!r}") from exc
        rest = r[end_br + 1:]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit() or not (1 <= int(rest[1:]) <= 65535):
                raise ValueError(f"vrun: invalid registry port in {reg!r}")
        return r
    if ":" in r:
        host_part, port_str = r.rsplit(":", 1)
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            raise ValueError(f"vrun: invalid registry port in {reg!r}")
    if not host_part or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host_part):
        raise ValueError(f"vrun: invalid registry host {reg!r}")
    return r


def _load_auth_store() -> dict:
    if not AUTH_FILE.exists():
        return {"auths": {}}
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("auths"), dict):
            return data
    except Exception:
        pass
    return {"auths": {}}


def _save_auth_store(data: dict):
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    auths = data.get("auths") or {}
    if not auths:
        AUTH_FILE.unlink(missing_ok=True)
        return
    payload = json.dumps({"auths": auths}, indent=2).encode("utf-8")
    fd = os.open(str(AUTH_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass


def _get_registry_creds(registry: str):
    reg = _normalize_registry(registry)
    entry = _load_auth_store().get("auths", {}).get(reg)
    if isinstance(entry, dict) and entry.get("username") and entry.get("password") is not None:
        return entry["username"], entry["password"]
    return None


def _basic_auth_header(username: str, password: str) -> str:
    raw = f"{username}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _parse_www_authenticate(header: str):
    if not header:
        return "", {}
    parts = header.strip().split(" ", 1)
    scheme = parts[0].strip()
    params = {}
    if len(parts) > 1:
        for k, v in re.findall(r'([A-Za-z0-9_-]+)="([^"]*)"', parts[1]):
            params[k.lower()] = v
    return scheme, params


_OCI_SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def _validate_oci_digest(digest: object, label: str = "digest") -> str:
    if not isinstance(digest, str) or not _OCI_SHA256_RE.fullmatch(digest):
        raise ValueError(f"Invalid OCI {label}: {digest!r} (expected sha256:<64 lowercase hex chars>)")
    return digest


def parse_image_ref_full(ref: str):
    digest = None
    work = ref.strip()
    if "@" in work:
        work, digest = work.split("@", 1)
        digest = digest.strip().lower()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(f"Unsupported image digest '{digest}' (expected sha256:<64 hex chars>)")
    if ":" in work.split("/")[-1]:
        repo_part, tag = work.rsplit(":", 1)
    else:
        repo_part, tag = work, "latest"
    if digest is not None:
        tag = digest
    registry = DEFAULT_REGISTRY
    repo = repo_part
    if "/" in repo_part:
        first, rest = repo_part.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            registry = _normalize_registry(first)
            repo = rest
    if registry == DEFAULT_REGISTRY and "/" not in repo:
        repo = f"library/{repo}"
    return registry, repo, tag


def format_image_ref(store_repo: str, tag: str) -> str:
    return f"{store_repo}@{tag}" if tag.startswith("sha256:") else f"{store_repo}:{tag}"


def parse_image_ref(ref: str):
    registry, repo, tag = parse_image_ref_full(ref)
    if registry != DEFAULT_REGISTRY:
        return f"{registry}/{repo}", tag
    return repo, tag


class _SafeAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """M-10: Strip Authorization header when an HTTP redirect crosses origin or downgrades HTTPS->HTTP."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_p = urllib.parse.urlparse(req.full_url)
            new_p = urllib.parse.urlparse(new_req.full_url)
            if (old_p.scheme.lower() != new_p.scheme.lower() or
                    old_p.netloc.lower() != new_p.netloc.lower()):
                new_req.remove_header("Authorization")
                new_req.unredirected_hdrs.pop("Authorization", None)
        return new_req


_SAFE_URL_OPENER = urllib.request.build_opener(_SafeAuthRedirectHandler)


def http_bytes(url: str, headers=None) -> bytes:
    req = urllib.request.Request(url, headers=headers or {})
    with _SAFE_URL_OPENER.open(req, timeout=30) as resp:
        return resp.read()


def http_json(url: str, headers=None):
    return json.loads(http_bytes(url, headers).decode("utf-8"))


def _is_private_or_loopback_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        return False


def _realm_allows_registry_creds(realm_host: str, reg: str) -> bool:
    rh = (realm_host or "").strip("[]").lower()
    reg_host = (urllib.parse.urlparse(f"https://{reg}").hostname or "").strip("[]").lower()
    if not rh or not reg_host:
        return False
    if rh == reg_host or rh.endswith("." + reg_host):
        return True
    return reg == DEFAULT_REGISTRY and rh in {"auth.docker.io", "registry-1.docker.io"}


def get_token(repo: str, registry: str = DEFAULT_REGISTRY, www_auth: str = "") -> str:
    reg = _normalize_registry(registry)
    creds = _get_registry_creds(reg)
    auth_hdrs = {"Authorization": _basic_auth_header(*creds)} if creds else {}

    if www_auth:
        scheme, params = _parse_www_authenticate(www_auth)
        if scheme.lower() == "bearer" and params.get("realm"):
            realm = params["realm"].strip()
            rp = urllib.parse.urlparse(realm)
            # M9: Reject cleartext HTTP/non-HTTPS realm redirects (prevents credential leak/SSRF!)
            if rp.scheme.lower() != "https" or not rp.netloc:
                raise RuntimeError(f"vrun: rejected insecure WWW-Authenticate realm {realm!r} (must use https://)")
            realm_host = (rp.hostname or "").lower()
            reg_host = (urllib.parse.urlparse(f"https://{reg}").hostname or "").lower()
            if _is_private_or_loopback_host(realm_host) and realm_host != reg_host:
                raise RuntimeError(f"vrun: rejected private/loopback WWW-Authenticate realm {realm!r}")
            realm_hdrs = auth_hdrs if (rp.hostname == reg_host or _realm_allows_registry_creds(realm_host, reg)) else {}
            q = {}
            if params.get("service"):
                q["service"] = params["service"]
            q["scope"] = params.get("scope") or f"repository:{repo}:pull"
            sep = "&" if "?" in realm else "?"
            url = realm + sep + urllib.parse.urlencode(q)
            data = http_json(url, realm_hdrs)
            return data.get("token") or data.get("access_token") or ""
        if scheme.lower() == "basic":
            return ""

    if reg == DEFAULT_REGISTRY:
        url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
        data = http_json(url, auth_hdrs)
        return data.get("token") or data.get("access_token") or ""

    # Discover WWW-Authenticate challenge from custom OCI registry
    probe_req = urllib.request.Request(f"https://{reg}/v2/")
    try:
        _SAFE_URL_OPENER.open(probe_req, timeout=15)
        return ""
    except urllib.error.HTTPError as e:
        chal = e.headers.get("WWW-Authenticate", "") if e.headers else ""
        if chal:
            return get_token(repo, reg, chal)
        return ""


def _registry_auth_header(repo: str, registry: str = DEFAULT_REGISTRY, www_auth: str = "") -> str:
    tok = get_token(repo, registry, www_auth)
    if tok:
        return f"Bearer {tok}"
    creds = _get_registry_creds(registry)
    if creds:
        return _basic_auth_header(*creds)
    return ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as vf:
        for chunk in iter(lambda: vf.read(256 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_json_atomic(path: Path, data: dict):
    """M9/M-10: Atomic JSON write (temp file + fsync + os.replace) so interrupted writes never corrupt state.json."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    os.replace(tmp, path)


def _safe_mkdir_confined(root: Path, rel_parts, mode: int = 0o755) -> Path:
    """C-05/H-15: Create/verify directory inside root without following any symlinks."""
    cur = root
    if cur.is_symlink():
        raise RuntimeError(f"Refusing to traverse symlinked root: {cur}")
    cur.mkdir(parents=True, exist_ok=True)
    for part in rel_parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part:
            raise RuntimeError(f"Invalid path component: {part!r}")
        cur = cur / part
        if cur.is_symlink():
            raise RuntimeError(f"Refusing to follow symlink inside guest-writable dir: {cur}")
        if cur.exists() and not cur.is_dir():
            raise RuntimeError(f"Expected directory but found non-directory: {cur}")
        cur.mkdir(exist_ok=True)
    if not _path_within(root, cur):
        raise RuntimeError(f"Directory escapes container root: {cur}")
    try:
        fd = os.open(str(cur), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
    except OSError:
        pass
    return cur


def _safe_write_confined_text(root: Path, rel_parts, text: str, mode: int = 0o644):
    """C-05: Write a regular file inside root with O_NOFOLLOW + S_ISREG + fchmod (zero symlink escape!)."""
    if not rel_parts:
        raise RuntimeError("Empty target path")
    parent = _safe_mkdir_confined(root, rel_parts[:-1], 0o755)
    leaf = rel_parts[-1]
    if not leaf or leaf in (".", "..") or "/" in leaf:
        raise RuntimeError(f"Invalid filename: {leaf!r}")
    target = parent / leaf
    if target.is_symlink():
        target.unlink()
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(str(target), flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise RuntimeError(f"Refusing to write non-regular/hardlinked file: {target}")
        os.write(fd, text.encode("utf-8"))
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
    finally:
        os.close(fd)


def _with_host_vroot_env(guest_env: dict) -> dict:
    """Forward host-only vroot sandbox control env vars across execve/Popen without polluting state.json."""
    out = dict(guest_env)
    for key in ("VROOT_SANDBOX_BACKEND", "VROOT_SANDBOX_LOG", "VROOT_FORCE_VHL"):
        val = os.environ.get(key)
        if val is not None and val != "":
            out[key] = val
    return out


def _normalize_extra_hosts(extra_hosts=None, add_hosts=None):
    """Normalize 'IP host...' and Docker-style 'host:IP' entries safely for /etc/hosts."""
    lines = []
    for raw in list(extra_hosts or []) + list(add_hosts or []):
        s = str(raw).strip()
        if not s or any(ch in s for ch in ("\r", "\n", "\x00")):
            continue
        if ":" in s and " " not in s:
            host, ip = s.rsplit(":", 1)
            host = host.strip()
            ip = ip.strip()
            if host and ip:
                s = f"{ip} {host}"
            else:
                continue
        if s not in lines:
            lines.append(s)
    return lines


def _safe_host_exec_env(env: dict) -> dict:
    """C-06: Strip host dynamic-linker & GPU injection variables before launching dynamically linked vroot/vwake."""
    clean, _ = _sanitize_imported_env(env)
    return clean


def _pid_matches_vroot(pid: int) -> bool:
    """M-10: Confirm PID belongs to a vroot/vwake process before sending group kill signals."""
    if not pid or pid <= 1:
        return False
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return (b"vroot" in raw or b"vwake" in raw)


def download_blob(repo: str, digest: str, auth_header: str, dest: Path, registry: str = DEFAULT_REGISTRY):
    digest = _validate_oci_digest(digest, "blob digest")
    expected_hex = digest.split(":", 1)[1]
    dest = Path(dest)
    blobs_root = BLOBS_DIR.resolve(strict=False)
    dest_parent = dest.parent.resolve(strict=False)
    dest_resolved = dest.resolve(strict=False)
    if (
        dest.is_symlink()
        or dest_parent != blobs_root
        or dest_resolved.parent != blobs_root
        or dest_resolved == blobs_root
        or not dest_resolved.is_relative_to(blobs_root)
    ):
        raise ValueError(f"Refusing blob destination outside BLOBS_DIR: {dest!r}")
    if dest.exists() and dest.stat().st_size > 0:
        # M9: Re-verify cached blob SHA-256 so tampered/corrupted cache files are never trusted!
        if _sha256_file(dest) == expected_hex:
            return
        dest.unlink(missing_ok=True)
    blobs_root.mkdir(parents=True, exist_ok=True)
    tmp = blobs_root / f".{dest.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    tmp_resolved = tmp.resolve(strict=False)
    if (
        tmp.is_symlink()
        or tmp_resolved.parent != blobs_root
        or not tmp_resolved.is_relative_to(blobs_root)
    ):
        raise ValueError(f"Refusing unsafe temporary blob path: {tmp!r}")
    reg = _normalize_registry(registry)
    url = f"https://{reg}/v2/{repo}/blobs/{digest}"
    hdrs = {}
    if auth_header:
        hdrs["Authorization"] = auth_header if (" " in auth_header) else f"Bearer {auth_header}"
    req = urllib.request.Request(url, headers=hdrs)
    with _SAFE_URL_OPENER.open(req, timeout=120) as resp, open(tmp, "wb") as f:
        shutil.copyfileobj(resp, f, length=256 * 1024)
    # Content-addressed integrity: the registry digest is the blob's identity —
    # a truncated or tampered layer must never reach the OCI store!
    got_hex = _sha256_file(tmp)
    if got_hex != expected_hex:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"blob digest mismatch for {digest}: downloaded sha256:{got_hex}")
    tmp.replace(blobs_root / dest.name)


def image_key(repo: str, tag: str) -> str:
    return f"{repo.replace('/', '_')}__{tag.replace(':', '_')}"


def _safe_tar_rel(name: str) -> str:
    """Normalize an archive member name to a safe relative POSIX path.

    Rejects absolute paths, NUL bytes, backslashes (Windows separators) and
    every ``..`` component. An empty result means the archive root and can be
    skipped safely. Unlike ``str.lstrip("./")`` this never eats a leading dot,
    so ``.bashrc`` and ``.wh.foo`` keep their names.
    """
    if "\x00" in name:
        raise ValueError(f"NUL byte in archive path {name!r}")
    if "\\" in name:
        raise ValueError(f"backslash in archive path {name!r}")
    p = PurePosixPath(name)
    if p.is_absolute():
        raise ValueError(f"absolute archive path {name!r}")
    parts: list[str] = []
    for part in p.parts:
        if part == "..":
            raise ValueError(f"path traversal in archive path {name!r}")
        if part in ("", "."):
            continue
        parts.append(part)
    if parts and len(parts[0]) >= 2 and parts[0][0].isalpha() and parts[0][1] == ":":
        raise ValueError(f"drive-relative archive path {name!r}")
    return str(PurePosixPath(*parts)) if parts else ""


def _path_within(root: Path, candidate: Path) -> bool:
    """True when candidate resolves to root or a descendant of root."""
    try:
        root_r = root.resolve()
        cand_r = candidate.resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    return cand_r == root_r or root_r in cand_r.parents


def extract_oci_layer(blob_path: Path, rootfs: Path):
    """Extract one OCI layer into rootfs, refusing any host path escape.

    Whiteout markers are processed only after their parent path has been
    validated, and hardlink targets must resolve inside rootfs. This blocks
    malicious layers such as ``usr/../../../../home/user/.wh..wh..opq`` or
    hardlinks to host files.
    """
    def safe_rel(member_name: str) -> str:
        try:
            return _safe_tar_rel(member_name)
        except ValueError as e:
            raise RuntimeError(f"unsafe OCI layer member {member_name!r}: {e}") from e

    def require_inside(path: Path, member_name: str) -> None:
        if not _path_within(rootfs, path):
            raise RuntimeError(f"OCI layer member escapes rootfs: {member_name!r}")

    with tarfile.open(blob_path, "r:*") as tf:
        members = tf.getmembers()

        # Pass 1: apply whiteouts, but only through validated in-rootfs paths.
        for m in members:
            rel = safe_rel(m.name)
            if not rel:
                continue
            parts = PurePosixPath(rel).parts
            name = parts[-1]
            if not name.startswith(".wh."):
                continue
            parent = rootfs if len(parts) == 1 else rootfs.joinpath(*parts[:-1])
            # Validate parent (and ensure no symlinked ancestor escapes rootfs) for BOTH
            # opaque (.wh..wh..opq) AND single (.wh.<target>) whiteouts!
            cur_anc = rootfs
            for comp in parts[:-1]:
                cur_anc = cur_anc / comp
                if cur_anc.is_symlink():
                    raise RuntimeError(f"whiteout parent traverses symlink {m.name!r}")
            require_inside(parent, m.name)
            if name == ".wh..wh..opq":
                if parent.exists() and parent.is_dir():
                    for child in list(parent.iterdir()):
                        if child.is_dir() and not child.is_symlink():
                            shutil.rmtree(child, ignore_errors=True)
                        else:
                            child.unlink(missing_ok=True)
            else:
                victim_name = name[4:]
                if victim_name in ("", ".", "..") or "/" in victim_name:
                    raise RuntimeError(f"unsafe whiteout member {m.name!r}")
                target = parent / victim_name
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target, ignore_errors=True)
                elif target.exists() or target.is_symlink():
                    target.unlink(missing_ok=True)

        # Pass 2: materialize regular entries.
        for m in members:
            rel = safe_rel(m.name)
            if not rel:
                continue
            name = PurePosixPath(rel).name
            if name.startswith(".wh."):
                continue
            if m.isdev():
                continue

            dest = rootfs / rel
            # Validate the parent, not the final component: an existing symlink
            # at 'dest' is replaced below without following it, so validating
            # its target would reject harmless layers that overwrite a symlink.
            require_inside(dest.parent, m.name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if m.isdir():
                if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
                    dest.unlink(missing_ok=True)
                dest.mkdir(parents=True, exist_ok=True)
                try:
                    # Keep setuid/setgid/sticky bits; only add owner access.
                    os.chmod(dest, (m.mode & 0o7777) | 0o700)
                except OSError:
                    pass
            elif m.issym():
                if m.linkname == "/.vroot_dedup" or m.linkname.startswith(DEDUP_SYMLINK_PREFIX):
                    raise RuntimeError(f"unsafe OCI layer symlink targeting {DEDUP_SYMLINK_PREFIX}: {m.name!r}")
                if dest.exists() or dest.is_symlink():
                    if dest.is_dir() and not dest.is_symlink():
                        shutil.rmtree(dest, ignore_errors=True)
                    else:
                        dest.unlink(missing_ok=True)
                os.symlink(m.linkname, dest)
            elif m.islnk():
                try:
                    link_rel = _safe_tar_rel(m.linkname)
                except ValueError as e:
                    raise RuntimeError(f"unsafe hardlink target {m.linkname!r}: {e}") from e
                if not link_rel:
                    raise RuntimeError(f"empty hardlink target {m.linkname!r}")
                link_target = rootfs / link_rel
                require_inside(link_target, m.linkname)
                if dest.exists() or dest.is_symlink():
                    if dest.is_dir() and not dest.is_symlink():
                        shutil.rmtree(dest, ignore_errors=True)
                    else:
                        dest.unlink(missing_ok=True)
                if link_target.is_symlink():
                    os.symlink(os.readlink(link_target), dest)
                elif link_target.exists():
                    try:
                        if hasattr(os, "link"):
                            os.link(link_target, dest)
                        else:
                            shutil.copy2(link_target, dest)
                    except OSError:
                        shutil.copy2(link_target, dest)
            elif m.isreg():
                if dest.exists() or dest.is_symlink():
                    if dest.is_dir() and not dest.is_symlink():
                        shutil.rmtree(dest, ignore_errors=True)
                    else:
                        dest.unlink(missing_ok=True)
                src = tf.extractfile(m)
                if src is not None:
                    with open(dest, "wb") as out:
                        shutil.copyfileobj(src, out, length=128 * 1024)
                    try:
                        # Keep setuid/setgid/sticky bits; only add owner access.
                        os.chmod(dest, (m.mode & 0o7777) | 0o600)
                    except OSError:
                        pass


def pull_image(ref: str):
    registry, repo, tag = parse_image_ref_full(ref)
    store_repo = repo if registry == DEFAULT_REGISTRY else f"{registry}/{repo}"
    key = image_key(store_repo, tag)
    img_dir = IMAGES_DIR / key
    meta_file = img_dir / "meta.json"
    rootfs_dir = img_dir / "rootfs"

    disp_ref = format_image_ref(store_repo, tag)
    print(f"[vrun] Pulling {disp_ref} (linux/arm64)...")
    auth_hdr = _registry_auth_header(repo, registry)
    accept = ", ".join([
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ])
    headers = {"Accept": accept}
    if auth_hdr:
        headers["Authorization"] = auth_hdr
    manifest_url = f"https://{registry}/v2/{repo}/manifests/{tag}"
    try:
        raw_manifest = http_bytes(manifest_url, headers)
    except urllib.error.HTTPError as e:
        if e.code == 401 and e.headers and e.headers.get("WWW-Authenticate"):
            auth_hdr = _registry_auth_header(repo, registry, e.headers.get("WWW-Authenticate", ""))
            if auth_hdr:
                headers["Authorization"] = auth_hdr
            raw_manifest = http_bytes(manifest_url, headers)
        else:
            raise

    if tag.startswith("sha256:"):
        got_digest = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
        if got_digest != tag:
            raise RuntimeError(f"manifest digest mismatch for {disp_ref}: got {got_digest}")
    manifest = json.loads(raw_manifest.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"Invalid OCI manifest JSON for {disp_ref}: expected object")

    if "manifests" in manifest:
        manifest_list = manifest["manifests"]
        if not isinstance(manifest_list, list):
            raise ValueError(f"Invalid OCI manifest list for {disp_ref}: 'manifests' must be a list")
        chosen = None
        for m in manifest_list:
            if not isinstance(m, dict):
                continue
            plat = m.get("platform", {})
            if isinstance(plat, dict) and plat.get("os") == "linux" and plat.get("architecture") == "arm64":
                chosen = _validate_oci_digest(m.get("digest"), "child manifest digest")
                break
        if not chosen:
            raise RuntimeError(f"No linux/arm64 manifest found for {disp_ref}")
        raw_child = http_bytes(f"https://{registry}/v2/{repo}/manifests/{chosen}", headers)
        got_child = "sha256:" + hashlib.sha256(raw_child).hexdigest()
        if got_child != chosen:
            raise RuntimeError(f"child manifest digest mismatch for {chosen}: got {got_child}")
        manifest = json.loads(raw_child.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError(f"Invalid OCI child manifest JSON for {disp_ref}: expected object")

    cfg_obj = manifest.get("config")
    if not isinstance(cfg_obj, dict):
        raise ValueError(f"Invalid OCI manifest for {disp_ref}: 'config' must be an object")
    cfg_digest = _validate_oci_digest(cfg_obj.get("digest"), "config digest")
    cfg_blob = BLOBS_DIR / cfg_digest.replace(":", "_")
    download_blob(repo, cfg_digest, auth_hdr, cfg_blob, registry=registry)
    cfg = json.loads(cfg_blob.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        raise ValueError(f"Invalid OCI config JSON for {disp_ref}: expected object")

    layers = manifest.get("layers", [])
    if not isinstance(layers, list):
        raise ValueError(f"Invalid OCI manifest for {disp_ref}: 'layers' must be a list")
    layer_paths = []
    for idx, layer in enumerate(layers, 1):
        if not isinstance(layer, dict):
            raise ValueError(f"Invalid OCI layer {idx} entry for {disp_ref}: expected object")
        d = _validate_oci_digest(layer.get("digest"), f"layer {idx} digest")
        sz_mb = layer.get("size", 0) / (1024 * 1024)
        blob = BLOBS_DIR / d.replace(":", "_")
        print(f"  layer {idx}/{len(layers)}: {d[:19]}... ({sz_mb:.2f} MB)")
        download_blob(repo, d, auth_hdr, blob, registry=registry)
        layer_paths.append(blob)

    if rootfs_dir.exists():
        shutil.rmtree(rootfs_dir)
    rootfs_dir.mkdir(parents=True, exist_ok=True)

    print(f"[vrun] Extracting {len(layer_paths)} layers...")
    for blob in layer_paths:
        extract_oci_layer(blob, rootfs_dir)

    for d in ("tmp", "etc", "root", "proc", "sys", "dev", "run"):
        (rootfs_dir / d).mkdir(parents=True, exist_ok=True)

    dedup_on_pull = os.environ.get("VROOT_DEDUP_ON_PULL", "1").strip().lower()
    if dedup_on_pull not in ("0", "false", "off", "no") and _detect_dedup_mode(_effective_dedup_dir()) != "off":
        dstats = deduplicate_rootfs(
            rootfs_dir,
            dedup_dir=_effective_dedup_dir(),
            store_root=IMAGES_DIR,
        )
        if dstats["saved_bytes"] > 0:
            print(
                f"[vrun] Deduped {dstats['deduped_files']} file(s) "
                f"(saved {format_bytes(dstats['saved_bytes'])})"
            )

    meta = {"ref": disp_ref, "config": cfg.get("config", {})}
    meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[vrun] Ready: {disp_ref}")
    return img_dir, meta


def _effective_dedup_dir() -> Path:
    default_dedup = STORE_DIR / "dedup"
    default_imgs = STORE_DIR / "images"
    if DEDUP_DIR != default_dedup or IMAGES_DIR == default_imgs:
        return DEDUP_DIR
    return IMAGES_DIR.parent / "dedup"


def _append_dedup_dir_arg(vroot_cmd: list[str]) -> None:
    ddir = _effective_dedup_dir()
    if ddir.is_dir() and not ddir.is_symlink():
        vroot_cmd.extend(["--dedup-dir", str(ddir)])


def _parse_dedup_pointer(target: str) -> Optional[str]:
    if not target.startswith(DEDUP_SYMLINK_PREFIX):
        return None
    rel = target[len(DEDUP_SYMLINK_PREFIX):]
    m = _DEDUP_KEY_RE.fullmatch(rel)
    if not m or not m.group(2).startswith(m.group(1)):
        return None
    return rel


def _os_link_nofollow(src: Path, dst: Path) -> None:
    link_fn = getattr(os, "link", None)
    if link_fn is None:
        raise OSError("os.link unavailable")
    try:
        link_fn(src, dst, follow_symlinks=False)
    except TypeError:
        lst = os.lstat(src)
        if stat.S_ISLNK(lst.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink link source: {src}")
        link_fn(src, dst)


def _detect_dedup_mode(dedup_dir: Path) -> str:
    raw = os.environ.get("VROOT_DEDUP_MODE", "auto").strip().lower()
    if raw in ("off", "false", "0", "no"):
        return "off"
    if raw == "symlink":
        return "symlink"
    if raw == "hardlink":
        return "hardlink" if hasattr(os, "link") else "symlink"
    if getattr(os, "link", None) is None:
        return "symlink"
    dedup_dir.mkdir(parents=True, exist_ok=True)
    probe_a = dedup_dir / f".hl_probe_a.{os.getpid()}.{os.urandom(4).hex()}"
    probe_b = dedup_dir / f".hl_probe_b.{os.getpid()}.{os.urandom(4).hex()}"
    try:
        probe_a.write_bytes(b"v")
        _os_link_nofollow(probe_a, probe_b)
        return "hardlink"
    except OSError:
        return "symlink"
    finally:
        probe_b.unlink(missing_ok=True)
        probe_a.unlink(missing_ok=True)


def _sha256_regular_nofollow(fpath: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(fpath), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {fpath}")
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def _sha256_fd(fd: int) -> str:
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def _copy_fd_to_pool(rfd: int, pool_path: Path, mode: int, expected_digest: str) -> None:
    pool_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_pool = pool_path.parent / f".tmp.{os.getpid()}.{os.urandom(4).hex()}"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    os.lseek(rfd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    try:
        wfd = os.open(str(tmp_pool), wflags, mode | 0o600)
        try:
            while True:
                buf = os.read(rfd, 65536)
                if not buf:
                    break
                h.update(buf)
                mv = memoryview(buf)
                written = 0
                while written < len(buf):
                    n = os.write(wfd, mv[written:])
                    written += n
            if h.hexdigest() != expected_digest:
                raise ValueError(f"dedup source changed while copying to pool: {pool_path}")
            os.fchmod(wfd, mode)
            os.fsync(wfd)
        finally:
            os.close(wfd)
        os.replace(tmp_pool, pool_path)
    except Exception:
        tmp_pool.unlink(missing_ok=True)
        raise


def _copy_regular_nofollow_to_pool(src_path: Path, pool_path: Path, mode: int) -> None:
    rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    rfd = os.open(str(src_path), rflags)
    try:
        rst = os.fstat(rfd)
        if not stat.S_ISREG(rst.st_mode):
            raise ValueError(f"source changed to non-regular file: {src_path}")
        digest = _sha256_fd(rfd)
        _copy_fd_to_pool(rfd, pool_path, mode, digest)
    finally:
        os.close(rfd)


@contextlib.contextmanager
def _dedup_store_lock(
    dedup_dir: Path,
    *,
    shared: bool = False,
    create_dir: bool = True,
) -> Iterator[None]:
    """Coordinate concurrent dedup pool mutations and garbage collection."""
    if dedup_dir.is_symlink():
        raise ValueError(f"vrun dedup: refusing symlinked dedup dir {dedup_dir}")
    if create_dir:
        dedup_dir.mkdir(parents=True, exist_ok=True)
    elif not dedup_dir.is_dir():
        yield
        return
    lock_path = dedup_dir / ".dedup.lock"
    if lock_path.is_symlink():
        raise ValueError(f"vrun dedup: refusing symlinked lock file {lock_path}")
    lflags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), lflags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def deduplicate_rootfs(
    rootfs_dir: Path,
    *,
    dedup_dir: Optional[Path] = None,
    store_root: Optional[Path] = None,
    min_bytes: int = DEDUP_MIN_BYTES,
    dry_run: bool = False,
    seen_keys: Optional[set[str]] = None,
    _locked: bool = False,
) -> dict[str, int]:
    """Deduplicate regular files >= min_bytes in rootfs_dir using (sha256, mode) pool keys."""
    stats = {
        "scanned_files": 0,
        "deduped_files": 0,
        "already_deduped": 0,
        "saved_bytes": 0,
        "pool_added": 0,
    }
    ddir = dedup_dir if dedup_dir is not None else _effective_dedup_dir()
    sroot = store_root if store_root is not None else IMAGES_DIR
    if rootfs_dir.is_symlink() or not rootfs_dir.is_dir():
        raise ValueError(f"vrun dedup: invalid rootfs directory {rootfs_dir}")
    if ddir.is_symlink():
        raise ValueError(f"vrun dedup: refusing symlinked dedup dir {ddir}")
    sroot_real = sroot.resolve()
    rf_real = rootfs_dir.resolve()
    if not _path_within(sroot_real, rf_real):
        raise ValueError(f"vrun dedup: rootfs escapes store root: {rootfs_dir}")
    if seen_keys is None:
        seen_keys = set()

    lock_ctx = (
        contextlib.nullcontext()
        if _locked
        else _dedup_store_lock(ddir, shared=dry_run, create_dir=not dry_run)
    )
    with lock_ctx:
        mode_kind = _detect_dedup_mode(ddir)
        if mode_kind == "off":
            return stats
        if not dry_run:
            ddir.mkdir(parents=True, exist_ok=True)
        ddir_real = ddir.resolve() if ddir.exists() else ddir

        for cur_root, dirnames, filenames in os.walk(rf_real, followlinks=False):
            cur_p = Path(cur_root)
            dirnames[:] = [d for d in sorted(dirnames) if not (cur_p / d).is_symlink()]
            for fname in sorted(filenames):
                fpath = cur_p / fname
                if not _path_within(rf_real, fpath.parent):
                    continue
                try:
                    fst = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(fst.st_mode):
                    try:
                        if _parse_dedup_pointer(os.readlink(fpath)) is not None:
                            stats["already_deduped"] += 1
                    except OSError:
                        pass
                    continue
                if not stat.S_ISREG(fst.st_mode) or fst.st_size < min_bytes:
                    continue
                stats["scanned_files"] += 1
                rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                try:
                    rfd = os.open(str(fpath), rflags)
                except OSError:
                    continue
                try:
                    rst = os.fstat(rfd)
                    if not stat.S_ISREG(rst.st_mode) or rst.st_size < min_bytes:
                        continue
                    fmode = rst.st_mode & 0o7777
                    fsize = rst.st_size
                    fino = rst.st_ino
                    fdev = rst.st_dev
                    digest = _sha256_fd(rfd)
                    rel_key = f"{digest[:2]}/{digest}_{fmode:04o}"
                    pool_path = ddir_real / rel_key
                    if not _path_within(ddir_real, pool_path) or pool_path.is_symlink():
                        continue

                    pool_exists = False
                    pool_corrupt = False
                    pool_st: Optional[os.stat_result] = None
                    if pool_path.exists():
                        try:
                            pool_st = os.lstat(pool_path)
                            if (
                                stat.S_ISREG(pool_st.st_mode)
                                and (pool_st.st_mode & 0o7777) == fmode
                                and pool_st.st_size == fsize
                            ):
                                if (
                                    mode_kind == "hardlink"
                                    and pool_st.st_ino == fino
                                    and pool_st.st_dev == fdev
                                ):
                                    stats["already_deduped"] += 1
                                    continue
                                if _sha256_regular_nofollow(pool_path) == digest:
                                    pool_exists = True
                                else:
                                    pool_corrupt = True
                            elif stat.S_ISREG(pool_st.st_mode):
                                pool_corrupt = True
                            else:
                                continue
                        except (OSError, ValueError):
                            continue

                    already_in_pool = pool_exists or (rel_key in seen_keys)
                    if dry_run:
                        if already_in_pool:
                            stats["deduped_files"] += 1
                            stats["saved_bytes"] += fsize
                        else:
                            seen_keys.add(rel_key)
                            stats["pool_added"] += 1
                        continue

                    if not pool_exists:
                        linked_new = False
                        if mode_kind == "hardlink" and not pool_corrupt:
                            pool_path.parent.mkdir(parents=True, exist_ok=True)
                            tmp_pool = pool_path.parent / f".tmp.{os.getpid()}.{os.urandom(4).hex()}"
                            try:
                                _os_link_nofollow(fpath, tmp_pool)
                                lst = os.lstat(tmp_pool)
                                if (
                                    stat.S_ISREG(lst.st_mode)
                                    and lst.st_dev == fdev
                                    and lst.st_ino == fino
                                    and lst.st_size == fsize
                                    and (lst.st_mode & 0o7777) == fmode
                                ):
                                    os.replace(tmp_pool, pool_path)
                                    seen_keys.add(rel_key)
                                    stats["pool_added"] += 1
                                    stats["already_deduped"] += 1
                                    linked_new = True
                                else:
                                    tmp_pool.unlink(missing_ok=True)
                            except OSError:
                                tmp_pool.unlink(missing_ok=True)
                        if linked_new:
                            continue
                        _copy_fd_to_pool(rfd, pool_path, fmode, digest)
                        seen_keys.add(rel_key)
                        stats["pool_added"] += 1

                    # Re-verify target pathname still refers to the hashed inode before replacing
                    try:
                        cur_st = os.lstat(fpath)
                        if (
                            not stat.S_ISREG(cur_st.st_mode)
                            or cur_st.st_dev != fdev
                            or cur_st.st_ino != fino
                        ):
                            continue
                    except OSError:
                        continue

                    tmp_rep = fpath.parent / f".vdedup.{os.getpid()}.{os.urandom(4).hex()}"
                    try:
                        if mode_kind == "hardlink":
                            _os_link_nofollow(pool_path, tmp_rep)
                        else:
                            os.symlink(f"{DEDUP_SYMLINK_PREFIX}{rel_key}", tmp_rep)
                        os.replace(tmp_rep, fpath)
                        stats["deduped_files"] += 1
                        if already_in_pool:
                            stats["saved_bytes"] += fsize
                    except OSError:
                        tmp_rep.unlink(missing_ok=True)
                except (OSError, ValueError):
                    continue
                finally:
                    os.close(rfd)
    return stats


def _scan_rootfs_dedup_refs(rf: Path, refs: set[str], scanned: set[Path]) -> None:
    if rf.is_symlink() or not rf.is_dir():
        return
    try:
        rf_real = rf.resolve()
    except OSError:
        return
    if rf_real in scanned:
        return
    scanned.add(rf_real)
    for cur_root, dirnames, filenames in os.walk(rf_real, followlinks=False):
        cur_p = Path(cur_root)
        dirnames[:] = [d for d in dirnames if not (cur_p / d).is_symlink()]
        for fname in filenames:
            fpath = cur_p / fname
            try:
                if stat.S_ISLNK(os.lstat(fpath).st_mode):
                    rel = _parse_dedup_pointer(os.readlink(fpath))
                    if rel is not None:
                        refs.add(rel)
            except OSError:
                pass


def _collect_active_dedup_refs(
    images_dir: Path,
    containers_dir: Optional[Path] = None,
    dedup_dir: Optional[Path] = None,
) -> set[str]:
    refs: set[str] = set()
    scanned: set[Path] = set()
    if images_dir.exists() and not images_dir.is_symlink():
        for img_dir in sorted(images_dir.iterdir()):
            if img_dir.is_symlink() or not img_dir.is_dir():
                continue
            _scan_rootfs_dedup_refs(img_dir / "rootfs", refs, scanned)

    eff_cdir = containers_dir if containers_dir is not None else (
        CONTAINERS_DIR if images_dir == IMAGES_DIR else None
    )
    ddir_real: Optional[Path] = None
    if dedup_dir is not None and dedup_dir.exists() and not dedup_dir.is_symlink():
        try:
            ddir_real = dedup_dir.resolve()
        except OSError:
            ddir_real = None
    if eff_cdir is not None and eff_cdir.exists() and not eff_cdir.is_symlink():
        for cd in sorted(eff_cdir.iterdir()):
            if cd.is_symlink() or not cd.is_dir():
                continue
            sf = cd / "state.json"
            if not sf.exists() or sf.is_symlink():
                continue
            try:
                st = json.loads(sf.read_text(encoding="utf-8"))
            except Exception:
                continue
            crf = st.get("rootfs")
            if isinstance(crf, str) and crf:
                _scan_rootfs_dedup_refs(Path(crf), refs, scanned)
            cpid = st.get("pid", 0)
            if isinstance(cpid, int) and cpid > 0 and ddir_real is not None and pid_alive(cpid):
                fd_dir = Path(f"/proc/{cpid}/fd")
                try:
                    for fd_ent in fd_dir.iterdir():
                        try:
                            tgt = os.readlink(fd_ent)
                        except OSError:
                            continue
                        tp = Path(tgt)
                        if _path_within(ddir_real, tp):
                            rel = str(tp.relative_to(ddir_real)).replace(os.sep, "/")
                            if _DEDUP_KEY_RE.fullmatch(rel):
                                refs.add(rel)
                except OSError:
                    pass
    return refs


def gc_dedup_store(
    *,
    dedup_dir: Optional[Path] = None,
    images_dir: Optional[Path] = None,
    containers_dir: Optional[Path] = None,
    dry_run: bool = False,
    _locked: bool = False,
) -> tuple[int, int]:
    """Remove unreferenced regular files and stale temp entries from dedup store."""
    ddir = dedup_dir if dedup_dir is not None else _effective_dedup_dir()
    idir = images_dir if images_dir is not None else IMAGES_DIR
    if not ddir.exists() or ddir.is_symlink() or not ddir.is_dir():
        return 0, 0
    ddir_real = ddir.resolve()
    removed_files = 0
    reclaimed_bytes = 0
    lock_ctx = (
        contextlib.nullcontext()
        if _locked
        else _dedup_store_lock(ddir_real, shared=dry_run, create_dir=False)
    )
    with lock_ctx:
        active_refs = _collect_active_dedup_refs(
            idir, containers_dir=containers_dir, dedup_dir=ddir_real
        )
        for cur_root, dirnames, filenames in os.walk(ddir_real, topdown=False, followlinks=False):
            cur_p = Path(cur_root)
            for fname in filenames:
                if fname == ".dedup.lock":
                    continue
                fpath = cur_p / fname
                if not _path_within(ddir_real, fpath):
                    continue
                try:
                    fst = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(fst.st_mode):
                    continue
                if fname.startswith((".tmp.", ".hl_probe_")):
                    if not dry_run:
                        fpath.unlink(missing_ok=True)
                    continue
                if not stat.S_ISREG(fst.st_mode):
                    continue
                rel = str(fpath.relative_to(ddir_real)).replace(os.sep, "/")
                if _DEDUP_KEY_RE.fullmatch(rel) and fst.st_nlink <= 1 and rel not in active_refs:
                    removed_files += 1
                    reclaimed_bytes += fst.st_size
                    if not dry_run:
                        fpath.unlink(missing_ok=True)
            for d in dirnames:
                dp = cur_p / d
                if not dp.is_symlink() and dp.is_dir() and not dry_run:
                    try:
                        if not any(dp.iterdir()):
                            dp.rmdir()
                    except OSError:
                        pass
    return removed_files, reclaimed_bytes


def deduplicate_all_images(
    *,
    dedup_dir: Optional[Path] = None,
    images_dir: Optional[Path] = None,
    containers_dir: Optional[Path] = None,
    min_bytes: int = DEDUP_MIN_BYTES,
    dry_run: bool = False,
) -> dict[str, int]:
    """Deduplicate all cached image rootfs trees under images_dir."""
    ddir = dedup_dir if dedup_dir is not None else _effective_dedup_dir()
    idir = images_dir if images_dir is not None else IMAGES_DIR
    totals = {
        "images_scanned": 0,
        "scanned_files": 0,
        "deduped_files": 0,
        "already_deduped": 0,
        "saved_bytes": 0,
        "pool_added": 0,
    }
    if not idir.exists() or idir.is_symlink():
        return totals
    seen_keys: set[str] = set()
    with _dedup_store_lock(ddir, shared=dry_run, create_dir=not dry_run):
        for img_dir in sorted(idir.iterdir()):
            if img_dir.is_symlink() or not img_dir.is_dir():
                continue
            rf = img_dir / "rootfs"
            if rf.is_symlink() or not rf.is_dir():
                continue
            totals["images_scanned"] += 1
            st = deduplicate_rootfs(
                rf,
                dedup_dir=ddir,
                store_root=idir,
                min_bytes=min_bytes,
                dry_run=dry_run,
                seen_keys=seen_keys,
                _locked=True,
            )
            for k in ("scanned_files", "deduped_files", "already_deduped", "saved_bytes", "pool_added"):
                totals[k] += st[k]
        if not dry_run:
            gc_dedup_store(
                dedup_dir=ddir,
                images_dir=idir,
                containers_dir=containers_dir,
                dry_run=False,
                _locked=True,
            )
    return totals


def cmd_login(args):
    reg = _normalize_registry(getattr(args, "registry", None) or DEFAULT_REGISTRY)
    username = getattr(args, "username", None)
    if not username:
        try:
            username = input("Username: ").strip()
        except EOFError:
            username = ""
    password = getattr(args, "password", None)
    if getattr(args, "password_stdin", False):
        password = sys.stdin.read().rstrip("\r\n")
    elif password is not None:
        print("WARNING: Using --password via CLI is insecure (visible in /proc/cmdline); use --password-stdin.", file=sys.stderr)
    elif password is None:
        try:
            password = getpass.getpass("Password: ")
        except EOFError:
            password = ""
    if not username or not password:
        print("vrun login: username and password are required", file=sys.stderr)
        sys.exit(1)
    store = _load_auth_store()
    store.setdefault("auths", {})[reg] = {"username": username, "password": password}
    _save_auth_store(store)
    print(f"Login Succeeded ({reg})")


def cmd_logout(args):
    reg = _normalize_registry(getattr(args, "registry", None) or DEFAULT_REGISTRY)
    store = _load_auth_store()
    auths = store.get("auths", {})
    if reg in auths:
        del auths[reg]
        _save_auth_store(store)
    print(f"Removing login credentials for {reg}")


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def alloc_vnet_ip(cname: str) -> str:
    h = hashlib.sha256(cname.encode()).digest()
    x = (h[0] % 250) + 1
    y = (h[1] % 250) + 2
    return f"127.10.{x}.{y}"


def cmd_images():
    if not IMAGES_DIR.exists():
        print("(no images pulled yet)")
        return
    print(f"{'IMAGE':30s}  {'ENTRYPOINT / CMD'}")
    for d in sorted(IMAGES_DIR.iterdir()):
        mf = d / "meta.json"
        if mf.exists():
            m = json.loads(mf.read_text())
            cfg = m.get("config", {})
            ep = " ".join(cfg.get("Entrypoint") or [])
            cm = " ".join(cfg.get("Cmd") or [])
            print(f"{m['ref']:30s}  {(ep + ' ' + cm).strip()}")


def cmd_ps(args=None):
    CONTAINERS_DIR.mkdir(parents=True, exist_ok=True)
    quiet = bool(getattr(args, "quiet", False)) if args is not None else False
    if not quiet:
        print(f"{'NAME':16s} {'IMAGE':24s} {'STATUS':10s} {'VNET IP':15s} {'PORTS':18s} {'PID'}")
    found = False
    for d in sorted(CONTAINERS_DIR.iterdir()):
        sf = d / "state.json"
        if not sf.exists():
            continue
        found = True
        st = json.loads(sf.read_text())
        if quiet:
            print(st["name"])
            continue
        alive = pid_alive(st.get("pid", 0))
        status = "Up" if alive else "Exited"
        if alive and st.get("health"):
            status = f"Up ({st['health']})"
        ports = ",".join(st.get("ports") or []) or "-"
        print(f"{st['name']:16s} {st['image']:24s} {status:16s} {st.get('ip','-'):15s} {ports:18s} {st.get('pid', '-')}")
    if not found and not quiet:
        print("(no containers)")


def cmd_logs(args):
    validate_safe_name(args.name, "container name")
    lf = CONTAINERS_DIR / args.name / "container.log"
    if not lf.exists():
        print(f"vrun: no logs for container '{args.name}'", file=sys.stderr)
        sys.exit(1)
    if args.follow:
        with open(lf, "r", errors="replace") as f:
            sys.stdout.write(f.read())
            sys.stdout.flush()
            try:
                while True:
                    line = f.readline()
                    if line:
                        sys.stdout.write(line)
                        sys.stdout.flush()
                    else:
                        time.sleep(0.2)
            except KeyboardInterrupt:
                pass
    else:
        sys.stdout.write(lf.read_text(errors="replace"))


def _container_cmdline_markers(
    container_dir: Path,
    st: Optional[Mapping[str, Any]] = None,
    extra_markers: tuple[bytes, ...] = (),
) -> set[bytes]:
    """Build per-container argv markers used to verify process ownership safely against PID reuse."""
    markers: set[bytes] = set()
    cdirs = [container_dir]
    try:
        resolved = container_dir.resolve()
        if resolved != container_dir:
            cdirs.append(resolved)
    except OSError:
        pass
    for cdir_i in cdirs:
        for sub in ("upper", "ckpt.ctl", "meta"):
            markers.add(str(cdir_i / sub).encode())
    for m in extra_markers:
        if m:
            markers.add(m)
    if st:
        for key in ("upper", "ckpt_ctl", "meta_dir"):
            val = st.get(key)
            if isinstance(val, str) and val and "\x00" not in val:
                markers.add(val.encode())
        if int(st.get("idle_freeze") or 0) > 0:
            for cdir_i in cdirs:
                markers.add(str(cdir_i / "vwake.ctl").encode())
            for key in ("vwake_ctl", "idle_freeze_img"):
                val = st.get(key)
                if isinstance(val, str) and val and "\x00" not in val:
                    markers.add(val.encode())
    return markers


def _pid_is_vwake_binary(parts: list[bytes]) -> bool:
    """Return True iff argv[0] is the vwake proxy binary."""
    return bool(parts) and parts[0].rsplit(b"/", 1)[-1] == b"vwake"


def _pid_belongs_to_container(
    pid: int,
    container_dir: Path,
    st: Optional[Mapping[str, Any]] = None,
    extra_markers: tuple[bytes, ...] = (),
) -> bool:
    """Confirm a live PID belongs to this container (blocks signaling unrelated PIDs after PID reuse)."""
    if not pid or pid <= 1 or not pid_alive(pid):
        return False
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    parts = [p for p in raw.split(b"\x00") if p]
    if not parts:
        return False
    allow_vwake = bool(extra_markers) or bool(st and int(st.get("idle_freeze") or 0) > 0)
    if not allow_vwake and _pid_is_vwake_binary(parts):
        return False
    if _pid_matches_vroot(pid):
        markers = _container_cmdline_markers(container_dir, st=st, extra_markers=extra_markers)
        return any(m in parts for m in markers)
    # Synthetic non-vroot container PIDs only exist in unit tests with minimal state.json;
    # real containers always carry runtime fields and never match non-vroot/vwake binaries.
    if st and any(st.get(k) for k in ("image", "rootfs", "upper", "ckpt_ctl", "vwake_ctl", "meta_dir")):
        return False
    cdir_prefixes = {(str(container_dir) + os.sep).encode()}
    try:
        cdir_prefixes.add((str(container_dir.resolve()) + os.sep).encode())
    except OSError:
        pass
    return any(part.startswith(pfx) for part in parts for pfx in cdir_prefixes)


def _collect_container_pids(
    root_pid: int,
    container_dir: Path,
    extra_markers: tuple[bytes, ...] = (),
    st: Optional[Mapping[str, Any]] = None,
) -> list:
    """Collect verified root_pid, all descendants via /proc/<pid>/stat PPID, and matching orphans."""
    children: dict[int, list[int]] = {}
    markers = _container_cmdline_markers(container_dir, st=st, extra_markers=extra_markers)
    allow_vwake = bool(extra_markers) or bool(st and int(st.get("idle_freeze") or 0) > 0)
    self_pid = os.getpid()
    extra_pids = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        entries = []
    for ent in entries:
        if not ent.isdigit():
            continue
        p = int(ent)
        if p <= 1 or p == self_pid:
            continue
        try:
            st_raw = Path(f"/proc/{p}/stat").read_text(errors="replace")
            rp = st_raw.rfind(")")
            if rp > 0:
                ppid = int(st_raw[rp + 2:].split()[1])
                children.setdefault(ppid, []).append(p)
        except Exception:
            pass
        try:
            cmd = Path(f"/proc/{p}/cmdline").read_bytes()
            if any(m in cmd for m in markers):
                parts = [seg for seg in cmd.split(b"\x00") if seg]
                if not allow_vwake and _pid_is_vwake_binary(parts):
                    continue
                if any(m in parts for m in markers) and _pid_matches_vroot(p):
                    extra_pids.add(p)
        except Exception:
            pass
    ordered = []
    seen = set()
    if root_pid > 1 and _pid_belongs_to_container(root_pid, container_dir, st=st, extra_markers=extra_markers):
        queue = [root_pid]
        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            ordered.append(cur)
            queue.extend(children.get(cur, []))
    for p in sorted(extra_pids):
        if p not in seen and pid_alive(p):
            seen.add(p)
            ordered.append(p)
    return ordered


def _vgpu_runtime_roots():
    """Host-owned roots where a per-container vgpud runtime dir may live."""
    roots = []
    for raw in (os.environ.get("TMPDIR", "/data/data/com.termux/files/usr/tmp"), tempfile.gettempdir(), str(STORE_DIR)):
        if not raw:
            continue
        try:
            root = Path(raw).expanduser().resolve()
        except (OSError, RuntimeError):
            continue
        if root not in roots:
            roots.append(root)
    return roots


def _safe_vgpu_dir(raw):
    """Return a normalized vgpu runtime dir only when it is host-owned.

    A checkpoint bundle is untrusted input. It must never be able to point
    ``vgpu_dir`` at the user's home, the image store, or any other host path
    that cleanup would recursively delete.
    """
    if not raw:
        return None
    try:
        candidate = Path(raw).expanduser()
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if candidate.is_symlink() or not resolved.is_dir():
        return None
    if not resolved.name.startswith("vg-"):
        return None
    for root in _vgpu_runtime_roots():
        if resolved.parent == root:
            return resolved
    return None


def _is_vgpud_process(pid):
    """Check that a state PID really belongs to vgpud before signalling it."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    proc = Path("/proc")
    if not proc.is_dir():
        return True  # Non-Linux host: there is no /proc to inspect.
    entry = proc / str(pid)
    try:
        exe = os.readlink(entry / "exe")
        if Path(exe).name == "vgpud":
            return True
    except OSError:
        pass
    try:
        comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False
    return comm == "vgpud"


def _strip_imported_runtime_state(st: dict) -> None:
    """Drop host-specific runtime handles & untrusted privileges from imported checkpoint state."""
    st["vgpud_pid"] = 0
    st["vgpu_dir"] = ""
    st["meta_dir"] = ""
    st["gpu"] = False
    st["gpu_raw_kgsl"] = False
    st["allow_loopback"] = []
    st["ports"] = []
    st["no_rewrite"] = False
    st.pop("ip", None)
    st.pop("pid", None)
    st.pop("watch_pid", None)


def _cleanup_container_vgpu(st: dict):
    """Terminate the per-container vgpud and remove its private runtime dir."""
    vgpud_pid = st.get("vgpud_pid", 0)
    if _is_vgpud_process(vgpud_pid) and pid_alive(vgpud_pid):
        try:
            os.kill(vgpud_pid, signal.SIGTERM)
        except OSError:
            pass
    vgpu_dir = _safe_vgpu_dir(st.get("vgpu_dir"))
    if vgpu_dir:
        shutil.rmtree(vgpu_dir, ignore_errors=True)


def _cleanup_container_vgpu_from_sf(sf: Path):
    """Best-effort cleanup of a previous container's vgpud from its state.json."""
    if not sf.exists():
        return
    try:
        old_st = json.loads(sf.read_text(encoding="utf-8"))
        if isinstance(old_st, dict):
            _cleanup_container_vgpu(old_st)
    except Exception:
        pass


def _vgpu_replay_reset(vgpu_meta: dict, gpu_img_file: Path) -> None:
    """Drop staged GPU replay slots and re-stage ckpt_gpu.img before retrying an rc=75 restore."""
    if not gpu_img_file.exists():
        return
    vctl = vgpu_meta.get("vgpu_ctl") if vgpu_meta else None
    if not vctl:
        return
    _vgpu_ctl_call(Path(vctl), VGPU_CTL_OP_DROP_STAGED, timeout=5.0)
    _vgpu_ctl_call(Path(vctl), VGPU_CTL_OP_RESTORE_REPLAY, str(gpu_img_file.resolve()))


def _pause_vwake_for_ckpt(vwake_ctl: str):
    """Pause vwake backend sockets and return (VW_HOLD lines, idempotent resume callback)."""
    paused = False
    hold_lines = []
    if vwake_ctl and os.path.exists(vwake_ctl):
        try:
            presp = _vwake_ctl_send(vwake_ctl, "PAUSE\n")
            plines = [ln.strip() for ln in presp.splitlines() if ln.strip()]
            if plines and plines[0].startswith("OK "):
                parts = plines[0].split()
                if len(parts) >= 3:
                    rport = int(parts[1])
                    paused = True
                    for hln in plines[1:]:
                        hp = hln.split()
                        if len(hp) >= 5 and hp[0] == "HOLD":
                            hold_lines.append(f"VW_HOLD {rport} {hp[1]} {hp[2]} {hp[3]} {hp[4]}")
        except (OSError, ValueError):
            paused = False
            hold_lines = []

    def _resume_once():
        nonlocal paused
        if paused and vwake_ctl:
            paused = False
            try:
                _vwake_ctl_send(vwake_ctl, "RESUME\n")
            except OSError:
                pass

    return hold_lines, (lambda: paused), _resume_once


def _cleanup_container_idle_freeze(cdir: Path, st: dict) -> None:
    """Remove transient vwake/idle-freeze sockets, done markers, and staged checkpoint artifacts."""
    for name in ("vwake.ctl", "idle_ckpt.img", "ckpt.ctl", "ckpt.ctl.done"):
        try:
            (cdir / name).unlink(missing_ok=True)
        except OSError:
            pass
    for tmpf in cdir.glob("idle_ckpt.img.tmp.*"):
        try:
            tmpf.unlink(missing_ok=True)
        except OSError:
            pass
    vw_ctl_raw = st.get("vwake_ctl")
    if isinstance(vw_ctl_raw, str) and vw_ctl_raw and "\x00" not in vw_ctl_raw:
        try:
            vw_ctl = Path(vw_ctl_raw)
            if not vw_ctl.is_symlink() and vw_ctl.name.endswith(".ctl"):
                allowed_roots = [cdir.resolve()] + _vgpu_runtime_roots()
                if any(_path_within(root, vw_ctl) for root in allowed_roots):
                    vw_ctl.unlink(missing_ok=True)
        except OSError:
            pass


def _stop_one_container(cname: str, timeout: int = 10) -> bool:
    validate_safe_name(cname, "container name")
    cdir = CONTAINERS_DIR / cname
    sf = cdir / "state.json"
    if not sf.exists():
        print(f"vrun: container '{cname}' not found", file=sys.stderr)
        return False
    st = json.loads(sf.read_text())
    st["stopped_by_user"] = True
    _write_json_atomic(sf, st)
    pid = st.get("pid", 0)
    is_idle_freeze_owned = int(st.get("idle_freeze") or 0) > 0
    vw_ctl_raw = st.get("vwake_ctl") or ""
    extra_markers = (
        (
            (str(cdir / "vwake.ctl").encode(),)
            + ((vw_ctl_raw.encode(),) if isinstance(vw_ctl_raw, str) and vw_ctl_raw else ())
        )
        if is_idle_freeze_owned
        else ()
    )
    tree = _collect_container_pids(pid, cdir, extra_markers, st=st)
    if tree:
        pgid = None
        if _pid_belongs_to_container(pid, cdir, st=st, extra_markers=extra_markers) and _pid_matches_vroot(pid):
            try:
                pgid = os.getpgid(pid)
            except OSError:
                pgid = None
        if pgid and pgid > 1:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
        for tp in reversed(tree):
            try:
                os.kill(tp, signal.SIGTERM)
            except OSError:
                pass
        wait_ticks = max(1, int(timeout)) * 10
        for _ in range(wait_ticks):
            if not any(pid_alive(tp) for tp in tree):
                break
            time.sleep(0.1)
        if any(pid_alive(tp) for tp in tree):
            if pgid and pgid > 1:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError:
                    pass
            for tp in reversed(tree):
                try:
                    os.kill(tp, signal.SIGKILL)
                except OSError:
                    pass
            for _ in range(10):
                if not any(pid_alive(tp) for tp in tree):
                    break
                time.sleep(0.05)
        leftovers = _collect_container_pids(0, cdir, extra_markers, st=st)
        if leftovers:
            for tp in reversed(leftovers):
                try:
                    os.kill(tp, signal.SIGTERM)
                except OSError:
                    pass
            for _ in range(10):
                if not any(pid_alive(tp) for tp in leftovers):
                    break
                time.sleep(0.05)
            for tp in reversed(leftovers):
                if pid_alive(tp):
                    try:
                        os.kill(tp, signal.SIGKILL)
                    except OSError:
                        pass
            for _ in range(10):
                if not any(pid_alive(tp) for tp in leftovers):
                    break
                time.sleep(0.05)
        print(f"Stopped {cname} (pid {pid})")
    else:
        print(f"{cname} is already stopped")
    if is_idle_freeze_owned:
        _cleanup_container_idle_freeze(cdir, st)
    _cleanup_container_vgpu(st)
    return True


def cmd_stop(args):
    names = list(getattr(args, "names", None) or [args.name])
    timeout = getattr(args, "timeout", 10)
    failed = False
    for cname in names:
        if not _stop_one_container(cname, timeout=timeout):
            failed = True
    if failed:
        sys.exit(1)


def _rm_one_container(cname: str, force: bool) -> bool:
    validate_safe_name(cname, "container name")
    cdir = CONTAINERS_DIR / cname
    if not cdir.exists():
        print(f"vrun: container '{cname}' not found", file=sys.stderr)
        return False
    sf = cdir / "state.json"
    if sf.exists():
        st = json.loads(sf.read_text())
        is_idle_freeze_owned = int(st.get("idle_freeze") or 0) > 0
        vw_ctl_raw = st.get("vwake_ctl") or ""
        extra_markers = (
            (
                (str(cdir / "vwake.ctl").encode(),)
                + ((vw_ctl_raw.encode(),) if isinstance(vw_ctl_raw, str) and vw_ctl_raw else ())
            )
            if is_idle_freeze_owned
            else ()
        )
        if _collect_container_pids(int(st.get("pid") or 0), cdir, extra_markers, st=st):
            if force:
                _stop_one_container(cname)
            else:
                print(f"vrun: container '{cname}' is still running (use -f or stop first)", file=sys.stderr)
                return False
        else:
            if is_idle_freeze_owned:
                _cleanup_container_idle_freeze(cdir, st)
            _cleanup_container_vgpu(st)
    shutil.rmtree(cdir, ignore_errors=True)
    print(f"Removed {cname}")
    return True


def cmd_rm(args):
    names = list(getattr(args, "names", None) or [args.name])
    force = bool(getattr(args, "force", False))
    failed = False
    for cname in names:
        if not _rm_one_container(cname, force):
            failed = True
    if failed:
        sys.exit(1)


def cmd_prune(args):
    """Reclaim disk space by removing OCI blob cache, exited containers, and optionally snapshots/dedup."""
    freed = 0
    dry_run = bool(getattr(args, "dry_run", False))
    do_dedup = bool(getattr(args, "dedup", False))
    prefix = "[vrun prune --dry-run]" if dry_run else "[vrun prune]"

    if BLOBS_DIR.exists():
        b_sz = dir_size_bytes(BLOBS_DIR)
        if not dry_run:
            shutil.rmtree(BLOBS_DIR, ignore_errors=True)
            BLOBS_DIR.mkdir(parents=True, exist_ok=True)
        freed += b_sz
        if b_sz:
            verb = "Would clear" if dry_run else "Cleared"
            print(f"{prefix} {verb} OCI blob cache ({format_bytes(b_sz)})")

    if CONTAINERS_DIR.exists():
        for d in sorted(CONTAINERS_DIR.iterdir()):
            sf = d / "state.json"
            if not sf.exists():
                continue
            try:
                st = json.loads(sf.read_text())
            except Exception:
                continue
            if not pid_alive(st.get("pid", 0)):
                csz = dir_size_bytes(d)
                if not dry_run:
                    _cleanup_container_vgpu(st)
                    shutil.rmtree(d, ignore_errors=True)
                freed += csz
                verb = "Would remove" if dry_run else "Removed"
                print(f"{prefix} {verb} stopped container '{d.name}' ({format_bytes(csz)})")

    if getattr(args, "snapshots", False) and SNAPSHOTS_DIR.exists():
        ssz = dir_size_bytes(SNAPSHOTS_DIR)
        if not dry_run:
            shutil.rmtree(SNAPSHOTS_DIR, ignore_errors=True)
            SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
        freed += ssz
        if ssz:
            verb = "Would clear" if dry_run else "Cleared"
            print(f"{prefix} {verb} snapshots ({format_bytes(ssz)})")

    if do_dedup:
        dstats = deduplicate_all_images(dry_run=dry_run)
        saved = dstats["saved_bytes"]
        freed += saved
        verb = "Would deduplicate" if dry_run else "Deduplicated"
        print(
            f"{prefix} {verb} {dstats['deduped_files']} file(s) across {dstats['images_scanned']} image(s) "
            f"(saved {format_bytes(saved)}, already_deduped={dstats['already_deduped']})"
        )

    eff_ddir = _effective_dedup_dir()
    if eff_ddir.exists():
        gc_files, gc_bytes = gc_dedup_store(dedup_dir=eff_ddir, images_dir=IMAGES_DIR, dry_run=dry_run)
        freed += gc_bytes
        if gc_files > 0:
            verb = "Would reclaim" if dry_run else "Reclaimed"
            print(f"{prefix} {verb} {gc_files} unreferenced dedup object(s) ({format_bytes(gc_bytes)})")

    total_lbl = "Estimated reclaimable" if dry_run else "Total reclaimed"
    print(f"{prefix} {total_lbl}: {format_bytes(freed)}")


def cmd_rmi(args):
    """Remove one or more cached OCI images safely."""
    force = bool(getattr(args, "force", False))
    failed = False
    img_root = IMAGES_DIR.resolve() if IMAGES_DIR.exists() else IMAGES_DIR
    for ref in args.names:
        ref = (ref or "").strip()
        if not ref or "\x00" in ref:
            print(f"vrun rmi: invalid image reference {ref!r}", file=sys.stderr)
            failed = True
            continue
        target_dir = None
        target_ref = ref
        if IMAGES_DIR.exists():
            # 1) Match exact stored meta.json ref first (handles custom tags and @sha256 refs)
            for d in sorted(IMAGES_DIR.iterdir()):
                if d.is_symlink() or not d.is_dir():
                    continue
                mf = d / "meta.json"
                if not mf.exists():
                    continue
                try:
                    m = json.loads(mf.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if m.get("ref") == ref or d.name == ref:
                    target_dir = d
                    target_ref = m.get("ref", ref)
                    break
            # 2) Fallback to normalized repo:tag image_key lookup
            if target_dir is None:
                try:
                    repo, tag = parse_image_ref(ref)
                    cand = IMAGES_DIR / image_key(repo, tag)
                    if cand.is_dir() and not cand.is_symlink():
                        target_dir = cand
                        mf = cand / "meta.json"
                        if mf.exists():
                            try:
                                target_ref = json.loads(mf.read_text(encoding="utf-8")).get("ref", ref)
                            except Exception:
                                pass
                except ValueError:
                    pass
        if target_dir is None or target_dir.resolve().parent != img_root:
            print(f"vrun rmi: image '{ref}' not found", file=sys.stderr)
            failed = True
            continue
        target_rootfs = str((target_dir / "rootfs").resolve())
        in_use_by = []
        if CONTAINERS_DIR.exists() and not force:
            for cd in CONTAINERS_DIR.iterdir():
                sf = cd / "state.json"
                if not sf.exists():
                    continue
                try:
                    st = json.loads(sf.read_text(encoding="utf-8"))
                except Exception:
                    continue
                crf = st.get("rootfs", "")
                if st.get("image") == target_ref or (crf and os.path.realpath(crf) == target_rootfs):
                    status = "Up" if pid_alive(st.get("pid", 0)) else "Exited"
                    in_use_by.append(f"{st.get('name', cd.name)} ({status})")
        if in_use_by:
            print(
                f"vrun rmi: image '{target_ref}' is referenced by container(s): {', '.join(in_use_by)} (remove containers first or pass -f)",
                file=sys.stderr,
            )
            failed = True
            continue
        freed = dir_size_bytes(target_dir)
        shutil.rmtree(target_dir, ignore_errors=False)
        print(f"Removed image {target_ref} ({format_bytes(freed)})")
    gc_dedup_store(dedup_dir=_effective_dedup_dir(), images_dir=IMAGES_DIR, dry_run=False)
    if failed:
        sys.exit(1)


def cmd_start(args):
    validate_safe_name(args.name, "container name")
    sf = CONTAINERS_DIR / args.name / "state.json"
    if not sf.exists():
        print(f"vrun: container '{args.name}' not found", file=sys.stderr)
        sys.exit(1)
    st = json.loads(sf.read_text())
    if pid_alive(st.get("pid", 0)):
        print(f"{args.name} is already running (pid {st['pid']})")
        return
    run_ns = argparse.Namespace(
        image=st["image"],
        name=st["name"],
        ip=st.get("ip"),
        publish=st.get("ports") or [],
        volume=st.get("user_volumes") if "user_volumes" in st else (st.get("volumes") or []),
        env=[f"{k}={v}" for k, v in (st.get("env") or {}).items()],
        label=[f"{k}={v}" for k, v in (st.get("labels") or {}).items()],
        workdir=st.get("workdir"),
        entrypoint="",
        cmd=st.get("cmd") or [],
        detach=True,
        debug=False,
        trace=False,
        sandbox=bool(st.get("sandbox", False)),
        sandbox_strict=bool(st.get("sandbox_strict", False)),
        sandbox_audit=bool(st.get("sandbox_audit", False)),
        hardened=bool(st.get("hardened", False)),
        no_net=bool(st.get("no_net", False)),
        read_only=bool(st.get("read_only", False)),
        pids_limit=int(st.get("pids_limit") or 0),
        allow_loopback=st.get("allow_loopback") or [],
        gpu=bool(st.get("gpu", False)),
        gui=bool(st.get("gui", False)),
        no_rewrite=bool(st.get("no_rewrite", False)),
        cores=st.get("cores"),
        restart=st.get("restart") or "no",
        mem=st.get("mem_limit_mb") or 0,
        extra_hosts=st.get("extra_hosts") or [],
        idle_freeze=int(st.get("idle_freeze") or 0),
    )
    cmd_run(run_ns)


def parse_dockerfile_lines(text: str):
    instructions = []
    buf = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
        else:
            buf += line
            full = buf.strip()
            buf = ""
            if full and not full.startswith("#"):
                parts = full.split(None, 1)
                op = parts[0].upper()
                arg = parts[1].strip() if len(parts) > 1 else ""
                instructions.append((op, arg))
    return instructions


def parse_json_or_shell(arg: str):
    if arg.startswith("["):
        return json.loads(arg)
    return ["/bin/sh", "-c", arg]


def _normalize_path_parts(path: str, what: str):
    """Split a guest path into components, resolving '.' and '..' lexically.

    Raises when '..' would climb above the allowed root. Leading '/' is
    ignored so the result is relative to that root.
    """
    if "\x00" in path:
        raise RuntimeError(f"{what} contains a NUL byte: {path!r}")
    parts: list[str] = []
    for part in PurePosixPath(path).parts:
        if part in ("/", "//", "", "."):
            continue
        if part == "..":
            if not parts:
                raise RuntimeError(f"{what} escapes its root: {path!r}")
            parts.pop()
        else:
            parts.append(part)
    return parts


def _guest_host_path(rootfs: Path, guest: str, what: str) -> Path:
    """Map a guest-absolute path to a host path strictly below rootfs."""
    if not PurePosixPath(guest).is_absolute():
        raise RuntimeError(f"{what} must be absolute: {guest!r}")
    parts = _normalize_path_parts(guest, what)
    return rootfs.joinpath(*parts) if parts else rootfs


def _resolve_copy_source(base: Path, src: str, from_stage: bool) -> Path:
    """Resolve a COPY/ADD source without allowing reads outside its base.

    Context sources are relative to the build context; stage sources are
    relative to the stage rootfs (leading '/' is ignored for both, matching
    Docker). A source that is itself a symlink is copied as a link and is
    never dereferenced here.
    """
    parts = _normalize_path_parts(src, "COPY source")
    sp = base.joinpath(*parts) if parts else base
    base_r = base.resolve()
    if sp.is_symlink():
        try:
            parent_r = sp.parent.resolve()
        except OSError:
            raise RuntimeError(f"COPY source parent is not accessible: {src!r}")
        if parent_r != base_r and base_r not in parent_r.parents:
            where = "stage" if from_stage else "build context"
            raise RuntimeError(f"COPY source escapes {where}: {src!r}")
        return sp
    if not sp.exists():
        raise RuntimeError(f"COPY source not found: {sp}")
    try:
        sp_r = sp.resolve()
    except OSError:
        raise RuntimeError(f"COPY source is not accessible: {src!r}")
    if sp_r != base_r and base_r not in sp_r.parents:
        where = "stage" if from_stage else "build context"
        raise RuntimeError(f"COPY source escapes {where}: {src!r}")
    return sp


def copy_into_rootfs(src: Path, dst_rootfs: Path, dst_guest: str):
    dst = _guest_host_path(dst_rootfs, dst_guest, "COPY destination")
    # Validate before mkdir: parents could contain a symlink that points
    # outside the rootfs and mkdir(parents=True) would follow it.
    if not _path_within(dst_rootfs, dst.parent):
        raise RuntimeError(f"COPY destination escapes rootfs: {dst_guest!r}")
    if dst_guest.endswith("/") or (dst.exists() and dst.is_dir()):
        dst.mkdir(parents=True, exist_ok=True)
        target = dst / src.name
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        target = dst
    if target.name in ("", ".", "..") or "/" in target.name:
        raise RuntimeError(f"invalid COPY destination name: {src.name!r}")
    if not _path_within(dst_rootfs, target.parent):
        raise RuntimeError(f"COPY destination escapes rootfs: {dst_guest!r}")
    if src.is_symlink():
        # Copy the link itself, never the host file it points to.
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        shutil.copy2(src, target, follow_symlinks=False)
    elif src.is_dir():
        if target.is_symlink():
            target.unlink()
        elif target.exists() and not target.is_dir():
            target.unlink()
        # H-15: Walk src and refuse to follow any pre-existing symlink inside target!
        target.mkdir(parents=True, exist_ok=True)
        for sroot, sdirs, sfiles in os.walk(src, topdown=True, followlinks=False):
            rel = Path(sroot).relative_to(src)
            cur_dst = target / rel
            if cur_dst.is_symlink() or not _path_within(dst_rootfs, cur_dst):
                raise RuntimeError(f"COPY destination traverses symlink outside rootfs: {cur_dst}")
            cur_dst.mkdir(parents=True, exist_ok=True)
            keep_sd = []
            for d in sdirs:
                sd = Path(sroot) / d
                dd = cur_dst / d
                if sd.is_symlink():
                    if dd.is_dir() and not dd.is_symlink():
                        shutil.rmtree(dd)
                    elif dd.exists() or dd.is_symlink():
                        dd.unlink()
                    os.symlink(os.readlink(sd), dd)
                else:
                    if dd.is_symlink():
                        dd.unlink()
                    elif dd.exists() and not dd.is_dir():
                        dd.unlink()
                    dd.mkdir(exist_ok=True)
                    keep_sd.append(d)
            sdirs[:] = keep_sd
            for fn in sfiles:
                sf_p = Path(sroot) / fn
                df_p = cur_dst / fn
                if df_p.is_dir() and not df_p.is_symlink():
                    shutil.rmtree(df_p)
                elif df_p.exists() or df_p.is_symlink():
                    df_p.unlink()
                shutil.copy2(sf_p, df_p, follow_symlinks=False)
    else:
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        shutil.copy2(src, target, follow_symlinks=False)


def cmd_build(args):
    if getattr(args, "sandbox_strict", False) and getattr(args, "no_sandbox", False):
        raise RuntimeError("--sandbox-strict and --no-sandbox cannot be combined")
    ctx = Path(args.context).expanduser().resolve()
    df = Path(args.file).expanduser().resolve() if args.file else (ctx / "Dockerfile")
    if not df.exists():
        print(f"vrun build: Dockerfile not found at {df}", file=sys.stderr)
        sys.exit(1)

    repo, tag = parse_image_ref(args.tag)
    key = image_key(repo, tag)
    instructions = parse_dockerfile_lines(df.read_text(encoding="utf-8"))
    if not instructions or instructions[0][0] != "FROM":
        print("vrun build: Dockerfile must start with FROM", file=sys.stderr)
        sys.exit(1)

    print(f"[vrun build] Building {repo}:{tag} from {df}")
    build_tmp = Path(tempfile.mkdtemp(prefix="vrun-build-", dir=str(STORE_DIR)))
    stages: dict[str, Path] = {}
    cur_rootfs: Path | None = None
    cur_cfg: dict[str, Any] = {"Env": [], "Entrypoint": None, "Cmd": None, "WorkingDir": "/", "ExposedPorts": {}}
    cur_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "TERM": "xterm-256color",
    }
    stage_idx = 0

    try:
        for step_no, (op, arg) in enumerate(instructions, 1):
            print(f"Step {step_no}/{len(instructions)} : {op} {arg}")
            sys.stdout.flush()

            if op == "FROM":
                toks = arg.split()
                base_ref = toks[0]
                stage_name = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else str(stage_idx)
                stage_idx += 1

                if base_ref in stages:
                    src_rootfs = stages[base_ref]
                    base_cfg = {}
                else:
                    brepo, btag = parse_image_ref(base_ref)
                    bdir = IMAGES_DIR / image_key(brepo, btag)
                    if not (bdir / "meta.json").exists():
                        bdir, bmeta = pull_image(base_ref)
                    else:
                        bmeta = json.loads((bdir / "meta.json").read_text())
                    src_rootfs = bdir / "rootfs"
                    base_cfg = bmeta.get("config", {})

                cur_rootfs = build_tmp / f"stage_{stage_idx}"
                shutil.copytree(src_rootfs, cur_rootfs, symlinks=True)
                stages[stage_name] = cur_rootfs
                cur_cfg = {
                    "Env": list(base_cfg.get("Env") or []),
                    "Entrypoint": base_cfg.get("Entrypoint"),
                    "Cmd": base_cfg.get("Cmd"),
                    "WorkingDir": base_cfg.get("WorkingDir") or "/",
                    "ExposedPorts": dict(base_cfg.get("ExposedPorts") or {}),
                }
                cur_env = {
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME": "/root",
                    "USER": "root",
                    "TERM": "xterm-256color",
                }
                raw_cfg_env = {}
                for kv in cur_cfg["Env"]:
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        raw_cfg_env[k] = v
                clean_cfg_env, _ = _sanitize_imported_env(raw_cfg_env)
                cur_env.update(clean_cfg_env)

            elif op == "WORKDIR":
                if cur_rootfs is None:
                    raise RuntimeError("WORKDIR requires a preceding FROM instruction")
                wd = arg.strip()
                if not wd.startswith("/"):
                    wd = str(PurePosixPath(str(cur_cfg["WorkingDir"])) / wd)
                wd_parts = _normalize_path_parts(wd, "WORKDIR")
                wd = "/" + "/".join(wd_parts) if wd_parts else "/"
                cur_cfg["WorkingDir"] = wd
                _safe_mkdir_confined(cur_rootfs, wd_parts, 0o755)

            elif op == "ENV":
                toks = shlex.split(arg)
                raw_add = {}
                if len(toks) >= 2 and "=" not in toks[0]:
                    k, v = toks[0], " ".join(toks[1:])
                    raw_add[k] = v
                else:
                    for t in toks:
                        if "=" in t:
                            k, v = t.split("=", 1)
                            raw_add[k] = v
                clean_add, _ = _sanitize_imported_env(raw_add)
                cur_env.update(clean_add)
                cur_cfg["Env"] = [f"{k}={v}" for k, v in cur_env.items()]

            elif op == "EXPOSE":
                exposed = cur_cfg.setdefault("ExposedPorts", {})
                assert isinstance(exposed, dict)
                for p in arg.split():
                    exposed[p if "/" in p else f"{p}/tcp"] = {}

            elif op in ("COPY", "ADD"):
                if cur_rootfs is None:
                    raise RuntimeError(f"{op} requires a preceding FROM instruction")
                toks = shlex.split(arg)
                from_stage = None
                filtered = []
                for t in toks:
                    if t.startswith("--from="):
                        from_stage = t.split("=", 1)[1]
                    elif t.startswith("--"):
                        continue
                    else:
                        filtered.append(t)
                if len(filtered) < 2:
                    raise RuntimeError(f"Invalid {op}: {arg}")
                srcs, dst_guest = filtered[:-1], filtered[-1]
                if not dst_guest.startswith("/"):
                    dst_guest = str(PurePosixPath(str(cur_cfg["WorkingDir"])) / dst_guest)
                if from_stage and from_stage not in stages:
                    raise RuntimeError(f"{op} --from={from_stage} refers to an unknown stage")
                src_base = stages[from_stage] if from_stage else ctx
                for s in srcs:
                    sp = _resolve_copy_source(src_base, s, bool(from_stage))
                    copy_into_rootfs(sp, cur_rootfs, dst_guest)

            elif op == "RUN":
                if cur_rootfs is None:
                    raise RuntimeError("RUN requires a preceding FROM instruction")
                _safe_write_confined_text(cur_rootfs, ["etc", "resolv.conf"], "nameserver 8.8.8.8\nnameserver 1.1.1.1\n", 0o644)
                _safe_write_confined_text(cur_rootfs, ["etc", "hosts"], "127.0.0.1 localhost vroot-build\n::1 localhost\n", 0o644)
                run_cmd = parse_json_or_shell(arg)
                if getattr(args, "no_sandbox", False):
                    sbx_flags = []
                elif getattr(args, "sandbox_strict", False):
                    sbx_flags = ["--sandbox-strict"]
                else:
                    sbx_flags = ["--sandbox"]
                vcmd = [
                    str(VROOT_BIN),
                    *sbx_flags,
                    "--hostname", "vroot-build",
                    "--workdir", str(cur_cfg["WorkingDir"]),
                    "--inherit-env",
                ]
                _append_dedup_dir_arg(vcmd)
                vcmd = vcmd + [str(cur_rootfs)] + run_cmd
                res = subprocess.run(vcmd, env=_safe_host_exec_env(cur_env))
                if res.returncode != 0:
                    raise RuntimeError(f"RUN step failed with exit code {res.returncode}")

            elif op == "ENTRYPOINT":
                cur_cfg["Entrypoint"] = parse_json_or_shell(arg)

            elif op == "CMD":
                cur_cfg["Cmd"] = parse_json_or_shell(arg)

        # Commit final stage into IMAGES_DIR
        img_dir = IMAGES_DIR / key
        if img_dir.exists():
            shutil.rmtree(img_dir)
        img_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(cur_rootfs), str(img_dir / "rootfs"))
        dedup_on_pull = os.environ.get("VROOT_DEDUP_ON_PULL", "1").strip().lower()
        if dedup_on_pull not in ("0", "false", "off", "no") and _detect_dedup_mode(_effective_dedup_dir()) != "off":
            deduplicate_rootfs(img_dir / "rootfs", dedup_dir=_effective_dedup_dir(), store_root=IMAGES_DIR)
        meta = {"ref": f"{repo}:{tag}", "config": cur_cfg, "built_locally": True}
        _write_json_atomic(img_dir / "meta.json", meta)
        print(f"[vrun build] Successfully built {repo}:{tag}!")
    finally:
        shutil.rmtree(build_tmp, ignore_errors=True)


def cmd_exec(args):
    validate_safe_name(args.name, "container name")
    sf = CONTAINERS_DIR / args.name / "state.json"
    if not sf.exists():
        print(f"vrun: container '{args.name}' not found", file=sys.stderr)
        sys.exit(1)
    st = json.loads(sf.read_text())
    rootfs = st["rootfs"]
    env = st.get("env") or {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "TERM": "xterm-256color",
    }
    vroot_cmd = [
        str(VROOT_BIN),
        "--hostname", st["name"],
        "--workdir", args.workdir or st.get("workdir") or "/",
        "--ip", st.get("ip") or alloc_vnet_ip(st["name"]),
        "--inherit-env",
    ]
    upper = st.get("upper")
    if upper and os.path.isdir(upper):
        vroot_cmd.extend(["--upper", upper])
        meta_dir = st.get("meta_dir") or str(Path(upper).parent / "meta")
        if os.path.isdir(meta_dir) and not os.path.islink(meta_dir):
            vroot_cmd.extend(["--meta-dir", meta_dir])
    if pid_alive(st.get("pid", 0)):
        vroot_cmd.extend(["--init-pid", str(st["pid"])])
    if args.debug:
        vroot_cmd.append("--debug")
    if getattr(args, "trace", False):
        vroot_cmd.append("--trace")
    if getattr(args, "sandbox_audit", False) or st.get("sandbox_audit", False):
        vroot_cmd.append("--sandbox-audit")
    elif getattr(args, "sandbox_strict", False) or st.get("sandbox_strict", False):
        vroot_cmd.append("--sandbox-strict")
    elif getattr(args, "sandbox", False) or st.get("sandbox", False):
        vroot_cmd.append("--sandbox")
    elif getattr(args, "hardened", False) or st.get("hardened", False):
        vroot_cmd.append("--hardened")
    if getattr(args, "no_net", False) or st.get("no_net", False):
        vroot_cmd.append("--no-net")
    if getattr(args, "read_only", False) or st.get("read_only", False):
        vroot_cmd.append("--read-only")
    pl = int(getattr(args, "pids_limit", 0) or st.get("pids_limit") or 0)
    if pl > 0:
        vroot_cmd.extend(["--pids-limit", str(pl)])
    for lp in st.get("allow_loopback") or []:
        vroot_cmd.extend(["--allow-loopback", str(lp)])
    if getattr(args, "gpu", False) or st.get("gpu_raw_kgsl", False):
        vroot_cmd.append("--gpu")
    if getattr(args, "no_rewrite", False) or st.get("no_rewrite", False):
        vroot_cmd.append("--no-rewrite")
    for pm in st.get("ports") or []:
        parsed = parse_publish_spec(pm)
        if parsed:
            bip, hp, gp = parsed
            vroot_cmd.extend(["--map-port", f"{gp}:{hp}:{bip}"])
    for vol in st.get("volumes") or []:
        if ":" in vol:
            hp, gp = vol.split(":", 1)
            hp_real = os.path.abspath(os.path.expanduser(hp))
            vroot_cmd.extend(["--bind", f"{hp_real}:{gp}"])
    _append_dedup_dir_arg(vroot_cmd)
    vroot_cmd.append(rootfs)
    vroot_cmd.extend(args.cmd if args.cmd else ["/bin/sh"])
    os.execve(str(VROOT_BIN), vroot_cmd, _with_host_vroot_env(env))


def parse_publish_spec(spec: str):
    """Parse -p spec: 'HOST:GUEST' (default bind 127.0.0.1) or 'BIND_IP:HOST:GUEST'."""
    raw = str(spec).strip()
    if "/" in raw:
        port_part, proto = raw.rsplit("/", 1)
        if proto.strip().lower() in ("tcp", "udp"):
            raw = port_part
    parts = raw.split(":")
    if len(parts) == 2:
        hp, gp = parts
        return ("127.0.0.1", hp, gp)
    if len(parts) == 3:
        bip, hp, gp = parts
        return (bip or "127.0.0.1", hp, gp)
    return None


def _wire_vgpu_compute(volumes: list, env: dict, is_sandbox: bool, is_gui: bool, watch_pid: int = 0):
    """Start a per-container vgpud with an isolated socket + 32-byte random token file,
    bind /run/vgpu.sock and /run/vgpu.token (never via env vars), and stage libvulkan_vroot.so.
    Returns (need_raw_kgsl: bool, vgpu_meta: dict)."""
    tmpdir = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    vgpud_bin = BASE_DIR / "vgpud"
    vgpu_meta = {}
    vgpu_sock = None
    vgpu_tok = None

    if vgpud_bin.exists():
        # Per-container isolated runtime dir (short name so sun_path stays well under 108 bytes)
        vdir = tmpdir / f"vg-{os.urandom(6).hex()}"
        vdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(vdir, 0o700)
        vgpu_sock = vdir / "s.sock"
        vgpu_ctl = vdir / "ctl.sock"
        vgpu_tok = vdir / "token"
        tfd = os.open(str(vgpu_tok), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(tfd, os.urandom(32))
        finally:
            os.close(tfd)
        STORE_DIR.mkdir(parents=True, exist_ok=True)
        log_g = open(STORE_DIR / "vgpud.log", "ab")
        cmd = [
            str(vgpud_bin),
            "--socket", str(vgpu_sock),
            "--ctl-socket", str(vgpu_ctl),
            "--token-file", str(vgpu_tok),
            "--cleanup-dir",
        ]
        if watch_pid > 0:
            cmd.extend(["--watch-pid", str(watch_pid)])
        vg_proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL, stdout=log_g, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        log_g.close()
        vgpu_meta = {"vgpud_pid": vg_proc.pid, "vgpu_dir": str(vdir), "vgpu_ctl": str(vgpu_ctl)}
        for _ in range(40):
            if unix_sock_alive(vgpu_sock) and unix_sock_alive(vgpu_ctl):
                break
            time.sleep(0.05)

    icd_wired = False
    if vgpu_sock is not None and unix_sock_alive(vgpu_sock):
        volumes.append(f"{vgpu_sock}:/run/vgpu.sock")
        if vgpu_tok is not None and vgpu_tok.exists():
            volumes.append(f"{vgpu_tok}:/run/vgpu.token:ro")
        env["VGPU_SOCK"] = "/run/vgpu.sock"
        env["VROOT_VGPU_SOCK"] = "/run/vgpu.sock"
        icd_src = BASE_DIR / "libvulkan_vroot.so"
        if icd_src.exists() and not is_gui:
            icd_dir = STORE_DIR / "vgpu-icd"
            icd_dir.mkdir(parents=True, exist_ok=True)
            icd_dst = icd_dir / "libvulkan_vroot.so"
            if (not icd_dst.exists() or
                    icd_dst.stat().st_size != icd_src.stat().st_size or
                    icd_dst.stat().st_mtime < icd_src.stat().st_mtime):
                shutil.copy2(icd_src, icd_dst)
            icd_json = icd_dir / "vroot_icd.json"
            icd_json.write_text(json.dumps({
                "file_format_version": "1.0.0",
                "ICD": {
                    "library_path": "/run/vgpu-icd/libvulkan_vroot.so",
                    "api_version": "1.3.0",
                },
            }))
            # H6.4: Bind vgpu-icd strictly read-only so no container can tamper with shared ICD files!
            volumes.append(f"{icd_dir}:/run/vgpu-icd:ro")
            env["VK_DRIVER_FILES"] = "/run/vgpu-icd/vroot_icd.json"
            env["VK_ICD_FILENAMES"] = "/run/vgpu-icd/vroot_icd.json"
            icd_wired = True
    env["VROOT_GPU"] = "1"
    # In --sandbox without --gui, keep raw /dev/kgsl-3d0 blocked (-EACCES) when ICD is active!
    return (not (is_sandbox and icd_wired)), vgpu_meta


def unix_sock_alive(path: Path) -> bool:
    if not path.exists():
        return False
    import socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(0.5)
        s.connect(str(path))
        s.close()
        return True
    except OSError:
        s.close()
        return False


VGPU_CTL_MAGIC = 0x5643544C
VGPU_CTL_OP_STATUS = 1
VGPU_CTL_OP_DUMP_SESSIONS = 2
VGPU_CTL_OP_RESTORE_REPLAY = 3
VGPU_CTL_OP_DROP_STAGED = 4


def _vgpu_ctl_call(ctl_sock: Path, op: int, arg: str | None = None, timeout: float = 30.0) -> dict:
    """Send a single synchronous host-only control RPC to vgpud (--ctl-socket)."""
    payload = (arg.encode("utf-8") + b"\x00") if arg is not None else b""
    req = struct.pack("<IIIi", VGPU_CTL_MAGIC, op, len(payload), 0) + payload
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(ctl_sock))
        s.sendall(req)

        def _recv_exact(n: int) -> bytes:
            chunks = []
            rem = n
            while rem > 0:
                d = s.recv(rem)
                if not d:
                    raise EOFError("unexpected EOF on vgpud ctl socket")
                chunks.append(d)
                rem -= len(d)
            return b"".join(chunks)

        rhdr = _recv_exact(16)
        rmagic, rop, rlen, rstatus = struct.unpack("<IIIi", rhdr)
        if rmagic != VGPU_CTL_MAGIC or rop != op:
            raise RuntimeError(f"bad vgpud ctl reply header magic={rmagic:#x} op={rop}")
        rbody = _recv_exact(rlen) if rlen > 0 else b""
    finally:
        s.close()
    if rstatus != 0:
        raise RuntimeError(f"vgpud ctl op={op} failed status={rstatus}")
    if len(rbody) >= 32:
        act_s, stg_s, mem_c, _pad, vram_b, img_b = struct.unpack_from("<IIIIQQ", rbody, 0)
        return {
            "active_sessions": act_s,
            "staged_sessions": stg_s,
            "mem_count": mem_c,
            "total_vram_orig": vram_b,
            "img_bytes": img_b,
        }
    return {}


def cmd_x11(args):
    tmpdir = Path(os.environ.get("TMPDIR", "/data/data/com.termux/files/usr/tmp"))
    x11_pid_file = STORE_DIR / "termux-x11.pid"
    disp_num = args.display.lstrip(":")
    sock = tmpdir / ".X11-unix" / f"X{disp_num}"

    if args.x11_action == "status":
        alive = sock.exists()
        print(f"[vrun x11] Display {args.display}: {'UP (' + str(sock) + ')' if alive else 'STOPPED'}")
        return

    if args.x11_action == "stop":
        if x11_pid_file.exists():
            try:
                pid = int(x11_pid_file.read_text().strip())
                os.killpg(pid, signal.SIGTERM)
            except Exception:
                pass
            x11_pid_file.unlink(missing_ok=True)
        subprocess.run(["pkill", "-f", "termux.x11"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["pkill", "-x", "Xvnc"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["pkill", "-f", "virgl_test_server"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.2)
        if sock.exists():
            sock.unlink(missing_ok=True)
        vsock = tmpdir / ".virgl_test"
        if vsock.exists():
            vsock.unlink(missing_ok=True)
        print("[vrun x11] Stopped X11 & VirGL GPU server.")
        return

    # Start VirGL Android Hardware GPU Server with --multi-clients (pinned to big cores if taskset available!)
    vsock = tmpdir / ".virgl_test"
    if shutil.which("virgl_test_server_android") and not unix_sock_alive(vsock):
        vsock.unlink(missing_ok=True)
        vlog = open(STORE_DIR / "virgl.log", "wb")
        vcmd = ["virgl_test_server_android", "--multi-clients"]
        if shutil.which("taskset"):
            vcmd = ["taskset", "-c", "4-7"] + vcmd
        subprocess.Popen(
            vcmd,
            stdin=subprocess.DEVNULL, stdout=vlog, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        vlog.close()
        for _ in range(20):
            if vsock.exists():
                break
            time.sleep(0.1)
        if vsock.exists():
            print(f"[vrun x11] Hardware GPU VirGL server UP (--multi-clients, {vsock})")

    # Start PulseAudio with anonymous local TCP/Unix access + AAudio sink (ignore failure if already running)
    if shutil.which("pulseaudio"):
        subprocess.run(
            ["pulseaudio", "--start",
             "--load=module-native-protocol-tcp auth-ip-acl=127.0.0.1 auth-anonymous=1",
             "--exit-idle-time=-1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    if unix_sock_alive(sock):
        print(f"[vrun x11] X11 display {args.display} already running ({sock})")
        return
    elif sock.exists():
        sock.unlink(missing_ok=True)

    # 1. Try native Termux:X11 first (if APK is installed, pinned to big cores 4-7)
    started_mode = None
    if shutil.which("termux-x11"):
        log_path = STORE_DIR / "termux-x11.log"
        log_f = open(log_path, "wb")
        xcmd = ["termux-x11", args.display]
        if shutil.which("taskset"):
            xcmd = ["taskset", "-c", "4-7"] + xcmd
        p = subprocess.Popen(
            xcmd,
            stdin=subprocess.DEVNULL, stdout=log_f, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        log_f.close()
        for _ in range(40):
            if sock.exists():
                x11_pid_file.write_text(str(p.pid))
                started_mode = f"Termux:X11 (pid={p.pid}, socket={sock})"
                break
            if p.poll() is not None:
                break
            time.sleep(0.15)
        if not started_mode and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except OSError:
                pass

    # 2. Fallback to Xvnc (works even before Termux:X11 APK is installed, accessible via VNC :5900!)
    if not started_mode and shutil.which("Xvnc"):
        log_path = STORE_DIR / "xvnc.log"
        log_f = open(log_path, "wb")
        p = subprocess.Popen(
            ["Xvnc", args.display, "-localhost", "-geometry", "1280x720", "-depth", "24",
             "-SecurityTypes", "None", "-rfbport", str(5900 + int(disp_num))],
            stdin=subprocess.DEVNULL, stdout=log_f, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        log_f.close()
        for _ in range(25):
            if sock.exists():
                x11_pid_file.write_text(str(p.pid))
                started_mode = f"Xvnc (pid={p.pid}, socket={sock}, VNC=127.0.0.1:{5900 + int(disp_num)})"
                break
            if p.poll() is not None:
                break
            time.sleep(0.15)

    if started_mode:
        print(f"[vrun x11] Display {args.display} is UP via {started_mode}")
    else:
        print(f"[vrun x11] Failed to start X11 {args.display}. Install Termux:X11 APK or pkg install tigervnc.")


def cmd_gpu(args):
    """Run an X11/OpenGL app with bare-metal Adreno Turnip Vulkan + Zink Hardware Acceleration!"""
    env = os.environ.copy()
    env["DISPLAY"] = args.display
    env["MESA_LOADER_DRIVER_OVERRIDE"] = "zink"
    env["GALLIUM_DRIVER"] = "zink"
    env["TU_DEBUG"] = "noconform"
    env["vblank_mode"] = "0"
    icd = "/data/data/com.termux/files/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json"
    if os.path.exists(icd):
        env["VK_ICD_FILENAMES"] = icd
    cmd = args.cmd if args.cmd else ["glxgears", "-info"]
    os.execvpe(cmd[0], cmd, env)


def cmd_desktop(args):
    """Start/stop native Termux XFCE4 Desktop with Adreno Turnip+Zink Hardware GPU on Termux:X11!"""
    desk_pid_file = STORE_DIR / "xfce4.pid"
    if args.desktop_action == "stop":
        if desk_pid_file.exists():
            try:
                os.killpg(int(desk_pid_file.read_text().strip()), signal.SIGTERM)
            except Exception:
                pass
            desk_pid_file.unlink(missing_ok=True)
        for pat in ("xfce4-session", "xfwm4", "xfce4-panel", "xfdesktop", "xfsettingsd", "thunar"):
            subprocess.run(["pkill", "-x", pat], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cmd_x11(argparse.Namespace(x11_action="stop", display=args.display))
        print("[vrun desktop] Stopped XFCE4 Desktop.")
        return

    # Avoid conflict with termux-services tx11-xfce4 if present
    if shutil.which("sv"):
        subprocess.run(["sv", "down", "tx11-xfce4"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    cmd_x11(argparse.Namespace(x11_action="start", display=args.display))
    if not shutil.which("startxfce4"):
        print("[vrun desktop] Error: xfce4 belum terpasang (pkg install xfce4)", file=sys.stderr)
        sys.exit(1)

    env = os.environ.copy()
    env["DISPLAY"] = args.display
    env["PULSE_SERVER"] = "tcp:127.0.0.1:4713"
    env["GTK_THEME"] = "Fluent-Dark"
    env["MESA_LOADER_DRIVER_OVERRIDE"] = "zink"
    env["GALLIUM_DRIVER"] = "zink"
    env["TU_DEBUG"] = "noconform"
    env["vblank_mode"] = "0"
    icd = "/data/data/com.termux/files/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json"
    if os.path.exists(icd):
        env["VK_ICD_FILENAMES"] = icd

    log_f = open(STORE_DIR / "xfce4.log", "wb")
    launch = ["dbus-launch", "--exit-with-session", "startxfce4"] if shutil.which("dbus-launch") else ["startxfce4"]
    if shutil.which("taskset"):
        launch = ["taskset", "-c", "4-7"] + launch
    p = subprocess.Popen(
        launch, env=env, stdin=subprocess.DEVNULL, stdout=log_f, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    log_f.close()
    desk_pid_file.write_text(str(p.pid))
    print(f"[vrun desktop] Native XFCE4 + Adreno Turnip GPU is UP (pid={p.pid}, display={args.display})!")
    print("[vrun desktop] Buka aplikasi Termux:X11 di HP kamu!")


def cmd_stack(args):
    sfile = Path(args.file).expanduser()
    if not sfile.exists():
        print(f"vrun: stack file not found: {sfile}", file=sys.stderr)
        sys.exit(1)
    spec = json.loads(sfile.read_text(encoding="utf-8"))
    services = spec.get("services", {})

    if args.stack_action == "down":
        for name in services:
            if (CONTAINERS_DIR / name / "state.json").exists():
                cmd_stop(argparse.Namespace(name=name))
        return

    # Pre-compute VNET IPs for all services so every container gets full internal /etc/hosts!
    extra_hosts = []
    svc_ips = {}
    for name, scfg in services.items():
        ip = scfg.get("ip") or alloc_vnet_ip(name)
        svc_ips[name] = ip
        extra_hosts.append(f"{ip} {name}")

    for name, scfg in services.items():
        # Stop previous instance if still running
        if (CONTAINERS_DIR / name / "state.json").exists():
            st = json.loads((CONTAINERS_DIR / name / "state.json").read_text())
            if pid_alive(st.get("pid", 0)):
                cmd_stop(argparse.Namespace(name=name))

        raw_senv = {}
        for kv in scfg.get("env") or []:
            if isinstance(kv, str) and "=" in kv:
                k, v = kv.split("=", 1)
                raw_senv[k] = v
        clean_senv, _ = _sanitize_imported_env(raw_senv)
        run_ns = argparse.Namespace(
            image=scfg["image"],
            name=name,
            ip=svc_ips[name],
            publish=scfg.get("ports") or [],
            volume=scfg.get("volumes") or [],
            env=[f"{k}={v}" for k, v in clean_senv.items()],
            workdir=scfg.get("workdir"),
            entrypoint=scfg.get("entrypoint"),
            cmd=scfg.get("cmd") or [],
            detach=True,
            debug=args.debug,
            extra_hosts=extra_hosts,
            sandbox=bool(scfg.get("sandbox", False)),
            sandbox_strict=bool(scfg.get("sandbox_strict", False)),
            sandbox_audit=bool(scfg.get("sandbox_audit", False)),
            hardened=bool(scfg.get("hardened", False)),
            no_net=bool(scfg.get("no_net", False)),
            read_only=bool(scfg.get("read_only", False)),
            pids_limit=int(scfg.get("pids_limit", 0) or 0),
        )
        cmd_run(run_ns)
    print(f"[vrun] Stack '{spec.get('name', sfile.stem)}' is UP ({len(services)} services)!")


def prepare_container_overlay(cname: str, image_rootfs: Path, vnet_ip: str, extra_hosts=None):
    """True Userspace OverlayFS upperdir + isolated ephemeral /tmp & /run binds (~1ms startup, zero rootfs copy!)."""
    cdir = CONTAINERS_DIR / cname
    upper = cdir / "upper"
    rw = cdir / "rw"
    binds = []

    # 1. Per-container Copy-on-Write upperdir (C-05: NEVER follow symlinks in guest-writable upper/!)
    upper.mkdir(parents=True, exist_ok=True)
    # If vroot-dns (vrootd) is active, use ONLY 127.0.0.1 (vroot-dns forwards external domains to 8.8.8.8/1.1.1.1!)
    dns_active = unix_sock_alive(BASE_DIR / "vroot.sock")
    resolv_txt = "nameserver 127.0.0.1\n" if dns_active else "nameserver 8.8.8.8\nnameserver 1.1.1.1\n"
    _safe_write_confined_text(upper, ["etc", "resolv.conf"], resolv_txt, 0o644)
    hosts_lines = ["127.0.0.1 localhost", f"{vnet_ip} {cname}", "::1 localhost"]
    for eh in extra_hosts or []:
        if eh not in hosts_lines:
            hosts_lines.append(eh)
    _safe_write_confined_text(upper, ["etc", "hosts"], "\n".join(hosts_lines) + "\n", 0o644)

    # 2. Ephemeral per-container /tmp & /run (keeps sockets, PID files, vshm out of upperdir delta!)
    rw.mkdir(parents=True, exist_ok=True)
    for sub, gpath, mode in (("tmp", "/tmp", 0o1777), ("run", "/run", 0o755)):
        d = _safe_mkdir_confined(rw, [sub], mode)
        binds.append(f"{d}:{gpath}")

    return upper, binds


def apply_upper_to_rootfs(upper_dir: Path, target_rootfs: Path):
    """Apply an OverlayFS upperdir (including .wh.<name> whiteouts & .wh..wh..opq opaque dirs) onto a rootfs."""
    target_rootfs = target_rootfs.resolve()
    for root, dirs, files in os.walk(upper_dir, topdown=True, followlinks=False):
        rel = Path(root).relative_to(upper_dir)
        dst_dir = target_rootfs / rel
        if dst_dir.is_symlink() or not _path_within(target_rootfs, dst_dir):
            raise RuntimeError(f"apply_upper_to_rootfs: dst_dir escapes rootfs: {dst_dir}")

        # 1. Opaque directory marker wipes lower contents first
        if ".wh..wh..opq" in files:
            if dst_dir.exists() and dst_dir.is_dir() and not dst_dir.is_symlink():
                for child in list(dst_dir.iterdir()):
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
        dst_dir.mkdir(parents=True, exist_ok=True)

        # 2. Apply single-entry whiteouts (.wh.<name>) — H-15: reject ".", "..", "/", empty!
        for f in files:
            if f == ".wh..wh..opq" or f.startswith(".wh..wh."):
                continue
            if f.startswith(".wh."):
                vname = f[4:]
                if not vname or vname in (".", "..") or "/" in vname or "\\" in vname:
                    continue
                victim = dst_dir / vname
                if not _path_within(target_rootfs, victim):
                    raise RuntimeError(f"apply_upper_to_rootfs: whiteout escapes rootfs: {f!r}")
                if victim.is_dir() and not victim.is_symlink():
                    shutil.rmtree(victim, ignore_errors=True)
                elif victim.exists() or victim.is_symlink():
                    victim.unlink(missing_ok=True)

        # 3. Preserve symlinked directories
        keep_dirs = []
        for d in dirs:
            sp = Path(root) / d
            dp = dst_dir / d
            if sp.is_symlink():
                if dp.is_dir() and not dp.is_symlink():
                    shutil.rmtree(dp, ignore_errors=True)
                elif dp.exists() or dp.is_symlink():
                    dp.unlink(missing_ok=True)
                os.symlink(os.readlink(sp), dp)
            else:
                if dp.exists() and (dp.is_symlink() or not dp.is_dir()):
                    dp.unlink(missing_ok=True)
                dp.mkdir(parents=True, exist_ok=True)
                keep_dirs.append(d)
        dirs[:] = keep_dirs

        # 4. Copy regular files and symlinks (skip whiteout markers & special files)
        for f in files:
            if f.startswith(".wh."):
                continue
            sp = Path(root) / f
            dp = dst_dir / f
            if _is_special_file(sp):
                continue
            if dp.is_dir() and not dp.is_symlink():
                shutil.rmtree(dp, ignore_errors=True)
            elif dp.exists() or dp.is_symlink():
                dp.unlink(missing_ok=True)
            if sp.is_symlink():
                os.symlink(os.readlink(sp), dp)
            else:
                try:
                    shutil.copy2(sp, dp)
                except OSError:
                    pass


def _is_special_file(path: Path) -> bool:
    """Skip sockets, FIFOs, device nodes, and ephemeral vshm/pid files during snapshot/clone."""
    import stat as _stat
    try:
        st = os.lstat(path)
    except OSError:
        return True
    mode = st.st_mode
    if _stat.S_ISSOCK(mode) or _stat.S_ISFIFO(mode) or _stat.S_ISCHR(mode) or _stat.S_ISBLK(mode):
        return True
    name = path.name
    if (name.startswith(".vshm-") or name.startswith(".s.PGSQL.") or
            name.endswith(".pid") or name == "postmaster.pid" or name == ".wh..wh..shm"):
        return True
    return False


def _sanitize_vmeta_snapshot_locks(snap_dir: Path) -> None:
    """Clear any live vmeta spinlock fields in copied .vroot_meta snapshots (offset 12 lock, offset 48 lock_tok)."""
    for sub in ("meta", "upper"):
        mpath = snap_dir / sub / ".vroot_meta"
        try:
            if not mpath.exists() or mpath.is_symlink() or not mpath.is_file():
                continue
            with open(mpath, "r+b") as mf:
                hdr = mf.read(56)
                if len(hdr) >= 56 and hdr[:8] == b"VRMETA3\x00":
                    mf.seek(12)
                    mf.write(b"\x00\x00\x00\x00")
                    mf.seek(48)
                    mf.write(b"\x00" * 8)
                    mf.flush()
        except OSError:
            pass


def safe_copytree(src: Path, dst: Path):
    """Copy a directory tree preserving symlinks while skipping sockets/FIFOs/ephemeral runtime files."""
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        rel = Path(root).relative_to(src)
        target_dir = dst / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        # Preserve symlinked directories
        keep_dirs = []
        for d in dirs:
            sp = Path(root) / d
            dp = target_dir / d
            if sp.is_symlink():
                if dp.exists() or dp.is_symlink():
                    dp.unlink(missing_ok=True)
                os.symlink(os.readlink(sp), dp)
            else:
                keep_dirs.append(d)
        dirs[:] = keep_dirs
        for f in files:
            sp = Path(root) / f
            dp = target_dir / f
            if _is_special_file(sp):
                continue
            if sp.is_symlink():
                if dp.exists() or dp.is_symlink():
                    dp.unlink(missing_ok=True)
                os.symlink(os.readlink(sp), dp)
            else:
                try:
                    shutil.copy2(sp, dp)
                except OSError:
                    pass


def dir_size_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for f in files:
            if f == ".wh..wh..shm":
                continue
            try:
                total += os.lstat(Path(root) / f).st_size
            except OSError:
                pass
    return total


def format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def cmd_snapshot(args):
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    act = args.snap_action

    if act in ("list", "ls"):
        snaps = []
        for d in sorted(SNAPSHOTS_DIR.iterdir()):
            mf = d / "snap.json"
            if not mf.exists():
                continue
            try:
                meta = json.loads(mf.read_text())
            except Exception:
                continue
            if args.container and meta.get("container") != args.container:
                continue
            snaps.append(meta)
        if not snaps:
            print("(no snapshots)")
            return
        print(f"{'SNAPSHOT':24s} {'CONTAINER':14s} {'IMAGE':22s} {'SIZE':10s} {'CREATED':19s} {'NOTE'}")
        for m in snaps:
            ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(m.get("created_at", 0)))
            sz = format_bytes(m.get("size_bytes", 0))
            print(f"{m['id']:24s} {m['container']:14s} {m.get('image','-'):22s} {sz:10s} {ts:19s} {m.get('note','')}")
        return

    if act in ("rm", "delete"):
        sid = args.container  # positional slot 1 holds snap_id for rm
        if not sid:
            print("vrun snapshot rm: snapshot name required", file=sys.stderr)
            sys.exit(1)
        validate_safe_name(sid, "snapshot name")
        sdir = SNAPSHOTS_DIR / sid
        if not sdir.exists():
            print(f"vrun snapshot: '{sid}' not found", file=sys.stderr)
            sys.exit(1)
        shutil.rmtree(sdir, ignore_errors=True)
        print(f"[vrun snapshot] Deleted snapshot '{sid}'")
        return

    if act == "create":
        cname = args.container
        if not cname:
            print("vrun snapshot create: container name required", file=sys.stderr)
            sys.exit(1)
        validate_safe_name(cname, "container name")
        cdir = CONTAINERS_DIR / cname
        sf = cdir / "state.json"
        if not sf.exists():
            print(f"vrun snapshot: container '{cname}' not found", file=sys.stderr)
            sys.exit(1)
        t0 = time.monotonic()
        st = json.loads(sf.read_text())
        snap_id = args.name or f"{cname}-{time.strftime('%Y%m%d-%H%M%S')}"
        validate_safe_name(snap_id, "snapshot name")
        sdir = SNAPSHOTS_DIR / snap_id
        if sdir.exists():
            shutil.rmtree(sdir, ignore_errors=True)
        sdir.mkdir(parents=True, exist_ok=True)

        # Save state.json + OverlayFS upper/ delta + container rw/
        shutil.copy2(sf, sdir / "state.json")
        if (cdir / "upper").exists():
            safe_copytree(cdir / "upper", sdir / "upper")
        if (cdir / "rw").exists():
            safe_copytree(cdir / "rw", sdir / "rw")
        if (cdir / "meta").exists() and not (cdir / "meta").is_symlink():
            safe_copytree(cdir / "meta", sdir / "meta")
        _sanitize_vmeta_snapshot_locks(sdir)

        # Save writable directory bind volumes unless --no-volumes (M-10: skip :ro binds!)
        backed_vols = []
        if not args.no_volumes:
            for idx, vol in enumerate(st.get("user_volumes") or []):
                if ":" not in vol:
                    continue
                parts = vol.split(":")
                if len(parts) >= 3 and parts[-1].lower() == "ro":
                    continue
                hp_raw, gp = parts[0], parts[1]
                hp = Path(os.path.abspath(os.path.expanduser(hp_raw)))
                if hp.is_dir() and not _is_special_file(hp):
                    vdest = sdir / "vols" / f"vol_{idx}"
                    safe_copytree(hp, vdest)
                    backed_vols.append({"idx": idx, "host_path": str(hp), "guest_path": gp})

        sz_bytes = dir_size_bytes(sdir)
        meta = {
            "id": snap_id,
            "container": cname,
            "image": st.get("image", ""),
            "created_at": time.time(),
            "was_running": pid_alive(st.get("pid", 0)),
            "volumes": backed_vols,
            "size_bytes": sz_bytes,
            "note": args.message or "",
        }
        (sdir / "snap.json").write_text(json.dumps(meta, indent=2))
        dt_ms = (time.monotonic() - t0) * 1000
        print(f"[vrun snapshot] Created '{snap_id}' from '{cname}' ({format_bytes(sz_bytes)}, {len(backed_vols)} vol(s)) in {dt_ms:.1f} ms!")
        return

    if act == "restore":
        cname = args.container
        snap_id = args.name
        if not cname or not snap_id:
            print("Usage: vrun snapshot restore <container> <snapshot_name> [--start]", file=sys.stderr)
            sys.exit(1)
        validate_safe_name(cname, "container name")
        validate_safe_name(snap_id, "snapshot name")
        sdir = SNAPSHOTS_DIR / snap_id
        mf = sdir / "snap.json"
        if not mf.exists():
            print(f"vrun snapshot: '{snap_id}' not found", file=sys.stderr)
            sys.exit(1)
        t0 = time.monotonic()
        meta = json.loads(mf.read_text())
        cdir = CONTAINERS_DIR / cname
        was_running = False
        if (cdir / "state.json").exists():
            cur_st = json.loads((cdir / "state.json").read_text())
            if pid_alive(cur_st.get("pid", 0)):
                was_running = True
                cmd_stop(argparse.Namespace(name=cname))

        cdir.mkdir(parents=True, exist_ok=True)
        # Restore state.json (preserve target container name & VNET IP if restoring to same/new name)
        snap_st = json.loads((sdir / "state.json").read_text())
        snap_st["name"] = cname
        snap_st["pid"] = 0
        # H6.2: Never inherit source container's live vgpud_pid/vgpu_dir across snapshot restore!
        snap_st.pop("vgpud_pid", None)
        snap_st.pop("vgpu_dir", None)
        if cname != meta.get("container"):
            snap_st["ip"] = alloc_vnet_ip(cname)
        _write_json_atomic(cdir / "state.json", snap_st)

        # Restore OverlayFS upper/ delta & rw/
        if (sdir / "upper").exists():
            safe_copytree(sdir / "upper", cdir / "upper")
            snap_st["upper"] = str(cdir / "upper")
        elif (cdir / "upper").exists():
            shutil.rmtree(cdir / "upper", ignore_errors=True)
        if (sdir / "rw").exists():
            safe_copytree(sdir / "rw", cdir / "rw")

        # Restore backed-up volumes (in-place if same container, isolated if restoring to a new container name)
        restored_vols = 0
        same_target = (cname == meta.get("container"))
        updated_user_vols = list(snap_st.get("user_volumes") or [])
        for vinfo in meta.get("volumes") or []:
            vidx = vinfo.get("idx", -1)
            if 0 <= vidx < len(updated_user_vols):
                vparts = updated_user_vols[vidx].split(":")
                if len(vparts) >= 3 and vparts[-1].lower() == "ro":
                    continue
            vsrc = sdir / "vols" / f"vol_{vinfo['idx']}"
            if vsrc.exists():
                if same_target:
                    hp = Path(vinfo["host_path"])
                    safe_copytree(vsrc, hp)
                else:
                    hp = cdir / "vols" / f"vol_{vinfo['idx']}"
                    safe_copytree(vsrc, hp)
                    if vinfo["idx"] < len(updated_user_vols):
                        updated_user_vols[vinfo["idx"]] = f"{hp}:{vinfo['guest_path']}"
                restored_vols += 1
        if not same_target:
            snap_st["user_volumes"] = updated_user_vols
            snap_st["volumes"] = updated_user_vols
            _write_json_atomic(cdir / "state.json", snap_st)

        dt_ms = (time.monotonic() - t0) * 1000
        print(f"[vrun snapshot] Restored '{cname}' <- '{snap_id}' ({restored_vols} vol(s)) in {dt_ms:.1f} ms!")
        if args.start or was_running:
            cmd_start(argparse.Namespace(name=cname))
        return


def cmd_clone(args):
    src_name = validate_safe_name(args.source, "source container name")
    dst_name = validate_safe_name(args.target, "target container name")
    src_dir = CONTAINERS_DIR / src_name
    src_sf = src_dir / "state.json"
    if not src_sf.exists():
        print(f"vrun clone: source container '{src_name}' not found", file=sys.stderr)
        sys.exit(1)
    dst_dir = CONTAINERS_DIR / dst_name
    if (dst_dir / "state.json").exists():
        dst_st_old = json.loads((dst_dir / "state.json").read_text())
        if pid_alive(dst_st_old.get("pid", 0)):
            print(f"vrun clone: target '{dst_name}' is already running (stop or rm it first)", file=sys.stderr)
            sys.exit(1)

    t0 = time.monotonic()
    st = json.loads(src_sf.read_text())
    dst_dir.mkdir(parents=True, exist_ok=True)

    # 1. Clone OverlayFS upper/ delta, rw/, and host-only meta/
    if (src_dir / "upper").exists():
        safe_copytree(src_dir / "upper", dst_dir / "upper")
    if (src_dir / "rw").exists():
        safe_copytree(src_dir / "rw", dst_dir / "rw")
    if (src_dir / "meta").exists() and not (src_dir / "meta").is_symlink():
        safe_copytree(src_dir / "meta", dst_dir / "meta")
        try:
            os.chmod(dst_dir / "meta", 0o700)
        except OSError:
            pass
    _sanitize_vmeta_snapshot_locks(dst_dir)

    # 2. Clone directory volumes into private dst_dir/vols/ so clone is 100% isolated from source!
    new_user_vols = []
    cloned_vol_count = 0
    for idx, vol in enumerate(st.get("user_volumes") or []):
        if ":" not in vol:
            new_user_vols.append(vol)
            continue
        hp_raw, gp = vol.split(":", 1)
        hp = Path(os.path.abspath(os.path.expanduser(hp_raw)))
        if hp.is_dir() and not _is_special_file(hp):
            vdest = dst_dir / "vols" / f"vol_{idx}"
            safe_copytree(hp, vdest)
            new_user_vols.append(f"{vdest}:{gp}")
            cloned_vol_count += 1
        else:
            new_user_vols.append(vol)

    # 3. Assign fresh VNET IP & optional new port mappings
    new_ip = args.ip or alloc_vnet_ip(dst_name)
    new_ports = args.publish if args.publish is not None else []
    new_st = dict(st)
    new_st["name"] = dst_name
    new_st["pid"] = 0
    new_st["ip"] = new_ip
    new_st["upper"] = str(dst_dir / "upper")
    new_st["meta_dir"] = str(dst_dir / "meta")
    new_st["ports"] = new_ports
    new_st["user_volumes"] = new_user_vols
    new_st["volumes"] = new_user_vols
    new_st["cloned_from"] = src_name
    new_st["started_at"] = time.time()
    new_st.pop("health", None)
    # H6.2: Strip live vgpud_pid/vgpu_dir so `vrun rm` on clone never kills source container's vgpud!
    new_st.pop("vgpud_pid", None)
    new_st.pop("vgpu_dir", None)
    (dst_dir / "state.json").write_text(json.dumps(new_st, indent=2))

    dt_ms = (time.monotonic() - t0) * 1000
    print(f"[vrun clone] Cloned '{src_name}' -> '{dst_name}' (ip={new_ip}, {cloned_vol_count} isolated vol(s)) in {dt_ms:.1f} ms!")
    if args.start:
        cmd_start(argparse.Namespace(name=dst_name))
    else:
        print(f"[vrun clone] Start anytime with: vrun start {dst_name}")


def cmd_commit(args):
    cname = validate_safe_name(args.container, "container name")
    cdir = CONTAINERS_DIR / cname
    sf = cdir / "state.json"
    if not sf.exists():
        print(f"vrun commit: container '{cname}' not found", file=sys.stderr)
        sys.exit(1)

    t0 = time.monotonic()
    st = json.loads(sf.read_text())
    src_rootfs = Path(st["rootfs"])
    if not src_rootfs.exists():
        print(f"vrun commit: base rootfs not found at {src_rootfs}", file=sys.stderr)
        sys.exit(1)

    repo, tag = parse_image_ref(args.image)
    key = image_key(repo, tag)
    img_dir = IMAGES_DIR / key
    tmp_dir = Path(tempfile.mkdtemp(prefix="vrun-commit-", dir=str(STORE_DIR)))
    try:
        new_rootfs = tmp_dir / "rootfs"
        shutil.copytree(src_rootfs, new_rootfs, symlinks=True)

        # Merge True OverlayFS upper/ delta (including .wh.* whiteouts & opaque dirs) into new OCI image!
        upper = cdir / "upper"
        if upper.exists():
            apply_upper_to_rootfs(upper, new_rootfs)
        # Backwards-compat: also merge legacy rw/ dirs if present
        rw = cdir / "rw"
        for sub, gpath in (("etc", "etc"), ("root", "root"), ("var_cache", "var/cache")):
            s = rw / sub
            if s.exists():
                safe_copytree(s, new_rootfs / gpath)

        # Merge directory volumes into image if --include-volumes is set
        if args.include_volumes:
            for vol in st.get("user_volumes") or []:
                if ":" not in vol:
                    continue
                hp_raw, gp = vol.split(":", 1)
                hp = Path(os.path.abspath(os.path.expanduser(hp_raw)))
                if hp.is_dir() and gp.startswith("/") and gp != "/":
                    safe_copytree(hp, new_rootfs / gp.lstrip("/"))

        # Load base meta config and overlay container env/workdir/cmd
        base_meta_file = src_rootfs.parent / "meta.json"
        base_cfg = {}
        if base_meta_file.exists():
            base_cfg = json.loads(base_meta_file.read_text()).get("config", {})
        new_cfg = dict(base_cfg)
        if st.get("workdir"):
            new_cfg["WorkingDir"] = st["workdir"]
        if st.get("env"):
            new_cfg["Env"] = [f"{k}={v}" for k, v in st["env"].items()]
        if args.cmd:
            new_cfg["Entrypoint"] = None
            new_cfg["Cmd"] = args.cmd

        if img_dir.exists():
            shutil.rmtree(img_dir)
        img_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(new_rootfs), str(img_dir / "rootfs"))
        meta = {
            "ref": f"{repo}:{tag}",
            "config": new_cfg,
            "built_locally": True,
            "committed_from": cname,
            "committed_at": time.time(),
        }
        (img_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        dt_ms = (time.monotonic() - t0) * 1000
        print(f"[vrun commit] Committed container '{cname}' -> image '{repo}:{tag}' in {dt_ms:.1f} ms!")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def parse_cpuset(spec: str):
    """Parse CPU affinity spec like '0-3', '4-7', or '0,2,4-5' into a set of ints."""
    cpus: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.update(range(int(lo), int(hi) + 1))
        else:
            cpus.add(int(part))
    return cpus


def collect_container_proc_stats(root_pid: int):
    """Aggregate RSS (KB), CPU jiffies, process count, and thread count for container process group/tree."""
    if not pid_alive(root_pid):
        return None
    pids = set()
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            p = int(entry)
            try:
                stat_txt = Path(f"/proc/{p}/stat").read_text()
                rparen = stat_txt.rfind(")")
                fields = stat_txt[rparen + 2:].split()
                ppid = int(fields[1])
                pgrp = int(fields[2])
                if p == root_pid or pgrp == root_pid or ppid == root_pid:
                    pids.add(p)
            except OSError:
                continue
    except OSError:
        pids.add(root_pid)
    if not pids:
        pids.add(root_pid)

    rss_kb = 0
    jiffies = 0
    threads = 0
    for p in pids:
        try:
            stat_txt = Path(f"/proc/{p}/stat").read_text()
            rparen = stat_txt.rfind(")")
            fields = stat_txt[rparen + 2:].split()
            jiffies += int(fields[11]) + int(fields[12])  # utime + stime
            threads += int(fields[17])
        except Exception:
            pass
        try:
            for line in Path(f"/proc/{p}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss_kb += int(line.split()[1])
                    break
        except Exception:
            pass
    return {"procs": len(pids), "threads": threads, "rss_kb": rss_kb, "jiffies": jiffies}


def cmd_top(args):
    """Show live CPU%, RSS RAM, threads, CPU affinity, and OverlayFS delta of running containers."""
    CONTAINERS_DIR.mkdir(parents=True, exist_ok=True)
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"]) if hasattr(os, "sysconf") else 100
    running = []
    for d in sorted(CONTAINERS_DIR.iterdir()):
        sf = d / "state.json"
        if not sf.exists():
            continue
        try:
            st = json.loads(sf.read_text())
        except Exception:
            continue
        if pid_alive(st.get("pid", 0)):
            running.append((d, st))
    if not running:
        print("(no running containers)")
        return

    s1 = {}
    t1 = time.monotonic()
    for _d, st in running:
        s1[st["name"]] = collect_container_proc_stats(st["pid"])
    time.sleep(0.35)
    t2 = time.monotonic()
    dt = max(t2 - t1, 0.05)

    print(f"{'NAME':14s} {'PID':7s} {'CPU%':6s} {'MEM (RSS)':14s} {'PROCS/THR':9s} {'CORES':7s} {'RESTART':10s} {'UPPER'}")
    for d, st in running:
        st2 = collect_container_proc_stats(st["pid"])
        st1 = s1.get(st["name"])
        if not st2:
            continue
        dj = max(0, st2["jiffies"] - (st1["jiffies"] if st1 else st2["jiffies"]))
        cpu_pct = (dj / clk_tck) / dt * 100.0
        rss_mb = st2["rss_kb"] / 1024.0
        lim = st.get("mem_limit_mb") or 0
        mem_str = f"{rss_mb:.1f}/{lim}M" if lim else f"{rss_mb:.1f} MB"
        up_sz = format_bytes(dir_size_bytes(d / "upper")) if (d / "upper").exists() else "-"
        pt = f"{st2['procs']}/{st2['threads']}"
        print(f"{st['name']:14s} {str(st['pid']):7s} {cpu_pct:5.1f}% {mem_str:14s} {pt:9s} {(st.get('cores') or 'all'):7s} {(st.get('restart') or 'no'):10s} {up_sz}")


def cmd_strace(args):
    """Built-in non-root syscall tracer using vroot --trace (no ptrace/root required!)."""
    target = args.target
    if (CONTAINERS_DIR / target / "state.json").exists():
        exec_ns = argparse.Namespace(name=target, workdir=args.workdir, debug=False, trace=True, cmd=args.cmd)
        cmd_exec(exec_ns)
    else:
        run_ns = argparse.Namespace(
            image=target, name=None, ip=None, publish=[], volume=[], env=[], label=[],
            workdir=args.workdir, entrypoint=None, cmd=args.cmd, detach=False,
            debug=False, trace=True, cores=None, restart="no", mem=0, gui=False,
        )
        cmd_run(run_ns)


def _doctor_sanitize_text(val, max_len=64):
    """Strip PII (paths, usernames, UID tokens) and control characters from diagnostic strings."""
    if val is None:
        return ""
    s = str(val)
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s).strip()
    if not s:
        return ""
    sensitive = []
    for p in (BASE_DIR, STORE_DIR):
        ps = str(p)
        if ps and len(ps) > 3:
            sensitive.append(ps)
    for env_k in ("HOME", "VROOT_STORE_DIR"):
        ev = os.environ.get(env_k, "")
        if ev and len(ev) > 3:
            sensitive.append(ev)
    try:
        hs = str(Path.home())
        if hs and len(hs) > 3:
            sensitive.append(hs)
    except Exception:
        pass
    for tok in sorted(set(sensitive), key=len, reverse=True):
        s = s.replace(tok, "<redacted>")
    user_tokens = set()
    for uk in ("USER", "LOGNAME"):
        uv = os.environ.get(uk, "")
        if uv:
            user_tokens.add(uv)
    try:
        user_tokens.add(getpass.getuser())
    except Exception:
        pass
    for uv in sorted(user_tokens, key=len, reverse=True):
        if len(uv) >= 3 and uv not in ("root", "shell", "user", "app", "bin", "sys"):
            s = re.sub(r"(?<![A-Za-z0-9])" + re.escape(uv) + r"(?![A-Za-z0-9])", "<user>", s)
    s = re.sub(r"(?<![A-Za-z0-9])u\d+_a\d+(?![A-Za-z0-9])", "app_uid", s)
    s = re.sub(r"/data/(?:data|user/\d+)/[^\s,;:\"']+", "<app_dir>", s)
    s = re.sub(r"/home/[^\s,;:\"']+", "<home_dir>", s)
    if len(s) > max_len:
        s = s[: max(1, max_len - 3)] + "..."
    return s


def _doctor_getprop(prop):
    gp = "/system/bin/getprop"
    if not os.path.exists(gp):
        return ""
    try:
        r = subprocess.run([gp, prop], capture_output=True, text=True, timeout=2)
        if r.returncode == 0:
            return _doctor_sanitize_text(r.stdout.strip(), 48)
    except Exception:
        pass
    return ""


def _doctor_inspect_elf(path, host_page_size=4096):
    """Parse ELF64 PT_LOAD alignment purely in Python without external readelf."""
    p = Path(path)
    info = {
        "name": p.name,
        "exists": p.exists(),
        "executable": os.access(p, os.X_OK) if p.exists() else False,
        "size": 0,
        "align": 0,
        "ok_16k": False,
        "ok_host_page": False,
    }
    if not p.exists():
        return info
    try:
        st = p.stat()
        info["size"] = int(st.st_size)
        with p.open("rb") as f:
            ehdr = f.read(64)
            if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF" or ehdr[4] != 2:
                return info
            e_phoff, = struct.unpack_from("<Q", ehdr, 32)
            e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
            if e_phentsize < 56 or e_phnum == 0 or e_phnum > 128:
                return info
            f.seek(e_phoff)
            aligns = []
            for _ in range(e_phnum):
                ph = f.read(e_phentsize)
                if len(ph) < 56:
                    break
                p_type, = struct.unpack_from("<I", ph, 0)
                if p_type == 1:  # PT_LOAD
                    p_align, = struct.unpack_from("<Q", ph, 48)
                    aligns.append(int(p_align))
            if aligns:
                min_a = min(aligns)
                info["align"] = min_a
                info["ok_16k"] = (min_a >= 16384)
                info["ok_host_page"] = (min_a >= int(host_page_size))
    except Exception:
        pass
    return info


def _doctor_probe_copy_file_range(probe_dir):
    """Safely test raw syscall __NR_copy_file_range (285 on aarch64) via temp file."""
    import ctypes
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        payload = b"vroot_cfr_probe_"
        with tempfile.TemporaryDirectory(prefix="vdoc-cfr-", dir=str(probe_dir)) as td:
            sp = Path(td) / "a.bin"
            dp = Path(td) / "b.bin"
            sp.write_bytes(payload)
            sfd = os.open(str(sp), os.O_RDONLY)
            dfd = os.open(str(dp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                r = libc.syscall(285, sfd, 0, dfd, 0, len(payload), 0)
                err = ctypes.get_errno() if r < 0 else 0
            finally:
                os.close(dfd)
                os.close(sfd)
            ok = (r == len(payload) and dp.read_bytes() == payload)
            return {"supported": bool(ok), "errno": int(err)}
    except Exception as e:
        return {"supported": False, "errno": -1, "error": _doctor_sanitize_text(e, 32)}


def _doctor_probe_env():
    """Collect safe, non-PII host environment, SELinux, context, PPK, EXEC, and GPU status."""
    import platform
    import mmap

    krel = os.uname().release if hasattr(os, "uname") else platform.release()
    arch = platform.machine() or "unknown"
    try:
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
    except Exception:
        page_size = 4096

    is_android = os.path.exists("/system/bin/getprop") or ("ANDROID_ROOT" in os.environ)
    android_rel = _doctor_getprop("ro.build.version.release") if is_android else ""
    api_s = _doctor_getprop("ro.build.version.sdk") if is_android else ""
    api_level = int(api_s) if api_s.isdigit() else 0
    model = _doctor_getprop("ro.product.model") if is_android else ""
    soc_plat = _doctor_getprop("ro.board.platform") if is_android else ""
    soc_hw = _doctor_getprop("ro.hardware") if is_android else ""
    soc = "/".join(x for x in (soc_plat, soc_hw) if x)
    vk_prop = _doctor_getprop("ro.hardware.vulkan") if is_android else ""
    egl_prop = _doctor_getprop("ro.hardware.egl") if is_android else ""

    # SELinux status without failing on restricted denials
    selinux = "Unknown"
    enf_p = Path("/sys/fs/selinux/enforce")
    try:
        if enf_p.exists():
            raw = enf_p.read_text(errors="replace").strip()
            if raw == "1":
                selinux = "Enforcing"
            elif raw == "0":
                selinux = "Permissive"
        elif not Path("/sys/fs/selinux").exists():
            selinux = "Disabled"
    except Exception:
        pass
    if selinux == "Unknown":
        ge = shutil.which("getenforce")
        if ge:
            try:
                gr = subprocess.run([ge], capture_output=True, text=True, timeout=2)
                val = gr.stdout.strip()
                if gr.returncode == 0 and val:
                    selinux = _doctor_sanitize_text(val, 24)
            except Exception:
                pass

    # Runtime context classification (never print raw app UID / u0_a...)
    uid = os.getuid()
    attr_cur = ""
    try:
        attr_cur = Path("/proc/self/attr/current").read_text(errors="replace").strip("\x00\n ")
    except Exception:
        pass
    if uid == 0:
        runtime_ctx = "root"
    elif uid == 2000 or ":shell:" in attr_cur:
        runtime_ctx = "shell (UID 2000)"
    elif is_android or ":untrusted_app" in attr_cur:
        runtime_ctx = "untrusted_app"
    else:
        runtime_ctx = "linux-user"

    # Android PPK check
    if not is_android:
        ppk_status = "UNSUPPORTED"
        ppk_detail = "N/A (non-Android host)"
    elif api_level >= 31:
        ppk_ovr = _doctor_getprop("persist.sys.fflag.override.settings_enable_monitor_phantom_procs").lower()
        if ppk_ovr == "false":
            ppk_status = "PASS"
            ppk_detail = f"API {api_level}: PPK monitoring disabled in Dev Options"
        else:
            ppk_status = "FALLBACK"
            ppk_detail = f"API {api_level}: PPK active (>32 bg procs risk; DevOpts disable optional)"
    elif api_level > 0:
        ppk_status = "PASS"
        ppk_detail = f"Android {android_rel or api_level} (<12, no PPK)"
    else:
        ppk_status = "FALLBACK"
        ppk_detail = "Android SDK prop unreadable"

    # Anonymous RW->RX / PROT_EXEC compatibility check
    try:
        mm = mmap.mmap(-1, page_size, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        mm.close()
        exec_status = "PASS"
        exec_detail = "PROT_EXEC allowed (targetSdk<=28 compat)"
    except OSError as e:
        exec_status = "FAIL"
        exec_detail = f"PROT_EXEC blocked ({_doctor_sanitize_text(e, 32)})"

    # Safe GPU / Vulkan ICD summary (no raw /data/data paths)
    kgsl = os.path.exists("/dev/kgsl-3d0")
    kgsl_rw = kgsl and os.access("/dev/kgsl-3d0", os.R_OK | os.W_OK)
    mali = os.path.exists("/dev/mali0")
    pvr = os.path.exists("/dev/pvr_sync") or os.path.exists("/dev/pvrsrvkm")
    dri = os.path.exists("/dev/dri/renderD128")
    sys_vk = os.path.exists("/system/lib64/libvulkan.so") or os.path.exists("/usr/lib/libvulkan.so.1")
    turnip = os.path.exists("/data/data/com.termux/files/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json")
    vgpud_ok = (BASE_DIR / "vgpud").exists() and os.access(BASE_DIR / "vgpud", os.X_OK)
    gpu_parts = []
    if kgsl_rw:
        gpu_parts.append("/dev/kgsl-3d0 (RW)")
    elif kgsl:
        gpu_parts.append("/dev/kgsl-3d0 (RO)")
    if mali:
        gpu_parts.append("/dev/mali0")
    if pvr:
        gpu_parts.append("PowerVR")
    if dri:
        gpu_parts.append("renderD128")
    hw_vk = vk_prop or egl_prop
    if hw_vk:
        gpu_parts.append(hw_vk)
    if turnip:
        gpu_parts.append("turnip-icd")
    elif sys_vk:
        gpu_parts.append("libvulkan.so")
    if vgpud_ok:
        gpu_parts.append("vgpud")
    if (kgsl_rw or ((mali or pvr or dri or sys_vk) and hw_vk)) and vgpud_ok:
        gpu_status = "PASS"
    elif gpu_parts:
        gpu_status = "FALLBACK"
    else:
        gpu_status = "UNSUPPORTED"
    gpu_detail = ", ".join(gpu_parts) if gpu_parts else "none detected"

    return {
        "is_android": is_android,
        "android_release": android_rel or ("linux" if not is_android else "unknown"),
        "api_level": api_level,
        "model": model or ("linux-host" if not is_android else "unknown"),
        "soc": soc or "unknown",
        "kernel_release": _doctor_sanitize_text(krel, 48),
        "arch": _doctor_sanitize_text(arch, 16),
        "page_size": page_size,
        "selinux": selinux,
        "runtime_context": runtime_ctx,
        "ppk_status": ppk_status,
        "ppk_detail": ppk_detail,
        "exec_status": exec_status,
        "exec_detail": exec_detail,
        "gpu_status": gpu_status,
        "gpu_detail": gpu_detail,
    }


def _doctor_probe_binaries(page_size):
    names = ("vroot", "vgpud", "vwake", "libvulkan_vroot.so")
    bins = {}
    missing = []
    misaligned = []
    for nm in names:
        bi = _doctor_inspect_elf(BASE_DIR / nm, page_size)
        bins[nm] = bi
        if not bi["exists"]:
            missing.append(nm)
        elif not bi["ok_host_page"] or (page_size >= 16384 and not bi["ok_16k"]):
            misaligned.append(nm)
    if missing:
        status = "FAIL"
        detail = f"missing: {', '.join(missing)}"
    elif misaligned:
        status = "FAIL"
        detail = f"page align <{page_size // 1024}K: {', '.join(misaligned)}"
    elif any(not bins[nm]["ok_16k"] for nm in names):
        status = "FALLBACK"
        detail = "4/4 present (4K align only; rebuild for 16K)"
    else:
        status = "PASS"
        detail = "4/4 present (16K ELF aligned)"
    return {"status": status, "detail": detail, "items": bins}


def _doctor_probe_kernel(probe_dir):
    res = {
        "probe_ok": False,
        "raw": {},
        "cfr": _doctor_probe_copy_file_range(probe_dir),
        "core_status": "FAIL",
        "core_detail": "vroot --probe-kernel unavailable",
        "sandbox_status": "UNSUPPORTED",
        "sandbox_detail": "NONE",
    }
    if not (VROOT_BIN.exists() and os.access(VROOT_BIN, os.X_OK)):
        res["core_detail"] = "vroot binary missing"
        return res
    try:
        pr = subprocess.run([str(VROOT_BIN), "--probe-kernel"], capture_output=True, text=True, timeout=5)
        kp = json.loads(pr.stdout.strip()) if pr.returncode == 0 and pr.stdout.strip() else {}
        if kp:
            res["probe_ok"] = True
            res["raw"] = kp
            core_ok = bool(kp.get("trap") and kp.get("memfd"))
            psz_kb = int(kp.get("page_size", 4096)) // 1024
            cfr_v = 1 if res["cfr"].get("supported") else 0
            res["core_status"] = "PASS" if core_ok else "FAIL"
            res["core_detail"] = (
                f"page={psz_kb}K seccomp={kp.get('trap', 0)} memfd={kp.get('memfd', 0)} "
                f"statx={kp.get('statx', 0)} faccessat2={kp.get('faccessat2', 0)} cfr={cfr_v}"
            )
            unotif_ok = bool(kp.get("user_notif") and kp.get("pidfd_open") and kp.get("pidfd_getfd") and kp.get("addfd"))
            ptrace_ok = bool(kp.get("ptrace_seccomp"))
            if unotif_ok:
                res["sandbox_status"] = "PASS"
                res["sandbox_detail"] = (
                    f"USER_NOTIF+ADDFD(send={kp.get('addfd_send', 0)})+pidfd_getfd ready "
                    f"(ptrace={kp.get('ptrace_seccomp', 0)})"
                )
            elif ptrace_ok:
                res["sandbox_status"] = "FALLBACK"
                res["sandbox_detail"] = (
                    f"SECCOMP_RET_TRACE+PTRACE_SEIZE ready (unotif={kp.get('user_notif', 0)} "
                    f"pidfd_getfd={kp.get('pidfd_getfd', 0)} addfd={kp.get('addfd', 0)})"
                )
            else:
                res["sandbox_status"] = "UNSUPPORTED"
                res["sandbox_detail"] = (
                    f"NONE (unotif={kp.get('user_notif', 0)} pidfd_getfd={kp.get('pidfd_getfd', 0)} "
                    f"addfd={kp.get('addfd', 0)} ptrace=0) — use --hardened/Fast Mode"
                )
        else:
            res["core_detail"] = f"probe exited rc={pr.returncode}"
    except Exception as e:
        res["core_detail"] = _doctor_sanitize_text(e, 48)
    return res


def _a64_movz(rd, imm16):
    return 0xD2800000 | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def _a64_movn(rd, imm16):
    return 0x92800000 | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def _a64_mov(rd, rm):
    return 0xAA0003E0 | ((rm & 31) << 16) | (rd & 31)


def _a64_adr(rd, byte_off):
    immlo = byte_off & 3
    immhi = (byte_off >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 31)


def _a64_b_cond(cond, byte_off):
    return 0x54000000 | (((byte_off >> 2) & 0x7FFFF) << 5) | (cond & 15)


def _a64_cbz(rn, byte_off):
    return 0xB4000000 | (((byte_off >> 2) & 0x7FFFF) << 5) | (rn & 31)


def _a64_cbnz(rn, byte_off):
    return 0xB5000000 | (((byte_off >> 2) & 0x7FFFF) << 5) | (rn & 31)


def _a64_wrap_elf64_dyn(code_words, tail_bytes):
    """Build a minimal 64K-aligned static AArch64 ET_DYN ELF64 binary without a compiler."""
    eh_sz, ph_sz = 64, 56
    hdr_sz = eh_sz + ph_sz  # 120 bytes (4-byte aligned)
    code_bytes = b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in code_words)
    payload = code_bytes + tail_bytes
    total_sz = hdr_sz + len(payload)
    eh = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,          # ET_DYN (PIE)
        183,        # EM_AARCH64
        1,
        hdr_sz,     # e_entry
        eh_sz,      # e_phoff
        0,          # e_shoff
        0,
        eh_sz,
        ph_sz,
        1,          # e_phnum
        0, 0, 0,
    )
    ph = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        0,          # p_offset
        0,          # p_vaddr
        0,          # p_paddr
        total_sz,   # p_filesz
        total_sz,   # p_memsz
        0x10000,    # 64K alignment (4K/16K/64K safe)
    )
    return eh + ph + payload


def _build_smoke_ovl_elf():
    """Freestanding ELF: append 'OK\\n' to /lower.txt, assert getpid()==1, exit 0."""
    tail = b"/lower.txt\x00OK\n\x00"
    insns = []
    patches = []

    def emit(w):
        insns.append(w)

    def adr_lbl(rd, label):
        patches.append(("adr", len(insns), rd, label))
        emit(0)

    def bcond_lbl(cond, label):
        patches.append(("bcond", len(insns), cond, label))
        emit(0)

    labels = {}
    # openat(AT_FDCWD=-100, "/lower.txt", O_RDWR|O_APPEND=0x402, 0)
    emit(_a64_movn(0, 99))
    adr_lbl(1, "str_path")
    emit(_a64_movz(2, 0x0402))
    emit(_a64_movz(3, 0))
    emit(_a64_movz(8, 56))
    emit(0xD4000001)  # svc #0
    emit(0xF100001F)  # cmp x0, #0
    bcond_lbl(11, "fail_open")  # b.lt
    emit(_a64_mov(19, 0))

    # write(x19, "OK\n", 3)
    emit(_a64_mov(0, 19))
    adr_lbl(1, "str_ok")
    emit(_a64_movz(2, 3))
    emit(_a64_movz(8, 64))
    emit(0xD4000001)
    emit(0xF1000C1F)  # cmp x0, #3
    bcond_lbl(1, "fail_write")  # b.ne

    # close(x19)
    emit(_a64_mov(0, 19))
    emit(_a64_movz(8, 57))
    emit(0xD4000001)
    emit(0xF100001F)  # cmp x0, #0
    bcond_lbl(11, "fail_close")

    # getpid() == 1
    emit(_a64_movz(8, 172))
    emit(0xD4000001)
    emit(0xF100041F)  # cmp x0, #1
    bcond_lbl(1, "fail_pid")  # b.ne

    emit(_a64_movz(0, 0))
    emit(_a64_movz(8, 94))
    emit(0xD4000001)

    for lbl, rc in (("fail_open", 10), ("fail_write", 11), ("fail_close", 12), ("fail_pid", 13)):
        labels[lbl] = len(insns) * 4
        emit(_a64_movz(0, rc))
        emit(_a64_movz(8, 94))
        emit(0xD4000001)

    code_sz = len(insns) * 4
    labels["str_path"] = code_sz
    labels["str_ok"] = code_sz + len(b"/lower.txt\x00")
    for kind, idx, arg, lbl in patches:
        off = labels[lbl] - (idx * 4)
        insns[idx] = _a64_adr(arg, off) if kind == "adr" else _a64_b_cond(arg, off)
    return _a64_wrap_elf64_dyn(insns, tail)


def _build_smoke_ckpt_elf():
    """Freestanding ELF: create /ready, poll /go via newfstatat+nanosleep, write /done='RESURRECTED\\n'."""
    ts_bytes = struct.pack("<QQ", 0, 5_000_000)  # 5ms (no svc #0 pattern)
    str_ready = b"/ready\x00"
    str_go = b"/go\x00"
    str_done = b"/done\x00"
    str_msg = b"RESURRECTED\n"
    tail = ts_bytes + str_ready + str_go + str_done + str_msg

    insns = []
    patches = []
    labels = {}

    def emit(w):
        insns.append(w)

    def adr_lbl(rd, label):
        patches.append(("adr", len(insns), rd, label))
        emit(0)

    def br_lbl(kind, arg, label):
        patches.append((kind, len(insns), arg, label))
        emit(0)

    # sub sp, sp, #160 (stack room for struct stat)
    emit(0xD10283FF)
    # openat(-100, "/ready", 0x241, 0x1a4)
    emit(_a64_movn(0, 99))
    adr_lbl(1, "str_ready")
    emit(_a64_movz(2, 0x0241))
    emit(_a64_movz(3, 0x01A4))
    emit(_a64_movz(8, 56))
    emit(0xD4000001)
    emit(0xF100001F)
    br_lbl("bcond", 11, "fail_ready")
    emit(_a64_movz(8, 57))  # close(x0)
    emit(0xD4000001)

    emit(_a64_movz(19, 1000))  # 1000 * 5ms = 5s failsafe
    labels["loop"] = len(insns) * 4
    emit(_a64_movn(0, 99))
    adr_lbl(1, "str_go")
    emit(0x910003E2)  # mov x2, sp
    emit(_a64_movz(3, 0))
    emit(_a64_movz(8, 79))  # __NR_newfstatat
    emit(0xD4000001)
    br_lbl("cbz", 0, "done_wait")
    adr_lbl(0, "ts")
    emit(_a64_movz(1, 0))
    emit(_a64_movz(8, 101))  # __NR_nanosleep
    emit(0xD4000001)
    emit(0xD1000673)  # sub x19, x19, #1
    br_lbl("cbnz", 19, "loop")

    # Timeout -> exit 21
    emit(_a64_movz(0, 21))
    emit(_a64_movz(8, 94))
    emit(0xD4000001)

    labels["done_wait"] = len(insns) * 4
    emit(_a64_movn(0, 99))
    adr_lbl(1, "str_done")
    emit(_a64_movz(2, 0x0241))
    emit(_a64_movz(3, 0x01A4))
    emit(_a64_movz(8, 56))
    emit(0xD4000001)
    emit(0xF100001F)
    br_lbl("bcond", 11, "fail_done")
    emit(_a64_mov(20, 0))

    emit(_a64_mov(0, 20))
    adr_lbl(1, "str_msg")
    emit(_a64_movz(2, 12))
    emit(_a64_movz(8, 64))
    emit(0xD4000001)
    emit(0xF100301F)  # cmp x0, #12
    br_lbl("bcond", 1, "fail_write")

    emit(_a64_mov(0, 20))
    emit(_a64_movz(8, 57))
    emit(0xD4000001)
    emit(_a64_movz(0, 0))
    emit(_a64_movz(8, 94))
    emit(0xD4000001)

    for lbl, rc in (("fail_ready", 20), ("fail_done", 22), ("fail_write", 23)):
        labels[lbl] = len(insns) * 4
        emit(_a64_movz(0, rc))
        emit(_a64_movz(8, 94))
        emit(0xD4000001)

    code_sz = len(insns) * 4
    labels["ts"] = code_sz
    labels["str_ready"] = code_sz + len(ts_bytes)
    labels["str_go"] = labels["str_ready"] + len(str_ready)
    labels["str_done"] = labels["str_go"] + len(str_go)
    labels["str_msg"] = labels["str_done"] + len(str_done)
    for kind, idx, arg, lbl in patches:
        off = labels[lbl] - (idx * 4)
        if kind == "adr":
            insns[idx] = _a64_adr(arg, off)
        elif kind == "bcond":
            insns[idx] = _a64_b_cond(arg, off)
        elif kind == "cbz":
            insns[idx] = _a64_cbz(arg, off)
        elif kind == "cbnz":
            insns[idx] = _a64_cbnz(arg, off)
    return _a64_wrap_elf64_dyn(insns, tail)


def _doctor_kill_proc(p):
    if p is None:
        return
    try:
        pg = os.getpgid(p.pid)
    except OSError:
        pg = p.pid
    if p.poll() is None:
        try:
            os.kill(p.pid, signal.SIGTERM)
            p.wait(timeout=1.0)
        except Exception:
            pass
    try:
        os.killpg(pg, signal.SIGKILL)
    except OSError:
        pass
    if p.poll() is None:
        try:
            p.kill()
        except OSError:
            pass
        try:
            p.wait(timeout=2)
        except Exception:
            pass


def _doctor_run_smoke(env_info, kernel_info, binaries_info):
    """Run zero-download, zero-compiler smoke checks (<15s total) inside auto-cleaned temp dirs."""
    smoke = {
        "fast_mode": {"status": "UNSUPPORTED", "detail": "skipped"},
        "overlayfs_copy_up": {"status": "UNSUPPORTED", "detail": "skipped"},
        "sandbox_strict": {"status": "UNSUPPORTED", "detail": "skipped"},
        "mini_criu": {"status": "UNSUPPORTED", "detail": "skipped"},
    }
    if env_info.get("arch") not in ("aarch64", "arm64"):
        for k in smoke:
            smoke[k]["detail"] = f"arch={env_info.get('arch')} (requires aarch64)"
        return smoke
    vroot_bi = binaries_info.get("items", {}).get("vroot", {})
    if not (vroot_bi.get("exists") and vroot_bi.get("executable")):
        for k in smoke:
            smoke[k] = {"status": "FAIL", "detail": "vroot binary missing or not executable"}
        return smoke
    if kernel_info.get("core_status") != "PASS":
        for k in smoke:
            smoke[k] = {"status": "UNSUPPORTED", "detail": "kernel seccomp/memfd unavailable"}
        return smoke

    base_tmp = STORE_DIR if (STORE_DIR.exists() and os.access(STORE_DIR, os.W_OK)) else Path(tempfile.gettempdir())
    with tempfile.TemporaryDirectory(prefix="vdoc-smoke-", dir=str(base_tmp)) as td_s:
        td = Path(td_s)
        rf = td / "rootfs"
        rf.mkdir()
        (rf / "lower.txt").write_bytes(b"LOWER\n")
        ovl_bin = rf / "smoke_ovl"
        ovl_bin.write_bytes(_build_smoke_ovl_elf())
        os.chmod(ovl_bin, 0o755)
        ckpt_bin = rf / "smoke_ckpt"
        ckpt_bin.write_bytes(_build_smoke_ckpt_elf())
        os.chmod(ckpt_bin, 0o755)

        # 1. Fast Mode + OverlayFS Copy-Up
        up1 = td / "up_fast"
        md1 = td / "md_fast"
        up1.mkdir(); md1.mkdir()
        try:
            t0 = time.monotonic()
            r = subprocess.run(
                [str(VROOT_BIN), "--pid1", "--upper", str(up1), "--meta-dir", str(md1), str(rf), "/smoke_ovl"],
                capture_output=True, text=True, timeout=6,
            )
            dt_ms = (time.monotonic() - t0) * 1000.0
            lower_ok = (rf / "lower.txt").read_bytes() == b"LOWER\n"
            up_ok = (up1 / "lower.txt").exists() and (up1 / "lower.txt").read_bytes() == b"LOWER\nOK\n"
            if r.returncode == 0 and lower_ok and up_ok:
                smoke["fast_mode"] = {"status": "PASS", "detail": f"PID1 ELF ok ({dt_ms:.1f} ms)"}
                smoke["overlayfs_copy_up"] = {"status": "PASS", "detail": "copy-up + lower RO intact"}
            else:
                smoke["fast_mode"] = {"status": "FAIL", "detail": f"rc={r.returncode}"}
                smoke["overlayfs_copy_up"] = {"status": "FAIL", "detail": f"lower_ok={lower_ok} up_ok={up_ok}"}
        except Exception as e:
            smoke["fast_mode"] = {"status": "FAIL", "detail": _doctor_sanitize_text(e, 48)}
            smoke["overlayfs_copy_up"] = {"status": "FAIL", "detail": "smoke aborted"}

        # 2. --sandbox-strict (prefer USER_NOTIF, auto-test ptrace fallback if unsupported)
        sbx_st = kernel_info.get("sandbox_status")
        if sbx_st in ("PASS", "FALLBACK"):
            backend = "unotif" if sbx_st == "PASS" else "ptrace"
            up2 = td / "up_sbx"
            md2 = td / "md_sbx"
            up2.mkdir(); md2.mkdir()
            env2 = dict(os.environ)
            env2["VROOT_SANDBOX_BACKEND"] = backend
            try:
                t0 = time.monotonic()
                r2 = subprocess.run(
                    [str(VROOT_BIN), "--sandbox-strict", "--pid1", "--upper", str(up2),
                     "--meta-dir", str(md2), str(rf), "/smoke_ovl"],
                    env=env2, capture_output=True, text=True, timeout=8,
                )
                dt_ms = (time.monotonic() - t0) * 1000.0
                up2_ok = (up2 / "lower.txt").exists() and (up2 / "lower.txt").read_bytes() == b"LOWER\nOK\n"
                if r2.returncode == 0 and up2_ok:
                    st_lbl = "PASS" if backend == "unotif" else "FALLBACK"
                    smoke["sandbox_strict"] = {"status": st_lbl, "detail": f"{backend} strict ok ({dt_ms:.1f} ms)"}
                else:
                    smoke["sandbox_strict"] = {"status": "FAIL", "detail": f"{backend} rc={r2.returncode}"}
            except Exception as e:
                smoke["sandbox_strict"] = {"status": "FAIL", "detail": f"{backend}: {_doctor_sanitize_text(e, 36)}"}
        else:
            smoke["sandbox_strict"] = {"status": "UNSUPPORTED", "detail": "no USER_NOTIF/ptrace backend"}

        # 3. Mini-CRIU v6 checkpoint -> restore smoke
        up3 = td / "up_ckpt"
        md3 = td / "md_ckpt"
        up3.mkdir(); md3.mkdir()
        ctl = td / "ckpt.ctl"
        done_ctl = td / "ckpt.ctl.done"
        img = td / "smoke.ckpt"
        p0 = None
        rp = None
        try:
            t0 = time.monotonic()
            p0 = subprocess.Popen(
                [str(VROOT_BIN), "--pid1", "--upper", str(up3), "--meta-dir", str(md3),
                 "--ckpt-ctl", str(ctl), str(rf), "/smoke_ckpt"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
            )
            dl = time.monotonic() + 2.5
            ready = False
            while time.monotonic() < dl:
                if (up3 / "ready").exists():
                    ready = True
                    break
                if p0.poll() is not None:
                    break
                time.sleep(0.01)
            if not ready:
                smoke["mini_criu"] = {"status": "FAIL", "detail": f"guest ready timeout (rc={p0.poll()})"}
            else:
                ckpt_status = ""
                for _ in range(15):
                    done_ctl.unlink(missing_ok=True)
                    ctl.write_text(str(img) + "\n", encoding="utf-8")
                    os.kill(p0.pid, 63)
                    dl2 = time.monotonic() + 1.5
                    while time.monotonic() < dl2:
                        if done_ctl.exists():
                            txt = done_ctl.read_text(encoding="utf-8").strip()
                            if txt:
                                ckpt_status = txt
                                break
                        time.sleep(0.01)
                    if ckpt_status.startswith("OK"):
                        break
                    if ckpt_status.startswith("RETRY"):
                        time.sleep(0.01)
                        continue
                    break
                _doctor_kill_proc(p0)
                p0 = None
                if not ckpt_status.startswith("OK") or not img.exists():
                    smoke["mini_criu"] = {"status": "FAIL", "detail": f"dump {_doctor_sanitize_text(ckpt_status or 'timeout', 32)}"}
                else:
                    (up3 / "go").write_text("1\n", encoding="utf-8")
                    r_rc = None
                    for _ in range(6):
                        rp = subprocess.Popen(
                            [str(VROOT_BIN), "--restore", str(img), "--pid1",
                             "--upper", str(up3), "--meta-dir", str(md3), str(rf)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                        )
                        rp.wait(timeout=3.5)
                        r_rc = rp.returncode
                        if r_rc == 75:
                            rp = None
                            continue
                        break
                    dt_ms = (time.monotonic() - t0) * 1000.0
                    done_ok = (up3 / "done").exists() and (up3 / "done").read_bytes() == b"RESURRECTED\n"
                    if r_rc == 0 and done_ok:
                        smoke["mini_criu"] = {"status": "PASS", "detail": f"v6 checkpoint/restore ok ({dt_ms:.1f} ms)"}
                    else:
                        smoke["mini_criu"] = {"status": "FAIL", "detail": f"restore rc={r_rc} done_ok={done_ok}"}
        except Exception as e:
            smoke["mini_criu"] = {"status": "FAIL", "detail": _doctor_sanitize_text(e, 48)}
        finally:
            _doctor_kill_proc(p0)
            _doctor_kill_proc(rp)
    return smoke


def _doctor_build_recommendations(env_info, binaries_info, kernel_info, smoke_info):
    recs = []
    if kernel_info.get("sandbox_status") == "FALLBACK":
        recs.append("Kernel lacks USER_NOTIF+ADDFD; --sandbox auto-falls back to ptrace (optional: VROOT_SANDBOX_BACKEND=ptrace)")
    elif kernel_info.get("sandbox_status") == "UNSUPPORTED":
        recs.append("No kernel --sandbox backend; use --hardened / Fast Mode")
    if binaries_info.get("status") != "PASS":
        recs.append("Rebuild missing/4K binaries via 'make all' for 16K page compatibility")
    if env_info.get("exec_status") == "FAIL":
        recs.append("PROT_EXEC blocked; use Termux F-Droid/GitHub build (targetSdk<=28)")
    if env_info.get("ppk_status") == "FALLBACK":
        recs.append("Dev Options -> disable child process restrictions if bg containers >32 procs")
    if smoke_info.get("mini_criu", {}).get("status") == "FAIL" and kernel_info.get("core_status") == "PASS":
        recs.append("Mini-CRIU smoke failed; re-run with VROOT_DEBUG=1 if persistent")
    return recs


def collect_doctor_report():
    """Collect structured non-PII Multi-Device QA diagnostics with per-section fault isolation."""
    t0 = time.monotonic()
    try:
        env_info = _doctor_probe_env()
    except Exception as e:
        env_info = {
            "is_android": False, "android_release": "unknown", "api_level": 0,
            "model": "unknown", "soc": "unknown", "kernel_release": "unknown",
            "arch": "unknown", "page_size": 4096, "selinux": "Unknown",
            "runtime_context": "unknown", "ppk_status": "FAIL",
            "ppk_detail": _doctor_sanitize_text(e, 48), "exec_status": "FAIL",
            "exec_detail": "env probe failed", "gpu_status": "FAIL", "gpu_detail": "env probe failed",
        }
    page_sz = env_info.get("page_size", 4096)

    try:
        binaries_info = _doctor_probe_binaries(page_sz)
    except Exception as e:
        binaries_info = {"status": "FAIL", "detail": _doctor_sanitize_text(e, 48), "items": {}}

    probe_dir = STORE_DIR if (STORE_DIR.exists() and os.access(STORE_DIR, os.W_OK)) else Path(tempfile.gettempdir())
    try:
        kernel_info = _doctor_probe_kernel(probe_dir)
    except Exception as e:
        kernel_info = {
            "probe_ok": False, "raw": {}, "cfr": {"supported": False, "errno": -1},
            "core_status": "FAIL", "core_detail": _doctor_sanitize_text(e, 48),
            "sandbox_status": "FAIL", "sandbox_detail": "kernel probe failed",
        }

    try:
        smoke_info = _doctor_run_smoke(env_info, kernel_info, binaries_info)
    except Exception as e:
        msg = _doctor_sanitize_text(e, 48)
        smoke_info = {
            "fast_mode": {"status": "FAIL", "detail": msg},
            "overlayfs_copy_up": {"status": "FAIL", "detail": "smoke exception"},
            "sandbox_strict": {"status": "FAIL", "detail": "smoke exception"},
            "mini_criu": {"status": "FAIL", "detail": "smoke exception"},
        }

    recs = _doctor_build_recommendations(env_info, binaries_info, kernel_info, smoke_info)
    statuses = [
        env_info["gpu_status"], binaries_info["status"],
        kernel_info["core_status"], kernel_info["sandbox_status"],
        env_info["ppk_status"], env_info["exec_status"],
        smoke_info["fast_mode"]["status"], smoke_info["sandbox_strict"]["status"],
        smoke_info["overlayfs_copy_up"]["status"], smoke_info["mini_criu"]["status"],
    ]
    counts = {s: statuses.count(s) for s in ("PASS", "FALLBACK", "FAIL", "UNSUPPORTED")}
    return {
        "version": VROOT_VERSION,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "environment": env_info,
        "binaries": binaries_info,
        "kernel": kernel_info,
        "smoke": smoke_info,
        "recommendations": recs,
        "summary": counts,
    }


def format_doctor_report(report):
    """Render a compact (~16-20 line) copy-paste ready non-PII diagnostic block."""
    env = report.get("environment", {})
    bins = report.get("binaries", {})
    kern = report.get("kernel", {})
    smk = report.get("smoke", {})
    cnt = report.get("summary", {})
    recs = report.get("recommendations", [])

    os_lbl = (f"Android {env.get('android_release')} (API {env.get('api_level')})"
              if env.get("is_android") else "Linux")
    lines = [
        "=== VROOT DOCTOR REPORT ===",
        f"vrun doctor (v{report.get('version', VROOT_VERSION)}) | Host: {os_lbl} | Model: {env.get('model')} ({env.get('soc')})",
        f"Context: {env.get('runtime_context')} | SELinux: {env.get('selinux')} | Kernel: {env.get('kernel_release')} {env.get('arch')}",
        f"GPU / Vulkan ICD      : [{env.get('gpu_status', 'FAIL'):11s}] {env.get('gpu_detail', '')}",
        f"Binaries (16K ELF)    : [{bins.get('status', 'FAIL'):11s}] {bins.get('detail', '')}",
        f"Kernel Core/Fast Mode : [{kern.get('core_status', 'FAIL'):11s}] {kern.get('core_detail', '')}",
        f"Kernel --sandbox      : [{kern.get('sandbox_status', 'FAIL'):11s}] {kern.get('sandbox_detail', '')}",
        f"Android PPK           : [{env.get('ppk_status', 'FAIL'):11s}] {env.get('ppk_detail', '')}",
        f"Android EXEC/targetSdk: [{env.get('exec_status', 'FAIL'):11s}] {env.get('exec_detail', '')}",
        f"Smoke Fast Mode       : [{smk.get('fast_mode', {}).get('status', 'FAIL'):11s}] {smk.get('fast_mode', {}).get('detail', '')}",
        f"Smoke --sandbox-strict: [{smk.get('sandbox_strict', {}).get('status', 'FAIL'):11s}] {smk.get('sandbox_strict', {}).get('detail', '')}",
        f"Smoke OverlayFS       : [{smk.get('overlayfs_copy_up', {}).get('status', 'FAIL'):11s}] {smk.get('overlayfs_copy_up', {}).get('detail', '')}",
        f"Smoke Mini-CRIU       : [{smk.get('mini_criu', {}).get('status', 'FAIL'):11s}] {smk.get('mini_criu', {}).get('detail', '')}",
    ]
    if recs:
        lines.append(f"Recommendation        : {' | '.join(recs[:2])}")
    else:
        lines.append("Recommendation        : All checks green; ready for workload testing")
    lines.append(
        f"Summary:              {cnt.get('PASS', 0)} PASS, {cnt.get('FALLBACK', 0)} FALLBACK, "
        f"{cnt.get('FAIL', 0)} FAIL, {cnt.get('UNSUPPORTED', 0)} UNSUPPORTED ({report.get('elapsed_ms', 0)} ms)"
    )
    lines.append("=== END REPORT ===")
    return "\n".join(lines)


def cmd_doctor(args=None):
    """Run Multi-Device QA diagnostics (non-PII text report or --json)."""
    report = collect_doctor_report()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor_report(report))


def cmd_run(args):
    raw_idle_freeze = getattr(args, "idle_freeze", 0)
    idle_freeze_sec = 0
    primary_tcp: Optional[tuple[str, int, int]] = None
    if isinstance(raw_idle_freeze, bool):
        print("vrun: invalid --idle-freeze: boolean is not a valid timeout", file=sys.stderr)
        sys.exit(2)
    if raw_idle_freeze not in (None, 0, "0", ""):
        try:
            idle_freeze_sec = parse_idle_timeout(raw_idle_freeze, "--idle-freeze")
        except ValueError as e:
            print(f"vrun: {e}", file=sys.stderr)
            sys.exit(2)
        if getattr(args, "gpu", False):
            print("vrun: --idle-freeze is not supported together with --gpu", file=sys.stderr)
            sys.exit(2)
        if not VWAKE_BIN.exists():
            print(f"vrun: native proxy binary not found at {VWAKE_BIN} (run 'make vwake')", file=sys.stderr)
            sys.exit(1)
        tcp_ports_parsed: list[tuple[str, int, int]] = []
        for pm in args.publish or []:
            parsed_tcp = parse_wakeable_tcp_port(pm)
            if parsed_tcp is not None:
                tcp_ports_parsed.append(parsed_tcp)
        if not tcp_ports_parsed:
            print("vrun: --idle-freeze requires at least one wakeable TCP -p/--publish mapping", file=sys.stderr)
            sys.exit(2)
        if len(tcp_ports_parsed) > 1:
            print("vrun: --idle-freeze only supports a single wakeable TCP -p/--publish mapping", file=sys.stderr)
            sys.exit(2)
        primary_tcp = tcp_ports_parsed[0]

    repo, tag = parse_image_ref(args.image)
    key = image_key(repo, tag)
    img_dir = IMAGES_DIR / key
    meta_file = img_dir / "meta.json"

    if not meta_file.exists():
        img_dir, meta = pull_image(args.image)
    else:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))

    rootfs = img_dir / "rootfs"
    cfg = meta.get("config", {})

    cname = validate_safe_name(args.name or f"{repo.split('/')[-1]}-{int(time.time()) % 10000}", "container name")
    # M9: Refuse overwriting an already-running container of the same name!
    existing_sf = CONTAINERS_DIR / cname / "state.json"
    if existing_sf.exists():
        try:
            old_st = json.loads(existing_sf.read_text(encoding="utf-8"))
            if pid_alive(old_st.get("pid", 0)):
                print(
                    f"vrun: container '{cname}' is already running (pid {old_st['pid']}); stop or rm it first",
                    file=sys.stderr,
                )
                sys.exit(1)
        except (OSError, ValueError):
            pass
    vnet_ip = args.ip or alloc_vnet_ip(cname)

    extra_hosts = _normalize_extra_hosts(
        getattr(args, "extra_hosts", None),
        getattr(args, "add_host", None),
    )
    upper_dir, overlay_binds = prepare_container_overlay(
        cname, rootfs, vnet_ip, extra_hosts
    )

    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "TERM": "xterm-256color",
    }
    raw_cfg_env = {}
    for kv in cfg.get("Env") or []:
        if "=" in kv:
            k, v = kv.split("=", 1)
            raw_cfg_env[k] = v
    clean_cfg_env, dropped_img_env = _sanitize_imported_env(raw_cfg_env)
    if dropped_img_env:
        print(
            "[vrun] Image Config.Env: dropped unsafe host-loader variables: "
            + ", ".join(sorted(dropped_img_env)),
            file=sys.stderr,
        )
    env.update(clean_cfg_env)
    for kv in args.env or []:
        if "=" in kv:
            k, v = kv.split("=", 1)
            env[k] = v

    entrypoint = list(cfg.get("Entrypoint") or [])
    default_cmd = list(cfg.get("Cmd") or [])
    if args.entrypoint is not None:
        entrypoint = [args.entrypoint] if args.entrypoint else []
    cmd_parts = entrypoint + (args.cmd if args.cmd else default_cmd)
    if not cmd_parts:
        cmd_parts = ["/bin/sh"]

    workdir = args.workdir or cfg.get("WorkingDir") or "/"

    ckpt_ctl = CONTAINERS_DIR / cname / "ckpt.ctl"
    meta_dir = CONTAINERS_DIR / cname / "meta"
    meta_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(meta_dir, 0o700)
    except OSError:
        pass
    vroot_cmd = [
        str(VROOT_BIN),
        "--hostname", cname,
        "--workdir", workdir,
        "--ip", vnet_ip,
        "--upper", str(upper_dir),
        "--meta-dir", str(meta_dir),
        "--ckpt-ctl", str(ckpt_ctl),
        "--pid1",
        "--inherit-env",
    ]
    if args.debug:
        vroot_cmd.append("--debug")
    if getattr(args, "trace", False):
        vroot_cmd.append("--trace")
    if getattr(args, "sandbox_audit", False):
        vroot_cmd.append("--sandbox-audit")
    elif getattr(args, "sandbox_strict", False):
        vroot_cmd.append("--sandbox-strict")
    elif getattr(args, "sandbox", False):
        vroot_cmd.append("--sandbox")
    elif getattr(args, "hardened", False):
        vroot_cmd.append("--hardened")
    if getattr(args, "no_net", False):
        vroot_cmd.append("--no-net")
    if getattr(args, "read_only", False):
        vroot_cmd.append("--read-only")
    pl = int(getattr(args, "pids_limit", 0) or 0)
    if pl > 0:
        vroot_cmd.extend(["--pids-limit", str(pl)])
    for lp in getattr(args, "allow_loopback", None) or []:
        vroot_cmd.extend(["--allow-loopback", str(lp)])
    if getattr(args, "gpu", False):
        pass  # Wired below via _wire_vgpu_compute() so --sandbox keeps /dev/kgsl-3d0 blocked when ICD is active!
    if getattr(args, "no_rewrite", False):
        vroot_cmd.append("--no-rewrite")
    if getattr(args, "anon_exec", False) or os.environ.get("VROOT_ANON_EXEC") == "1":
        vroot_cmd.append("--anon-exec")
    published_host_ports: list[int] = []
    for pm in args.publish or []:
        parsed = parse_publish_spec(pm)
        if parsed:
            _, hp_s, _ = parsed
            if hp_s.isascii() and hp_s.isdigit():
                published_host_ports.append(int(hp_s))

    vwake_backend_port = 0
    vwake_reattach_port = 0
    mapped_primary_proxy = False
    if idle_freeze_sec > 0 and primary_tcp is not None:
        vwake_backend_port = _alloc_vwake_reattach_port(published_host_ports)
        vwake_reattach_port = _alloc_vwake_reattach_port(published_host_ports + [vwake_backend_port])

    for pm in args.publish or []:
        if idle_freeze_sec > 0 and not mapped_primary_proxy:
            parsed_tcp = parse_wakeable_tcp_port(pm)
            if parsed_tcp is not None:
                _, _, gp_num = parsed_tcp
                vroot_cmd.extend(["--map-port", f"{gp_num}:{vwake_backend_port}:127.0.0.1"])
                mapped_primary_proxy = True
                continue
        parsed = parse_publish_spec(pm)
        if parsed:
            bip, hp, gp = parsed
            vroot_cmd.extend(["--map-port", f"{gp}:{hp}:{bip}"])
    all_volumes = list(overlay_binds)
    for vol in args.volume or []:
        if ":" in vol:
            hp, gp = vol.split(":", 1)
            hp_real = os.path.abspath(os.path.expanduser(hp))
            if not os.path.exists(hp_real):
                os.makedirs(hp_real, exist_ok=True)
            all_volumes.append(f"{hp_real}:{gp}")
    # Auto-wire Termux-X11, strict 0700 XDG_RUNTIME_DIR, VirGL & PulseAudio sockets when --gui is enabled!
    if getattr(args, "gui", False):
        tmpdir = Path(os.environ.get("TMPDIR", "/data/data/com.termux/files/usr/tmp"))
        x11_dir = tmpdir / ".X11-unix"
        x11_dir.mkdir(parents=True, exist_ok=True)
        _safe_mkdir_confined(CONTAINERS_DIR / cname / "rw", ["tmp", "runtime-0"], 0o700)
        disp = os.environ.get("DISPLAY", ":0")
        env["DISPLAY"] = disp
        env.setdefault("QT_X11_NO_MITSHM", "1")
        env.setdefault("GDK_DISABLE_MITSHM", "1")
        env.setdefault("NO_AT_BRIDGE", "1")
        env["XDG_RUNTIME_DIR"] = "/tmp/runtime-0"
        # Bind host Termux-X11 socket dir into container /tmp/.X11-unix (longest-prefix beats /tmp!)
        all_volumes.append(f"{x11_dir}:/tmp/.X11-unix")
        # Pass VirGL socket if present (usable by Debian/Ubuntu virpipe containers)
        vsock = tmpdir / ".virgl_test"
        if vsock.exists():
            all_volumes.append(f"{vsock}:/tmp/.virgl_test")
        # Pass PulseAudio socket if present, else TCP 127.0.0.1:4713
        pulse_candidates = [
            tmpdir / "pulse-socket",
            Path("/data/data/com.termux/files/usr/var/run/pulse/native"),
        ]
        pulse_bound = False
        for ps in pulse_candidates:
            if ps.exists():
                all_volumes.append(f"{ps}:/tmp/pulse.sock")
                env["PULSE_SERVER"] = "unix:/tmp/pulse.sock"
                pulse_bound = True
                break
        if not pulse_bound:
            env.setdefault("PULSE_SERVER", "tcp:127.0.0.1:4713")

    # Auto-wire Compute-Only Vulkan ICD (/run/vgpu-icd) + isolated per-container vgpud (/run/vgpu.sock + /run/vgpu.token)
    vgpu_meta = {}
    need_raw_kgsl = False
    if getattr(args, "gpu", False):
        need_raw_kgsl, vgpu_meta = _wire_vgpu_compute(
            all_volumes, env,
            is_sandbox=bool(
                getattr(args, "sandbox", False)
                or getattr(args, "sandbox_strict", False)
                or getattr(args, "sandbox_audit", False)
            ),
            is_gui=bool(getattr(args, "gui", False)),
            watch_pid=0 if args.detach else os.getpid(),
        )
        if need_raw_kgsl:
            vroot_cmd.append("--gpu")

    for vol in all_volumes:
        vroot_cmd.extend(["--bind", vol])

    _append_dedup_dir_arg(vroot_cmd)
    vroot_base = list(vroot_cmd)
    vroot_cmd.append(str(rootfs))
    vroot_cmd.extend(cmd_parts)

    cores_spec = getattr(args, "cores", None)
    cpu_set = parse_cpuset(cores_spec) if cores_spec else None

    labels = {}
    for lb in getattr(args, "label", None) or []:
        if "=" in lb:
            k, v = lb.split("=", 1)
            labels[k] = v
        else:
            labels[lb] = ""

    cdir = CONTAINERS_DIR / cname
    cdir.mkdir(parents=True, exist_ok=True)

    vwake_ctl_path = ""
    vwake_argv: list[str] = []
    idle_img = cdir / "idle_ckpt.img"
    if idle_freeze_sec > 0 and primary_tcp is not None:
        primary_bip, primary_hp, _ = primary_tcp
        ctl_cand = cdir / "vwake.ctl"
        if len(str(ctl_cand).encode("utf-8")) >= 104:
            tmpdir = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
            tmpdir.mkdir(parents=True, exist_ok=True)
            ctl_cand = tmpdir / f"vw-{hashlib.sha256(str(cdir).encode()).hexdigest()[:12]}.ctl"
        vwake_ctl_path = str(ctl_cand)
        _cleanup_container_idle_freeze(cdir, {"vwake_ctl": vwake_ctl_path})
        restore_cmd = vroot_base + [
            "--restore", str(idle_img),
            "--vwake-reattach", str(vwake_reattach_port),
            str(rootfs),
        ]
        ready_timeout = float(getattr(args, "ready_timeout", 15.0) or 15.0)
        vwake_argv = [
            str(VWAKE_BIN),
            "--host", primary_bip,
            "--port", str(primary_hp),
            "--backend-port", str(vwake_backend_port),
            "--idle", "0",
            "--ready-timeout", str(ready_timeout),
            "--name", cname,
            "--ctl-sock", vwake_ctl_path,
            "--reattach-port", str(vwake_reattach_port),
            "--log", str(cdir / "container.log"),
        ]
        _append_vwake_idle_freeze_args(
            vwake_argv,
            argparse.Namespace(
                idle_freeze=idle_freeze_sec,
                idle_freeze_cpu_ticks=getattr(args, "idle_freeze_cpu_ticks", 1),
                idle_freeze_io_bytes=getattr(args, "idle_freeze_io_bytes", 64),
                hold_timeout=getattr(args, "hold_timeout", 120.0),
            ),
            ckpt_ctl,
            idle_img,
            list(vroot_cmd),
            restore_cmd,
        )

    def _make_state(pid_val: int) -> dict:
        return {
            "name": cname,
            "image": format_image_ref(repo, tag),
            "rootfs": str(rootfs),
            "upper": str(upper_dir),
            "workdir": workdir,
            "env": env,
            "pid": pid_val,
            "ip": vnet_ip,
            "ports": args.publish or [],
            "exposed_ports": list((cfg.get("ExposedPorts") or {}).keys()),
            "volumes": all_volumes,
            "user_volumes": args.volume or [],
            "extra_hosts": extra_hosts,
            "labels": labels,
            "cores": cores_spec,
            "restart": getattr(args, "restart", None) or "no",
            "mem_limit_mb": int(getattr(args, "mem", 0) or 0),
            "stopped_by_user": False,
            "cmd": cmd_parts,
            "ckpt_ctl": str(ckpt_ctl),
            "vwake_ctl": vwake_ctl_path or getattr(args, "vwake_ctl", None) or "",
            "idle_freeze": idle_freeze_sec,
            "idle_freeze_img": str(idle_img) if idle_freeze_sec > 0 else "",
            "vwake_backend_port": vwake_backend_port,
            "vwake_reattach_port": vwake_reattach_port,
            "meta_dir": str(meta_dir),
            "sandbox": bool(
                getattr(args, "sandbox", False)
                or getattr(args, "sandbox_strict", False)
                or getattr(args, "sandbox_audit", False)
                or getattr(args, "no_net", False)
            ),
            "sandbox_strict": bool(getattr(args, "sandbox_strict", False)),
            "sandbox_audit": bool(getattr(args, "sandbox_audit", False)),
            "hardened": bool(getattr(args, "hardened", False)),
            "no_net": bool(getattr(args, "no_net", False)),
            "read_only": bool(getattr(args, "read_only", False)),
            "pids_limit": int(getattr(args, "pids_limit", 0) or 0),
            "vgpud_pid": vgpu_meta.get("vgpud_pid", 0),
            "vgpu_dir": vgpu_meta.get("vgpu_dir", ""),
            "allow_loopback": [int(p) for p in (getattr(args, "allow_loopback", None) or [])],
            "gpu": bool(getattr(args, "gpu", False)),
            "gpu_raw_kgsl": bool(need_raw_kgsl),
            "gui": bool(getattr(args, "gui", False)),
            "no_rewrite": bool(getattr(args, "no_rewrite", False)),
            "started_at": time.time(),
        }

    if args.detach:
        launch_argv = vwake_argv if idle_freeze_sec > 0 else vroot_cmd
        launch_env = _with_host_vroot_env(_safe_host_exec_env(env) if idle_freeze_sec > 0 else env)
        log_path = cdir / ("vwake.log" if idle_freeze_sec > 0 else "container.log")
        log_f = open(log_path, "wb")

        def _preexec():
            os.setsid()
            if cpu_set and hasattr(os, "sched_setaffinity"):
                try:
                    os.sched_setaffinity(0, cpu_set)
                except OSError:
                    pass

        proc = subprocess.Popen(
            launch_argv,
            env=launch_env,
            stdin=subprocess.DEVNULL,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            preexec_fn=_preexec,
        )
        log_f.close()
        if idle_freeze_sec > 0:
            ctl_ready = False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if os.path.exists(vwake_ctl_path):
                    try:
                        if _vwake_ctl_send(vwake_ctl_path, "STATUS\n", timeout=0.5).startswith("OK "):
                            ctl_ready = True
                            break
                    except OSError:
                        pass
                time.sleep(0.03)
            if not ctl_ready:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    pass
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        proc.kill()
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                fail_markers = (str(cdir / "vwake.ctl").encode(), vwake_ctl_path.encode())
                leftovers = _collect_container_pids(0, cdir, fail_markers)
                if leftovers:
                    for tp in reversed(leftovers):
                        try:
                            os.kill(tp, signal.SIGTERM)
                        except OSError:
                            pass
                    for _ in range(10):
                        if not any(pid_alive(tp) for tp in leftovers):
                            break
                        time.sleep(0.05)
                    for tp in reversed(leftovers):
                        if pid_alive(tp):
                            try:
                                os.kill(tp, signal.SIGKILL)
                            except OSError:
                                pass
                    for _ in range(10):
                        if not any(pid_alive(tp) for tp in leftovers):
                            break
                        time.sleep(0.05)
                _cleanup_container_idle_freeze(cdir, {"vwake_ctl": vwake_ctl_path})
                err_txt = ""
                try:
                    err_txt = log_path.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    pass
                print(f"vrun: vwake failed to start for '{cname}': {err_txt or 'control socket timeout'}", file=sys.stderr)
                sys.exit(1)
        state = _make_state(proc.pid)
        _write_json_atomic(cdir / "state.json", state)
        extra_info = []
        if cores_spec:
            extra_info.append(f"cores={cores_spec}")
        if state["restart"] != "no":
            extra_info.append(f"restart={state['restart']}")
        if state["mem_limit_mb"]:
            extra_info.append(f"mem={state['mem_limit_mb']}MB")
        if idle_freeze_sec > 0:
            extra_info.append(f"idle_freeze={idle_freeze_sec}s")
        extra_s = (", " + ", ".join(extra_info)) if extra_info else ""
        print(f"[vrun] Started '{cname}' in background (pid={proc.pid}, ip={vnet_ip}{extra_s})")
        if args.publish:
            print(f"[vrun] Ports (host:container): {', '.join(args.publish)}")
        return

    # Record state.json before execve (PID is preserved across execve) so ps, snapshot,
    # clone, commit, rm, and prune all track foreground containers without orphan leaks!
    _write_json_atomic(cdir / "state.json", _make_state(os.getpid()))
    print(f"[vrun] Starting {format_image_ref(repo, tag)} ({cname}, ip={vnet_ip}) -> {' '.join(cmd_parts)}")
    if args.publish:
        print(f"[vrun] Ports (host:container): {', '.join(args.publish)}")
    if args.volume:
        print(f"[vrun] Volumes: {', '.join(args.volume)}")
    sys.stdout.flush()
    if cpu_set and hasattr(os, "sched_setaffinity"):
        try:
            os.sched_setaffinity(0, cpu_set)
        except OSError:
            pass
    if idle_freeze_sec > 0:
        os.execve(str(VWAKE_BIN), vwake_argv, _with_host_vroot_env(_safe_host_exec_env(env)))
    os.execve(str(VROOT_BIN), vroot_cmd, _with_host_vroot_env(env))


CHECKPOINTS_DIR = STORE_DIR / "checkpoints"
SAVEPOINTS_DIR = STORE_DIR / "savepoints"
VROOT_CKPT_SIG = 63


def _ckpt_hmac_key_path() -> Path:
    return STORE_DIR / ".ckpt_hmac.key"


def _read_exact_hmac_key(kpath: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(kpath), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"checkpoint HMAC key is not a regular file: {kpath}")
        raw = os.read(fd, 64)
    finally:
        os.close(fd)
    if len(raw) != 32:
        raise RuntimeError(f"invalid checkpoint HMAC key length at {kpath} ({len(raw)} bytes)")
    return raw


@overload
def _get_or_create_ckpt_hmac_key(create: Literal[True] = ...) -> bytes: ...


@overload
def _get_or_create_ckpt_hmac_key(create: bool) -> bytes | None: ...


def _get_or_create_ckpt_hmac_key(create: bool = True) -> bytes | None:
    kpath = _ckpt_hmac_key_path()
    try:
        return _read_exact_hmac_key(kpath)
    except FileNotFoundError:
        if not create:
            return None
    except OSError as e:
        raise RuntimeError(f"cannot read checkpoint HMAC key {kpath}: {e}") from e

    kpath.parent.mkdir(parents=True, exist_ok=True)
    secret = os.urandom(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(kpath), flags, 0o600)
    except FileExistsError:
        return _read_exact_hmac_key(kpath)
    try:
        off = 0
        while off < len(secret):
            off += os.write(fd, secret[off:])
    finally:
        os.close(fd)
    try:
        os.chmod(kpath, 0o600)
    except OSError:
        pass
    return secret


def _compute_file_hmac(path: Path, key: bytes) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"refusing to HMAC non-regular file: {path}")
        h = hmac.new(key, digestmod=hashlib.sha256)
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _compute_bytes_hmac(data: bytes, key: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _hmac_required(flag: bool = False) -> bool:
    return bool(flag) or os.environ.get("VROOT_REQUIRE_CKPT_HMAC", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def _verify_ckpt_hmac(path: Path, expected_hmac: str, require_hmac: bool, label: str) -> None:
    if expected_hmac:
        if not isinstance(expected_hmac, str) or len(expected_hmac) != 64:
            raise RuntimeError(f"{label}: invalid HMAC-SHA256 digest in metadata")
        key = _get_or_create_ckpt_hmac_key(create=False)
        if key is None:
            raise RuntimeError(
                f"{label}: HMAC signature present but local key {_ckpt_hmac_key_path()} is missing"
            )
        actual = _compute_file_hmac(path, key)
        if not hmac.compare_digest(actual.lower(), expected_hmac.lower()):
            raise RuntimeError(
                f"{label}: HMAC-SHA256 mismatch (tampered or forged checkpoint image)"
            )
    elif _hmac_required(require_hmac):
        raise RuntimeError(
            f"{label}: unsigned legacy checkpoint rejected (--require-hmac / VROOT_REQUIRE_CKPT_HMAC=1)"
        )
    else:
        print(
            f"[vrun] WARNING: {label} has no HMAC-SHA256 signature (legacy unsigned checkpoint)",
            file=sys.stderr,
        )


def _vwake_ctl_send(sock_path, cmd: str, timeout: float = 2.0) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock_path))
        payload = cmd if cmd.endswith("\n") else (cmd + "\n")
        s.sendall(payload.encode("utf-8"))
        chunks = []
        cmd_word = cmd.strip().split()[0] if cmd.strip() else ""
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            txt = b"".join(chunks).decode("utf-8", errors="replace")
            if cmd_word != "PAUSE":
                if "\n" in txt:
                    break
            else:
                lines = txt.splitlines()
                if lines:
                    hdr = lines[0].split()
                    if len(hdr) >= 3 and hdr[0] == "OK":
                        try:
                            cnt = int(hdr[2])
                        except ValueError:
                            cnt = 0
                        if txt.endswith("\n") and len(lines) >= 1 + cnt:
                            break
                    elif txt.endswith("\n"):
                        break
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        s.close()


def _alloc_vwake_reattach_port(exclude_ports=()) -> int:
    ex = {int(p) for p in exclude_ports if p}
    for _ in range(16):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
            if port not in ex:
                return port
        finally:
            s.close()
    raise RuntimeError("failed to allocate free loopback port for vwake reattach")


def cmd_checkpoint(args):
    """Freeze a live running container (ARM64 regs + NEON + TLS + full RAM + open FDs + OverlayFS) without root!"""
    CHECKPOINTS_DIR.mkdir(parents=True, exist_ok=True)
    cname = validate_safe_name(args.container, "container name")
    cdir = CONTAINERS_DIR / cname
    sf = cdir / "state.json"
    if not sf.exists():
        print(f"vrun checkpoint: container '{cname}' not found", file=sys.stderr)
        sys.exit(1)
    st = json.loads(sf.read_text())
    pid = st.get("pid", 0)
    if not pid_alive(pid):
        print(f"vrun checkpoint: container '{cname}' is not running (pid={pid})", file=sys.stderr)
        sys.exit(1)

    ckpt_ctl = Path(st.get("ckpt_ctl") or (cdir / "ckpt.ctl"))
    ckpt_done = Path(str(ckpt_ctl) + ".done")
    vwake_ctl = getattr(args, "vwake_ctl", None) or st.get("vwake_ctl") or ""
    if not vwake_ctl and (cdir / "vwake.ctl").exists():
        vwake_ctl = str(cdir / "vwake.ctl")
    vwake_hold_lines, _is_vwake_paused, _vwake_resume_once = _pause_vwake_for_ckpt(vwake_ctl)
    ckpt_id = validate_safe_name(args.name or f"{cname}-ckpt-{time.strftime('%Y%m%d-%H%M%S')}", "checkpoint name")
    ckdir = CHECKPOINTS_DIR / ckpt_id
    # H6.3: Stage into a temporary directory and atomically swap ONLY after dump succeeds!
    stage_dir = CHECKPOINTS_DIR / f".{ckpt_id}.tmp-{os.getpid()}-{int(time.time() * 1000)}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)

    img_file = stage_dir / "ckpt.img"
    gpu_img_file = stage_dir / "ckpt_gpu.img"
    vgpu_ctl = None
    if st.get("gpu") and st.get("vgpu_dir"):
        cand_ctl = Path(st["vgpu_dir"]) / "ctl.sock"
        if unix_sock_alive(cand_ctl):
            vgpu_ctl = cand_ctl
    max_attempts = 40 if vgpu_ctl is not None else 25
    t0 = time.monotonic()

    # Trigger cooperative in-process live dump via VROOT_CKPT_SIG (63), keeping HOLD (and GPU_HOLD
    # if --gpu is active) armed until both GPU state and upper/meta/rw disk snapshot complete!
    status_line = ""
    hold_armed = False
    gpu_held = False
    try:
        for attempt in range(max_attempts):
            status_line = ""
            ckpt_done.unlink(missing_ok=True)
            ctl_payload = str(img_file) + "\nHOLD\n"
            if vgpu_ctl is not None:
                ctl_payload += "GPU_HOLD\n"
            if vwake_hold_lines:
                ctl_payload += "\n".join(vwake_hold_lines) + "\n"
            ckpt_ctl.write_text(ctl_payload)
            try:
                os.kill(pid, VROOT_CKPT_SIG)
            except OSError as e:
                _vwake_resume_once()
                shutil.rmtree(stage_dir, ignore_errors=True)
                print(f"vrun checkpoint: signal failed: {e}", file=sys.stderr)
                sys.exit(1)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if ckpt_done.exists():
                    txt = ckpt_done.read_text().strip()
                    if txt:
                        status_line = txt
                        break
                time.sleep(0.005)
            if status_line.startswith("OK"):
                hold_armed = ("held=1" in status_line)
                gpu_held = (vgpu_ctl is not None)
                break
            if status_line.startswith("RETRY"):
                time.sleep(0.007 + 0.002 * (attempt % 4))
                continue
            break

        ckpt_done.unlink(missing_ok=True)
        if not status_line.startswith("OK") or not img_file.exists():
            _vwake_resume_once()
            shutil.rmtree(stage_dir, ignore_errors=True)
            print(f"vrun checkpoint: dump failed (status='{status_line or 'TIMEOUT'}')", file=sys.stderr)
            sys.exit(1)

        gpu_stats = None
        if vgpu_ctl is not None:
            try:
                gpu_stats = _vgpu_ctl_call(vgpu_ctl, VGPU_CTL_OP_DUMP_SESSIONS, str(gpu_img_file))
            except Exception as e:
                _vwake_resume_once()
                shutil.rmtree(stage_dir, ignore_errors=True)
                print(f"vrun checkpoint: GPU state dump failed: {e}", file=sys.stderr)
                sys.exit(1)

        # Snapshot OverlayFS upper/, rw/, and host-only meta/ WHILE guest & GPU remain quiesced!
        shutil.copy2(sf, stage_dir / "state.json")
        if (cdir / "upper").exists():
            safe_copytree(cdir / "upper", stage_dir / "upper")
        if (cdir / "rw").exists():
            safe_copytree(cdir / "rw", stage_dir / "rw")
        if (cdir / "meta").exists() and not (cdir / "meta").is_symlink():
            safe_copytree(cdir / "meta", stage_dir / "meta")
        _sanitize_vmeta_snapshot_locks(stage_dir)
    finally:
        if gpu_held:
            try:
                ckpt_ctl.write_text("GPU_RESUME\n")
                os.kill(pid, VROOT_CKPT_SIG)
            except OSError:
                pass
        if hold_armed or gpu_held:
            try:
                if ckpt_ctl.exists() and not ckpt_ctl.is_symlink():
                    ckpt_ctl.write_bytes(b"")
            except OSError:
                pass
            ckpt_ctl.unlink(missing_ok=True)

    parent_id = getattr(args, "parent", None)
    full_img_bytes = img_file.stat().st_size
    delta_info = None
    if parent_id:
        pdir = CHECKPOINTS_DIR / parent_id
        if not (pdir / "ckpt.json").exists():
            _vwake_resume_once()
            print(f"vrun checkpoint: parent checkpoint '{parent_id}' not found", file=sys.stderr)
            shutil.rmtree(stage_dir, ignore_errors=True)
            sys.exit(1)
        delta_path = stage_dir / "ckpt.delta"
        delta_info = create_delta_ckpt(pdir, img_file, delta_path)
        img_file.unlink(missing_ok=True)

    ckpt_key = _get_or_create_ckpt_hmac_key(create=True)
    auth_target = delta_path if delta_info else img_file
    meta = {
        "id": ckpt_id,
        "container": cname,
        "image": st.get("image", ""),
        "created_at": time.time(),
        "img_bytes": delta_info["delta_bytes"] if delta_info else full_img_bytes,
        "full_img_bytes": full_img_bytes,
        "parent": parent_id or "",
        "delta": delta_info,
        "gpu": gpu_stats,
        "total_bytes": dir_size_bytes(stage_dir),
        "status": status_line,
        "hmac_sha256": _compute_file_hmac(auth_target, ckpt_key),
    }
    if gpu_img_file.exists():
        meta["gpu_hmac_sha256"] = _compute_file_hmac(gpu_img_file, ckpt_key)
    (stage_dir / "ckpt.json").write_text(json.dumps(meta, indent=2))
    # Atomic swap into final ckdir (keep previous checkpoint intact if any earlier step failed!)
    old_bak = None
    if ckdir.exists():
        old_bak = CHECKPOINTS_DIR / f".{ckpt_id}.old-{os.getpid()}-{int(time.time() * 1000)}"
        os.rename(ckdir, old_bak)
    try:
        os.rename(stage_dir, ckdir)
    except Exception:
        if old_bak and old_bak.exists() and not ckdir.exists():
            os.rename(old_bak, ckdir)
        shutil.rmtree(stage_dir, ignore_errors=True)
        _vwake_resume_once()
        raise
    if old_bak and old_bak.exists():
        shutil.rmtree(old_bak, ignore_errors=True)
    dt_ms = (time.monotonic() - t0) * 1000

    if not args.leave_running:
        vwake_was_paused = _is_vwake_paused()
        cmd_stop(argparse.Namespace(name=cname))
        if vwake_was_paused:
            # Allow vwake epoll loop to observe backend EOF while hold_paused==1 -> waiting_reattach=1
            time.sleep(0.03)
            _vwake_resume_once()
    else:
        _vwake_resume_once()

    export_path = getattr(args, "export", None)
    if delta_info:
        saved_pct = (1.0 - (delta_info["delta_bytes"] / max(1, full_img_bytes))) * 100.0
        extra = (
            f"delta<-'{parent_id}' {delta_info['dirty_pages']}/{delta_info['total_pages']} dirty pages, "
            f"{format_bytes(delta_info['delta_bytes'])} vs {format_bytes(full_img_bytes)} ({saved_pct:.1f}% saved)"
        )
    else:
        extra = f"{format_bytes(meta['img_bytes'])} RAM"

    if export_path:
        bpath = Path(export_path).resolve()
        bsha = pack_checkpoint_bundle(ckdir, bpath)
        print(f"[vrun checkpoint] Frozen '{cname}' -> '{ckpt_id}' ({extra}, {status_line}) in {dt_ms:.1f} ms!")
        print(f"[vrun checkpoint] Exported portable bundle '{bpath}' ({format_bytes(bpath.stat().st_size)}, sha256={bsha[:16]}...)")
    else:
        print(f"[vrun checkpoint] Frozen '{cname}' -> '{ckpt_id}' ({extra}, {status_line}) in {dt_ms:.1f} ms!")


CKPT_V5_HDR_FMT = "<Q8I6I1024s1024s65s3sI"
CKPT_V5_HDR_SZ = struct.calcsize(CKPT_V5_HDR_FMT)  # 2184
CKPT_V5_THREAD_SZ = 824
CKPT_V5_PIPE_SZ = 16
CKPT_V5_SOCK_SZ = 168
CKPT_V5_EPOLL_SZ = 1032
CKPT_V5_FD_SZ = 1056
CKPT_V5_VMA_FMT = "<QQIIQ"
CKPT_V5_VMA_SZ = struct.calcsize(CKPT_V5_VMA_FMT)  # 32
CKPT_V6_EXT_FMT = "<IIII"
CKPT_V6_EXT_SZ = struct.calcsize(CKPT_V6_EXT_FMT)  # 16
CKPT_V7_EXT_FMT = "<IIIIIHHII"
CKPT_V7_EXT_SZ = struct.calcsize(CKPT_V7_EXT_FMT)  # 32
CKPT_V7_HAS_GPU_TABLE = 1 << 0
CKPT_V7_HAS_FD_OFD = 1 << 1
CKPT_V7_HAS_ALTSTACK = 1 << 2
CKPT_V7_HAS_SHFILES = 1 << 3
CKPT_V7_SHFILE_SZ = 1056
CKPT_V6_SIGACT_SZ = 40
CKPT_V6_TIMERFD_SZ = 40
CKPT_V6_MEMFD_FMT = "<QQQII"
CKPT_V6_MEMFD_SZ = struct.calcsize(CKPT_V6_MEMFD_FMT)  # 32
CKPT_V6_VTID_SZ = 16
CKPT_V7_VTID_SZ = 16
CKPT_V7_SPAIR_FMT = "<QQiiII"
CKPT_V7_SPAIR_SZ = struct.calcsize(CKPT_V7_SPAIR_FMT)  # 32
CKPT_V7_SHMA_FMT = "<QQQQ"
CKPT_V7_SHMA_SZ = struct.calcsize(CKPT_V7_SHMA_FMT)    # 32
CKPT_V7_HOLD_FMT = "<QQQiiiHHIiiiiiIIqqqq"
CKPT_V7_HOLD_SZ = struct.calcsize(CKPT_V7_HOLD_FMT)    # 104
CKPT_MTREE_MAGIC = 0x314552544D5256
CKPT_MTREE_HDR_FMT = "<QIIiIII4Q"
CKPT_MTREE_HDR_SZ = struct.calcsize(CKPT_MTREE_HDR_FMT)  # 64
CKPT_MTREE_PROC_FMT = "<iiiiIIQQ"
CKPT_MTREE_PROC_SZ = struct.calcsize(CKPT_MTREE_PROC_FMT)  # 40
DELTA_MAGIC = b"VRDELTA1"


def parse_ckpt_v5_layout(img_bytes: bytes, _depth: int = 0):
    """Parse Mini-CRIU v5/v6/v7 (or multi-process mtree) image into (prefix_bytes, vmas_list[(start, end, data_bytes)], raw_vma_offset)."""
    if len(img_bytes) >= 8:
        top_magic = struct.unpack_from("<Q", img_bytes, 0)[0]
        if top_magic == CKPT_MTREE_MAGIC:
            if _depth > 0:
                raise ValueError("nested mtree image not allowed")
            if len(img_bytes) < CKPT_MTREE_HDR_SZ:
                raise ValueError("checkpoint mtree image shorter than 64-byte header")
            _m, ver, proc_c, _nvpid, _fl, _crc, _pad, *_rsv = struct.unpack_from(CKPT_MTREE_HDR_FMT, img_bytes, 0)
            if ver not in (6, 7) or proc_c < 2 or proc_c > 16:
                raise ValueError(f"invalid mtree header ver={ver} proc_count={proc_c}")
            tbl_end = CKPT_MTREE_HDR_SZ + proc_c * CKPT_MTREE_PROC_SZ
            if len(img_bytes) < tbl_end:
                raise ValueError("truncated mtree process table")
            all_vmas = []
            seen_vpids: set[int] = set()
            slices: list[tuple[int, int]] = []
            for p_i in range(proc_c):
                p_off = CKPT_MTREE_HDR_SZ + p_i * CKPT_MTREE_PROC_SZ
                _vp, _pvp, _pg, _sid, _pfl, _pp, img_off, img_sz = struct.unpack_from(CKPT_MTREE_PROC_FMT, img_bytes, p_off)
                if img_off < tbl_end or img_sz == 0 or img_off + img_sz > len(img_bytes):
                    raise ValueError(f"invalid mtree slice bounds at proc {p_i}")
                if p_i == 0:
                    if _vp != 1 or _pvp != 0:
                        raise ValueError(f"invalid mtree root entry vpid={_vp} parent={_pvp}")
                else:
                    if _vp <= 1 or _vp == _pvp or _vp in seen_vpids or _pvp not in seen_vpids:
                        raise ValueError(f"invalid mtree topology vpid={_vp} parent={_pvp}")
                seen_vpids.add(_vp)
                s_end = img_off + img_sz
                for o_lo, o_hi in slices:
                    if img_off < o_hi and s_end > o_lo:
                        raise ValueError(f"overlapping mtree slice at proc {p_i}")
                slices.append((img_off, s_end))
                _spfx, pvmas, _soff = parse_ckpt_v5_layout(img_bytes[img_off : s_end], _depth + 1)
                all_vmas.extend(pvmas)
            return img_bytes[:tbl_end], all_vmas, tbl_end
    if len(img_bytes) < CKPT_V5_HDR_SZ:
        raise ValueError("checkpoint image shorter than v5/v6/v7 header")
    hdr = struct.unpack_from(CKPT_V5_HDR_FMT, img_bytes, 0)
    magic, ver, thr_c, vma_c, _isl_c, fd_c, pipe_c, sock_c, epoll_c = hdr[:9]
    if magic != 0x3154504B435256 or ver not in (5, 6, 7):
        raise ValueError(f"unsupported checkpoint version={ver} (expected v5, v6, or v7)")
    off = CKPT_V5_HDR_SZ
    sigact_c = timerfd_c = memfd_c = vtid_c = hold_c = spair_c = shma_c = ext_flags = 0
    if ver == 6:
        if len(img_bytes) < off + CKPT_V6_EXT_SZ:
            raise ValueError("checkpoint image shorter than v6 extension header")
        sigact_c, timerfd_c, memfd_c, _res = struct.unpack_from(CKPT_V6_EXT_FMT, img_bytes, off)
        if _res <= 64:
            vtid_c = _res
        else:
            spair_c = _res & 0xFFFF
            shma_c = (_res >> 16) & 0xFFFF
        off += CKPT_V6_EXT_SZ
    elif ver >= 7:
        if len(img_bytes) < off + CKPT_V7_EXT_SZ:
            raise ValueError("checkpoint image shorter than v7 extension header")
        (sigact_c, timerfd_c, memfd_c, vtid_c, hold_c,
         spair_c, shma_c, ext_flags, _rsv) = struct.unpack_from(CKPT_V7_EXT_FMT, img_bytes, off)
        off += CKPT_V7_EXT_SZ
    off += thr_c * CKPT_V5_THREAD_SZ
    pipe_payload_total = 0
    for _ in range(pipe_c):
        _pino, pbytes, _ppad = struct.unpack_from("<QII", img_bytes, off)
        pipe_payload_total += pbytes
        off += CKPT_V5_PIPE_SZ
    off += sock_c * CKPT_V5_SOCK_SZ
    off += epoll_c * CKPT_V5_EPOLL_SZ
    off += fd_c * CKPT_V5_FD_SZ
    vmas = []
    for _ in range(vma_c):
        vs, ve, _vpr, _visl, vdb = struct.unpack_from(CKPT_V5_VMA_FMT, img_bytes, off)
        vmas.append((vs, ve, vdb))
        off += CKPT_V5_VMA_SZ
    memfd_payload_total = 0
    spair_payload_total = 0
    hold_rx_total = 0
    if ver >= 6:
        off += sigact_c * CKPT_V6_SIGACT_SZ
        off += timerfd_c * CKPT_V6_TIMERFD_SZ
        for _ in range(memfd_c):
            _mdev, _mino, _msz, mbytes, _ism = struct.unpack_from(CKPT_V6_MEMFD_FMT, img_bytes, off)
            memfd_payload_total += mbytes
            off += CKPT_V6_MEMFD_SZ
        off += vtid_c * CKPT_V7_VTID_SZ
        for _ in range(spair_c):
            _pid, _ino, _t, _pr, _end, spbytes = struct.unpack_from(CKPT_V7_SPAIR_FMT, img_bytes, off)
            spair_payload_total += spbytes
            off += CKPT_V7_SPAIR_SZ
        off += shma_c * CKPT_V7_SHMA_SZ
        for _ in range(hold_c):
            hvals = struct.unpack_from(CKPT_V7_HOLD_FMT, img_bytes, off)
            hold_rx_total += hvals[14]
            off += CKPT_V7_HOLD_SZ
        if ext_flags & CKPT_V7_HAS_GPU_TABLE:
            off += 8
        CKPT_V7_ALTSTACK_SZ = 24
        if ext_flags & CKPT_V7_HAS_FD_OFD:
            off += fd_c * 8
        if ext_flags & CKPT_V7_HAS_ALTSTACK:
            off += thr_c * CKPT_V7_ALTSTACK_SZ
        if ext_flags & CKPT_V7_HAS_SHFILES:
            shf_c = struct.unpack_from("<I", img_bytes, off)[0]
            off += 4 + shf_c * CKPT_V7_SHFILE_SZ
    off += pipe_payload_total + memfd_payload_total + spair_payload_total + hold_rx_total
    return img_bytes[:off], vmas, off


MAX_DELTA_DECOMP_BYTES = 512 * 1024 * 1024  # 512 MiB cap against delta zip bombs (H-15)


def _decompress_delta_bounded(raw_bytes: bytes) -> bytes:
    dobj = zlib.decompressobj()
    out = dobj.decompress(raw_bytes, MAX_DELTA_DECOMP_BYTES)
    if dobj.unconsumed_tail:
        raise ValueError(f"Delta checkpoint exceeds {MAX_DELTA_DECOMP_BYTES} byte decompression limit")
    tail = dobj.flush(65536)
    if len(out) + len(tail) > MAX_DELTA_DECOMP_BYTES:
        raise ValueError(f"Delta checkpoint exceeds {MAX_DELTA_DECOMP_BYTES} byte decompression limit")
    return out + tail


def _load_ckpt_page_map_inner(ckdir: Path, page_size: int, visited: set, require_hmac: bool = False) -> dict:
    ck_real = ckdir.resolve()
    if str(ck_real) in visited:
        raise ValueError(f"Cycle detected in delta checkpoint chain at '{ckdir.name}'")
    if len(visited) >= 32:
        raise ValueError("Delta checkpoint chain depth exceeds limit (32)")
    visited.add(str(ck_real))
    meta = json.loads((ckdir / "ckpt.json").read_text())
    img_path = ckdir / "ckpt.img"
    delta_path = ckdir / "ckpt.delta"
    if img_path.exists():
        _verify_ckpt_hmac(img_path, meta.get("hmac_sha256", ""), require_hmac, f"checkpoint '{ckdir.name}'")
        raw = img_path.read_bytes()
        _pfx, vmas, off = parse_ckpt_v5_layout(raw)
        pmap = {}
        cur = off
        for vs, _ve, vdb in vmas:
            if vdb == 0:
                continue
            end = cur + vdb
            pos = 0
            while pos < vdb:
                plen = min(page_size, vdb - pos)
                pmap[vs + pos] = raw[cur + pos:cur + pos + plen]
                pos += plen
            cur = end
        return pmap
    if delta_path.exists():
        _verify_ckpt_hmac(delta_path, meta.get("hmac_sha256", ""), require_hmac, f"delta checkpoint '{ckdir.name}'")
        parent_id = meta.get("parent", "")
        if not parent_id:
            raise ValueError(f"Delta checkpoint '{ckdir.name}' missing parent reference")
        validate_safe_name(parent_id, "parent checkpoint")
        pmap = _load_ckpt_page_map_inner(
            CHECKPOINTS_DIR / parent_id, page_size, visited, require_hmac=require_hmac
        )
        blob = _decompress_delta_bounded(delta_path.read_bytes())
        dmagic, dver, dpg, pfx_len, dirty_c, _tot_p, _full_sz = struct.unpack_from("<8s5IQ", blob, 0)
        if dmagic != DELTA_MAGIC or dver != 1:
            raise ValueError("Corrupt delta checkpoint header")
        if dpg != page_size:
            raise ValueError(f"Delta page_size mismatch ({dpg} != {page_size})")
        pos = 36 + pfx_len
        for _ in range(dirty_c):
            vaddr, plen = struct.unpack_from("<QI", blob, pos)
            pos += 12
            pmap[vaddr] = blob[pos:pos + plen]
            pos += plen
        return pmap
    raise FileNotFoundError(f"Neither ckpt.img nor ckpt.delta found in {ckdir}")


def load_ckpt_page_map(ckdir: Path, page_size: int, require_hmac: bool = False) -> dict:
    return _load_ckpt_page_map_inner(ckdir, page_size, set(), require_hmac=require_hmac)


def create_delta_ckpt(parent_dir: Path, child_img_path: Path, out_delta_path: Path, require_hmac: bool = False) -> dict:
    """Compute a page-level (g_page_size) incremental delta against parent checkpoint with zero runtime overhead."""
    page_size = os.sysconf("SC_PAGE_SIZE")
    parent_pages = load_ckpt_page_map(parent_dir, page_size, require_hmac=require_hmac)
    raw = child_img_path.read_bytes()
    if len(raw) >= 8 and struct.unpack_from("<Q", raw, 0)[0] == CKPT_MTREE_MAGIC:
        raise ValueError("incremental --parent delta checkpoints are not supported on multi-process trees")
    prefix, vmas, off = parse_ckpt_v5_layout(raw)

    dirty_chunks = []
    total_pages = 0
    dirty_pages = 0
    cur = off
    for vs, _ve, vdb in vmas:
        if vdb == 0:
            continue
        pos = 0
        while pos < vdb:
            plen = min(page_size, vdb - pos)
            vaddr = vs + pos
            pbytes = raw[cur + pos:cur + pos + plen]
            total_pages += 1
            if parent_pages.get(vaddr) != pbytes:
                dirty_pages += 1
                dirty_chunks.append(struct.pack("<QI", vaddr, plen))
                dirty_chunks.append(pbytes)
            pos += plen
        cur += vdb

    header = struct.pack(
        "<8s5IQ", DELTA_MAGIC, 1, page_size, len(prefix), dirty_pages, total_pages, len(raw)
    )
    uncompressed = b"".join([header, prefix] + dirty_chunks)
    compressed = zlib.compress(uncompressed, level=3)
    out_delta_path.write_bytes(compressed)
    return {
        "page_size": page_size,
        "total_pages": total_pages,
        "dirty_pages": dirty_pages,
        "raw_delta_bytes": len(uncompressed),
        "delta_bytes": len(compressed),
        "full_bytes": len(raw),
    }


def materialize_delta_ckpt(ckdir: Path, out_img_path: Path, require_hmac: bool = False):
    """Reconstruct a bit-exact Mini-CRIU v5 ckpt.img from a delta chain (verified by vroot's native CRC-32!)."""
    meta = json.loads((ckdir / "ckpt.json").read_text())
    delta_path = ckdir / "ckpt.delta"
    _verify_ckpt_hmac(delta_path, meta.get("hmac_sha256", ""), require_hmac, f"delta checkpoint '{ckdir.name}'")
    blob = _decompress_delta_bounded(delta_path.read_bytes())
    dmagic, dver, page_size, pfx_len, dirty_c, _tot_p, _full_sz = struct.unpack_from("<8s5IQ", blob, 0)
    if dmagic != DELTA_MAGIC or dver != 1:
        raise ValueError("Corrupt delta checkpoint header")
    prefix = blob[36:36 + pfx_len]
    parent_id = meta.get("parent", "")
    if not parent_id:
        raise ValueError(f"Delta checkpoint '{ckdir.name}' missing parent reference")
    validate_safe_name(parent_id, "parent checkpoint")
    pmap = load_ckpt_page_map(CHECKPOINTS_DIR / parent_id, page_size, require_hmac=require_hmac)
    pos = 36 + pfx_len
    for _ in range(dirty_c):
        vaddr, plen = struct.unpack_from("<QI", blob, pos)
        pos += 12
        pmap[vaddr] = blob[pos:pos + plen]
        pos += plen

    _pfx2, vmas, _off = parse_ckpt_v5_layout(prefix)
    with open(out_img_path, "wb") as f:
        f.write(prefix)
        for vs, _ve, vdb in vmas:
            if vdb == 0:
                continue
            p = 0
            while p < vdb:
                plen = min(page_size, vdb - p)
                chunk = pmap.get(vs + p)
                if chunk is None or len(chunk) != plen:
                    raise ValueError(f"Missing page at 0x{vs + p:x} during delta materialization")
                f.write(chunk)
                p += plen


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def pack_checkpoint_bundle(ckdir: Path, out_bundle: Path) -> str:
    """Pack a Mini-CRIU v5 checkpoint dir (materializing delta if needed) into a standalone .vckpt.tar.gz bundle."""
    out_bundle.parent.mkdir(parents=True, exist_ok=True)
    tmp_mat = None
    try:
        if not (ckdir / "ckpt.img").exists() and (ckdir / "ckpt.delta").exists():
            fd, tpath = tempfile.mkstemp(prefix="vdelta-", suffix=".img", dir=str(ckdir))
            os.close(fd)
            tmp_mat = Path(tpath)
            materialize_delta_ckpt(ckdir, tmp_mat)
        with tarfile.open(out_bundle, "w:gz", compresslevel=3) as tf:
            for rel in ("ckpt.json", "state.json", "ckpt.img", "ckpt_gpu.img", "upper", "rw"):
                if rel == "ckpt.img" and tmp_mat is not None:
                    tf.add(tmp_mat, arcname="ckpt.img")
                    continue
                src = ckdir / rel
                if rel == "ckpt.json" and src.exists():
                    ckm = json.loads(src.read_text(encoding="utf-8"))
                    if isinstance(ckm, dict):
                        ckm.pop("hmac_sha256", None)
                        ckm.pop("gpu_hmac_sha256", None)
                    raw_meta = json.dumps(ckm, indent=2).encode("utf-8")
                    ti = tarfile.TarInfo(name="ckpt.json")
                    st_m = src.stat()
                    ti.size = len(raw_meta)
                    ti.mode = stat.S_IMODE(st_m.st_mode)
                    ti.mtime = int(st_m.st_mtime)
                    tf.addfile(ti, io.BytesIO(raw_meta))
                    continue
                if src.exists():
                    tf.add(src, arcname=rel, recursive=True)
    finally:
        if tmp_mat is not None:
            tmp_mat.unlink(missing_ok=True)
    return sha256_file(out_bundle)


_UNSAFE_IMPORTED_ENV = frozenset({
    # Dynamic loader / libc injection into the host vroot process.
    "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "LD_DEBUG", "LD_DEBUG_OUTPUT",
    "LD_PROFILE", "LD_PROFILE_OUTPUT", "LD_ORIGIN_PATH", "LD_DYNAMIC_WEAK",
    "LD_ASSUME_KERNEL", "LD_CONFIG_FILE", "LD_PREFER_MAP_32BIT_EXEC",
    "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH",
    "MALLOC_CHECK_", "MALLOC_PERTURB_", "MALLOC_TRACE",
    "MALLOC_MMAP_THRESHOLD_", "MALLOC_TRIM_THRESHOLD_",
    "MALLOC_TOP_PAD_", "MALLOC_MMAP_MAX_",
    # Interpreter startup hooks that would run host-side before the guest.
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT",
    "PYTHONWARNINGS", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB",
    "BASH_ENV", "ENV", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    # Host temp directory & Vulkan/vgpud control vars used before seccomp.
    "TMPDIR",
    "VK_ICD_FILENAMES", "VK_DRIVER_FILES", "VK_LAYER_PATH", "VK_INSTANCE_LAYERS",
    "VGPU_SOCK", "VGPU_TOKEN_FILE", "VGPU_MAX_VRAM_MB", "VGPU_MAX_FENCE_MS",
})
_UNSAFE_IMPORTED_ENV_PREFIXES = ("LD_", "VK_", "VGPU_", "VROOT_VGPU_", "VROOT_SANDBOX_")


def _sanitize_imported_env(env):
    """Drop host-injection variables from an untrusted OCI config or checkpoint bundle.

    Returns (clean_env, dropped_names).
    """
    if not isinstance(env, dict):
        return {}, []
    clean = {}
    dropped = []
    for key, value in env.items():
        key = str(key)
        ku = key.upper()
        if ku in _UNSAFE_IMPORTED_ENV or ku.startswith(_UNSAFE_IMPORTED_ENV_PREFIXES):
            dropped.append(key)
            continue
        clean[key] = str(value)
    return clean, dropped


def _safe_extract_tar(tf: tarfile.TarFile, dest: Path):
    """Extract a checkpoint bundle without following archive links outside dest.

    Regular files and directories are written first. Hardlinks and symlinks
    are created afterwards, deepest path first, so no later write can be
    redirected through a link. Hardlink targets must resolve inside dest.
    """
    dest = dest.resolve()
    prepared = []
    for m in tf.getmembers():
        try:
            rel = _safe_tar_rel(m.name)
        except ValueError as e:
            raise RuntimeError(f"unsafe checkpoint bundle member {m.name!r}: {e}") from e
        if not rel:
            continue
        if m.isdev():
            raise RuntimeError(f"special file in checkpoint bundle: {m.name!r}")
        if not (m.isdir() or m.isreg() or m.issym() or m.islnk()):
            raise RuntimeError(f"unsupported checkpoint bundle member type: {m.name!r}")
        if m.issym():
            p0 = PurePosixPath(rel).parts[0]
            if rel in ("state.json", "ckpt.json", "ckpt.img", "ckpt.delta", "ckpt_gpu.img", "upper", "rw") or p0 == "rw":
                raise RuntimeError(f"symlink not allowed in checkpoint bundle control/rw path: {rel!r}")
        prepared.append((m, rel))

    # 1) Directories first, so parents are real directories during file writes.
    for m, rel in prepared:
        if not m.isdir():
            continue
        target = dest / rel
        if not _path_within(dest, target):
            raise RuntimeError(f"escaping directory in checkpoint bundle: {rel!r}")
        target.mkdir(parents=True, exist_ok=True)

    # 2) Regular files. No symlink exists yet, so open() cannot follow one.
    for m, rel in prepared:
        if not m.isreg():
            continue
        target = dest / rel
        if not _path_within(dest, target):
            raise RuntimeError(f"escaping path in checkpoint bundle: {rel!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                raise RuntimeError(f"conflicting directory in checkpoint bundle: {rel!r}")
            target.unlink()
        src = tf.extractfile(m)
        if src is None:
            continue
        with open(target, "wb") as out:
            shutil.copyfileobj(src, out, length=128 * 1024)
        try:
            os.chmod(target, m.mode & 0o7777)
        except OSError:
            pass

    # 3) Links last, deepest first. A link can therefore never be the parent
    #    of another extracted entry.
    links = [(m, rel) for m, rel in prepared if m.islnk() or m.issym()]
    links.sort(key=lambda item: len(PurePosixPath(item[1]).parts), reverse=True)
    for m, rel in links:
        if not m.islnk():
            continue
        target = dest / rel
        if not _path_within(dest, target):
            raise RuntimeError(f"escaping hardlink in checkpoint bundle: {rel!r}")
        try:
            link_rel = _safe_tar_rel(m.linkname)
        except ValueError as e:
            raise RuntimeError(f"unsafe hardlink target {m.linkname!r}: {e}") from e
        if not link_rel:
            raise RuntimeError(f"empty hardlink target {m.linkname!r}")
        link_target = dest / link_rel
        if not _path_within(dest, link_target):
            raise RuntimeError(f"escaping hardlink target {m.linkname!r}")
        if not link_target.is_file() or link_target.is_symlink():
            raise RuntimeError(f"hardlink target is not a regular file: {m.linkname!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                raise RuntimeError(f"conflicting directory in checkpoint bundle: {rel!r}")
            target.unlink()
        try:
            if hasattr(os, "link"):
                os.link(link_target, target)
            else:
                shutil.copy2(link_target, target)
        except OSError:
            shutil.copy2(link_target, target)

    for m, rel in links:
        if not m.issym():
            continue
        target = dest / rel
        if not _path_within(dest, target):
            raise RuntimeError(f"escaping symlink in checkpoint bundle: {rel!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            if target.is_dir() and not target.is_symlink():
                raise RuntimeError(f"conflicting directory in checkpoint bundle: {rel!r}")
            target.unlink()
        os.symlink(m.linkname, target)

    # 4) Restore directory modes last (preserving owner 0700 so host Python can inspect & clean up).
    for m, rel in prepared:
        if not m.isdir():
            continue
        try:
            os.chmod(dest / rel, (m.mode & 0o7777) | 0o700)
        except OSError:
            pass


def unpack_checkpoint_bundle(bundle_path: Path, ckpt_id: str, expected_sha256: str = "") -> Path:
    """Verify and safely extract a portable .vckpt.tar.gz bundle, resolving local OCI rootfs automatically."""
    if not bundle_path.exists():
        raise FileNotFoundError(f"Checkpoint bundle not found: {bundle_path}")
    actual_sha = sha256_file(bundle_path)
    if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
        raise RuntimeError(f"Bundle SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")

    validate_safe_name(ckpt_id, "checkpoint name")
    ckdir = CHECKPOINTS_DIR / ckpt_id
    if ckdir.exists():
        shutil.rmtree(ckdir, ignore_errors=True)
    ckdir.mkdir(parents=True, exist_ok=True)
    ckroot = ckdir.resolve()
    with tarfile.open(bundle_path, "r:gz") as tf:
        _safe_extract_tar(tf, ckroot)

    # Control entries are consumed by host Python after extraction. They must
    # be real files/dirs inside ckdir, never symlinks that redirect reads,
    # writes or safe_copytree() to a host path.
    for control in ("state.json", "ckpt.json", "ckpt.img", "ckpt.delta", "ckpt_gpu.img", "upper", "rw", "rw/tmp", "rw/run"):
        if (ckdir / control).is_symlink():
            raise RuntimeError(f"checkpoint bundle control entry is a symlink: {control}")
    rw_ck = ckdir / "rw"
    if rw_ck.exists() and rw_ck.is_dir():
        for root_p, dirs, files in os.walk(rw_ck, followlinks=False):
            for entry in list(dirs) + list(files):
                ep = Path(root_p) / entry
                if ep.is_symlink():
                    raise RuntimeError(f"symlink not allowed in checkpoint bundle rw/: {ep.relative_to(ckdir)}")

    sf = ckdir / "state.json"
    if sf.exists():
        st = json.loads(sf.read_text())
        if not isinstance(st, dict):
            raise RuntimeError("invalid state.json in checkpoint bundle")
        if "env" in st:
            raw_env = st.get("env")
            clean_env, dropped_env = _sanitize_imported_env(raw_env)
            if dropped_env:
                print(
                    "[vrun] Imported bundle: dropped unsafe environment variables: "
                    + ", ".join(sorted(dropped_env)),
                    file=sys.stderr,
                )
            if isinstance(raw_env, dict):
                st["env"] = clean_env
            else:
                st.pop("env", None)
                print("[vrun] Imported bundle: malformed environment was dropped.", file=sys.stderr)
        # Never trust a rootfs path from a portable bundle. Reuse it only when
        # it is a real image rootfs inside this host's IMAGES_DIR.
        local_rf = None
        rf = st.get("rootfs", "")
        if rf:
            try:
                candidate = Path(rf).expanduser().resolve()
                if candidate.name == "rootfs" and candidate.is_dir() and _path_within(IMAGES_DIR, candidate):
                    local_rf = candidate
            except (OSError, RuntimeError):
                local_rf = None
        if local_rf is None:
            img = st.get("image", "")
            if not isinstance(img, str) or not img:
                raise RuntimeError("imported checkpoint bundle has no image reference and no local rootfs")
            repo, tag = parse_image_ref(img)
            local_rf = IMAGES_DIR / image_key(repo, tag) / "rootfs"
            if not local_rf.exists():
                pull_image(img)
            local_rf = local_rf.resolve()
        st["rootfs"] = str(local_rf)
        # Imported bundles must not smuggle arbitrary host bind mounts into
        # the restored container; the user can add trusted binds explicitly.
        if st.get("user_volumes") or st.get("volumes"):
            print("[vrun] Imported bundle: host volume binds were dropped for safety.", file=sys.stderr)
        st["user_volumes"] = []
        st["volumes"] = []
        _strip_imported_runtime_state(st)
        sf.write_text(json.dumps(st, indent=2))

    cmf = ckdir / "ckpt.json"
    if cmf.exists() and not cmf.is_symlink():
        ckm = json.loads(cmf.read_text(encoding="utf-8"))
        if not isinstance(ckm, dict):
            raise RuntimeError("invalid ckpt.json in checkpoint bundle")
        ckm.pop("hmac_sha256", None)
        ckm.pop("gpu_hmac_sha256", None)
        if expected_sha256:
            rekey = _get_or_create_ckpt_hmac_key(create=True)
            if (ckdir / "ckpt.img").exists():
                ckm["hmac_sha256"] = _compute_file_hmac(ckdir / "ckpt.img", rekey)
            elif (ckdir / "ckpt.delta").exists():
                ckm["hmac_sha256"] = _compute_file_hmac(ckdir / "ckpt.delta", rekey)
            if (ckdir / "ckpt_gpu.img").exists():
                ckm["gpu_hmac_sha256"] = _compute_file_hmac(ckdir / "ckpt_gpu.img", rekey)
        cmf.write_text(json.dumps(ckm, indent=2))
    return ckdir


def detect_host_va_limit():
    """Return (va_bits, task_size_limit) for the running ARM64 kernel via /proc/self/maps."""
    max_addr = 0
    try:
        with open("/proc/self/maps", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                dash = line.find("-")
                sp = line.find(" ")
                if 0 < dash < sp:
                    hi = int(line[dash + 1:sp], 16)
                    if hi > max_addr:
                        max_addr = hi
    except OSError:
        return (48, 1 << 48)
    if max_addr > (1 << 48):
        return (52, 1 << 52)
    if max_addr > (1 << 39):
        return (48, 1 << 48)
    return (39, 1 << 39)


def check_ckpt_va_compat(img_path: Path):
    """Fail fast if a checkpoint contains VMAs above this host kernel's VA_BITS limit (e.g. 48-bit Linux -> 39-bit Android)."""
    va_bits, task_limit = detect_host_va_limit()
    try:
        raw = img_path.read_bytes()
        _pfx, vmas, _off = parse_ckpt_v5_layout(raw)
    except Exception:
        return  # Let vroot's native CRC-32 / header validation report corrupt/legacy images
    max_vma_end = 0
    for _vs, ve, _vdb in vmas:
        if ve > max_vma_end:
            max_vma_end = ve
    if max_vma_end > task_limit:
        raise RuntimeError(
            f"VA_BITS mismatch: checkpoint maps guest VMA up to 0x{max_vma_end:x}, exceeding this host's "
            f"{va_bits}-bit user address space (0x{task_limit:x}). Cross-host migrate/restore requires "
            f"compatible kernel VA width (e.g. 39-bit Android <-> 39-bit Android or 48-bit Linux <-> 48-bit Linux)."
        )


def cmd_restore(args):
    """Resurrect a live checkpointed container (exact RAM, ARM64 regs, NEON, TLS, pipes, FDs & OverlayFS)!"""
    from_bundle = getattr(args, "from_bundle", None)
    temp_ckpt = False
    if from_bundle:
        ckpt_id = args.checkpoint or f"bundle-{int(time.time() * 1000) % 1000000}"
        try:
            ckdir = unpack_checkpoint_bundle(Path(from_bundle), ckpt_id, getattr(args, "sha256", "") or "")
        except Exception as e:
            print(f"vrun restore: failed to unpack bundle '{from_bundle}': {e}", file=sys.stderr)
            sys.exit(1)
        temp_ckpt = not bool(args.checkpoint)
    else:
        ckpt_id = args.checkpoint
        if not ckpt_id:
            print("vrun restore: specify a checkpoint name or --from-bundle <file>", file=sys.stderr)
            sys.exit(1)
        validate_safe_name(ckpt_id, "checkpoint name")
        ckdir = CHECKPOINTS_DIR / ckpt_id
    mf = ckdir / "ckpt.json"
    img_file = ckdir / "ckpt.img"
    delta_file = ckdir / "ckpt.delta"
    if not mf.exists() or (not img_file.exists() and not delta_file.exists()):
        print(f"vrun restore: checkpoint '{ckpt_id}' not found", file=sys.stderr)
        sys.exit(1)

    meta = json.loads(mf.read_text())
    req_hmac = bool(getattr(args, "require_hmac", False))
    primary_img = img_file if img_file.exists() else delta_file
    try:
        _verify_ckpt_hmac(primary_img, meta.get("hmac_sha256", ""), req_hmac, f"checkpoint '{ckpt_id}'")
        gpu_chk = ckdir / "ckpt_gpu.img"
        if gpu_chk.exists() or meta.get("gpu_hmac_sha256"):
            if not gpu_chk.exists():
                raise RuntimeError(f"checkpoint '{ckpt_id}' missing ckpt_gpu.img")
            _verify_ckpt_hmac(gpu_chk, meta.get("gpu_hmac_sha256", ""), req_hmac, f"checkpoint '{ckpt_id}' GPU state")
    except Exception as e:
        print(f"vrun restore: integrity verification failed: {e}", file=sys.stderr)
        sys.exit(1)
    orig_st = json.loads((ckdir / "state.json").read_text())
    cname = validate_safe_name(args.name or f"{meta['container']}-r{int(time.time()) % 10000}", "container name")
    cdir = CONTAINERS_DIR / cname
    if (cdir / "state.json").exists():
        cur_st = json.loads((cdir / "state.json").read_text())
        if pid_alive(cur_st.get("pid", 0)):
            cmd_stop(argparse.Namespace(name=cname))
        else:
            _cleanup_container_vgpu(cur_st)
    cdir.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    mat_img = None
    if not img_file.exists() and delta_file.exists():
        mat_img = cdir / ".delta_restore.img"
        try:
            materialize_delta_ckpt(ckdir, mat_img, require_hmac=req_hmac)
        except Exception as e:
            mat_img.unlink(missing_ok=True)
            print(f"vrun restore: failed to materialize delta checkpoint '{ckpt_id}': {e}", file=sys.stderr)
            sys.exit(1)
        img_file = mat_img
    try:
        check_ckpt_va_compat(img_file)
    except RuntimeError as e:
        if mat_img:
            mat_img.unlink(missing_ok=True)
        print(f"vrun restore: {e}", file=sys.stderr)
        sys.exit(1)
    vnet_ip = args.ip or (orig_st.get("ip") if cname == meta["container"] else None) or alloc_vnet_ip(cname)
    upper_dir = cdir / "upper"
    rw_dir = cdir / "rw"
    meta_dir = cdir / "meta"
    if (ckdir / "upper").exists():
        safe_copytree(ckdir / "upper", upper_dir)
    else:
        upper_dir.mkdir(parents=True, exist_ok=True)
    if (ckdir / "rw").exists():
        safe_copytree(ckdir / "rw", rw_dir)
    else:
        rw_dir.mkdir(parents=True, exist_ok=True)
    if (ckdir / "meta").exists() and not (ckdir / "meta").is_symlink():
        safe_copytree(ckdir / "meta", meta_dir)
    else:
        meta_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(meta_dir, 0o700)
    except OSError:
        pass
    for sub in ("tmp", "run"):
        sp = rw_dir / sub
        if sp.is_symlink():
            raise RuntimeError(f"refusing to bind symlinked rw/{sub} in restore")
        sp.mkdir(parents=True, exist_ok=True)

    # Rebuild binds (remapping old container rw/tmp & rw/run to this restored container's rw/)
    binds = [f"{rw_dir / 'tmp'}:/tmp", f"{rw_dir / 'run'}:/run"]
    for vol in orig_st.get("user_volumes") or []:
        if ":" in vol:
            hp, gp = vol.split(":", 1)
            binds.append(f"{os.path.abspath(os.path.expanduser(hp))}:{gp}")

    ckpt_ctl = cdir / "ckpt.ctl"
    vroot_cmd = [
        str(VROOT_BIN),
        "--hostname", orig_st.get("name", cname),
        "--ip", vnet_ip,
        "--upper", str(upper_dir),
        "--meta-dir", str(meta_dir),
        "--ckpt-ctl", str(ckpt_ctl),
        "--restore", str(img_file),
        "--pid1",
        "--inherit-env",
    ]
    use_sandbox_strict = bool(getattr(args, "sandbox_strict", False) or orig_st.get("sandbox_strict", False))
    use_sandbox_audit = bool(getattr(args, "sandbox_audit", False) or orig_st.get("sandbox_audit", False))
    use_hardened = bool(getattr(args, "hardened", False) or orig_st.get("hardened", False))
    use_sandbox = bool(getattr(args, "sandbox", False) or orig_st.get("sandbox", False) or use_sandbox_strict or use_sandbox_audit)
    use_no_net = bool(getattr(args, "no_net", False) or orig_st.get("no_net", False))
    gpu_img_file = ckdir / "ckpt_gpu.img"
    use_gpu_compute = bool(getattr(args, "gpu", False) or orig_st.get("gpu", False) or gpu_img_file.exists())

    _default_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "TERM": "xterm-256color",
    }
    raw_env = orig_st.get("env") if isinstance(orig_st.get("env"), dict) else dict(_default_env)
    env = _safe_host_exec_env(raw_env)

    vgpu_meta = {}
    use_gpu_raw = False
    if use_gpu_compute:
        need_raw_kgsl, vgpu_meta = _wire_vgpu_compute(
            binds,
            env,
            is_sandbox=bool(use_sandbox or use_no_net),
            is_gui=bool(orig_st.get("gui", False)),
            watch_pid=(0 if args.detach else os.getpid()),
        )
        use_gpu_raw = bool(need_raw_kgsl)

    def _drop_staged_and_cleanup_vgpu():
        vctl = vgpu_meta.get("vgpu_ctl")
        if vctl:
            try:
                _vgpu_ctl_call(Path(vctl), VGPU_CTL_OP_DROP_STAGED, timeout=5.0)
            except Exception:
                pass
        if vgpu_meta:
            _cleanup_container_vgpu(vgpu_meta)

    try:
        if use_gpu_compute and gpu_img_file.exists():
            vctl = vgpu_meta.get("vgpu_ctl")
            if not vctl:
                raise RuntimeError("vgpu control socket unavailable for ckpt_gpu.img replay")
            _vgpu_ctl_call(Path(vctl), VGPU_CTL_OP_RESTORE_REPLAY, str(gpu_img_file.resolve()))

        # H-15: Preserve exact sandbox strictness (never silently downgrade --sandbox-strict -> --sandbox!)
        if use_sandbox_strict:
            vroot_cmd.append("--sandbox-strict")
        elif use_sandbox_audit:
            vroot_cmd.append("--sandbox-audit")
        elif use_sandbox:
            vroot_cmd.append("--sandbox")
        elif use_hardened:
            vroot_cmd.append("--hardened")
        if use_no_net:
            vroot_cmd.append("--no-net")
        if getattr(args, "read_only", False) or orig_st.get("read_only", False):
            vroot_cmd.append("--read-only")
        pl = int(getattr(args, "pids_limit", 0) or orig_st.get("pids_limit") or 0)
        if pl > 0:
            vroot_cmd.extend(["--pids-limit", str(pl)])
        allow_lb = [int(p) for p in (getattr(args, "allow_loopback", None) or orig_st.get("allow_loopback") or [])]
        for lp in allow_lb:
            vroot_cmd.extend(["--allow-loopback", str(lp)])
        vwake_rp = int(getattr(args, "vwake_reattach", 0) or 0)
        if vwake_rp > 0:
            vroot_cmd.extend(["--vwake-reattach", str(vwake_rp)])
        if use_gpu_raw:
            vroot_cmd.append("--gpu")
        if getattr(args, "no_rewrite", False) or orig_st.get("no_rewrite", False):
            vroot_cmd.append("--no-rewrite")
        if getattr(args, "debug", False):
            vroot_cmd.append("--debug")
        ports = args.publish if args.publish is not None else (orig_st.get("ports") or [])
        for pm in ports:
            parsed = parse_publish_spec(pm)
            if parsed:
                bip, hp, gp = parsed
                vroot_cmd.extend(["--map-port", f"{gp}:{hp}:{bip}"])
        for b in binds:
            vroot_cmd.extend(["--bind", b])
        _append_dedup_dir_arg(vroot_cmd)
        vroot_cmd.append(orig_st["rootfs"])

        if args.detach:
            log_path = cdir / "container.log"
            proc = None
            rc = None
            attempts = 0
            for _retry in range(8):
                attempts += 1
                log_f = open(log_path, "wb")
                proc = subprocess.Popen(
                    vroot_cmd, env=_with_host_vroot_env(env), stdin=subprocess.DEVNULL,
                    stdout=log_f, stderr=subprocess.STDOUT, start_new_session=True,
                )
                log_f.close()
                # Bounded settle window: wait long enough for whole-image CRC32 + VMA mapping.
                # Retry immediately on EX_TEMPFAIL (75 = rare host ASLR VA collision), return early
                # once live guest stdout appears (fast warm-boot!), and fail loudly on startup errors.
                attempt_t0 = time.monotonic()
                settle_deadline = attempt_t0 + 0.6
                ready_port = int(getattr(args, "ready_port", 0) or 0)
                rc = None
                while time.monotonic() < settle_deadline:
                    rc = proc.poll()
                    if rc is not None:
                        break
                    if ready_port > 0:
                        try:
                            with socket.create_connection(("127.0.0.1", ready_port), timeout=0.02):
                                break
                        except OSError:
                            pass
                    if (time.monotonic() - attempt_t0) >= 0.08 and log_path.exists() and log_path.stat().st_size > 0:
                        try:
                            head = log_path.read_bytes()[:24]
                            if not head.startswith(b"vroot-restore:"):
                                break
                        except OSError:
                            pass
                    time.sleep(0.015 if ready_port > 0 else 0.02)
                if rc == 75:
                    if use_gpu_compute and gpu_img_file.exists():
                        _vgpu_replay_reset(vgpu_meta, gpu_img_file)
                    continue
                break
            if mat_img is not None:
                mat_img.unlink(missing_ok=True)
            if proc is not None and rc is not None:
                _drop_staged_and_cleanup_vgpu()
                log_tail = ""
                try:
                    log_tail = (cdir / "container.log").read_text(errors="replace")[-500:].strip()
                except OSError:
                    pass
                if temp_ckpt:
                    shutil.rmtree(ckdir, ignore_errors=True)
                print(f"vrun restore: restored container '{cname}' exited immediately (rc={rc})\n{log_tail}", file=sys.stderr)
                sys.exit(1)
            assert proc is not None
            new_st = dict(orig_st)
            _strip_imported_runtime_state(new_st)
            new_st.update({
                "name": cname,
                "upper": str(upper_dir),
                "meta_dir": str(meta_dir),
                "pid": proc.pid,
                "ip": vnet_ip,
                "ports": ports,
                "volumes": binds,
                "ckpt_ctl": str(ckpt_ctl),
                "vwake_ctl": getattr(args, "vwake_ctl", None) or orig_st.get("vwake_ctl") or "",
                "sandbox": bool(use_sandbox or use_no_net),
                "sandbox_strict": use_sandbox_strict,
                "sandbox_audit": use_sandbox_audit,
                "hardened": use_hardened,
                "no_net": use_no_net,
                "read_only": bool(getattr(args, "read_only", False) or orig_st.get("read_only", False)),
                "pids_limit": pl,
                "gpu": bool(use_gpu_compute),
                "gpu_raw_kgsl": use_gpu_raw,
                "vgpud_pid": int(vgpu_meta.get("vgpud_pid", 0) or 0),
                "vgpu_dir": str(vgpu_meta.get("vgpu_dir", "")),
                "stopped_by_user": False,
                "restored_from": ckpt_id,
                "started_at": time.time(),
            })
            _write_json_atomic(cdir / "state.json", new_st)
            if temp_ckpt:
                shutil.rmtree(ckdir, ignore_errors=True)
            dt_ms = (time.monotonic() - t0) * 1000
            print(f"[vrun restore] Resurrected '{ckpt_id}' -> '{cname}' (pid={proc.pid}, ip={vnet_ip}, attempts={attempts}) in {dt_ms:.1f} ms!")
            return

        print(f"[vrun restore] Resurrecting '{ckpt_id}' -> '{cname}' (foreground)...")
        sys.stdout.flush()
        os.execve(str(VROOT_BIN), vroot_cmd, _with_host_vroot_env(env))
    except Exception as e:
        _drop_staged_and_cleanup_vgpu()
        if mat_img is not None:
            mat_img.unlink(missing_ok=True)
        if temp_ckpt:
            shutil.rmtree(ckdir, ignore_errors=True)
        print(f"vrun restore: failed: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_checkpoints(args):
    CHECKPOINTS_DIR.mkdir(parents=True, exist_ok=True)
    rm_targets = []
    if getattr(args, "rm", None):
        rm_targets.append(args.rm)
    ck_args = list(getattr(args, "ck_args", None) or [])
    if ck_args:
        if ck_args[0] in ("rm", "delete"):
            if len(ck_args) < 2:
                print("vrun checkpoints: usage: vrun checkpoints rm <name> [name ...]", file=sys.stderr)
                sys.exit(1)
            rm_targets.extend(ck_args[1:])
        elif ck_args[0] not in ("ls", "list"):
            print(f"vrun checkpoints: unknown subcommand '{ck_args[0]}' (use 'ls' or 'rm <name>')", file=sys.stderr)
            sys.exit(1)
    if rm_targets:
        failed = False
        for target in rm_targets:
            validate_safe_name(target, "checkpoint name")
            ckdir = CHECKPOINTS_DIR / target
            if not ckdir.exists():
                print(f"vrun checkpoints: '{target}' not found", file=sys.stderr)
                failed = True
                continue
            dependents = []
            for d in CHECKPOINTS_DIR.iterdir():
                mf = d / "ckpt.json"
                if mf.exists() and d.name != target:
                    try:
                        if json.loads(mf.read_text()).get("parent") == target:
                            dependents.append(d.name)
                    except Exception:
                        pass
            if dependents:
                print(f"vrun checkpoints: cannot delete '{target}' while delta children depend on it: {', '.join(dependents)}", file=sys.stderr)
                failed = True
                continue
            shutil.rmtree(ckdir, ignore_errors=True)
            print(f"[vrun checkpoints] Deleted '{target}'")
        if failed:
            sys.exit(1)
        return
    items = []
    for d in sorted(CHECKPOINTS_DIR.iterdir()):
        mf = d / "ckpt.json"
        if mf.exists():
            try:
                items.append(json.loads(mf.read_text()))
            except Exception:
                pass
    if not items:
        print("(no checkpoints)")
        return
    print(f"{'CHECKPOINT':24s} {'SOURCE':14s} {'IMAGE':20s} {'RAM IMG':10s} {'CREATED':19s} {'DETAILS'}")
    for m in items:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(m.get("created_at", 0)))
        det = m.get("status", "")
        if m.get("parent") and m.get("delta"):
            di = m["delta"]
            saved = (1.0 - (di["delta_bytes"] / max(1, di["full_bytes"]))) * 100.0
            det = f"delta<-{m['parent']} ({di['dirty_pages']}/{di['total_pages']}p, {saved:.1f}% saved) {det}"
        print(f"{m['id']:24s} {m['container']:14s} {m.get('image','-'):20s} {format_bytes(m.get('img_bytes',0)):10s} {ts:19s} {det}")


# --- Lab Exp #17: Save-State & Time-Travel Rewind (vrun savepoint / savepoints / rewind) ---

SAVEPOINT_HOLD_SAFE_SEC = 12.0  # Safe margin below ckpt_wait_hold_release()'s 15s C timeout
_SAVEPOINT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def is_valid_savepoint_name(name: str) -> bool:
    if not isinstance(name, str) or not name:
        return False
    if "/" in name or "\\" in name or ".." in name or "\x00" in name:
        return False
    return bool(_SAVEPOINT_NAME_RE.fullmatch(name))


def validate_savepoint_name(name: str) -> str:
    if not is_valid_savepoint_name(name):
        print(
            f"vrun: invalid savepoint name {name!r} "
            "(must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without '/', '..', or leading '.')",
            file=sys.stderr,
        )
        sys.exit(1)
    return name


def _resolve_savepoint_dir(sp_name: str) -> Path:
    if not is_valid_savepoint_name(sp_name):
        raise RuntimeError(f"invalid savepoint name {sp_name!r}")
    SAVEPOINTS_DIR.mkdir(parents=True, exist_ok=True)
    base = SAVEPOINTS_DIR.resolve()
    candidate = (base / sp_name).resolve()
    if candidate.parent != base or candidate.name != sp_name:
        raise RuntimeError(f"savepoint path escapes store: {sp_name!r}")
    return SAVEPOINTS_DIR / sp_name


def _canonical_json_sha256(obj: dict) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _should_skip_tree_entry(name: str, mode: int, kind: str) -> bool:
    if stat.S_ISSOCK(mode) or stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return True
    if name == ".wh..wh..shm":
        return True
    if kind == "meta":
        if ".mig." in name or ".tmp" in name:
            return True
    elif kind == "rw":
        if name.startswith(".vshm-") or name.startswith(".s.PGSQL."):
            return True
    return False


def _copy_tree_strict(src: Path, dst: Path, kind: str) -> None:
    """Fail-closed tree copy preserving symlinks, modes, empty files, and OverlayFS whiteouts."""
    if dst.exists() or dst.is_symlink():
        if dst.is_symlink() or not dst.is_dir():
            dst.unlink()
        else:
            shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)
    if not src.exists():
        return
    dir_modes = []
    for root, dirs, files in os.walk(src, topdown=True, followlinks=False):
        rel = Path(root).relative_to(src)
        target_dir = dst / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            rst = os.lstat(root)
            dir_modes.append((target_dir, stat.S_IMODE(rst.st_mode)))
        except OSError as e:
            raise RuntimeError(f"failed to stat source directory '{root}': {e}") from e

        keep_dirs = []
        for d in sorted(dirs):
            sp = Path(root) / d
            dp = target_dir / d
            st_d = os.lstat(sp)
            if stat.S_ISLNK(st_d.st_mode):
                os.symlink(os.readlink(sp), dp)
            elif stat.S_ISDIR(st_d.st_mode):
                keep_dirs.append(d)
        dirs[:] = keep_dirs

        for fname in sorted(files):
            sp = Path(root) / fname
            dp = target_dir / fname
            st_f = os.lstat(sp)
            if _should_skip_tree_entry(fname, st_f.st_mode, kind):
                continue
            if stat.S_ISLNK(st_f.st_mode):
                os.symlink(os.readlink(sp), dp)
            elif stat.S_ISREG(st_f.st_mode):
                shutil.copy2(sp, dp)
                os.chmod(dp, stat.S_IMODE(st_f.st_mode))
            else:
                raise RuntimeError(f"unsupported file type at '{sp}' (mode={oct(st_f.st_mode)})")

    for tdir, dmode in reversed(dir_modes):
        if kind == "meta" and tdir == dst:
            os.chmod(tdir, 0o700)
        else:
            os.chmod(tdir, dmode)


def _hash_tree_manifest(root: Path) -> list[dict[str, Any]]:
    """Build deterministic entry list with modes, symlink targets, and SHA-256 digests."""
    entries: list[dict[str, Any]] = []
    if not root.exists():
        return entries
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError(f"savepoint tree root '{root}' is not a real directory")
    for cur_root, dirs, files in os.walk(root, topdown=True, followlinks=False):
        rel_dir = Path(cur_root).relative_to(root)
        keep_dirs = []
        for d in sorted(dirs):
            sp = Path(cur_root) / d
            rel_path = (rel_dir / d).as_posix() if rel_dir != Path(".") else d
            st_d = os.lstat(sp)
            if stat.S_ISLNK(st_d.st_mode):
                entries.append({"path": rel_path, "type": "symlink", "target": os.readlink(sp)})
            elif stat.S_ISDIR(st_d.st_mode):
                entries.append({"path": rel_path, "type": "dir", "mode": stat.S_IMODE(st_d.st_mode)})
                keep_dirs.append(d)
            else:
                raise RuntimeError(f"unexpected non-directory entry '{sp}'")
        dirs[:] = keep_dirs

        for fname in sorted(files):
            sp = Path(cur_root) / fname
            rel_path = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
            st_f = os.lstat(sp)
            if stat.S_ISLNK(st_f.st_mode):
                entries.append({"path": rel_path, "type": "symlink", "target": os.readlink(sp)})
            elif stat.S_ISREG(st_f.st_mode):
                entries.append({
                    "path": rel_path,
                    "type": "file",
                    "size": int(st_f.st_size),
                    "mode": stat.S_IMODE(st_f.st_mode),
                    "sha256": _sha256_file(sp),
                })
            else:
                raise RuntimeError(f"unexpected special file in savepoint '{sp}'")
    entries.sort(key=lambda e: (e["path"], e["type"]))
    return entries


def _verify_tree_manifest(root: Path, expected: list[dict[str, Any]] | None, label: str) -> None:
    if not isinstance(expected, list):
        raise RuntimeError(f"savepoint manifest '{label}' tree is invalid")
    actual = _hash_tree_manifest(root)
    if len(actual) != len(expected):
        raise RuntimeError(
            f"savepoint tree '{label}' entry count mismatch (expected {len(expected)}, got {len(actual)})"
        )
    for exp, act in zip(expected, actual):
        if exp != act:
            raise RuntimeError(
                f"savepoint integrity mismatch in '{label}' at '{exp.get('path', '?')}'"
            )


def _validate_savepoint_bundle(sp_dir: Path, expected_container: str = "", require_hmac: bool = False) -> tuple:
    """Strictly validate savepoint manifest, SHA-256 digests, VA_BITS, and tree integrity before mutating state."""
    if not is_valid_savepoint_name(sp_dir.name):
        raise RuntimeError(f"invalid savepoint name {sp_dir.name!r}")
    if not sp_dir.exists() or sp_dir.is_symlink() or not sp_dir.is_dir():
        raise RuntimeError(f"savepoint '{sp_dir.name}' not found")
    mf = sp_dir / "manifest.json"
    if not mf.exists() or mf.is_symlink() or not mf.is_file():
        raise RuntimeError(f"savepoint '{sp_dir.name}' missing manifest.json")
    try:
        manifest = json.loads(mf.read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"corrupt manifest.json: {e}") from e
    if not isinstance(manifest, dict) or manifest.get("version") != 1:
        raise RuntimeError("unsupported or invalid savepoint manifest version")
    payload = manifest.get("payload")
    if not isinstance(payload, dict):
        raise RuntimeError("savepoint manifest missing payload object")
    if manifest.get("payload_sha256") != _canonical_json_sha256(payload):
        raise RuntimeError("savepoint manifest checksum mismatch (payload_sha256)")
    phmac = manifest.get("payload_hmac_sha256", "")
    if phmac:
        if not isinstance(phmac, str) or len(phmac) != 64:
            raise RuntimeError("savepoint manifest invalid payload_hmac_sha256")
        key = _get_or_create_ckpt_hmac_key(create=False)
        if key is None:
            raise RuntimeError(
                f"savepoint '{sp_dir.name}': payload HMAC present but local key {_ckpt_hmac_key_path()} is missing"
            )
        canon_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not hmac.compare_digest(_compute_bytes_hmac(canon_bytes, key), phmac.lower()):
            raise RuntimeError("savepoint manifest HMAC mismatch (payload_hmac_sha256)")
    elif _hmac_required(require_hmac):
        raise RuntimeError(
            f"savepoint '{sp_dir.name}': unsigned legacy savepoint rejected (--require-hmac / VROOT_REQUIRE_CKPT_HMAC=1)"
        )

    sp_id = payload.get("id", "")
    if not is_valid_savepoint_name(sp_id) or sp_id != sp_dir.name:
        raise RuntimeError(f"savepoint manifest id mismatch: {sp_id!r} vs {sp_dir.name!r}")
    cname = payload.get("container", "")
    if not is_safe_name(cname):
        raise RuntimeError(f"invalid container name in savepoint manifest: {cname!r}")
    if expected_container and cname != expected_container:
        raise RuntimeError(f"savepoint belongs to container '{cname}', not '{expected_container}'")

    vckpt = sp_dir / "process.vckpt"
    if not vckpt.exists() or vckpt.is_symlink() or not vckpt.is_file():
        raise RuntimeError("savepoint missing process.vckpt")
    vinfo = payload.get("process_vckpt") or {}
    if vckpt.stat().st_size != int(vinfo.get("size", -1)):
        raise RuntimeError("process.vckpt size mismatch")
    if _sha256_file(vckpt) != vinfo.get("sha256"):
        raise RuntimeError("process.vckpt SHA-256 mismatch")
    _verify_ckpt_hmac(vckpt, vinfo.get("hmac_sha256", ""), require_hmac, f"savepoint '{sp_dir.name}' process.vckpt")
    try:
        parse_ckpt_v5_layout(vckpt.read_bytes())
    except Exception as e:
        raise RuntimeError(f"process.vckpt header validation failed: {e}") from e
    check_ckpt_va_compat(vckpt)

    gpu_img = sp_dir / "ckpt_gpu.img"
    ginfo = payload.get("ckpt_gpu")
    if ginfo is not None:
        if not gpu_img.exists() or gpu_img.is_symlink() or not gpu_img.is_file():
            raise RuntimeError("savepoint missing ckpt_gpu.img")
        if gpu_img.stat().st_size != int(ginfo.get("size", -1)):
            raise RuntimeError("ckpt_gpu.img size mismatch")
        if _sha256_file(gpu_img) != ginfo.get("sha256"):
            raise RuntimeError("ckpt_gpu.img SHA-256 mismatch")
        _verify_ckpt_hmac(gpu_img, ginfo.get("hmac_sha256", ""), require_hmac, f"savepoint '{sp_dir.name}' ckpt_gpu.img")
    elif gpu_img.exists() or gpu_img.is_symlink():
        raise RuntimeError("unexpected unsealed ckpt_gpu.img in savepoint")

    st_file = sp_dir / "state.json"
    if not st_file.exists() or st_file.is_symlink() or not st_file.is_file():
        raise RuntimeError("savepoint missing state.json")
    st_info = payload.get("state_json") or {}
    if st_file.stat().st_size != int(st_info.get("size", -1)):
        raise RuntimeError("state.json size mismatch")
    if _sha256_file(st_file) != st_info.get("sha256"):
        raise RuntimeError("state.json SHA-256 mismatch")
    try:
        orig_st = json.loads(st_file.read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"corrupt state.json in savepoint: {e}") from e
    if not isinstance(orig_st, dict) or not orig_st.get("rootfs") or not os.path.isdir(orig_st["rootfs"]):
        raise RuntimeError("savepoint rootfs directory is missing")
    if orig_st.get("name") and orig_st.get("name") != cname:
        raise RuntimeError(f"savepoint state.json container mismatch ({orig_st.get('name')!r} != {cname!r})")

    trees = payload.get("trees") or {}
    for tname in ("upper", "meta", "rw"):
        _verify_tree_manifest(sp_dir / tname, trees.get(tname), tname)

    return payload, orig_st


def _kill_container_quiesced(cname: str, pid: int, cdir: Path, st: dict) -> None:
    """Terminate a HOLD-quiesced container BEFORE releasing ckpt.ctl so zero post-snapshot mutations occur."""
    st["stopped_by_user"] = True
    _write_json_atomic(cdir / "state.json", st)
    tree = _collect_container_pids(pid, cdir)
    if tree:
        pgid = None
        if pid_alive(pid) and _pid_matches_vroot(pid):
            try:
                pgid = os.getpgid(pid)
            except OSError:
                pgid = None
        if pgid and pgid > 1:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        for tp in reversed(tree):
            try:
                os.kill(tp, signal.SIGKILL)
            except OSError:
                pass
        for _ in range(40):
            if not any(pid_alive(tp) for tp in tree):
                break
            time.sleep(0.05)
    _cleanup_container_vgpu(st)


def cmd_savepoint(args):
    """Quick-save a running container's quiesced Mini-CRIU RAM state + synchronized OverlayFS/vmeta."""
    SAVEPOINTS_DIR.mkdir(parents=True, exist_ok=True)
    cname = validate_safe_name(args.container, "container name")
    cdir = CONTAINERS_DIR / cname
    sf = cdir / "state.json"
    if not sf.exists():
        print(f"vrun savepoint: container '{cname}' not found", file=sys.stderr)
        sys.exit(1)
    st = json.loads(sf.read_text())
    pid = st.get("pid", 0)
    if not pid_alive(pid):
        print(f"vrun savepoint: container '{cname}' is not running (pid={pid})", file=sys.stderr)
        sys.exit(1)

    if args.name is not None:
        sp_name = validate_savepoint_name(args.name)
    else:
        base_pfx = re.sub(r"[^A-Za-z0-9._-]", "_", cname).lstrip("._-")[:40] or "sp"
        sp_name = validate_savepoint_name(f"{base_pfx}-sp-{time.strftime('%Y%m%d-%H%M%S')}")
    sp_dir = _resolve_savepoint_dir(sp_name)
    stage_dir = SAVEPOINTS_DIR / f".{sp_name}.tmp-{os.getpid()}-{int(time.time() * 1000)}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)

    ckpt_ctl = Path(st.get("ckpt_ctl") or (cdir / "ckpt.ctl"))
    ckpt_done = Path(str(ckpt_ctl) + ".done")
    img_file = stage_dir / "process.vckpt"
    gpu_img_file = stage_dir / "ckpt_gpu.img"
    vwake_ctl = getattr(args, "vwake_ctl", None) or st.get("vwake_ctl") or ""
    if not vwake_ctl and (cdir / "vwake.ctl").exists():
        vwake_ctl = str(cdir / "vwake.ctl")
    vwake_hold_lines, _is_vwake_paused, _vwake_resume_once = _pause_vwake_for_ckpt(vwake_ctl)

    vgpu_ctl = None
    if st.get("gpu") and st.get("vgpu_dir"):
        cand_ctl = Path(st["vgpu_dir"]) / "ctl.sock"
        if unix_sock_alive(cand_ctl):
            vgpu_ctl = cand_ctl
    max_attempts = 40 if vgpu_ctl is not None else 25

    t0 = time.monotonic()
    status_line = ""
    held_active = False
    gpu_held = False
    killed_quiesced = False
    hold_t0 = 0.0
    gpu_stats = None
    try:
        for _attempt in range(max_attempts):
            status_line = ""
            ckpt_done.unlink(missing_ok=True)
            ctl_payload = f"{img_file}\nHOLD\n"
            if vgpu_ctl is not None:
                ctl_payload += "GPU_HOLD\n"
            if vwake_hold_lines:
                ctl_payload += "\n".join(vwake_hold_lines) + "\n"
            ckpt_ctl.write_text(ctl_payload)
            try:
                os.kill(pid, VROOT_CKPT_SIG)
            except OSError as e:
                _vwake_resume_once()
                shutil.rmtree(stage_dir, ignore_errors=True)
                print(f"vrun savepoint: signal failed: {e}", file=sys.stderr)
                sys.exit(1)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if ckpt_done.exists():
                    txt = ckpt_done.read_text().strip()
                    if txt:
                        status_line = txt
                        break
                time.sleep(0.005)
            if status_line.startswith("OK"):
                held_active = ("held=1" in status_line)
                gpu_held = (vgpu_ctl is not None)
                hold_t0 = time.monotonic()
                break
            if status_line.startswith("RETRY"):
                time.sleep(0.007 + 0.002 * (_attempt % 4))
                continue
            break

        ckpt_done.unlink(missing_ok=True)
        dump_ms = (time.monotonic() - t0) * 1000
        if not status_line.startswith("OK") or not held_active or not img_file.exists():
            _vwake_resume_once()
            shutil.rmtree(stage_dir, ignore_errors=True)
            print(
                f"vrun savepoint: live memory dump or HOLD quiesce failed (status='{status_line or 'TIMEOUT'}')",
                file=sys.stderr,
            )
            sys.exit(1)

        if vgpu_ctl is not None:
            try:
                gpu_stats = _vgpu_ctl_call(vgpu_ctl, VGPU_CTL_OP_DUMP_SESSIONS, str(gpu_img_file))
            except Exception as e:
                _vwake_resume_once()
                shutil.rmtree(stage_dir, ignore_errors=True)
                print(f"vrun savepoint: GPU state dump failed: {e}", file=sys.stderr)
                sys.exit(1)

        # Guest & GPU remain quiesced via HOLD + GPU_HOLD until --stop or finally release below.
        fs_t0 = time.monotonic()
        shutil.copy2(sf, stage_dir / "state.json")
        _copy_tree_strict(cdir / "upper", stage_dir / "upper", "upper")
        _copy_tree_strict(cdir / "meta", stage_dir / "meta", "meta")
        _copy_tree_strict(cdir / "rw", stage_dir / "rw", "rw")
        _sanitize_vmeta_snapshot_locks(stage_dir)
        fs_copy_ms = (time.monotonic() - fs_t0) * 1000
        hold_elapsed = time.monotonic() - hold_t0

        try:
            ctl_ok = ckpt_ctl.exists() and not ckpt_ctl.is_symlink() and ckpt_ctl.stat().st_size > 0
        except OSError:
            ctl_ok = False
        if hold_elapsed >= SAVEPOINT_HOLD_SAFE_SEC or not pid_alive(pid) or not ctl_ok:
            _vwake_resume_once()
            shutil.rmtree(stage_dir, ignore_errors=True)
            print(
                f"vrun savepoint: aborted (fail-closed) due to HOLD timeout/skew risk "
                f"(elapsed={hold_elapsed:.2f}s >= {SAVEPOINT_HOLD_SAFE_SEC:.1f}s or guest released early)",
                file=sys.stderr,
            )
            sys.exit(1)

        if getattr(args, "stop", False):
            # Kill quiesced guest BEFORE releasing HOLD/GPU_HOLD so zero instructions run post-snapshot.
            _kill_container_quiesced(cname, pid, cdir, st)
            killed_quiesced = True
    finally:
        if gpu_held and not killed_quiesced:
            try:
                ckpt_ctl.write_text("GPU_RESUME\n")
                os.kill(pid, VROOT_CKPT_SIG)
            except OSError:
                pass
        try:
            if ckpt_ctl.exists() and not ckpt_ctl.is_symlink():
                ckpt_ctl.write_bytes(b"")
        except OSError:
            pass
        ckpt_ctl.unlink(missing_ok=True)
    if _is_vwake_paused():
        if killed_quiesced:
            time.sleep(0.03)
        _vwake_resume_once()

    sp_key = _get_or_create_ckpt_hmac_key(create=True)
    payload = {
        "id": sp_name,
        "container": cname,
        "image": st.get("image", ""),
        "created_at": time.time(),
        "status": status_line,
        "held_quiesce": held_active,
        "note": getattr(args, "message", "") or "",
        "process_vckpt": {
            "size": int(img_file.stat().st_size),
            "sha256": _sha256_file(img_file),
            "hmac_sha256": _compute_file_hmac(img_file, sp_key),
        },
        "state_json": {
            "size": int((stage_dir / "state.json").stat().st_size),
            "sha256": _sha256_file(stage_dir / "state.json"),
        },
        "trees": {
            "upper": _hash_tree_manifest(stage_dir / "upper"),
            "meta": _hash_tree_manifest(stage_dir / "meta"),
            "rw": _hash_tree_manifest(stage_dir / "rw"),
        },
    }
    if gpu_img_file.exists():
        payload["ckpt_gpu"] = {
            "size": int(gpu_img_file.stat().st_size),
            "sha256": _sha256_file(gpu_img_file),
            "hmac_sha256": _compute_file_hmac(gpu_img_file, sp_key),
        }
        payload["gpu"] = gpu_stats
    canon_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest = {
        "version": 1,
        "payload": payload,
        "payload_sha256": hashlib.sha256(canon_bytes).hexdigest(),
        "payload_hmac_sha256": _compute_bytes_hmac(canon_bytes, sp_key),
    }
    _write_json_atomic(stage_dir / "manifest.json", manifest)

    old_bak = None
    if sp_dir.exists():
        old_bak = SAVEPOINTS_DIR / f".{sp_name}.old-{os.getpid()}-{int(time.time() * 1000)}"
        os.rename(sp_dir, old_bak)
    try:
        os.rename(stage_dir, sp_dir)
    except Exception:
        if old_bak and old_bak.exists() and not sp_dir.exists():
            os.rename(old_bak, sp_dir)
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise
    if old_bak and old_bak.exists():
        shutil.rmtree(old_bak, ignore_errors=True)

    total_ms = (time.monotonic() - t0) * 1000
    total_sz = dir_size_bytes(sp_dir)
    print(
        f"[vrun savepoint] Saved '{cname}' -> '{sp_name}' "
        f"({format_bytes(payload['process_vckpt']['size'])} RAM, {format_bytes(total_sz)} bundle, "
        f"dump={dump_ms:.1f}ms, fs={fs_copy_ms:.1f}ms, total={total_ms:.1f}ms, {status_line})"
    )


def cmd_savepoints(args):
    """List or remove saved time-travel savepoint bundles."""
    SAVEPOINTS_DIR.mkdir(parents=True, exist_ok=True)
    rm_targets = []
    if getattr(args, "rm", None) is not None:
        rm_targets.append(args.rm)
    sp_args = list(getattr(args, "sp_args", None) or [])
    if sp_args:
        if sp_args[0] in ("rm", "delete"):
            if len(sp_args) < 2:
                print("vrun savepoints: usage: vrun savepoints rm <name> [name ...]", file=sys.stderr)
                sys.exit(1)
            rm_targets.extend(sp_args[1:])
        elif sp_args[0] not in ("ls", "list"):
            print(f"vrun savepoints: unknown subcommand '{sp_args[0]}' (use 'ls' or 'rm <name>')", file=sys.stderr)
            sys.exit(1)
    if rm_targets:
        failed = False
        for target in rm_targets:
            validate_savepoint_name(target)
            sp_dir = _resolve_savepoint_dir(target)
            if not sp_dir.exists():
                print(f"vrun savepoints: '{target}' not found", file=sys.stderr)
                failed = True
                continue
            shutil.rmtree(sp_dir, ignore_errors=True)
            print(f"[vrun savepoints] Deleted '{target}'")
        if failed:
            sys.exit(1)
        return

    items = []
    filter_cname = getattr(args, "container", "") or ""
    for d in sorted(SAVEPOINTS_DIR.iterdir()):
        if d.name.startswith("."):
            continue
        mf = d / "manifest.json"
        if not mf.exists():
            continue
        try:
            m = json.loads(mf.read_text(encoding="utf-8"))
            p = m.get("payload") or {}
            if filter_cname and p.get("container") != filter_cname:
                continue
            p["_total_bytes"] = dir_size_bytes(d)
            items.append(p)
        except Exception:
            pass
    if not items:
        print("(no savepoints)")
        return
    print(f"{'SAVEPOINT':24s} {'CONTAINER':14s} {'IMAGE':20s} {'RAM':10s} {'BUNDLE':10s} {'CREATED':19s} {'NOTE'}")
    for p in items:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p.get("created_at", 0)))
        ram_sz = format_bytes((p.get("process_vckpt") or {}).get("size", 0))
        tot_sz = format_bytes(p.get("_total_bytes", 0))
        print(
            f"{p.get('id', '?'):24s} {p.get('container', '?'):14s} {p.get('image', '-'):20s} "
            f"{ram_sz:10s} {tot_sz:10s} {ts:19s} {p.get('note', '')}"
        )


def _atomic_swap_container_dirs(cdir: Path, stage_dir: Path, bak_dir: Path) -> None:
    """Swap upper/, meta/, and rw/ into container dir atomically with resilient partial rollback."""
    names = ("upper", "meta", "rw")
    bak_dir.mkdir(parents=True, exist_ok=True)
    moved_old = []
    installed_new = []
    try:
        for nm in names:
            cur = cdir / nm
            if cur.exists() or cur.is_symlink():
                os.rename(cur, bak_dir / nm)
                moved_old.append(nm)
        for nm in names:
            os.rename(stage_dir / nm, cdir / nm)
            installed_new.append(nm)
    except Exception:
        for nm in reversed(installed_new):
            cur = cdir / nm
            if cur.exists() or cur.is_symlink():
                try:
                    os.rename(cur, stage_dir / nm)
                except OSError:
                    shutil.rmtree(cur, ignore_errors=True)
        for nm in reversed(moved_old):
            old = bak_dir / nm
            if old.exists() or old.is_symlink():
                try:
                    os.rename(old, cdir / nm)
                except OSError:
                    pass
        try:
            if bak_dir.exists() and not any(bak_dir.iterdir()):
                bak_dir.rmdir()
        except OSError:
            pass
        raise


def _rollback_container_dirs(cdir: Path, bak_dir: Path) -> None:
    for nm in ("upper", "meta", "rw"):
        cur = cdir / nm
        if cur.exists() or cur.is_symlink():
            shutil.rmtree(cur, ignore_errors=True)
        old = bak_dir / nm
        if old.exists() or old.is_symlink():
            os.rename(old, cur)
    shutil.rmtree(bak_dir, ignore_errors=True)


def cmd_rewind(args):
    """Fail-closed idempotent rewind of a container back to an immutable savepoint (RAM + OverlayFS + vmeta)."""
    SAVEPOINTS_DIR.mkdir(parents=True, exist_ok=True)
    targets = list(getattr(args, "target", None) or [])
    if len(targets) == 1:
        sp_name = validate_savepoint_name(targets[0])
        expected_cname = validate_safe_name(args.container, "container name") if getattr(args, "container", None) else ""
    elif len(targets) == 2:
        expected_cname = validate_safe_name(targets[0], "container name")
        sp_name = validate_savepoint_name(targets[1])
    else:
        print("Usage: vrun rewind [container] <savepoint_name> [options]", file=sys.stderr)
        sys.exit(2)

    t0 = time.monotonic()
    try:
        sp_dir = _resolve_savepoint_dir(sp_name)
        payload, orig_st = _validate_savepoint_bundle(
            sp_dir,
            expected_container=expected_cname,
            require_hmac=bool(getattr(args, "require_hmac", False)),
        )
    except Exception as e:
        print(f"vrun rewind: validation failed (active container untouched): {e}", file=sys.stderr)
        sys.exit(1)
    verify_ms = (time.monotonic() - t0) * 1000

    cname = expected_cname or payload["container"]
    cdir = CONTAINERS_DIR / cname
    cur_sf = cdir / "state.json"
    if cur_sf.exists():
        try:
            cur_st = json.loads(cur_sf.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"vrun rewind: active container '{cname}' has unreadable state.json: {e}", file=sys.stderr)
            sys.exit(1)
        if not isinstance(cur_st, dict):
            print(f"vrun rewind: active container '{cname}' has invalid state.json", file=sys.stderr)
            sys.exit(1)
        cur_name = cur_st.get("name")
        if cur_name and cur_name != cname:
            print(
                f"vrun rewind: container name mismatch (active={cur_name!r}, expected={cname!r})",
                file=sys.stderr,
            )
            sys.exit(1)
        cur_img = cur_st.get("image") or ""
        orig_img = orig_st.get("image") or ""
        if cur_img and orig_img and cur_img != orig_img:
            print(
                f"vrun rewind: image mismatch for '{cname}' (active={cur_img!r}, savepoint={orig_img!r}); "
                "refusing cross-image rewind",
                file=sys.stderr,
            )
            sys.exit(1)
        cur_rf = cur_st.get("rootfs") or ""
        orig_rf = orig_st.get("rootfs") or ""
        if cur_rf and orig_rf and os.path.abspath(cur_rf) != os.path.abspath(orig_rf):
            print(
                f"vrun rewind: rootfs mismatch for '{cname}' (active={cur_rf!r}, savepoint={orig_rf!r})",
                file=sys.stderr,
            )
            sys.exit(1)

    cdir.mkdir(parents=True, exist_ok=True)

    ts_tag = f"{os.getpid()}-{int(time.time() * 1000)}"
    rewind_stage = cdir / f".rewind-stage-{ts_tag}"
    rewind_bak = cdir / f".rewind-bak-{ts_tag}"
    try:
        for nm in ("upper", "meta", "rw"):
            _copy_tree_strict(sp_dir / nm, rewind_stage / nm, nm)
        os.chmod(rewind_stage / "meta", 0o700)
        for sub in ("tmp", "run"):
            sp_sub = rewind_stage / "rw" / sub
            if sp_sub.is_symlink():
                raise RuntimeError(f"refusing to bind symlinked rw/{sub} in savepoint")
            sp_sub.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        shutil.rmtree(rewind_stage, ignore_errors=True)
        print(f"vrun rewind: staging failed (active container untouched): {e}", file=sys.stderr)
        sys.exit(1)

    # Stop active container cleanly ONLY after bundle integrity, container/image match & staging succeed.
    if cur_sf.exists():
        try:
            cur_st = json.loads(cur_sf.read_text())
            if _collect_container_pids(cur_st.get("pid", 0), cdir):
                _stop_one_container(cname, timeout=10)
            else:
                _cleanup_container_vgpu(cur_st)
        except Exception:
            _cleanup_container_vgpu_from_sf(cur_sf)
    ckpt_ctl = cdir / "ckpt.ctl"
    ckpt_done = Path(str(ckpt_ctl) + ".done")
    ckpt_ctl.unlink(missing_ok=True)
    ckpt_done.unlink(missing_ok=True)

    swap_t0 = time.monotonic()
    try:
        _atomic_swap_container_dirs(cdir, rewind_stage, rewind_bak)
    except Exception as e:
        shutil.rmtree(rewind_stage, ignore_errors=True)
        shutil.rmtree(rewind_bak, ignore_errors=True)
        print(f"vrun rewind: atomic filesystem swap failed: {e}", file=sys.stderr)
        sys.exit(1)
    shutil.rmtree(rewind_stage, ignore_errors=True)
    swap_ms = (time.monotonic() - swap_t0) * 1000

    upper_dir = cdir / "upper"
    rw_dir = cdir / "rw"
    meta_dir = cdir / "meta"
    vnet_ip = args.ip or orig_st.get("ip") or alloc_vnet_ip(cname)

    binds = [f"{rw_dir / 'tmp'}:/tmp", f"{rw_dir / 'run'}:/run"]
    for vol in orig_st.get("user_volumes") or []:
        if ":" in vol:
            hp, gp = vol.split(":", 1)
            binds.append(f"{os.path.abspath(os.path.expanduser(hp))}:{gp}")

    vroot_cmd = [
        str(VROOT_BIN),
        "--hostname", orig_st.get("name", cname),
        "--ip", vnet_ip,
        "--upper", str(upper_dir),
        "--meta-dir", str(meta_dir),
        "--ckpt-ctl", str(ckpt_ctl),
        "--restore", str(sp_dir / "process.vckpt"),
        "--pid1",
        "--inherit-env",
    ]
    use_sandbox_strict = bool(getattr(args, "sandbox_strict", False) or orig_st.get("sandbox_strict", False))
    use_sandbox_audit = bool(getattr(args, "sandbox_audit", False) or orig_st.get("sandbox_audit", False))
    use_hardened = bool(getattr(args, "hardened", False) or orig_st.get("hardened", False))
    use_sandbox = bool(getattr(args, "sandbox", False) or orig_st.get("sandbox", False) or use_sandbox_strict or use_sandbox_audit)
    use_no_net = bool(getattr(args, "no_net", False) or orig_st.get("no_net", False))
    gpu_img_file = sp_dir / "ckpt_gpu.img"
    use_gpu_compute = bool(getattr(args, "gpu", False) or orig_st.get("gpu", False) or gpu_img_file.exists())
    use_anon_exec = bool(getattr(args, "anon_exec", False) or orig_st.get("anon_exec", False))
    if use_sandbox_strict:
        vroot_cmd.append("--sandbox-strict")
    elif use_sandbox_audit:
        vroot_cmd.append("--sandbox-audit")
    elif use_sandbox:
        vroot_cmd.append("--sandbox")
    elif use_hardened:
        vroot_cmd.append("--hardened")
    if use_no_net:
        vroot_cmd.append("--no-net")
    if getattr(args, "read_only", False) or orig_st.get("read_only", False):
        vroot_cmd.append("--read-only")
    pl = int(getattr(args, "pids_limit", 0) or orig_st.get("pids_limit") or 0)
    if pl > 0:
        vroot_cmd.extend(["--pids-limit", str(pl)])
    allow_lb = [int(p) for p in (getattr(args, "allow_loopback", None) or orig_st.get("allow_loopback") or [])]
    for lp in allow_lb:
        vroot_cmd.extend(["--allow-loopback", str(lp)])
    vwake_rp = int(getattr(args, "vwake_reattach", 0) or 0)
    if vwake_rp > 0:
        vroot_cmd.extend(["--vwake-reattach", str(vwake_rp)])

    _default_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "USER": "root",
        "TERM": "xterm-256color",
    }
    raw_env = orig_st.get("env") if isinstance(orig_st.get("env"), dict) else dict(_default_env)
    env = _safe_host_exec_env(raw_env)

    vgpu_meta = {}
    use_gpu_raw = False
    is_fg = bool(getattr(args, "foreground", False))
    if use_gpu_compute:
        need_raw_kgsl, vgpu_meta = _wire_vgpu_compute(
            binds,
            env,
            is_sandbox=bool(use_sandbox or use_no_net),
            is_gui=bool(orig_st.get("gui", False)),
            watch_pid=(os.getpid() if is_fg else 0),
        )
        use_gpu_raw = bool(need_raw_kgsl)

    def _drop_staged_and_cleanup_vgpu():
        vctl = vgpu_meta.get("vgpu_ctl") if vgpu_meta else None
        if vctl:
            try:
                _vgpu_ctl_call(Path(vctl), VGPU_CTL_OP_DROP_STAGED, timeout=5.0)
            except Exception:
                pass
        if vgpu_meta:
            _cleanup_container_vgpu(vgpu_meta)

    try:
        if use_gpu_compute and gpu_img_file.exists():
            vctl = vgpu_meta.get("vgpu_ctl")
            if not vctl:
                raise RuntimeError("vgpu control socket unavailable for ckpt_gpu.img replay")
            _vgpu_ctl_call(Path(vctl), VGPU_CTL_OP_RESTORE_REPLAY, str(gpu_img_file.resolve()))

        if use_gpu_raw:
            vroot_cmd.append("--gpu")
        if getattr(args, "no_rewrite", False) or orig_st.get("no_rewrite", False):
            vroot_cmd.append("--no-rewrite")
        if use_anon_exec:
            vroot_cmd.append("--anon-exec")
        if getattr(args, "debug", False):
            vroot_cmd.append("--debug")

        ports = args.publish if args.publish is not None else (orig_st.get("ports") or [])
        for pm in ports:
            parsed = parse_publish_spec(pm)
            if parsed:
                bip, hp, gp = parsed
                vroot_cmd.extend(["--map-port", f"{gp}:{hp}:{bip}"])
        for b in binds:
            vroot_cmd.extend(["--bind", b])
        _append_dedup_dir_arg(vroot_cmd)
        vroot_cmd.append(orig_st["rootfs"])

        if is_fg:
            shutil.rmtree(rewind_bak, ignore_errors=True)
            print(f"[vrun rewind] Rewinding '{cname}' <- '{sp_name}' (foreground)...")
            sys.stdout.flush()
            os.execve(str(VROOT_BIN), vroot_cmd, _with_host_vroot_env(env))

        rest_t0 = time.monotonic()
        log_path = cdir / "container.log"
        proc = None
        rc = None
        attempts = 0
        for _retry in range(8):
            attempts += 1
            log_f = open(log_path, "wb")
            proc = subprocess.Popen(
                vroot_cmd, env=_with_host_vroot_env(env), stdin=subprocess.DEVNULL,
                stdout=log_f, stderr=subprocess.STDOUT, start_new_session=True,
            )
            log_f.close()
            attempt_t0 = time.monotonic()
            settle_deadline = attempt_t0 + 0.6
            rc = None
            while time.monotonic() < settle_deadline:
                rc = proc.poll()
                if rc is not None:
                    break
                if (time.monotonic() - attempt_t0) >= 0.08 and log_path.exists() and log_path.stat().st_size > 0:
                    try:
                        head = log_path.read_bytes()[:24]
                        if not head.startswith(b"vroot-restore:"):
                            break
                    except OSError:
                        pass
                time.sleep(0.02)
            if rc == 75:
                if use_gpu_compute and gpu_img_file.exists():
                    _vgpu_replay_reset(vgpu_meta, gpu_img_file)
                continue
            break

        if proc is None or rc is not None:
            log_tail = ""
            try:
                log_tail = log_path.read_text(errors="replace")[-500:].strip()
            except OSError:
                pass
            _drop_staged_and_cleanup_vgpu()
            _rollback_container_dirs(cdir, rewind_bak)
            print(f"vrun rewind: process restore failed (rc={rc}), rolled back filesystem\n{log_tail}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        _drop_staged_and_cleanup_vgpu()
        _rollback_container_dirs(cdir, rewind_bak)
        print(f"vrun rewind: {e}", file=sys.stderr)
        sys.exit(1)

    rest_ms = (time.monotonic() - rest_t0) * 1000
    shutil.rmtree(rewind_bak, ignore_errors=True)
    new_st = dict(orig_st)
    _strip_imported_runtime_state(new_st)
    new_st.update({
        "name": cname,
        "upper": str(upper_dir),
        "meta_dir": str(meta_dir),
        "pid": proc.pid,
        "ip": vnet_ip,
        "ports": ports,
        "volumes": binds,
        "ckpt_ctl": str(ckpt_ctl),
        "vwake_ctl": getattr(args, "vwake_ctl", None) or orig_st.get("vwake_ctl") or "",
        "sandbox": bool(use_sandbox or use_no_net),
        "sandbox_strict": use_sandbox_strict,
        "sandbox_audit": use_sandbox_audit,
        "hardened": use_hardened,
        "no_net": use_no_net,
        "read_only": bool(getattr(args, "read_only", False) or orig_st.get("read_only", False)),
        "pids_limit": pl,
        "allow_loopback": allow_lb,
        "gpu": bool(use_gpu_compute),
        "gpu_raw_kgsl": use_gpu_raw,
        "vgpud_pid": int(vgpu_meta.get("vgpud_pid", 0) or 0),
        "vgpu_dir": str(vgpu_meta.get("vgpu_dir", "")),
        "no_rewrite": bool(getattr(args, "no_rewrite", False) or orig_st.get("no_rewrite", False)),
        "anon_exec": use_anon_exec,
        "stopped_by_user": False,
        "rewound_from": sp_name,
        "rewound_at": time.time(),
    })
    _write_json_atomic(cdir / "state.json", new_st)
    total_ms = (time.monotonic() - t0) * 1000
    print(
        f"[vrun rewind] Rewound '{cname}' <- '{sp_name}' "
        f"(pid={proc.pid}, attempts={attempts}, verify={verify_ms:.1f}ms, swap={swap_ms:.1f}ms, "
        f"restore={rest_ms:.1f}ms, total={total_ms:.1f}ms)"
    )


def cmd_warm(args):
    """Boot an image once until warm, freeze into a reusable Mini-CRIU v4 snapshot, and clean up temp container."""
    validate_safe_name(args.ckpt_name, "checkpoint name")
    if str(args.image).startswith("-"):
        print(f"vrun warm: invalid image reference {args.image!r}", file=sys.stderr)
        sys.exit(1)
    t0 = time.monotonic()
    tmp_name = f"__warm-{args.ckpt_name}-{os.getpid()}"
    cmd_args = list(args.cmd or [])
    if cmd_args and cmd_args[0] == "--":
        cmd_args = cmd_args[1:]

    run_argv = [sys.executable, str(BASE_DIR / "vrun.py"), "run", "-d", "--name", tmp_name]
    for v in (args.volume or []):
        run_argv += ["-v", v]
    for e in (args.env or []):
        run_argv += ["-e", e]
    for pm in (args.publish or []):
        run_argv += ["-p", pm]
    if args.sandbox:
        run_argv.append("--sandbox")
    if args.no_rewrite:
        run_argv.append("--no-rewrite")
    run_argv.append(args.image)
    run_argv.extend(cmd_args)

    try:
        p = subprocess.run(run_argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if p.returncode != 0:
            print(f"vrun warm: failed to start warm-up container:\n{p.stdout}", file=sys.stderr)
            sys.exit(1)

        cdir = CONTAINERS_DIR / tmp_name
        log_path = cdir / "container.log"
        sf = cdir / "state.json"
        st = json.loads(sf.read_text()) if sf.exists() else {}
        pid = st.get("pid", 0)

        if args.ready_log:
            deadline = time.monotonic() + float(args.timeout)
            matched = False
            while time.monotonic() < deadline:
                if log_path.exists():
                    txt = log_path.read_text(errors="replace")
                    if args.ready_log in txt:
                        matched = True
                        break
                if pid and not pid_alive(pid):
                    break
                time.sleep(0.03)
            if not matched:
                tail = log_path.read_text(errors="replace")[-400:] if log_path.exists() else ""
                print(f"vrun warm: timed out waiting for '{args.ready_log}' in logs\n{tail}", file=sys.stderr)
                sys.exit(1)
        else:
            time.sleep(max(0.05, float(args.ready_wait)))

        cmd_checkpoint(argparse.Namespace(
            container=tmp_name,
            name=args.ckpt_name,
            leave_running=False,
            export=None,
        ))
        dt_ms = (time.monotonic() - t0) * 1000
        print(f"[vrun warm] Snapshot '{args.ckpt_name}' ready in {dt_ms:.1f} ms (clone via: vrun restore {args.ckpt_name} --name <c> -d)")
    finally:
        if (CONTAINERS_DIR / tmp_name).exists():
            try:
                cmd_rm(argparse.Namespace(name=tmp_name, force=True))
            except SystemExit:
                pass


def _read_http_error_detail(err: urllib.error.HTTPError, limit: int = 8192) -> str:
    """Safely read up to `limit` bytes of an HTTP error body and extract any JSON output/error."""
    raw = b""
    try:
        raw = err.read(limit) or b""
    except Exception:
        return ""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    text = raw[:limit].decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            msg = str(obj.get("output") or obj.get("error") or "").strip()
            if msg:
                return msg[:512]
    except Exception:
        pass
    return text[:512]


def cmd_migrate(args):
    """Live-migrate a running container (RAM + threads + pipes + OverlayFS) with atomic rollback on transfer failure."""
    cname = validate_safe_name(args.container, "container name")
    cdir = CONTAINERS_DIR / cname
    sf = cdir / "state.json"
    if not sf.exists():
        print(f"vrun migrate: container '{cname}' not found", file=sys.stderr)
        sys.exit(1)
    st = json.loads(sf.read_text())
    if not pid_alive(st.get("pid", 0)):
        print(f"vrun migrate: container '{cname}' is not running", file=sys.stderr)
        sys.exit(1)

    t0 = time.monotonic()
    mig_ckpt = f"__mig-{cname}-{int(time.time() * 1000) % 100000}"
    target = args.target
    is_file = target.endswith(".tar.gz") or target.endswith(".vckpt")

    # Freeze non-destructively first (--leave-running) so transfer failures never kill the live source!
    t_frz = time.monotonic()
    cmd_checkpoint(argparse.Namespace(container=cname, name=mig_ckpt, leave_running=True, export=None))
    freeze_ms = (time.monotonic() - t_frz) * 1000
    ckdir = CHECKPOINTS_DIR / mig_ckpt

    tmp_bundle = None
    try:
        t_pk = time.monotonic()
        if is_file:
            bpath = Path(target).resolve()
        else:
            fd_b, bname = tempfile.mkstemp(prefix="vroot-mig-", suffix=".vckpt.tar.gz")
            os.close(fd_b)
            bpath = Path(bname)
            tmp_bundle = bpath
        bsha = pack_checkpoint_bundle(ckdir, bpath)
        pack_ms = (time.monotonic() - t_pk) * 1000
        bsz = bpath.stat().st_size

        if is_file:
            if not args.leave_running:
                cmd_stop(argparse.Namespace(name=cname))
            total_ms = (time.monotonic() - t0) * 1000
            print(f"[vrun migrate] Exported live container '{cname}' -> '{bpath}' ({format_bytes(bsz)}, sha256={bsha[:12]}, freeze={freeze_ms:.1f}ms, pack={pack_ms:.1f}ms, total={total_ms:.1f}ms)")
            return

        token = args.token
        if not token:
            mcfg = STORE_DIR / "swarm" / "manager.json"
            if mcfg.exists():
                try:
                    token = json.loads(mcfg.read_text()).get("token", "")
                except Exception:
                    pass
        if not token:
            print("vrun migrate: missing --token (and no local swarm/manager.json found)", file=sys.stderr)
            sys.exit(1)

        base_url = target if target.startswith("http://") or target.startswith("https://") else f"http://{target}"
        dest_name = args.name or cname
        headers = {
            "Content-Type": "application/octet-stream",
            "X-Swarm-Token": token,
            "X-Migrate-Name": dest_name,
            "X-Migrate-Sha256": bsha,
            "X-Migrate-Sandbox": "1" if args.sandbox else "0",
            "X-Migrate-NoNet": "1" if args.no_net else "0",
        }
        if args.publish:
            headers["X-Migrate-Ports"] = ",".join(args.publish)

        t_tx = time.monotonic()
        raw_bytes = bpath.read_bytes()
        req = urllib.request.Request(
            base_url.rstrip("/") + "/agent/migrate-receive",
            data=raw_bytes,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                res = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = _read_http_error_detail(e)
            try:
                e.close()
            except Exception:
                pass
            msg = f"HTTP Error {e.code}: {e.reason} ({detail})" if detail else str(e)
            print(f"vrun migrate: transfer to {base_url} failed ({msg}); source '{cname}' left running (atomic rollback)!", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"vrun migrate: transfer to {base_url} failed ({e}); source '{cname}' left running (atomic rollback)!", file=sys.stderr)
            sys.exit(1)
        tx_ms = (time.monotonic() - t_tx) * 1000

        if not res.get("ok"):
            print(f"vrun migrate: remote resurrect failed: {res.get('output') or res.get('error')}; source '{cname}' left running!", file=sys.stderr)
            sys.exit(1)

        if not args.leave_running:
            cmd_stop(argparse.Namespace(name=cname))
        total_ms = (time.monotonic() - t0) * 1000
        print(
            f"[vrun migrate] Live-migrated '{cname}' -> '{dest_name}' on {res.get('node', base_url)} "
            f"({format_bytes(bsz)}, sha256={bsha[:12]}, freeze={freeze_ms:.1f}ms, pack={pack_ms:.1f}ms, "
            f"tx+resurrect={tx_ms:.1f}ms, total={total_ms:.1f}ms)!"
        )
    finally:
        shutil.rmtree(ckdir, ignore_errors=True)
        if tmp_bundle is not None:
            tmp_bundle.unlink(missing_ok=True)


def _wake_pump(src: socket.socket, dst: socket.socket):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _append_vwake_idle_freeze_args(vwake_argv, args, ckpt_ctl: Path, idle_img: Path,
                                   initial_cmd: list, restore_cmd: list):
    """Append Exp #12 dual-signal --idle-freeze flags and '---' restore argv cleanly."""
    hold_to = float(getattr(args, "hold_timeout", 120.0) if getattr(args, "hold_timeout", None) is not None else 120.0)
    vwake_argv.extend(["--hold-timeout", str(hold_to)])
    idle_freeze = float(getattr(args, "idle_freeze", 0.0) or 0.0)
    if idle_freeze > 0.0:
        cpu_ticks = int(getattr(args, "idle_freeze_cpu_ticks", 1) if getattr(args, "idle_freeze_cpu_ticks", None) is not None else 1)
        io_bytes = int(getattr(args, "idle_freeze_io_bytes", 64) if getattr(args, "idle_freeze_io_bytes", None) is not None else 64)
        vwake_argv.extend([
            "--idle-freeze", str(idle_freeze),
            "--idle-freeze-ctl", str(ckpt_ctl),
            "--idle-freeze-img", str(idle_img),
            "--idle-freeze-cpu-ticks", str(cpu_ticks),
            "--idle-freeze-io-bytes", str(io_bytes),
        ])
        vwake_argv += ["--"] + initial_cmd + ["---"] + restore_cmd
    else:
        vwake_argv += ["--"] + initial_cmd


def cmd_wake(args):
    """Serverless Scale-to-Zero TCP/HTTP Holding Proxy (native C vwake < 1 MB RSS, 0 Python overhead!)."""
    listen_port = int(args.port)
    idle_secs = float(args.idle)
    ready_timeout = float(getattr(args, "ready_timeout", 15.0) or 15.0)
    use_sandbox = bool(args.sandbox)
    save_on_idle = bool(args.save_on_idle)

    # Mode A: On-demand cold-start from OCI image (ideal for GPU/AI servers like llama-server!)
    if getattr(args, "image", None):
        if not VWAKE_BIN.exists():
            print(f"vrun wake: native proxy binary not found at {VWAKE_BIN} (run 'make vwake')", file=sys.stderr)
            sys.exit(1)
        backend_port = int(args.backend_port or 0)
        guest_port = int(getattr(args, "guest_port", 0) or 0)
        if backend_port <= 0:
            print("vrun wake --image: specify --backend-port <HOST_PORT>", file=sys.stderr)
            sys.exit(1)
        if listen_port == backend_port:
            print(f"vrun wake: --port ({listen_port}) must differ from --backend-port ({backend_port})", file=sys.stderr)
            sys.exit(1)
        repo, tag = parse_image_ref(args.image)
        key = image_key(repo, tag)
        img_dir = IMAGES_DIR / key
        meta_file = img_dir / "meta.json"
        if not meta_file.exists():
            img_dir, meta = pull_image(args.image)
        else:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        rootfs = img_dir / "rootfs"
        cfg = meta.get("config", {})
        cname = validate_safe_name(args.name or f"wake-{repo.split('/')[-1]}", "container name")
        vnet_ip = alloc_vnet_ip(cname)
        upper_dir, overlay_binds = prepare_container_overlay(cname, rootfs, vnet_ip)
        env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root",
            "USER": "root",
            "TERM": "xterm-256color",
        }
        raw_cfg_env = {}
        for kv in cfg.get("Env") or []:
            if "=" in kv:
                k, v = kv.split("=", 1)
                raw_cfg_env[k] = v
        clean_cfg_env, _ = _sanitize_imported_env(raw_cfg_env)
        env.update(clean_cfg_env)
        for kv in getattr(args, "env", None) or []:
            if "=" in kv:
                k, v = kv.split("=", 1)
                env[k] = v
        env = _safe_host_exec_env(env)
        user_cmd = ([args.checkpoint] if args.checkpoint else []) + list(getattr(args, "cmd", None) or [])
        if user_cmd and user_cmd[0] == "--":
            user_cmd = user_cmd[1:]
        cmd_parts = list(cfg.get("Entrypoint") or []) + (user_cmd if user_cmd else list(cfg.get("Cmd") or []))
        if not cmd_parts:
            cmd_parts = ["/bin/sh"]
        workdir = cfg.get("WorkingDir") or "/"
        cdir = CONTAINERS_DIR / cname
        cdir.mkdir(parents=True, exist_ok=True)
        meta_dir = cdir / "meta"
        meta_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(meta_dir, 0o700)
        except OSError:
            pass
        ckpt_ctl_a = cdir / "ckpt.ctl"
        vroot_cmd = [
            str(VROOT_BIN),
            "--hostname", cname,
            "--workdir", workdir,
            "--ip", vnet_ip,
            "--upper", str(upper_dir),
            "--meta-dir", str(meta_dir),
            "--ckpt-ctl", str(ckpt_ctl_a),
            "--pid1",
            "--inherit-env",
        ]
        use_sandbox_strict = bool(getattr(args, "sandbox_strict", False))
        use_sandbox_audit = bool(getattr(args, "sandbox_audit", False))
        use_hardened = bool(getattr(args, "hardened", False))
        use_no_net = bool(getattr(args, "no_net", False))
        eff_sandbox = bool(use_sandbox or use_sandbox_strict or use_sandbox_audit)
        if use_sandbox_strict:
            vroot_cmd.append("--sandbox-strict")
        elif use_sandbox_audit:
            vroot_cmd.append("--sandbox-audit")
        elif use_sandbox:
            vroot_cmd.append("--sandbox")
        elif use_hardened:
            vroot_cmd.append("--hardened")
        if use_no_net:
            vroot_cmd.append("--no-net")
        if getattr(args, "read_only", False):
            vroot_cmd.append("--read-only")
        if int(getattr(args, "pids_limit", 0) or 0) > 0:
            vroot_cmd.extend(["--pids-limit", str(int(args.pids_limit))])
        wake_gpu_vols: list[str] = []
        if getattr(args, "gpu", False):
            if float(getattr(args, "idle_freeze", 0.0) or 0.0) > 0.0:
                print(
                    "vrun wake: --idle-freeze is not supported together with --gpu (use --idle without --idle-freeze)",
                    file=sys.stderr,
                )
                sys.exit(2)
            need_raw_kgsl, _ = _wire_vgpu_compute(
                wake_gpu_vols, env, is_sandbox=eff_sandbox, is_gui=False, watch_pid=os.getpid()
            )
            if need_raw_kgsl:
                vroot_cmd.append("--gpu")
        for b in wake_gpu_vols:
            vroot_cmd.extend(["--bind", b])
        for lp in getattr(args, "allow_loopback", None) or []:
            vroot_cmd.extend(["--allow-loopback", str(lp)])
        if args.no_rewrite:
            vroot_cmd.append("--no-rewrite")
        if args.debug:
            vroot_cmd.append("--debug")
        if guest_port > 0:
            vroot_cmd.extend(["--map-port", f"{guest_port}:{backend_port}"])
        else:
            vroot_cmd.extend(["--map-port", f"{backend_port}:{backend_port}"])
        for b in overlay_binds:
            vroot_cmd.extend(["--bind", b])
        for vol in getattr(args, "volume", None) or []:
            if ":" in vol:
                hp, gp = vol.split(":", 1)
                vroot_cmd.extend(["--bind", f"{os.path.abspath(os.path.expanduser(hp))}:{gp}"])
        _append_dedup_dir_arg(vroot_cmd)
        reattach_port_a = _alloc_vwake_reattach_port([listen_port, backend_port])
        restore_cmd_a = list(vroot_cmd) + [
            "--restore", str(cdir / "idle_ckpt.img"),
            "--vwake-reattach", str(reattach_port_a),
            str(rootfs),
        ]
        vroot_cmd.append(str(rootfs))
        vroot_cmd.extend(cmd_parts)
        ctl_sock_a = cdir / "vwake.ctl"
        ctl_sock_a.unlink(missing_ok=True)
        vwake_argv = [
            str(VWAKE_BIN),
            "--host", args.host,
            "--port", str(listen_port),
            "--backend-port", str(backend_port),
            "--idle", str(idle_secs),
            "--ready-timeout", str(ready_timeout),
            "--name", cname,
            "--ctl-sock", str(ctl_sock_a),
            "--reattach-port", str(reattach_port_a),
            "--log", str(cdir / "container.log"),
        ]
        if getattr(args, "health_path", ""):
            vwake_argv.extend(["--health-path", args.health_path])
        _append_vwake_idle_freeze_args(vwake_argv, args, ckpt_ctl_a, cdir / "idle_ckpt.img", vroot_cmd, restore_cmd_a)
        os.execve(str(VWAKE_BIN), vwake_argv, _with_host_vroot_env(env))

    # Mode B: Mini-CRIU v5 checkpoint wake
    ckpt_id = args.checkpoint
    if not ckpt_id:
        print("vrun wake: provide a <checkpoint> name or --image <IMAGE>", file=sys.stderr)
        sys.exit(1)
    validate_safe_name(ckpt_id, "checkpoint name")
    ckdir = CHECKPOINTS_DIR / ckpt_id
    mf = ckdir / "ckpt.json"
    sf = ckdir / "state.json"
    if not mf.exists() or not sf.exists():
        print(f"vrun wake: checkpoint '{ckpt_id}' not found", file=sys.stderr)
        sys.exit(1)

    orig_st = json.loads(sf.read_text())
    backend_port = int(args.backend_port or 0)
    if backend_port <= 0:
        for pm in (orig_st.get("ports") or []):
            if ":" in pm:
                try:
                    backend_port = int(pm.split(":", 1)[0])
                    break
                except ValueError:
                    pass
    if backend_port <= 0:
        print("vrun wake: specify --backend-port <PORT> (no saved host port mapping found in checkpoint)", file=sys.stderr)
        sys.exit(1)

    if listen_port == backend_port:
        print(f"vrun wake: --port ({listen_port}) must differ from --backend-port ({backend_port}) to avoid bind collision", file=sys.stderr)
        sys.exit(1)

    cname = validate_safe_name(args.name or f"wake-{ckpt_id}", "container name")
    has_gpu_ckpt = bool(getattr(args, "gpu", False) or orig_st.get("gpu", False) or (ckdir / "ckpt_gpu.img").exists())
    if has_gpu_ckpt and float(getattr(args, "idle_freeze", 0.0) or 0.0) > 0.0:
        print(
            "vrun wake: --idle-freeze is not supported together with --gpu checkpoints (use --idle without --idle-freeze)",
            file=sys.stderr,
        )
        sys.exit(2)

    req_hmac = bool(getattr(args, "require_hmac", False))
    try:
        wake_meta = json.loads(mf.read_text())
    except Exception as e:
        print(f"vrun wake: corrupt ckpt.json for '{ckpt_id}': {e}", file=sys.stderr)
        sys.exit(1)

    # Fast native C vwake path (default when --save-on-idle and GPU are off): materialize once, then
    # execv() into vwake (< 1 MB RSS) so Python exits completely and every cold wake forks vroot in milliseconds!
    if not save_on_idle and not has_gpu_ckpt and VWAKE_BIN.exists():
        img_file = ckdir / "ckpt.img"
        delta_file = ckdir / "ckpt.delta"
        primary_wake_img = img_file if img_file.exists() else delta_file
        if not primary_wake_img.exists():
            print(f"vrun wake: checkpoint '{ckpt_id}' image missing", file=sys.stderr)
            sys.exit(1)
        try:
            _verify_ckpt_hmac(
                primary_wake_img,
                wake_meta.get("hmac_sha256", ""),
                req_hmac,
                f"checkpoint '{ckpt_id}'",
            )
        except Exception as e:
            print(f"vrun wake: integrity verification failed: {e}", file=sys.stderr)
            sys.exit(1)
        if (CONTAINERS_DIR / cname / "state.json").exists():
            cmd_rm(argparse.Namespace(name=cname, force=True))
        cdir = CONTAINERS_DIR / cname
        cdir.mkdir(parents=True, exist_ok=True)
        if not img_file.exists() and delta_file.exists():
            mat_img = cdir / ".delta_wake.img"
            try:
                materialize_delta_ckpt(ckdir, mat_img, require_hmac=req_hmac)
            except Exception as e:
                mat_img.unlink(missing_ok=True)
                print(f"vrun wake: delta integrity verification failed: {e}", file=sys.stderr)
                sys.exit(1)
            img_file = mat_img
        check_ckpt_va_compat(img_file)
        upper_dir = cdir / "upper"
        rw_dir = cdir / "rw"
        meta_dir = cdir / "meta"
        if (ckdir / "upper").exists():
            safe_copytree(ckdir / "upper", upper_dir)
        else:
            upper_dir.mkdir(parents=True, exist_ok=True)
        if (ckdir / "rw").exists():
            safe_copytree(ckdir / "rw", rw_dir)
        else:
            rw_dir.mkdir(parents=True, exist_ok=True)
        if (ckdir / "meta").exists() and not (ckdir / "meta").is_symlink():
            safe_copytree(ckdir / "meta", meta_dir)
        else:
            meta_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(meta_dir, 0o700)
        except OSError:
            pass
        (rw_dir / "tmp").mkdir(parents=True, exist_ok=True)
        (rw_dir / "run").mkdir(parents=True, exist_ok=True)
        binds = [f"{rw_dir / 'tmp'}:/tmp", f"{rw_dir / 'run'}:/run"]
        for vol in orig_st.get("user_volumes") or []:
            if ":" in vol:
                hp, gp = vol.split(":", 1)
                binds.append(f"{os.path.abspath(os.path.expanduser(hp))}:{gp}")
        vnet_ip = orig_st.get("ip") or alloc_vnet_ip(cname)
        ckpt_ctl = cdir / "ckpt.ctl"
        eff_sandbox_strict = bool(getattr(args, "sandbox_strict", False) or orig_st.get("sandbox_strict", False))
        eff_sandbox_audit = bool(getattr(args, "sandbox_audit", False) or orig_st.get("sandbox_audit", False))
        eff_hardened = bool(getattr(args, "hardened", False) or orig_st.get("hardened", False))
        eff_sandbox = bool(use_sandbox or orig_st.get("sandbox", False) or eff_sandbox_strict or eff_sandbox_audit)
        eff_no_net = bool(getattr(args, "no_net", False) or orig_st.get("no_net", False))
        eff_read_only = bool(getattr(args, "read_only", False) or orig_st.get("read_only", False))
        eff_pids_limit = int(getattr(args, "pids_limit", 0) or orig_st.get("pids_limit") or 0)
        eff_gpu_raw = bool(getattr(args, "gpu", False) or orig_st.get("gpu_raw_kgsl", False))
        vroot_cmd = [
            str(VROOT_BIN),
            "--hostname", orig_st.get("name", cname),
            "--ip", vnet_ip,
            "--upper", str(upper_dir),
            "--meta-dir", str(meta_dir),
            "--ckpt-ctl", str(ckpt_ctl),
            "--restore", str(img_file),
            "--pid1",
            "--inherit-env",
        ]
        if eff_sandbox_strict:
            vroot_cmd.append("--sandbox-strict")
        elif eff_sandbox_audit:
            vroot_cmd.append("--sandbox-audit")
        elif eff_sandbox:
            vroot_cmd.append("--sandbox")
        elif eff_hardened:
            vroot_cmd.append("--hardened")
        if eff_no_net:
            vroot_cmd.append("--no-net")
        if eff_read_only:
            vroot_cmd.append("--read-only")
        if eff_pids_limit > 0:
            vroot_cmd.extend(["--pids-limit", str(eff_pids_limit)])
        for lp in (getattr(args, "allow_loopback", None) or orig_st.get("allow_loopback") or []):
            vroot_cmd.extend(["--allow-loopback", str(lp)])
        if eff_gpu_raw:
            vroot_cmd.append("--gpu")
        if args.no_rewrite or orig_st.get("no_rewrite", False):
            vroot_cmd.append("--no-rewrite")
        if args.debug:
            vroot_cmd.append("--debug")
        reattach_port_b = _alloc_vwake_reattach_port([listen_port, backend_port])
        vroot_cmd.extend(["--vwake-reattach", str(reattach_port_b)])
        for pm in orig_st.get("ports") or []:
            parsed = parse_publish_spec(pm)
            if parsed:
                bip, hp, gp = parsed
                vroot_cmd.extend(["--map-port", f"{gp}:{hp}:{bip}"])
        for b in binds:
            vroot_cmd.extend(["--bind", b])
        _append_dedup_dir_arg(vroot_cmd)
        vroot_cmd.append(orig_st["rootfs"])
        _def_wenv = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root",
            "USER": "root",
            "TERM": "xterm-256color",
        }
        raw_wenv = orig_st.get("env") if isinstance(orig_st.get("env"), dict) else dict(_def_wenv)
        env = _safe_host_exec_env(raw_wenv)
        ctl_sock_b = cdir / "vwake.ctl"
        ctl_sock_b.unlink(missing_ok=True)
        vwake_argv = [
            str(VWAKE_BIN),
            "--host", args.host,
            "--port", str(listen_port),
            "--backend-port", str(backend_port),
            "--idle", str(idle_secs),
            "--ready-timeout", str(ready_timeout),
            "--name", cname,
            "--ctl-sock", str(ctl_sock_b),
            "--reattach-port", str(reattach_port_b),
            "--log", str(cdir / "container.log"),
        ]
        if getattr(args, "health_path", ""):
            vwake_argv.extend(["--health-path", args.health_path])
        idle_img_b = cdir / "idle_ckpt.img"
        restore_cmd_b = list(vroot_cmd)
        for idx_r in range(len(restore_cmd_b) - 1):
            if restore_cmd_b[idx_r] == "--restore":
                restore_cmd_b[idx_r + 1] = str(idle_img_b)
                break
        _append_vwake_idle_freeze_args(vwake_argv, args, ckpt_ctl, idle_img_b, vroot_cmd, restore_cmd_b)
        os.execve(str(VWAKE_BIN), vwake_argv, _with_host_vroot_env(env))

    stop_event = threading.Event()
    wake_lock = threading.Lock()
    state = {
        "awake": False,
        "active": 0,
        "last_activity": 0.0,
        "wakes": 0,
        "sleeps": 0,
    }

    # Ensure container starts completely asleep (0 B RAM!)
    if (CONTAINERS_DIR / cname / "state.json").exists():
        cmd_rm(argparse.Namespace(name=cname, force=True))

    def ensure_awake():
        with wake_lock:
            if state["awake"]:
                st_path = CONTAINERS_DIR / cname / "state.json"
                if st_path.exists():
                    try:
                        if pid_alive(json.loads(st_path.read_text()).get("pid", 0)):
                            state["last_activity"] = time.monotonic()
                            return 0.0
                    except Exception:
                        pass
                state["awake"] = False

            t0 = time.monotonic()
            eff_sb_strict = bool(getattr(args, "sandbox_strict", False) or orig_st.get("sandbox_strict", False))
            eff_sb_audit = bool(getattr(args, "sandbox_audit", False) or orig_st.get("sandbox_audit", False))
            eff_hardened = bool(getattr(args, "hardened", False) or orig_st.get("hardened", False))
            eff_sb = bool(use_sandbox or orig_st.get("sandbox", False) or eff_sb_strict or eff_sb_audit)
            rns = argparse.Namespace(
                checkpoint=ckpt_id,
                from_bundle=None,
                sha256="",
                name=cname,
                ip=orig_st.get("ip"),
                publish=orig_st.get("ports") or [],
                detach=True,
                sandbox=eff_sb,
                sandbox_strict=eff_sb_strict,
                sandbox_audit=eff_sb_audit,
                hardened=eff_hardened,
                no_net=bool(getattr(args, "no_net", False) or orig_st.get("no_net", False)),
                read_only=bool(getattr(args, "read_only", False) or orig_st.get("read_only", False)),
                pids_limit=int(getattr(args, "pids_limit", 0) or orig_st.get("pids_limit") or 0),
                allow_loopback=(getattr(args, "allow_loopback", None) or orig_st.get("allow_loopback") or []),
                gpu=has_gpu_ckpt,
                no_rewrite=bool(args.no_rewrite),
                debug=bool(args.debug),
                ready_port=backend_port,
                require_hmac=req_hmac,
            )
            cmd_restore(rns)

            # Wait until replayed TCP_LISTEN socket accepts connections
            deadline = time.monotonic() + 5.0
            connected = False
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", backend_port), timeout=0.05):
                        connected = True
                        break
                except OSError:
                    time.sleep(0.005)
            if not connected:
                raise RuntimeError(f"backend 127.0.0.1:{backend_port} did not accept within 5s after restore")
            wake_ms = (time.monotonic() - t0) * 1000.0
            state["awake"] = True
            state["last_activity"] = time.monotonic()
            state["wakes"] += 1
            print(
                f"[vrun wake] COLD WAKE '{cname}' from 0 B RAM in {wake_ms:.1f} ms "
                f"(sandbox={use_sandbox}, wakes={state['wakes']})",
                flush=True,
            )
            return wake_ms

    def sleep_container(reason="idle"):
        with wake_lock:
            if not state["awake"]:
                return
            if reason == "idle" and state["active"] > 0:
                return
            if save_on_idle:
                t0 = time.monotonic()
                cmd_checkpoint(argparse.Namespace(
                    container=cname,
                    name=ckpt_id,
                    leave_running=False,
                    export=None,
                    parent=None,
                ))
                cmd_rm(argparse.Namespace(name=cname, force=True))
                dt_ms = (time.monotonic() - t0) * 1000.0
                print(
                    f"[vrun wake] SCALED TO ZERO '{cname}' (saved live RAM -> '{ckpt_id}' in {dt_ms:.1f} ms, now 0 B RAM)",
                    flush=True,
                )
            else:
                cmd_rm(argparse.Namespace(name=cname, force=True))
                print(
                    f"[vrun wake] SCALED TO ZERO '{cname}' (now 0 B RAM after {reason})",
                    flush=True,
                )
            state["awake"] = False
            state["sleeps"] += 1

    def reaper_loop():
        while not stop_event.wait(0.25):
            if idle_secs <= 0:
                continue
            if state["awake"] and state["active"] == 0:
                if (time.monotonic() - state["last_activity"]) >= idle_secs:
                    try:
                        sleep_container(f"{idle_secs:.1f}s idle")
                    except Exception as e:
                        print(f"[vrun wake] idle freeze error: {e}", file=sys.stderr, flush=True)

    def handle_client(cli_sock: socket.socket):
        backend = None
        with wake_lock:
            state["active"] += 1
            state["last_activity"] = time.monotonic()
        try:
            ensure_awake()
            backend = socket.create_connection(("127.0.0.1", backend_port), timeout=5.0)
            t_up = threading.Thread(target=_wake_pump, args=(cli_sock, backend), daemon=True)
            t_dn = threading.Thread(target=_wake_pump, args=(backend, cli_sock), daemon=True)
            t_up.start()
            t_dn.start()
            t_up.join()
            t_dn.join()
        except Exception as e:
            try:
                msg = f"vrun wake error: {e}\n".encode()
                cli_sock.sendall(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n"
                    + f"Content-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode()
                    + msg
                )
            except OSError:
                pass
        finally:
            try:
                cli_sock.close()
            except OSError:
                pass
            if backend is not None:
                try:
                    backend.close()
                except OSError:
                    pass
            with wake_lock:
                state["active"] = max(0, state["active"] - 1)
                state["last_activity"] = time.monotonic()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, listen_port))
    srv.listen(128)
    srv.settimeout(0.25)

    def _on_sig(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _on_sig)
    signal.signal(signal.SIGTERM, _on_sig)

    reaper = threading.Thread(target=reaper_loop, daemon=True)
    reaper.start()
    print(
        f"[vrun wake] Scale-to-Zero proxy listening on {args.host}:{listen_port} -> "
        f"backend 127.0.0.1:{backend_port} (ckpt='{ckpt_id}', idle={idle_secs}s, "
        f"sandbox={use_sandbox}, save_on_idle={save_on_idle}, currently 0 B RAM)",
        flush=True,
    )
    try:
        while not stop_event.is_set():
            try:
                cli, _addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_client, args=(cli,), daemon=True).start()
    finally:
        stop_event.set()
        try:
            srv.close()
        except OSError:
            pass
        if state["awake"]:
            try:
                sleep_container("shutdown")
            except Exception:
                pass


def main():
    p = argparse.ArgumentParser(prog="vrun", description="Rootless OCI container runner on vroot")
    p.add_argument("-V", "--version", action="store_true", help="Print vroot/vrun version and exit")
    sub = p.add_subparsers(dest="action")

    sp_pull = sub.add_parser("pull", help="Pull an ARM64 OCI image from Docker Hub or a custom registry")
    sp_pull.add_argument("image")

    sp_login = sub.add_parser("login", help="Log in to an OCI registry (saved with 0600 permissions)")
    sp_login.add_argument("registry", nargs="?", default=DEFAULT_REGISTRY, help="Registry hostname (default: Docker Hub)")
    sp_login.add_argument("-u", "--username", help="Registry username")
    sp_login.add_argument("-p", "--password", help="Registry password or personal access token")
    sp_login.add_argument("--password-stdin", action="store_true", help="Read password from stdin")

    sp_logout = sub.add_parser("logout", help="Remove stored credentials for an OCI registry")
    sp_logout.add_argument("registry", nargs="?", default=DEFAULT_REGISTRY, help="Registry hostname (default: Docker Hub)")

    sub.add_parser("images", help="List pulled images")
    sp_ps = sub.add_parser("ps", help="List containers")
    sp_ps.add_argument("-a", "--all", action="store_true", help="Show all containers (default in vrun)")
    sp_ps.add_argument("-q", "--quiet", action="store_true", help="Only display container names")
    sub.add_parser("top", help="Live CPU%%, RSS RAM, threads, and OverlayFS delta of running containers")
    sp_doctor = sub.add_parser("doctor", help="Run multi-device host/kernel/vroot/OverlayFS/Mini-CRIU diagnostics")
    sp_doctor.add_argument("--json", action="store_true", help="Output machine-readable non-PII JSON report")

    sp_bench = sub.add_parser("bench", help="Reproducible Native vs vroot (vs PRoot) microbenchmark & Markdown report")
    sp_bench.add_argument("--markdown", action="store_true", help="Output GitHub Markdown compatibility report")
    sp_bench.add_argument("--json", action="store_true", help="Output JSON benchmark results")

    sp_strace = sub.add_parser("strace", help="Built-in non-root syscall tracer (vroot --trace)")
    sp_strace.add_argument("--workdir", help="Override working directory")
    sp_strace.add_argument("target", help="Running container name OR OCI image")
    sp_strace.add_argument("cmd", nargs=argparse.REMAINDER)

    sp_logs = sub.add_parser("logs", help="View container logs")
    sp_logs.add_argument("-f", "--follow", action="store_true")
    sp_logs.add_argument("name")

    sp_stop = sub.add_parser("stop", help="Stop one or more running containers")
    sp_stop.add_argument("-t", "--timeout", type=int, default=10,
                         help="Seconds to wait after SIGTERM before SIGKILL (default: 10)")
    sp_stop.add_argument("names", nargs="+", help="Container name(s)")

    sp_start = sub.add_parser("start", help="Start a stopped container")
    sp_start.add_argument("name")

    sp_rm = sub.add_parser("rm", help="Remove one or more containers")
    sp_rm.add_argument("-f", "--force", action="store_true")
    sp_rm.add_argument("names", nargs="+", help="Container name(s)")

    sp_rmi = sub.add_parser("rmi", help="Remove one or more local OCI images")
    sp_rmi.add_argument("-f", "--force", action="store_true")
    sp_rmi.add_argument("names", nargs="+", help="Image reference(s)")

    sp_prune = sub.add_parser("prune", help="Reclaim storage (OCI blob cache, stopped containers, dedup, optional snapshots)")
    sp_prune.add_argument("--snapshots", action="store_true", help="Also delete all saved snapshots")
    sp_prune.add_argument("--dedup", action="store_true", help="Deduplicate identical >=4 KiB regular files across cached images")
    sp_prune.add_argument("--dry-run", action="store_true", help="Preview reclaimable storage without modifying files")

    sp_build = sub.add_parser("build", help="Build a container image from a Dockerfile")
    sp_build.add_argument("-t", "--tag", required=True, help="Image tag (e.g. myapp:v1)")
    sp_build.add_argument("-f", "--file", help="Path to Dockerfile")
    sp_build.add_argument("--sandbox", action="store_true", help="Confine RUN steps with out-of-process --sandbox (default)")
    sp_build.add_argument("--sandbox-strict", action="store_true", help="Confine RUN steps with strict allowlist --sandbox-strict")
    sp_build.add_argument("--no-sandbox", action="store_true", help="Disable RUN sandbox confinement (Fast Mode, trusted Dockerfiles only)")
    sp_build.add_argument("context", nargs="?", default=".", help="Build context directory")

    sp_ui = sub.add_parser("ui", help="Launch real-time Web Control Panel")
    sp_ui.add_argument("-p", "--port", type=int, default=9000, help="HTTP port (default: 9000)")
    sp_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    sp_ui.add_argument("--token", default="", help="Auth token (or VRUN_UI_TOKEN env; required for non-loopback --host)")

    sp_daemon = sub.add_parser("daemon", help="Start vrootd Docker Engine API Unix socket daemon")
    sp_daemon.add_argument("--socket", default=str(BASE_DIR / "vroot.sock"), help="Unix socket path")

    sp_x11 = sub.add_parser("x11", help="Start/stop Termux-X11 display server & PulseAudio for --gui containers")
    sp_x11.add_argument("x11_action", choices=["start", "stop", "status"])
    sp_x11.add_argument("--display", default=":0", help="X11 display (default: :0)")

    sp_gpu = sub.add_parser("gpu", help="Run app on bare-metal Adreno Turnip+Zink Hardware GPU (500+ FPS!)")
    sp_gpu.add_argument("--display", default=":0")
    sp_gpu.add_argument("cmd", nargs=argparse.REMAINDER)

    sp_desk = sub.add_parser("desktop", help="Start/stop Native Termux XFCE4 + Adreno GPU Desktop")
    sp_desk.add_argument("desktop_action", choices=["start", "stop"])
    sp_desk.add_argument("--display", default=":0")

    sp_exec = sub.add_parser("exec", help="Execute a command inside a container")
    sp_exec.add_argument("--workdir", help="Override working directory")
    sp_exec.add_argument("--debug", action="store_true")
    sp_exec.add_argument("--trace", action="store_true", help="Enable non-root syscall trace")
    sp_exec.add_argument("--no-rewrite", action="store_true", help="Disable experimental Zero-SIGSYS binary rewriting (use stable SIGSYS mode)")
    sp_exec.add_argument("--sandbox", action="store_true")
    sp_exec.add_argument("--sandbox-strict", action="store_true")
    sp_exec.add_argument("--sandbox-audit", action="store_true")
    sp_exec.add_argument("--hardened", action="store_true")
    sp_exec.add_argument("name")
    sp_exec.add_argument("cmd", nargs=argparse.REMAINDER)

    sp_stack = sub.add_parser("stack", help="Manage multi-container stack from JSON file")
    sp_stack.add_argument("stack_action", choices=["up", "down"])
    sp_stack.add_argument("file")
    sp_stack.add_argument("--debug", action="store_true")

    sp_comp = sub.add_parser("compose", help="Run standard docker-compose.yml (depends_on, healthcheck, env_file)")
    sp_comp.add_argument("-f", "--file", default="docker-compose.yml")
    sp_comp.add_argument("compose_action", choices=["up", "down", "ps"])
    sp_comp.add_argument("-d", "--detach", action="store_true")
    sp_comp.add_argument("--debug", action="store_true")
    sp_comp.add_argument("--idle-freeze", nargs="?", const=str(DEFAULT_AUTO_IDLE_FREEZE_SEC), default=None, help="Enable idle-freeze for wakeable TCP services (optional timeout seconds)")
    sp_comp.add_argument("--no-idle-freeze", action="store_true", help="Disable automatic and configured idle-freeze")

    sp_snap = sub.add_parser("snapshot", help="Instant container snapshot create/list/restore/rm")
    sp_snap.add_argument("snap_action", choices=["create", "list", "ls", "restore", "rm", "delete"])
    sp_snap.add_argument("container", nargs="?", help="Container name (or snapshot ID for rm)")
    sp_snap.add_argument("name", nargs="?", help="Snapshot name")
    sp_snap.add_argument("-m", "--message", default="", help="Optional snapshot note")
    sp_snap.add_argument("--no-volumes", action="store_true", help="Skip backing up mounted volumes")
    sp_snap.add_argument("--start", action="store_true", help="Start container after restore")

    sp_clone = sub.add_parser("clone", help="Instantly clone a container (overlay + isolated volumes + fresh VNET IP)")
    sp_clone.add_argument("source", help="Source container name")
    sp_clone.add_argument("target", help="New cloned container name")
    sp_clone.add_argument("-p", "--publish", action="append", help="Port mapping HOST:CONTAINER for the clone")
    sp_clone.add_argument("--ip", help="Override VNET IP for the clone")
    sp_clone.add_argument("-s", "--start", action="store_true", help="Start cloned container immediately")

    sp_commit = sub.add_parser("commit", help="Commit container changes into a new reusable OCI image")
    sp_commit.add_argument("container", help="Source container name")
    sp_commit.add_argument("image", help="Target image tag (e.g. my-app:snap1)")
    sp_commit.add_argument("--include-volumes", action="store_true", help="Bake mounted directory volumes into image")
    sp_commit.add_argument("--cmd", nargs="+", help="Override default CMD in committed image")

    sp_swarm = sub.add_parser("swarm", help="Multi-Node Phone Swarm cluster (init/join/nodes/ps/deploy/proxy/leave)")
    sp_swarm.add_argument("swarm_args", nargs=argparse.REMAINDER)

    sp_ckpt = sub.add_parser("checkpoint", help="Live freeze a running container (RAM + ARM64 regs + NEON + TLS + pipes + sockets + epoll + FDs + OverlayFS)")
    sp_ckpt.add_argument("container", help="Running container name")
    sp_ckpt.add_argument("name", nargs="?", help="Checkpoint name")
    sp_ckpt.add_argument("--leave-running", action="store_true", help="Keep original container running after freeze (live clone!)")
    sp_ckpt.add_argument("--parent", help="Create an incremental page-hash delta checkpoint against this parent checkpoint")
    sp_ckpt.add_argument("--vwake-ctl", help="Optional vwake control socket path for seamless TCP hold checkpointing")
    sp_ckpt.add_argument("--export", help="Also export a portable compressed bundle (.vckpt.tar.gz) with SHA-256")

    sp_rest = sub.add_parser("restore", help="Resurrect a live checkpointed container at its exact frozen instruction & RAM state")
    sp_rest.add_argument("checkpoint", nargs="?", help="Checkpoint name (optional when --from-bundle is used)")
    sp_rest.add_argument("--from-bundle", help="Import & restore directly from a portable .vckpt.tar.gz bundle")
    sp_rest.add_argument("--sha256", help="Verify bundle SHA-256 digest before restoring")
    sp_rest.add_argument("--name", help="New container name")
    sp_rest.add_argument("--ip", help="Override VNET IP")
    sp_rest.add_argument("-p", "--publish", action="append", help="Override port mapping HOST:CONTAINER")
    sp_rest.add_argument("-d", "--detach", action="store_true", help="Run restored container in background")
    sp_rest.add_argument("--sandbox", action="store_true", help="Resurrect inside out-of-process --sandbox supervisor")
    sp_rest.add_argument("--sandbox-strict", action="store_true", help="Resurrect inside --sandbox-strict default-deny allowlist supervisor")
    sp_rest.add_argument("--sandbox-audit", action="store_true", help="Resurrect inside --sandbox-audit mode (dev/testing only)")
    sp_rest.add_argument("--hardened", action="store_true", help="Resurrect in Hardened Fast Mode (no filesystem isolation)")
    sp_rest.add_argument("--read-only", action="store_true", help="Mount restored container rootfs read-only (-EROFS)")
    sp_rest.add_argument("--pids-limit", type=int, default=0, help="Max live processes/threads inside container (0=unlimited)")
    sp_rest.add_argument("--allow-loopback", type=int, action="append", help="Allow --sandbox container to connect to specific host loopback TCP/UDP port (repeatable)")
    sp_rest.add_argument("--vwake-reattach", type=int, default=0, help="Reattach held TCP connections to vwake listener port")
    sp_rest.add_argument("--vwake-ctl", help="Associate restored container with vwake control socket")
    sp_rest.add_argument("--no-net", action="store_true", help="Resurrect air-gapped (--no-net)")
    sp_rest.add_argument("--gpu", action="store_true", help="Resurrect with Adreno --gpu enabled")
    sp_rest.add_argument("--no-rewrite", action="store_true", help="Disable binary rewriting on restored container")
    sp_rest.add_argument("--require-hmac", action="store_true", help="Reject unsigned legacy checkpoints (or set VROOT_REQUIRE_CKPT_HMAC=1)")
    sp_rest.add_argument("--debug", action="store_true")

    sp_ckpts = sub.add_parser("checkpoints", help="List or delete saved live checkpoints")
    sp_ckpts.add_argument("--rm", help="Delete checkpoint by name")
    sp_ckpts.add_argument("ck_args", nargs="*", help="Optional subcommand: ls | rm <name> [name ...]")

    sp_sp = sub.add_parser("savepoint", help="Quick-save synchronized container RAM + OverlayFS/vmeta into a rewindable bundle")
    sp_sp.add_argument("container", help="Running container name")
    sp_sp.add_argument("name", nargs="?", help="Savepoint name")
    sp_sp.add_argument("-m", "--message", default="", help="Optional savepoint note")
    sp_sp.add_argument("--vwake-ctl", help="Pause held TCP connections on vwake control socket while saving")
    sp_sp.add_argument("--stop", action="store_true", help="Stop container after creating savepoint")

    sp_sps = sub.add_parser("savepoints", help="List or delete time-travel savepoints")
    sp_sps.add_argument("--rm", help="Delete savepoint by name")
    sp_sps.add_argument("--container", default="", help="Filter by container name")
    sp_sps.add_argument("sp_args", nargs="*", help="Optional subcommand: ls | rm <name> [name ...]")

    sp_rew = sub.add_parser("rewind", help="Atomically rewind container RAM + OverlayFS/vmeta back to a savepoint")
    sp_rew.add_argument("target", nargs="+", help="<savepoint_name> OR <container> <savepoint_name>")
    sp_rew.add_argument("--container", help="Expected container name (optional guard when passing 1 positional arg)")
    sp_rew.add_argument("--ip", help="Override VNET IP")
    sp_rew.add_argument("-p", "--publish", action="append", help="Override port mapping HOST:CONTAINER")
    sp_rew.add_argument("-d", "--detach", action="store_true", default=True, help="Run rewound container in background (default)")
    sp_rew.add_argument("--foreground", action="store_true", help="Attach rewound container to foreground")
    sp_rew.add_argument("--sandbox", action="store_true")
    sp_rew.add_argument("--sandbox-strict", action="store_true")
    sp_rew.add_argument("--sandbox-audit", action="store_true")
    sp_rew.add_argument("--hardened", action="store_true")
    sp_rew.add_argument("--read-only", action="store_true")
    sp_rew.add_argument("--pids-limit", type=int, default=0)
    sp_rew.add_argument("--allow-loopback", type=int, action="append")
    sp_rew.add_argument("--vwake-reattach", type=int, default=0, help="Reattach held TCP connections to vwake listener port")
    sp_rew.add_argument("--vwake-ctl", help="Associate rewound container with vwake control socket")
    sp_rew.add_argument("--no-net", action="store_true")
    sp_rew.add_argument("--gpu", action="store_true")
    sp_rew.add_argument("--no-rewrite", action="store_true")
    sp_rew.add_argument("--anon-exec", action="store_true")
    sp_rew.add_argument("--require-hmac", action="store_true", help="Reject unsigned legacy savepoints (or set VROOT_REQUIRE_CKPT_HMAC=1)")
    sp_rew.add_argument("--debug", action="store_true")

    sp_warm = sub.add_parser("warm", help="Boot an image once until warm and freeze a reusable instant-clone snapshot")
    sp_warm.add_argument("image", help="OCI image (e.g. nginx:alpine)")
    sp_warm.add_argument("--as", dest="ckpt_name", required=True, help="Target warm checkpoint name")
    sp_warm.add_argument("--ready-log", default="", help="Wait until container log contains this substring before freezing")
    sp_warm.add_argument("--ready-wait", type=float, default=0.35, help="Seconds to wait before freezing when --ready-log is omitted")
    sp_warm.add_argument("--timeout", type=float, default=15.0, help="Max seconds to wait for --ready-log")
    sp_warm.add_argument("-v", "--volume", action="append", help="Bind mount HOST_DIR:CONTAINER_DIR")
    sp_warm.add_argument("-e", "--env", action="append", help="Set env KEY=VAL")
    sp_warm.add_argument("-p", "--publish", action="append", help="Port mapping HOST:CONTAINER")
    sp_warm.add_argument("--sandbox", action="store_true")
    sp_warm.add_argument("--no-rewrite", action="store_true")
    sp_warm.add_argument("cmd", nargs=argparse.REMAINDER)

    sp_mig = sub.add_parser("migrate", help="Live-migrate a running container (RAM + threads + pipes + OverlayFS) to another host or bundle")
    sp_mig.add_argument("container", help="Running container name")
    sp_mig.add_argument("target", help="Remote vswarm node URL (http://IP:PORT or IP:PORT) or output bundle path (.vckpt.tar.gz)")
    sp_mig.add_argument("--token", default="", help="Swarm auth token (auto-reads oci-store/swarm/manager.json if omitted)")
    sp_mig.add_argument("--name", help="Container name on destination node (default: same name)")
    sp_mig.add_argument("-p", "--publish", action="append", help="Override port mapping on destination")
    sp_mig.add_argument("--sandbox", action="store_true", help="Resurrect inside --sandbox on destination")
    sp_mig.add_argument("--no-net", action="store_true", help="Resurrect air-gapped on destination")
    sp_mig.add_argument("--leave-running", action="store_true", help="Keep source container running after successful live migration")

    sp_wake = sub.add_parser("wake", help="Serverless Scale-to-Zero TCP/HTTP holding proxy (native C vwake < 1 MB RSS, 0 B container RAM idle)")
    sp_wake.add_argument("checkpoint", nargs="?", help="Saved Mini-CRIU v5 checkpoint name (omit when using --image)")
    sp_wake.add_argument("--image", help="On-demand cold-start OCI image (e.g. llama-server / Pocket AI without CRIU)")
    sp_wake.add_argument("-p", "--port", type=int, required=True, help="External listening port for holding proxy")
    sp_wake.add_argument("--backend-port", type=int, default=0, help="Container backend host port (auto-detected from checkpoint if omitted)")
    sp_wake.add_argument("--guest-port", type=int, default=0, help="Container internal listening port (for --image mode, e.g. 80 -> --backend-port)")
    sp_wake.add_argument("--host", default="127.0.0.1", help="Proxy bind address (default: 127.0.0.1)")
    sp_wake.add_argument("--idle", type=float, default=30.0, help="Idle seconds before auto-scaling back to 0 B RAM (default: 30, 0=never)")
    sp_wake.add_argument("--idle-freeze", type=float, default=0.0, help="Dual-signal idle seconds before Mini-CRIU v7 auto-freeze (0 procs / 0 B RAM, holds active TCP sockets)")
    sp_wake.add_argument("--idle-freeze-cpu-ticks", type=int, default=1, help="Max process-tree CPU jiffies/window considered idle for --idle-freeze (default: 1)")
    sp_wake.add_argument("--idle-freeze-io-bytes", type=int, default=64, help="Max process-tree /proc/io bytes/window considered idle (<0=ignore, default: 64)")
    sp_wake.add_argument("--hold-timeout", type=float, default=120.0, help="Max seconds to hold paused/reattaching client sockets while frozen (default: 120, 0=forever)")
    sp_wake.add_argument("--ready-timeout", type=float, default=15.0, help="Max seconds to wait for backend readiness after wake (default: 15)")
    sp_wake.add_argument("--health-path", default="", help="Wait for HTTP 2xx on GET <PATH> before forwarding first request (e.g. /health for llama-server)")
    sp_wake.add_argument("--name", help="Container name when woken")
    sp_wake.add_argument("-v", "--volume", action="append", help="Bind mount HOST_DIR:CONTAINER_DIR (--image mode)")
    sp_wake.add_argument("-e", "--env", action="append", help="Set env KEY=VAL (--image mode)")
    sp_wake.add_argument("--sandbox", action="store_true", help="Wake container inside out-of-process --sandbox supervisor")
    sp_wake.add_argument("--sandbox-strict", action="store_true", help="Wake container inside --sandbox-strict allowlist supervisor")
    sp_wake.add_argument("--sandbox-audit", action="store_true", help="Wake container inside --sandbox-audit mode (dev/testing only)")
    sp_wake.add_argument("--hardened", action="store_true", help="Wake container in Hardened Fast Mode (no filesystem isolation)")
    sp_wake.add_argument("--no-net", action="store_true", help="Air-gap woken container (--no-net)")
    sp_wake.add_argument("--read-only", action="store_true", help="Mount container rootfs read-only (-EROFS)")
    sp_wake.add_argument("--pids-limit", type=int, default=0, help="Max live processes/threads inside container (0=unlimited)")
    sp_wake.add_argument("--allow-loopback", type=int, action="append", help="Allow specific host loopback port in --sandbox")
    sp_wake.add_argument("--gpu", action="store_true", help="Enable --gpu passthrough when waking (--image mode)")
    sp_wake.add_argument("--save-on-idle", action="store_true", help="Live-checkpoint mutated RAM state back into checkpoint before sleeping (uses Python loop)")
    sp_wake.add_argument("--no-rewrite", action="store_true")
    sp_wake.add_argument("--require-hmac", action="store_true", help="Reject unsigned legacy checkpoints (or set VROOT_REQUIRE_CKPT_HMAC=1)")
    sp_wake.add_argument("--debug", action="store_true")
    sp_wake.add_argument("cmd", nargs="*", help="Optional command override after '--' (for --image mode)")

    sp_run = sub.add_parser("run", help="Run an OCI image natively via vroot")
    sp_run.add_argument("-d", "--detach", action="store_true", help="Run container in background")
    sp_run.add_argument("-p", "--publish", action="append", help="Map HOST:CONTAINER port")
    sp_run.add_argument("-v", "--volume", action="append", help="Bind mount HOST_DIR:CONTAINER_DIR")
    sp_run.add_argument("-e", "--env", action="append", help="Set env KEY=VAL")
    sp_run.add_argument("-l", "--label", action="append", help="Set container label KEY=VAL")
    sp_run.add_argument("--gui", action="store_true", help="Passthrough Termux-X11 (/tmp/.X11-unix) & PulseAudio")
    sp_run.add_argument("--gpu", action="store_true", help="Passthrough bare-metal Adreno KGSL (/dev/kgsl-3d0) & Turnip Vulkan 1.3 Compute (/run/vgpu.sock)")
    sp_run.add_argument("--name", help="Container name & hostname")
    sp_run.add_argument("--ip", help="Virtual IP (default: auto 127.10.x.y)")
    sp_run.add_argument("--add-host", action="append", help="Add custom /etc/hosts entry ('HOST:IP' or 'IP HOST...')")
    sp_run.add_argument("--workdir", help="Working directory inside container")
    sp_run.add_argument("--entrypoint", help="Override entrypoint")
    sp_run.add_argument("--cores", help="Pin container to CPU cores (e.g. 0-3 or 4-7)")
    sp_run.add_argument("--restart", choices=["no", "always", "on-failure"], default="no", help="Restart policy (enforced by vrootd)")
    sp_run.add_argument("--mem", type=int, default=0, help="Memory RSS watchdog limit in MB (enforced by vrootd)")
    sp_run.add_argument("--debug", action="store_true", help="Log unhandled syscalls / crash info")
    sp_run.add_argument("--trace", action="store_true", help="Trace trapped syscalls to stderr")
    sp_run.add_argument("--sandbox", action="store_true", help="Out-of-process SECCOMP_RET_USER_NOTIF security supervisor (blocks in-process bypass!)")
    sp_run.add_argument("--sandbox-strict", action="store_true", help="Default-deny allowlist --sandbox (denies unknown/new kernel syscalls with ENOSYS, known dangerous syscalls with EPERM)")
    sp_run.add_argument("--sandbox-audit", action="store_true", help="Audit mode for --sandbox-strict: logs unallowlisted syscalls to stderr and continues (dev/testing only)")
    sp_run.add_argument("--hardened", action="store_true", help="Hardened Fast Mode (works on kernels 4.14+): blocks 62 dangerous syscalls + enforces AArch64 ABI in kernel at Fast Mode speed (NO filesystem isolation)")
    sp_run.add_argument("--no-net", action="store_true", help="Air-gap container (blocks AF_INET/AF_INET6 in kernel while keeping AF_UNIX/vgpud; uses --sandbox on 5.9+ or Hardened Fast Mode on <5.9)")
    sp_run.add_argument("--read-only", action="store_true", help="Lock container rootfs read-only (-EROFS; explicit -v/--bind & /tmp stay writable)")
    sp_run.add_argument("--pids-limit", type=int, default=0, help="Max live processes/threads inside container without RLIMIT_NPROC (0=unlimited)")
    sp_run.add_argument("--allow-loopback", type=int, action="append", help="Allow --sandbox container to connect to specific host loopback TCP/UDP port (repeatable)")
    sp_run.add_argument("--no-rewrite", action="store_true", help="Disable experimental Zero-SIGSYS binary rewriting (run in stable SIGSYS-only mode)")
    sp_run.add_argument("--anon-exec", action="store_true", help="Experimental: load ELF/shared-lib RX segments into anonymous memory (RW->clear_cache->RX) for targetSdk 35+ compat")
    sp_run.add_argument("--idle-freeze", type=int, default=0, help="Wrap wakeable TCP container under vwake Mini-CRIU v7 auto-freeze after N idle seconds (0=off)")
    sp_run.add_argument("--idle-freeze-cpu-ticks", type=int, default=1, help="Max process-tree CPU jiffies/window considered idle for --idle-freeze (default: 1)")
    sp_run.add_argument("--idle-freeze-io-bytes", type=int, default=64, help="Max process-tree /proc/io bytes/window considered idle (<0=ignore, default: 64)")
    sp_run.add_argument("--hold-timeout", type=float, default=120.0, help="Max seconds to hold paused TCP sockets while frozen (default: 120, 0=forever)")
    sp_run.add_argument("--ready-timeout", type=float, default=15.0, help="Max seconds to wait for backend readiness after wake (default: 15)")
    sp_run.add_argument("image")
    sp_run.add_argument("cmd", nargs=argparse.REMAINDER)

    args = p.parse_args()
    if args.version:
        if VROOT_BIN.exists():
            os.execv(str(VROOT_BIN), [str(VROOT_BIN), "--version"])
        print(f"vrun {VROOT_VERSION}")
        return
    if not args.action:
        p.print_help()
        sys.exit(2)
    if args.action == "pull":
        pull_image(args.image)
    elif args.action == "login":
        cmd_login(args)
    elif args.action == "logout":
        cmd_logout(args)
    elif args.action == "images":
        cmd_images()
    elif args.action == "ps":
        cmd_ps(args)
    elif args.action == "top":
        cmd_top(args)
    elif args.action == "doctor":
        cmd_doctor(args)
    elif args.action == "bench":
        bargs = [sys.executable, str(BASE_DIR / "vbench.py")]
        if args.markdown:
            bargs.append("--markdown")
        if args.json:
            bargs.append("--json")
        os.execv(sys.executable, bargs)
    elif args.action == "strace":
        cmd_strace(args)
    elif args.action == "logs":
        cmd_logs(args)
    elif args.action == "stop":
        cmd_stop(args)
    elif args.action == "start":
        cmd_start(args)
    elif args.action == "rm":
        cmd_rm(args)
    elif args.action == "rmi":
        cmd_rmi(args)
    elif args.action == "prune":
        cmd_prune(args)
    elif args.action == "build":
        cmd_build(args)
    elif args.action == "ui":
        env = os.environ.copy()
        if getattr(args, "token", ""):
            env["VRUN_UI_TOKEN"] = args.token
        os.execve(sys.executable, [sys.executable, str(BASE_DIR / "vrun_ui.py"), "--host", args.host, "--port", str(args.port)], env)
    elif args.action == "daemon":
        os.execv(sys.executable, [sys.executable, str(BASE_DIR / "vrootd.py"), "--socket", args.socket])
    elif args.action == "x11":
        cmd_x11(args)
    elif args.action == "gpu":
        cmd_gpu(args)
    elif args.action == "desktop":
        cmd_desktop(args)
    elif args.action == "exec":
        cmd_exec(args)
    elif args.action == "stack":
        cmd_stack(args)
    elif args.action == "compose":
        cargs = [sys.executable, str(BASE_DIR / "vcompose.py"), "-f", args.file, args.compose_action]
        if args.detach:
            cargs.append("-d")
        if args.debug:
            cargs.append("--debug")
        if getattr(args, "no_idle_freeze", False):
            cargs.append("--no-idle-freeze")
        elif getattr(args, "idle_freeze", None) is not None:
            cargs.extend(["--idle-freeze", str(args.idle_freeze)])
        os.execv(sys.executable, cargs)
    elif args.action == "snapshot":
        cmd_snapshot(args)
    elif args.action == "clone":
        cmd_clone(args)
    elif args.action == "commit":
        cmd_commit(args)
    elif args.action == "swarm":
        os.execv(sys.executable, [sys.executable, str(BASE_DIR / "vswarm.py")] + (args.swarm_args or ["-h"]))
    elif args.action == "checkpoint":
        cmd_checkpoint(args)
    elif args.action == "restore":
        cmd_restore(args)
    elif args.action == "checkpoints":
        cmd_checkpoints(args)
    elif args.action == "savepoint":
        cmd_savepoint(args)
    elif args.action == "savepoints":
        cmd_savepoints(args)
    elif args.action == "rewind":
        cmd_rewind(args)
    elif args.action == "warm":
        cmd_warm(args)
    elif args.action == "migrate":
        cmd_migrate(args)
    elif args.action == "wake":
        cmd_wake(args)
    elif args.action == "run":
        cmd_run(args)


if __name__ == "__main__":
    main()
