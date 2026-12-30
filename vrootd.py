#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
vrootd.py - Zero-dependency Docker Engine HTTP API (v1.24-v1.47) Daemon over Unix Socket!
Features:
- Real-time /events NDJSON chunked streaming (watches container start/die/stop in <0.25s!)
- Full Traefik v3 Docker Provider compatibility (/version, /_ping, /containers/json, /containers/{id}/json, /events)
- Container CRUD (create/start/stop/delete/logs)
"""
import argparse
import hashlib
import http.server
import json
import os
import queue
import re
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Optional

BASE_DIR = Path(__file__).resolve().parent
VRUN_PY = BASE_DIR / "vrun.py"
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
from vrun import (  # noqa: E402
    DEFAULT_AUTO_IDLE_FREEZE_SEC,
    STORE_DIR,
    VROOT_VERSION,
    is_safe_name,
    parse_idle_freeze_toggle,
    parse_idle_timeout,
    parse_wakeable_tcp_port,
    resolve_idle_freeze_policy,
)
IMAGES_DIR = STORE_DIR / "images"
CONTAINERS_DIR = STORE_DIR / "containers"

API_VERSION = "1.47"
MIN_API_VERSION = "1.24"

# Real-time event pub/sub hub for /events streaming (Traefik / Dozzle / Portainer!)
_event_lock = threading.Lock()
_event_subs: list[queue.Queue[bytes]] = []  # list of queue.Queue


def broadcast_event(action: str, st: dict):
    now = time.time()
    attrs = dict(st.get("labels") or {})
    attrs["name"] = st["name"]
    attrs["image"] = st["image"]
    ev = {
        "status": action,
        "id": st["_id"],
        "from": st["image"],
        "Type": "container",
        "Action": action,
        "Actor": {
            "ID": st["_id"],
            "Attributes": attrs,
        },
        "scope": "local",
        "time": int(now),
        "timeNano": int(now * 1e9),
    }
    payload = (json.dumps(ev) + "\n").encode("utf-8")
    with _event_lock:
        for q in list(_event_subs):
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def cid_for(name: str) -> str:
    return hashlib.sha256(f"vroot:{name}".encode()).hexdigest()


def run_vrun(argv, timeout=180):
    p = subprocess.run(
        [sys.executable, str(VRUN_PY)] + argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout


def load_all_containers():
    CONTAINERS_DIR.mkdir(parents=True, exist_ok=True)
    res = []
    for d in sorted(CONTAINERS_DIR.iterdir()):
        sf = d / "state.json"
        if not sf.exists():
            continue
        try:
            st = json.loads(sf.read_text())
            st["_alive"] = pid_alive(st.get("pid", 0))
            st["_id"] = cid_for(st["name"])
            res.append(st)
        except Exception:
            continue
    return res


def find_container(ref: str):
    for st in load_all_containers():
        if st["name"] == ref or st["_id"] == ref or st["_id"].startswith(ref):
            return st
    return None


def _proc_stat_info(pid: int):
    """Return (ppid, pgrp, sess, starttime) from /proc/<pid>/stat or None."""
    try:
        stxt = Path(f"/proc/{pid}/stat").read_text()
        fields = stxt[stxt.rfind(")") + 2:].split()
        if len(fields) >= 20:
            return int(fields[1]), int(fields[2]), int(fields[3]), int(fields[19])
    except (OSError, ValueError):
        pass
    return None


def container_descendant_pids(root_pid: int) -> set:
    """H6.5: Walk full multi-level descendant tree (including grandchildren & setsid() children)
    with start-time verification to avoid PID reuse."""
    if not pid_alive(root_pid):
        return set()
    root_info = _proc_stat_info(root_pid)
    root_start = root_info[3] if root_info else 0
    proc_map = {}
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            p = int(entry)
            info = _proc_stat_info(p)
            if info is not None:
                proc_map[p] = info
    except OSError:
        pass
    pids = {root_pid}
    changed = True
    while changed:
        changed = False
        for p, (ppid, pgrp, sess, stime) in proc_map.items():
            if p in pids:
                continue
            if root_start and stime < root_start:
                continue
            if ppid in pids or pgrp in pids or sess in pids:
                pids.add(p)
                changed = True
    return pids


def container_rss_mb(root_pid: int) -> float:
    """Sum VmRSS (MB) across container root_pid and ALL multi-level descendants."""
    pids = container_descendant_pids(root_pid)
    if not pids:
        return 0.0
    rss_kb = 0
    for p in pids:
        try:
            for line in Path(f"/proc/{p}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss_kb += int(line.split()[1])
                    break
        except OSError:
            pass
    return rss_kb / 1024.0


def container_watcher_loop():
    """Watches container transitions for live /events + enforces --restart & --mem RSS watchdog!"""
    import signal as _sig
    prev = {}  # name -> (alive, pid, labels_json)
    last_restart: dict[str, float] = {}  # name -> monotonic timestamp
    tick = 0
    for st in load_all_containers():
        prev[st["name"]] = (st["_alive"], st.get("pid", 0), json.dumps(st.get("labels") or {}, sort_keys=True))

    while True:
        time.sleep(0.25)
        tick += 1
        try:
            cur_list = load_all_containers()
            cur_map = {}
            now_mono = time.monotonic()
            for st in cur_list:
                name = st["name"]
                sig = (st["_alive"], st.get("pid", 0), json.dumps(st.get("labels") or {}, sort_keys=True))
                cur_map[name] = (sig, st)
                old = prev.get(name)
                if old is None:
                    if st["_alive"]:
                        broadcast_event("start", st)
                else:
                    old_alive, old_pid, _ = old
                    if not old_alive and st["_alive"]:
                        broadcast_event("start", st)
                    elif old_alive and st["_alive"] and old_pid != st.get("pid", 0):
                        broadcast_event("start", st)
                    elif old_alive and not st["_alive"]:
                        broadcast_event("die", st)
                        broadcast_event("stop", st)

                # Every 1.0s: enforce --mem RSS watchdog & --restart policy!
                if tick % 4 == 0:
                    mem_lim = int(st.get("mem_limit_mb") or 0)
                    if st["_alive"] and mem_lim > 0:
                        rss_mb = container_rss_mb(st["pid"])
                        if rss_mb > mem_lim:
                            print(f"[vrootd watchdog] OOM: '{name}' RSS {rss_mb:.1f} MB > limit {mem_lim} MB -> SIGKILL")
                            sys.stdout.flush()
                            broadcast_event("oom", st)
                            for dp in container_descendant_pids(st["pid"]):
                                try:
                                    os.kill(dp, _sig.SIGKILL)
                                except OSError:
                                    pass
                            try:
                                os.killpg(st["pid"], _sig.SIGKILL)
                            except OSError:
                                try:
                                    os.kill(st["pid"], _sig.SIGKILL)
                                except OSError:
                                    pass
                    policy = st.get("restart") or "no"
                    if not st["_alive"] and policy in ("always", "on-failure") and not st.get("stopped_by_user"):
                        if now_mono - last_restart.get(name, 0) >= 2.0:
                            last_restart[name] = now_mono
                            print(f"[vrootd watchdog] Auto-restarting '{name}' (policy={policy})")
                            sys.stdout.flush()
                            threading.Thread(target=run_vrun, args=(["start", name],), daemon=True).start()

            for name, (old_alive, _, _) in list(prev.items()):
                if name not in cur_map and old_alive:
                    fake_st = {"name": name, "image": "", "_id": cid_for(name), "labels": {}}
                    broadcast_event("die", fake_st)
                    broadcast_event("destroy", fake_st)
            prev = {name: sig for name, (sig, _) in cur_map.items()}
        except Exception:
            pass


def _parse_port_entry(p: str):
    parts = str(p).strip().split(":")
    if len(parts) == 2:
        return "0.0.0.0", int(parts[0]), int(parts[1])
    if len(parts) == 3:
        return (parts[0].strip() or "0.0.0.0"), int(parts[1]), int(parts[2])
    raise ValueError(f"invalid port spec: {p!r}")


def _is_safe_arg(val) -> bool:
    return isinstance(val, str) and bool(val) and not val.startswith("-") and "\x00" not in val


def parse_vrootd_auto_policy(raw: Optional[str]) -> str:
    """Parse VROOTD_AUTO_IDLE_FREEZE / --auto-idle-freeze ('auto', 'on', 'off')."""
    if raw is None:
        return "auto"
    if not isinstance(raw, str) or "\x00" in raw:
        raise ValueError("vrootd: invalid auto-idle-freeze policy")
    s = raw.strip().lower()
    if not s or s == "auto":
        return "auto"
    if s in ("true", "1", "on", "yes"):
        return "on"
    if s in ("false", "0", "off", "no"):
        return "off"
    raise ValueError(f"vrootd: invalid auto-idle-freeze policy {raw!r} (expected auto|on|off)")


def get_vrootd_idle_freeze_config(env: Optional[Mapping[str, str]] = None) -> tuple[str, int]:
    """Read daemon auto-idle-freeze policy and default timeout from environment."""
    src_env = env if env is not None else os.environ
    policy = parse_vrootd_auto_policy(src_env.get("VROOTD_AUTO_IDLE_FREEZE"))
    raw_to = src_env.get("VROOTD_IDLE_TIMEOUT")
    if raw_to is not None and raw_to.strip():
        timeout = parse_idle_timeout(raw_to, "VROOTD_IDLE_TIMEOUT")
    else:
        timeout = DEFAULT_AUTO_IDLE_FREEZE_SEC
    return policy, timeout


def validate_vrootd_idle_freeze_labels(
    labels: Mapping[str, str],
    tcp_ports: list[str],
) -> tuple[Optional[bool], Optional[int]]:
    """Validate vroot.idle_freeze / vroot.idle_timeout container labels strictly."""
    explicit_enable: Optional[bool] = None
    explicit_timeout: Optional[int] = None
    if "vroot.idle_freeze" in labels:
        explicit_enable, _ = parse_idle_freeze_toggle(
            labels["vroot.idle_freeze"],
            field="vroot.idle_freeze",
            allow_timeout_int=False,
        )
    if "vroot.idle_timeout" in labels:
        explicit_timeout = parse_idle_timeout(labels["vroot.idle_timeout"], field="vroot.idle_timeout")
    if explicit_enable is True and not tcp_ports:
        raise ValueError("vrootd: vroot.idle_freeze=true requires at least one wakeable TCP PortBinding")
    if explicit_enable is True and len(tcp_ports) > 1:
        raise ValueError("vrootd: vroot.idle_freeze=true only supports a single wakeable TCP PortBinding")
    return explicit_enable, explicit_timeout


def resolve_vrootd_container_idle_freeze(
    st: Mapping[str, Any],
    *,
    daemon_policy: Optional[str] = None,
    daemon_timeout: Optional[int] = None,
    android_ppk: Optional[bool] = None,
) -> Optional[int]:
    """Resolve effective --idle-freeze seconds for a vrootd container."""
    env_policy, env_timeout = get_vrootd_idle_freeze_config()
    eff_policy = daemon_policy if daemon_policy is not None else env_policy
    eff_timeout = daemon_timeout if daemon_timeout is not None else env_timeout
    raw_labels = st.get("labels") or {}
    labels: dict[str, str] = {str(k): str(v) for k, v in raw_labels.items()} if isinstance(raw_labels, Mapping) else {}
    if "tcp_ports" in st:
        raw_tcp = st.get("tcp_ports") or []
        tcp_ports = [str(p) for p in raw_tcp if parse_wakeable_tcp_port(str(p)) is not None]
    else:
        tcp_ports = [str(p) for p in (st.get("ports") or []) if parse_wakeable_tcp_port(str(p)) is not None]
    explicit_enable, explicit_timeout = validate_vrootd_idle_freeze_labels(labels, tcp_ports)
    return resolve_idle_freeze_policy(
        has_tcp_ports=bool(tcp_ports),
        tcp_port_count=len(tcp_ports),
        has_gpu=bool(st.get("gpu", False)),
        explicit_enable=explicit_enable,
        explicit_timeout=explicit_timeout,
        default_policy=eff_policy,
        default_timeout=eff_timeout,
        android_ppk=android_ppk,
    )


def container_to_summary(st):
    alive = st["_alive"]
    ports = []
    seen = set()
    for p in st.get("ports") or []:
        if ":" in p:
            try:
                bip, hp, gp = _parse_port_entry(p)
            except ValueError:
                continue
            seen.add(gp)
            ports.append({
                "IP": bip,
                "PrivatePort": gp,
                "PublicPort": hp,
                "Type": "tcp",
            })
    for ep in st.get("exposed_ports") or []:
        gp = int(ep.split("/")[0])
        if gp not in seen:
            ports.append({"PrivatePort": gp, "Type": "tcp"})
    return {
        "Id": st["_id"],
        "Names": [f"/{st['name']}"],
        "Image": st["image"],
        "ImageID": "sha256:" + hashlib.sha256(st["image"].encode()).hexdigest(),
        "Command": " ".join(st.get("cmd") or []),
        "Created": int(st.get("started_at", time.time())),
        "Ports": ports,
        "Labels": st.get("labels") or {},
        "State": "running" if alive else "exited",
        "Status": "Up" if alive else "Exited",
        "HostConfig": {"NetworkMode": "vroot"},
        "NetworkSettings": {
            "Networks": {
                "vroot": {
                    "IPAddress": st.get("ip", "127.10.0.2"),
                    "Gateway": "127.10.0.1",
                    "IPPrefixLen": 16,
                }
            }
        },
        "Mounts": [],
    }


def container_to_inspect(st):
    alive = st["_alive"]
    ip = st.get("ip", "127.10.0.2")
    port_bindings = {}
    exposed: dict[str, dict[str, Any]] = {}
    ports_map: dict[str, Any] = {}
    for ep in st.get("exposed_ports") or []:
        key = ep if "/" in ep else f"{ep}/tcp"
        exposed[key] = {}
        ports_map[key] = None
    for p in st.get("ports") or []:
        if ":" in p:
            try:
                bip, hp, gp = _parse_port_entry(p)
            except ValueError:
                continue
            key = f"{gp}/tcp"
            port_bindings[key] = [{"HostIp": bip, "HostPort": str(hp)}]
            ports_map[key] = [{"HostIp": bip, "HostPort": str(hp)}]
            exposed[key] = {}
    return {
        "Id": st["_id"],
        "Created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.get("started_at", time.time()))),
        "Name": f"/{st['name']}",
        "State": {
            "Status": "running" if alive else "exited",
            "Running": alive,
            "Paused": False,
            "Restarting": False,
            "OOMKilled": False,
            "Dead": False,
            "Pid": st.get("pid", 0) if alive else 0,
            "ExitCode": 0,
        },
        "Image": "sha256:" + hashlib.sha256(st["image"].encode()).hexdigest(),
        "Config": {
            "Hostname": st["name"],
            "Image": st["image"],
            "Cmd": st.get("cmd") or [],
            "Env": [f"{k}={v}" for k, v in (st.get("env") or {}).items()],
            "WorkingDir": st.get("workdir", "/"),
            "ExposedPorts": exposed,
            "Labels": st.get("labels") or {},
        },
        "HostConfig": {
            "PortBindings": port_bindings,
            "NetworkMode": "vroot",
        },
        "NetworkSettings": {
            "Bridge": "",
            "IPAddress": ip,
            "Gateway": "127.10.0.1",
            "IPPrefixLen": 16,
            "Ports": ports_map,
            "Networks": {
                "vroot": {
                    "NetworkID": "vroot-net-01",
                    "IPAddress": ip,
                    "Gateway": "127.10.0.1",
                    "IPPrefixLen": 16,
                }
            },
        },
    }


def strip_api_prefix(path: str) -> str:
    return re.sub(r"^/v\d+\.\d+", "", path) or "/"


class DockerAPIHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, content_type="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Api-Version", API_VERSION)
        self.send_header("Docker-Experimental", "false")
        self.send_header("OSType", "linux")
        self.send_header("Server", "vrootd/0.7 (linux)")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def send_json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode("utf-8"))

    def read_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError as e:
            raise ValueError("invalid Content-Length") from e
        if n < 0:
            raise ValueError("negative Content-Length")
        if n > 1024 * 1024:
            raise OverflowError("payload too large")
        if n == 0:
            return {}
        data = json.loads(self.rfile.read(n).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_HEAD(self):
        u = urllib.parse.urlparse(self.path)
        p = strip_api_prefix(u.path)
        if p == "/_ping":
            self.send_response(200)
            self.send_header("Api-Version", API_VERSION)
            self.send_header("OSType", "linux")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        p = strip_api_prefix(u.path)
        q = urllib.parse.parse_qs(u.query)

        if p == "/_ping":
            self._send(200, b"OK", "text/plain; charset=utf-8")
            return

        if p == "/version":
            self.send_json({
                "Platform": {"Name": "vroot Engine (Android Non-Root Virtual Kernel)"},
                "Version": f"{VROOT_VERSION}-vroot",
                "ApiVersion": API_VERSION,
                "MinAPIVersion": MIN_API_VERSION,
                "Os": "linux",
                "Arch": "arm64",
                "KernelVersion": os.uname().release,
            })
            return

        if p == "/info":
            cs = load_all_containers()
            running = sum(1 for c in cs if c["_alive"])
            imgs = list(IMAGES_DIR.iterdir()) if IMAGES_DIR.exists() else []
            mem_total = 0
            try:
                for ln in Path("/proc/meminfo").read_text().splitlines():
                    if ln.startswith("MemTotal:"):
                        mem_total = int(ln.split()[1]) * 1024
                        break
            except OSError:
                pass
            self.send_json({
                "ID": "vroot-android-node",
                "Containers": len(cs),
                "ContainersRunning": running,
                "ContainersPaused": 0,
                "ContainersStopped": len(cs) - running,
                "Images": len(imgs),
                "Driver": "vroot-overlay",
                "OperatingSystem": "Android (vroot userspace virtual kernel)",
                "OSType": "linux",
                "Architecture": "aarch64",
                "NCPU": os.cpu_count() or 4,
                "MemTotal": mem_total,
                "KernelVersion": os.uname().release,
                "Name": "vroot-android",
                "ServerVersion": f"{VROOT_VERSION}-vroot",
            })
            return

        if p == "/images/json":
            out = []
            if IMAGES_DIR.exists():
                for d in sorted(IMAGES_DIR.iterdir()):
                    mf = d / "meta.json"
                    if not mf.exists():
                        continue
                    m = json.loads(mf.read_text())
                    ref = m.get("ref", d.name)
                    out.append({
                        "Id": "sha256:" + hashlib.sha256(ref.encode()).hexdigest(),
                        "RepoTags": [ref],
                        "Created": int(mf.stat().st_mtime),
                        "Size": 0,
                    })
            self.send_json(out)
            return

        if p == "/containers/json":
            show_all = (q.get("all") or ["0"])[0] in ("1", "true", "True")
            cs = load_all_containers()
            out = [container_to_summary(c) for c in cs if show_all or c["_alive"]]
            self.send_json(out)
            return

        m = re.match(r"^/containers/([^/]+)/json$", p)
        if m:
            st = find_container(m.group(1))
            if not st:
                self.send_json({"message": "No such container"}, 404)
                return
            self.send_json(container_to_inspect(st))
            return

        m = re.match(r"^/containers/([^/]+)/logs$", p)
        if m:
            st = find_container(m.group(1))
            if not st:
                self.send_json({"message": "No such container"}, 404)
                return
            lf = CONTAINERS_DIR / st["name"] / "container.log"
            data = lf.read_bytes()[-16384:] if lf.exists() else b""
            self._send(200, data, "text/plain; charset=utf-8")
            return

        if p == "/events":
            # Real-time chunked NDJSON event stream (keeps Traefik Docker provider subscribed!)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Api-Version", API_VERSION)
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.flush()

            sub_q: queue.Queue[bytes] = queue.Queue(maxsize=128)
            with _event_lock:
                _event_subs.append(sub_q)
            try:
                while True:
                    try:
                        chunk = sub_q.get(timeout=15.0)
                    except queue.Empty:
                        continue
                    hdr = f"{len(chunk):x}\r\n".encode("ascii")
                    self.wfile.write(hdr + chunk + b"\r\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with _event_lock:
                    if sub_q in _event_subs:
                        _event_subs.remove(sub_q)
            return

        self.send_json({"message": f"vrootd: endpoint {p} not implemented"}, 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        p = strip_api_prefix(u.path)
        q = urllib.parse.parse_qs(u.query)
        try:
            body = self.read_json()
        except OverflowError:
            self.send_json({"message": "vrootd: payload too large"}, 413)
            return
        except (ValueError, RecursionError, json.JSONDecodeError, UnicodeDecodeError) as e:
            self.send_json({"message": f"vrootd: invalid JSON body ({e})"}, 400)
            return

        if p == "/containers/create":
            name = (q.get("name") or [f"c-{int(time.time()) % 100000}"])[0]
            if not is_safe_name(name):
                self.send_json({"message": f"vrootd: invalid container name '{name}'"}, 400)
                return
            image = body.get("Image", "alpine:latest")
            if not _is_safe_arg(image):
                self.send_json({"message": "vrootd: invalid image reference"}, 400)
                return
            raw_hc = body.get("HostConfig")
            if raw_hc is None:
                hc = {}
            elif not isinstance(raw_hc, dict):
                self.send_json({"message": "vrootd: HostConfig must be an object"}, 400)
                return
            else:
                hc = raw_hc
            raw_pb = hc.get("PortBindings")
            if raw_pb is not None and not isinstance(raw_pb, dict):
                self.send_json({"message": "vrootd: PortBindings must be an object"}, 400)
                return
            ports: list[str] = []
            tcp_ports: list[str] = []
            for gp_proto, bindings in (raw_pb or {}).items():
                if not isinstance(gp_proto, str) or "\x00" in gp_proto:
                    self.send_json({"message": "vrootd: invalid container port"}, 400)
                    return
                if "/" in gp_proto:
                    gp_str, proto_str = gp_proto.split("/", 1)
                    proto_l = proto_str.strip().lower()
                    if proto_l not in ("tcp", "udp"):
                        self.send_json({"message": "vrootd: invalid port protocol"}, 400)
                        return
                else:
                    gp_str, proto_l = gp_proto, "tcp"
                if not gp_str.isdigit() or not (1 <= int(gp_str) <= 65535):
                    self.send_json({"message": "vrootd: invalid container port"}, 400)
                    return
                if bindings is not None and not isinstance(bindings, list):
                    self.send_json({"message": "vrootd: PortBindings entry must be a list"}, 400)
                    return
                for b in bindings or []:
                    if not isinstance(b, dict):
                        self.send_json({"message": "vrootd: invalid port binding entry"}, 400)
                        return
                    raw_hip = b.get("HostIp")
                    hip_prefix = ""
                    if raw_hip not in (None, ""):
                        if not isinstance(raw_hip, str) or "\x00" in raw_hip:
                            self.send_json({"message": "vrootd: invalid host IP"}, 400)
                            return
                        hip_s = raw_hip.strip()
                        if hip_s:
                            try:
                                socket.inet_pton(socket.AF_INET, hip_s)
                            except OSError:
                                self.send_json({"message": "vrootd: invalid host IP"}, 400)
                                return
                            hip_prefix = f"{hip_s}:"
                    raw_hp = b.get("HostPort")
                    if raw_hp in (None, ""):
                        hp_str = gp_str
                    elif isinstance(raw_hp, bool) or not isinstance(raw_hp, (str, int)):
                        self.send_json({"message": "vrootd: invalid host port"}, 400)
                        return
                    else:
                        hp_str = str(raw_hp)
                    if "\x00" in hp_str or not hp_str.isdigit() or not (1 <= int(hp_str) <= 65535):
                        self.send_json({"message": "vrootd: invalid host port"}, 400)
                        return
                    spec = (
                        f"{hip_prefix}{hp_str}:{gp_str}"
                        if proto_l == "tcp"
                        else f"{hip_prefix}{hp_str}:{gp_str}/{proto_l}"
                    )
                    ports.append(spec)
                    if proto_l == "tcp":
                        tcp_ports.append(spec)
            raw_binds = hc.get("Binds")
            if raw_binds is None:
                binds = []
            elif not isinstance(raw_binds, list) or not all(_is_safe_arg(b) for b in raw_binds):
                self.send_json({"message": "vrootd: invalid bind spec"}, 400)
                return
            else:
                binds = raw_binds
            raw_env = body.get("Env")
            if raw_env is not None and not isinstance(raw_env, list):
                self.send_json({"message": "vrootd: Env must be a list of strings"}, 400)
                return
            env = {}
            for kv in raw_env or []:
                if not isinstance(kv, str) or "\x00" in kv:
                    self.send_json({"message": "vrootd: invalid env entry"}, 400)
                    return
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    env[k] = v
            raw_labels = body.get("Labels")
            if raw_labels is None:
                labels = {}
            elif not isinstance(raw_labels, dict) or not all(
                isinstance(k, str) and isinstance(v, str) and _is_safe_arg(f"{k}={v}")
                for k, v in raw_labels.items()
            ):
                self.send_json({"message": "vrootd: invalid labels"}, 400)
                return
            else:
                labels = raw_labels
            try:
                validate_vrootd_idle_freeze_labels(labels, tcp_ports)
            except ValueError as e:
                self.send_json({"message": str(e)}, 400)
                return
            raw_wd = body.get("WorkingDir")
            if raw_wd is None:
                workdir = "/"
            elif not isinstance(raw_wd, str) or "\x00" in raw_wd:
                self.send_json({"message": "vrootd: invalid WorkingDir"}, 400)
                return
            else:
                workdir = raw_wd or "/"
            raw_cmd = body.get("Cmd")
            if raw_cmd is None:
                cmd_list = []
            elif not isinstance(raw_cmd, list) or not all(
                isinstance(c, str) and "\x00" not in c for c in raw_cmd
            ):
                self.send_json({"message": "vrootd: invalid Cmd"}, 400)
                return
            else:
                cmd_list = list(raw_cmd)
            cdir = CONTAINERS_DIR / name
            cdir.mkdir(parents=True, exist_ok=True)
            state = {
                "name": name,
                "image": image,
                "pid": 0,
                "ip": f"127.10.{(hash(name) & 0x7f) + 1}.{(hash(name + 'x') & 0x7f) + 2}",
                "ports": ports,
                "tcp_ports": tcp_ports,
                "user_volumes": binds,
                "volumes": binds,
                "env": env,
                "workdir": workdir,
                "cmd": cmd_list,
                "labels": labels,
                "started_at": time.time(),
            }
            (cdir / "state.json").write_text(json.dumps(state, indent=2))
            self.send_json({"Id": cid_for(name), "Warnings": []}, 201)
            return

        m = re.match(r"^/containers/([^/]+)/start$", p)
        if m:
            st = find_container(m.group(1))
            if not st:
                self.send_json({"message": "No such container"}, 404)
                return
            argv = ["run", "-d", "--name", st["name"]]
            for pm in st.get("ports") or []:
                argv += ["-p", pm]
            for v in st.get("user_volumes") or []:
                argv += ["-v", v]
            for k, v in (st.get("env") or {}).items():
                argv += ["-e", f"{k}={v}"]
            for k, v in (st.get("labels") or {}).items():
                argv += ["-l", f"{k}={v}"]
            srv_policy: Optional[str] = None
            srv_timeout: Optional[int] = None
            if isinstance(self.server, ThreadingUnixHTTPServer):
                srv_policy = self.server.auto_idle_freeze_policy
                srv_timeout = self.server.idle_freeze_timeout
            try:
                idle_freeze_sec = resolve_vrootd_container_idle_freeze(
                    st,
                    daemon_policy=srv_policy,
                    daemon_timeout=srv_timeout,
                )
            except ValueError as e:
                self.send_json({"message": str(e)}, 400)
                return
            if idle_freeze_sec is not None:
                argv += ["--idle-freeze", str(idle_freeze_sec)]
            argv.append("--")
            argv.append(st["image"])
            if st.get("cmd"):
                argv += st["cmd"]
            rc, out = run_vrun(argv)
            if rc != 0:
                self.send_json({"message": out}, 500)
                return
            self._send(204, b"")
            return

        m = re.match(r"^/containers/([^/]+)/stop$", p)
        if m:
            st = find_container(m.group(1))
            if not st:
                self.send_json({"message": "No such container"}, 404)
                return
            run_vrun(["stop", st["name"]])
            self._send(204, b"")
            return

        self.send_json({"message": f"vrootd: POST {p} not implemented"}, 404)

    def do_DELETE(self):
        u = urllib.parse.urlparse(self.path)
        p = strip_api_prefix(u.path)
        m = re.match(r"^/containers/([^/]+)$", p)
        if m:
            st = find_container(m.group(1))
            if not st:
                self.send_json({"message": "No such container"}, 404)
                return
            run_vrun(["rm", "-f", st["name"]])
            self._send(204, b"")
            return
        self.send_json({"message": f"vrootd: DELETE {p} not implemented"}, 404)


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    auto_idle_freeze_policy: Optional[str] = None
    idle_freeze_timeout: Optional[int] = None


def parse_dns_qname(pkt: bytes, offset: int = 12):
    labels = []
    pos = offset
    while pos < len(pkt):
        ln = pkt[pos]
        if ln == 0:
            pos += 1
            break
        if (ln & 0xC0) == 0xC0:
            pos += 2
            break
        pos += 1
        labels.append(pkt[pos:pos + ln].decode("ascii", "ignore"))
        pos += ln
    return ".".join(labels).lower(), pos


def build_dns_a_reply(req: bytes, qend: int, ip_str: str) -> bytes:
    txid = req[:2]
    rd = req[2] & 0x01
    flags = bytes([0x84 | rd, 0x80])  # QR=1, AA=1, RA=1, NOERROR
    header = txid + flags + struct.pack("!HHHH", 1, 1, 0, 0)
    question = req[12:qend + 4]
    # Pointer to name at offset 12 (0xC00C), Type A (1), Class IN (1), TTL 5s, RDLEN 4
    answer = struct.pack("!HHHLH", 0xC00C, 1, 1, 5, 4) + socket.inet_aton(ip_str)
    return header + question + answer


def build_dns_empty_reply(req: bytes, qend: int) -> bytes:
    txid = req[:2]
    rd = req[2] & 0x01
    flags = bytes([0x84 | rd, 0x80])  # NOERROR, 0 answers (for AAAA queries on internal IPv4-only services)
    header = txid + flags + struct.pack("!HHHH", 1, 0, 0, 0)
    return header + req[12:qend + 4]


_dns_worker_sem = threading.BoundedSemaphore(64)


def forward_dns_upstream(req: bytes) -> bytes:
    if len(req) < 12:
        return b""
    req_txid = req[:2]
    for upstream in ("8.8.8.8", "1.1.1.1"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(2.5)
            s.sendto(req, (upstream, 53))
            deadline = time.monotonic() + 2.5
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                s.settimeout(rem)
                resp, raddr = s.recvfrom(4096)
                # H6.5: Verify exact upstream (ip, 53) AND matching 16-bit DNS txid!
                if raddr == (upstream, 53) and len(resp) >= 12 and resp[:2] == req_txid:
                    return resp
        except OSError:
            continue
        finally:
            s.close()
    return b""


def lookup_container_ip(qname: str):
    # Strip optional search suffixes (.vroot, .local, .internal)
    cand = qname.rstrip(".")
    names_to_try = [cand]
    for suf in (".vroot.local", ".vroot", ".local", ".internal"):
        if cand.endswith(suf):
            names_to_try.append(cand[:-len(suf)])
    for st in load_all_containers():
        cname = st["name"].lower()
        if cname in names_to_try or any(a.lower() in names_to_try for a in (st.get("aliases") or [])):
            if st.get("ip"):
                return st["ip"]
    return None


def micro_dns_server_loop(bind_host="127.0.0.1", bind_port=10053):
    """Built-in Micro-DNS (vroot-dns): resolves live container names -> 127.10.x.y & forwards external DNS!"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((bind_host, bind_port))
    except OSError as e:
        print(f"[vroot-dns] Warning: cannot bind {bind_host}:{bind_port}: {e}")
        return
    print(f"[vroot-dns] Internal Micro-DNS listening on udp://{bind_host}:{bind_port} (guest :53)")
    sys.stdout.flush()

    while True:
        try:
            req, addr = sock.recvfrom(4096)
            if len(req) < 12:
                continue
            qname, qend = parse_dns_qname(req, 12)
            if qend + 4 > len(req):
                continue
            qtype, _qclass = struct.unpack("!HH", req[qend:qend + 4])
            ip = lookup_container_ip(qname)
            if ip:
                if qtype == 1:  # A record
                    resp = build_dns_a_reply(req, qend, ip)
                else:  # AAAA or others: NOERROR empty so client immediately uses A record
                    resp = build_dns_empty_reply(req, qend)
                sock.sendto(resp, addr)
            else:
                # Forward external domain queries in a bounded daemon thread pool (max 64 concurrent)!
                if _dns_worker_sem.acquire(blocking=False):
                    def _fwd(pkt=req, client=addr):
                        try:
                            ans = forward_dns_upstream(pkt)
                            if ans:
                                try:
                                    sock.sendto(ans, client)
                                except OSError:
                                    pass
                        finally:
                            _dns_worker_sem.release()
                    threading.Thread(target=_fwd, daemon=True).start()
        except OSError:
            break
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", default=str(BASE_DIR / "vroot.sock"))
    ap.add_argument("--dns-port", type=int, default=10053)
    ap.add_argument(
        "--auto-idle-freeze",
        default=None,
        help="Auto idle-freeze policy for wakeable TCP containers: auto (default on Android API 31+), on, off",
    )
    ap.add_argument(
        "--no-auto-idle-freeze",
        action="store_true",
        help="Disable automatic idle-freeze daemon-wide",
    )
    ap.add_argument(
        "--idle-timeout",
        default=None,
        help="Default auto idle-freeze timeout in seconds (1..86400, default: 30)",
    )
    args = ap.parse_args()
    if args.no_auto_idle_freeze and args.auto_idle_freeze is not None:
        print("vrootd: --auto-idle-freeze and --no-auto-idle-freeze are mutually exclusive", file=sys.stderr)
        sys.exit(2)
    try:
        env_policy, env_timeout = get_vrootd_idle_freeze_config()
        if args.no_auto_idle_freeze:
            eff_policy = "off"
        elif args.auto_idle_freeze is not None:
            eff_policy = parse_vrootd_auto_policy(args.auto_idle_freeze)
        else:
            eff_policy = env_policy
        eff_timeout = parse_idle_timeout(args.idle_timeout, "--idle-timeout") if args.idle_timeout is not None else env_timeout
    except ValueError as e:
        print(f"vrootd: {e}", file=sys.stderr)
        sys.exit(2)
    sock_path = Path(args.socket).expanduser()
    if sock_path.exists():
        sock_path.unlink()
    sock_path.parent.mkdir(parents=True, exist_ok=True)

    watcher = threading.Thread(target=container_watcher_loop, daemon=True)
    watcher.start()
    dns_thr = threading.Thread(target=micro_dns_server_loop, args=("127.0.0.1", args.dns_port), daemon=True)
    dns_thr.start()

    # Bind under restrictive umask so vroot.sock is never briefly world/group accessible.
    old_umask = os.umask(0o077)
    try:
        srv = ThreadingUnixHTTPServer(str(sock_path), DockerAPIHandler)
    finally:
        os.umask(old_umask)
    srv.auto_idle_freeze_policy = eff_policy
    srv.idle_freeze_timeout = eff_timeout
    os.chmod(sock_path, 0o600)
    print(
        f"[vrootd] Docker Engine API v{API_VERSION} (+ live /events, "
        f"idle_freeze={eff_policy}/{eff_timeout}s) listening on unix://{sock_path}"
    )
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[vrootd] Stopped.")
    finally:
        sock_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
