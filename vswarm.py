#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
vswarm.py - Zero-dependency Multi-Node Phone Swarm Orchestrator for vroot/vrun!
Turn 2+ Android phones (or local nodes) on the same Wi-Fi/LAN into a native container cluster:
- Manager node (HTTP JSON API + cluster registry + heartbeat tracker + least-loaded scheduler)
- Worker agent (registers with token, reports live RAM/CPU/containers, executes remote vrun run/stop/rm/logs/exec)
- Built-in Round-Robin Ingress HTTP Load Balancer with automatic failover across nodes!
"""
import argparse
import hashlib
import hmac
import http.client
import http.server
import json
import os
import platform
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
VRUN_PY = BASE_DIR / "vrun.py"
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
from vrun import STORE_DIR  # noqa: E402
CONTAINERS_DIR = STORE_DIR / "containers"
SWARM_DIR = STORE_DIR / "swarm"
MANAGER_CFG = SWARM_DIR / "manager.json"
WORKER_CFG = SWARM_DIR / "worker.json"


def detect_lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        s.close()
    return "127.0.0.1"


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def local_node_metrics(node_name: str = "", role: str = "manager"):
    mem_total = mem_avail = 0
    try:
        for ln in Path("/proc/meminfo").read_text().splitlines():
            if ln.startswith("MemTotal:"):
                mem_total = int(ln.split()[1])
            elif ln.startswith("MemAvailable:"):
                mem_avail = int(ln.split()[1])
    except OSError:
        pass

    model = ""
    android_ver = ""
    try:
        model = subprocess.check_output(["getprop", "ro.product.model"], text=True, timeout=1).strip()
    except Exception:
        model = platform.node() or platform.machine()
    try:
        android_ver = subprocess.check_output(["getprop", "ro.build.version.release"], text=True, timeout=1).strip()
    except Exception:
        pass

    containers = []
    if CONTAINERS_DIR.exists():
        for d in sorted(CONTAINERS_DIR.iterdir()):
            sf = d / "state.json"
            if not sf.exists():
                continue
            try:
                st = json.loads(sf.read_text())
            except Exception:
                continue
            labels = st.get("labels") or {}
            owner_node = labels.get("vswarm.node")
            if owner_node and node_name and owner_node != node_name:
                continue
            if not owner_node and role == "worker":
                # Avoid duplicating unlabeled manager containers during same-host worker tests
                if MANAGER_CFG.exists():
                    continue
            alive = pid_alive(st.get("pid", 0))
            containers.append({
                "name": st.get("name", d.name),
                "image": st.get("image", "-"),
                "status": f"Up ({st['health']})" if (alive and st.get("health")) else ("Up" if alive else "Exited"),
                "alive": alive,
                "ip": st.get("ip", "-"),
                "ports": st.get("ports") or [],
                "labels": labels,
                "pid": st.get("pid", 0),
            })

    return {
        "model": model or "Android",
        "android": android_ver or platform.system(),
        "arch": platform.machine(),
        "cpus": os.cpu_count() or 1,
        "mem_total_mb": round(mem_total / 1024.0, 1),
        "mem_avail_mb": round(mem_avail / 1024.0, 1),
        "containers": containers,
    }


def run_vrun(argv, timeout=180):
    p = subprocess.run(
        [sys.executable, str(VRUN_PY)] + argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout


def _read_http_error_detail(err: urllib.error.HTTPError, limit: int = 8192) -> str:
    """Safely read up to `limit` bytes from an HTTPError response and extract output/error text."""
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


def http_api(base_url: str, path: str, token: str, payload=None, timeout=30):
    url = base_url.rstrip("/") + path
    headers = {"X-Swarm-Token": token}
    data = None
    method = "GET"
    if payload is not None:
        method = "POST"
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = _read_http_error_detail(e)
        try:
            e.close()
        except Exception:
            pass
        msg = f"HTTP {e.code} {e.reason}: {detail}" if detail else f"HTTP {e.code} {e.reason}"
        raise RuntimeError(msg) from None


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _is_safe_name(name: str) -> bool:
    if not isinstance(name, str) or not name or len(name) > 128:
        return False
    if name.startswith("-") or "/" in name or "\\" in name or ".." in name or "\x00" in name:
        return False
    return all(32 < ord(c) < 127 for c in name)


def _is_safe_arg(val: str) -> bool:
    return isinstance(val, str) and bool(val) and not val.startswith("-") and "\x00" not in val


def _safe_str_list(val):
    if val is None:
        return []
    if not isinstance(val, list):
        return None
    for item in val:
        if not isinstance(item, str) or not item or "\x00" in item:
            return None
    return list(val)


def _safe_argv_list(val):
    if not isinstance(val, list):
        return None
    for item in val:
        if not isinstance(item, str) or "\x00" in item:
            return None
    return list(val)


def _read_json_body(handler, max_bytes: int = 1024 * 1024) -> dict:
    try:
        n = int(handler.headers.get("Content-Length", "0"))
    except ValueError as e:
        raise ValueError("invalid Content-Length") from e
    if n < 0:
        raise ValueError("negative Content-Length")
    if n > max_bytes:
        raise OverflowError("payload too large")
    if n == 0:
        return {}
    data = json.loads(handler.rfile.read(n).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object")
    return data


def _validate_advertise_url(url: str) -> bool:
    if not isinstance(url, str) or not url:
        return False
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https"):
        return False
    if u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        return False
    if not u.hostname or not u.port or not (1 <= u.port <= 65535):
        return False
    return True


def _write_secret_json(path: Path, obj: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# ---------------- Local Agent Endpoints (shared by both Manager & Worker!) ----------------

def handle_agent_post(path: str, body: dict):
    if path == "/agent/run":
        argv = ["run", "-d"]
        if body.get("name") is not None and body.get("name") != "":
            if not _is_safe_name(body["name"]):
                return {"ok": False, "rc": 1, "output": "invalid container name"}
            argv += ["--name", body["name"]]
        ports = _safe_str_list(body.get("ports"))
        volumes = _safe_str_list(body.get("volumes"))
        env = _safe_str_list(body.get("env"))
        labels = _safe_str_list(body.get("labels"))
        if ports is None or not all(_is_safe_arg(pm) for pm in ports):
            return {"ok": False, "rc": 1, "output": "invalid port spec"}
        if volumes is None or not all(_is_safe_arg(vol) for vol in volumes):
            return {"ok": False, "rc": 1, "output": "invalid volume spec"}
        if env is None or not all(_is_safe_arg(kv) for kv in env):
            return {"ok": False, "rc": 1, "output": "invalid env spec"}
        if labels is None or not all(_is_safe_arg(lb) for lb in labels):
            return {"ok": False, "rc": 1, "output": "invalid label spec"}
        for pm in ports:
            argv += ["-p", pm]
        for vol in volumes:
            argv += ["-v", vol]
        for kv in env:
            argv += ["-e", kv]
        for lb in labels:
            argv += ["-l", lb]
        image = body.get("image", "")
        if not _is_safe_arg(image):
            return {"ok": False, "rc": 1, "output": "invalid image reference"}
        raw_cmd = body.get("cmd")
        if raw_cmd in (None, []):
            cmd_list = []
        else:
            cmd_list = _safe_argv_list(raw_cmd)
            if cmd_list is None:
                return {"ok": False, "rc": 1, "output": "invalid cmd"}
        argv.append("--")
        argv.append(image)
        if cmd_list:
            argv += cmd_list
        rc, out = run_vrun(argv, timeout=300)
        return {"ok": rc == 0, "rc": rc, "output": out}

    if path == "/agent/stop":
        cname = body.get("name", "")
        if not _is_safe_name(cname):
            return {"ok": False, "rc": 1, "output": "invalid container name"}
        rc, out = run_vrun(["stop", cname])
        return {"ok": rc == 0, "rc": rc, "output": out}

    if path == "/agent/rm":
        cname = body.get("name", "")
        if not _is_safe_name(cname):
            return {"ok": False, "rc": 1, "output": "invalid container name"}
        rc, out = run_vrun(["rm", "-f", cname])
        return {"ok": rc == 0, "rc": rc, "output": out}

    if path == "/agent/logs":
        cname = body.get("name", "")
        if not _is_safe_name(cname):
            return {"ok": False, "output": "invalid container name"}
        lf = CONTAINERS_DIR / cname / "container.log"
        txt = lf.read_text(errors="replace")[-16000:] if lf.exists() else ""
        return {"ok": True, "output": txt}

    if path == "/agent/exec":
        cname = body.get("name", "")
        if not _is_safe_name(cname):
            return {"ok": False, "rc": 1, "output": "invalid container name"}
        raw_cmd = body.get("cmd")
        if raw_cmd in (None, []):
            cmd = ["/bin/sh", "-c", "id"]
        else:
            cmd = _safe_argv_list(raw_cmd)
            if not cmd:
                return {"ok": False, "rc": 1, "output": "invalid cmd"}
        rc, out = run_vrun(["exec", cname] + cmd, timeout=30)
        return {"ok": rc == 0, "rc": rc, "output": out}

    if path == "/agent/migrate-push":
        cname = body.get("name", "")
        turl = body.get("target_url", "")
        tok = body.get("token", "")
        if not _is_safe_name(cname) or not _validate_advertise_url(turl) or not _is_safe_arg(tok):
            return {"ok": False, "rc": 1, "output": "invalid migrate parameters"}
        argv = ["migrate", cname, turl, "--token", tok]
        if body.get("dest_name"):
            if not _is_safe_name(body["dest_name"]):
                return {"ok": False, "rc": 1, "output": "invalid dest_name"}
            argv += ["--name", body["dest_name"]]
        if body.get("sandbox"):
            argv.append("--sandbox")
        if body.get("no_net"):
            argv.append("--no-net")
        if body.get("leave_running"):
            argv.append("--leave-running")
        for pm in body.get("ports") or []:
            if not _is_safe_arg(pm):
                return {"ok": False, "rc": 1, "output": "invalid port spec"}
            argv += ["-p", pm]
        rc, out = run_vrun(argv, timeout=180)
        return {"ok": rc == 0, "rc": rc, "output": out}

    return None


def handle_migrate_receive(handler, node_name: str):
    """Receive a live Mini-CRIU v4 .vckpt.tar.gz bundle, verify SHA-256, and resurrect container."""
    t0 = time.monotonic()
    try:
        clen = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        handler._send_json({"ok": False, "error": "invalid Content-Length"}, 400)
        return
    if clen <= 0 or clen > 512 * 1024 * 1024:
        handler._send_json({"ok": False, "error": f"invalid bundle size ({clen})"}, 400)
        return

    dest_name = (handler.headers.get("X-Migrate-Name") or "").strip()
    if not _is_safe_name(dest_name):
        handler._send_json({"ok": False, "error": "invalid X-Migrate-Name"}, 400)
        return
    exp_sha = (handler.headers.get("X-Migrate-Sha256") or "").strip().lower()
    if len(exp_sha) != 64 or not all(c in "0123456789abcdef" for c in exp_sha):
        handler._send_json({"ok": False, "error": "missing or invalid X-Migrate-Sha256"}, 400)
        return
    use_sandbox = handler.headers.get("X-Migrate-Sandbox", "0") == "1"
    use_nonet = handler.headers.get("X-Migrate-NoNet", "0") == "1"
    ports_hdr = (handler.headers.get("X-Migrate-Ports") or "").strip()

    fd_b, bname = tempfile.mkstemp(prefix="vswarm-rx-", suffix=".vckpt.tar.gz")
    bpath = Path(bname)
    try:
        h = hashlib.sha256()
        rem = clen
        with os.fdopen(fd_b, "wb") as f:
            while rem > 0:
                chunk = handler.rfile.read(min(65536, rem))
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                rem -= len(chunk)
        if rem != 0:
            handler._send_json({"ok": False, "error": "truncated bundle stream"}, 400)
            return
        actual_sha = h.hexdigest()
        if not hmac.compare_digest(actual_sha, exp_sha):
            handler._send_json({"ok": False, "error": f"SHA-256 mismatch ({actual_sha[:12]} != {exp_sha[:12]})"}, 400)
            return

        argv = ["restore", "--from-bundle", str(bpath), "--sha256", actual_sha, "--name", dest_name, "-d"]
        if use_sandbox:
            argv.append("--sandbox")
        if use_nonet:
            argv.append("--no-net")
        if ports_hdr:
            for pm in ports_hdr.split(","):
                pm = pm.strip()
                if pm:
                    if not _is_safe_arg(pm):
                        handler._send_json({"ok": False, "error": "invalid X-Migrate-Ports"}, 400)
                        return
                    argv += ["-p", pm]
        rc, out = run_vrun(argv, timeout=180)
        dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        handler._send_json({
            "ok": rc == 0,
            "rc": rc,
            "name": dest_name,
            "node": node_name,
            "sha256": actual_sha,
            "elapsed_ms": dt_ms,
            "output": out,
        }, 200 if rc == 0 else 500)
    finally:
        bpath.unlink(missing_ok=True)


# ---------------- Ingress Round-Robin Load Balancer ----------------

def _parse_port_spec(spec: str):
    """Parse 'HOST:GUEST' or 'BIND_IP:HOST:GUEST' into (bind_ip_or_none, host_port:int, guest_port:str)."""
    parts = str(spec).strip().split(":")
    if len(parts) == 2:
        return (None, int(parts[0]), parts[1])
    if len(parts) == 3:
        return (parts[0].strip() or "0.0.0.0", int(parts[1]), parts[2])
    raise ValueError(f"invalid port spec: {spec!r}")


class SwarmIngressProxy:
    def __init__(self, manager_state, service_name: str, listen_host: str, listen_port: int):
        self.state = manager_state
        self.service_name = service_name
        self.listen_host = listen_host
        self.listen_port = listen_port
        self._rr = 0
        self._lock = threading.Lock()
        self._server: Any = None

    def get_backends(self):
        """Return list of (node_name, container_name, host_ip, host_port) for running replicas."""
        backends = []
        nodes = self.state.get_nodes_snapshot()
        for nd in nodes:
            if not nd["ready"]:
                continue
            addr_host = urllib.parse.urlparse(nd["advertise_url"]).hostname or "127.0.0.1"
            is_local = (nd.get("name") == self.state.node_name)
            for c in nd.get("containers") or []:
                if not c.get("alive"):
                    continue
                svc_lbl = (c.get("labels") or {}).get("vswarm.service", "")
                if svc_lbl == self.service_name or c["name"] == self.service_name or c["name"].startswith(self.service_name + "-"):
                    if c.get("ports"):
                        try:
                            bind_ip, hp, _gp = _parse_port_spec(c["ports"][0])
                        except (ValueError, IndexError):
                            continue
                        if bind_ip is None or bind_ip in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or bind_ip == addr_host:
                            up_host = "127.0.0.1" if is_local else addr_host
                        else:
                            # Refuse arbitrary worker-reported bind_ip to prevent Ingress SSRF.
                            continue
                        backends.append((nd["name"], c["name"], up_host, hp))
        return backends

    def start(self):
        proxy = self

        class LBHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _forward(self):
                backends = proxy.get_backends()
                if not backends:
                    msg = f"vswarm ingress: no healthy replicas for service '{proxy.service_name}'\n".encode()
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return

                try:
                    content_len = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if content_len < 0 or content_len > 16 * 1024 * 1024:
                    self.send_response(413 if content_len > 0 else 400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                req_body = self.rfile.read(content_len) if content_len > 0 else None

                with proxy._lock:
                    start_idx = proxy._rr % len(backends)
                    proxy._rr += 1

                last_err = ""
                for attempt in range(len(backends)):
                    nname, cname, host, port = backends[(start_idx + attempt) % len(backends)]
                    try:
                        conn = http.client.HTTPConnection(host, port, timeout=5)
                        fwd_hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
                        fwd_hdrs["Host"] = f"{host}:{port}"
                        fwd_hdrs["X-Forwarded-By"] = "vroot-swarm"
                        conn.request(self.command, self.path, body=req_body, headers=fwd_hdrs)
                        resp = conn.getresponse()
                        resp_body = resp.read()
                        self.send_response(resp.status)
                        for k, v in resp.getheaders():
                            if k.lower() in ("transfer-encoding", "connection", "content-length"):
                                continue
                            self.send_header(k, v)
                        self.send_header("Content-Length", str(len(resp_body)))
                        self.send_header("X-Vroot-Swarm-Node", nname)
                        self.send_header("X-Vroot-Swarm-Replica", cname)
                        self.end_headers()
                        self.wfile.write(resp_body)
                        conn.close()
                        return
                    except Exception as e:
                        last_err = str(e)
                        continue

                try:
                    msg = f"vswarm ingress: all backends failed ({last_err})\n".encode()
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

            def do_GET(self): self._forward()
            def do_POST(self): self._forward()
            def do_PUT(self): self._forward()
            def do_DELETE(self): self._forward()
            def do_HEAD(self): self._forward()

        self._server = ThreadingHTTPServer((self.listen_host, self.listen_port), LBHandler)
        t = threading.Thread(target=self._server.serve_forever, daemon=True)
        t.start()

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()


# ---------------- Swarm Manager Server ----------------

class SwarmManagerState:
    def __init__(self, node_name: str, token: str, advertise_url: str):
        self.node_name = node_name
        self.token = token
        self.advertise_url = advertise_url
        self.lock = threading.Lock()
        self.nodes: dict[str, dict[str, Any]] = {}  # node_name -> dict
        self.ingresses: dict[str, tuple[int, SwarmIngressProxy]] = {}  # service_name -> (port, SwarmIngressProxy)
        self.refresh_self()

    def refresh_self(self):
        m = local_node_metrics(self.node_name, "manager")
        with self.lock:
            self.nodes[self.node_name] = {
                "name": self.node_name,
                "role": "manager",
                "advertise_url": self.advertise_url,
                "last_seen": time.time(),
                **m,
            }

    def register_node(self, info: dict):
        name = info.get("name", "")
        adv = info.get("advertise_url", "")
        if not _is_safe_name(name):
            raise ValueError("invalid node name")
        if not _validate_advertise_url(adv):
            raise ValueError("invalid advertise_url")
        with self.lock:
            if name == self.node_name:
                raise ValueError("cannot overwrite manager node")
            n = dict(info)
            n["last_seen"] = time.time()
            n["role"] = "worker"
            self.nodes[name] = n

    def get_nodes_snapshot(self):
        self.refresh_self()
        now = time.time()
        out = []
        with self.lock:
            for name in sorted(self.nodes.keys()):
                nd = dict(self.nodes[name])
                age = now - nd.get("last_seen", 0)
                nd["age_sec"] = round(age, 1)
                nd["ready"] = (nd["role"] == "manager") or (age <= 12.0)
                nd["status"] = "Ready" if nd["ready"] else "Down"
                out.append(nd)
        return out

    def find_container_node(self, cname: str, prefer_alive: bool = True):
        nodes = [nd for nd in self.get_nodes_snapshot() if nd["ready"]]
        if prefer_alive:
            for nd in nodes:
                for c in nd.get("containers") or []:
                    if c["name"] == cname and c.get("alive"):
                        return nd
        for nd in nodes:
            for c in nd.get("containers") or []:
                if c["name"] == cname:
                    return nd
        return None


def start_manager_daemon(args):
    SWARM_DIR.mkdir(parents=True, exist_ok=True)
    lan_ip = args.advertise_ip or detect_lan_ip()
    token = args.token or secrets.token_hex(12)
    adv_url = f"http://{lan_ip}:{args.port}"
    state = SwarmManagerState(args.name, token, adv_url)

    class ManagerHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj, code=200):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _auth_ok(self):
            return hmac.compare_digest(self.headers.get("X-Swarm-Token", ""), state.token)

        def _read_json(self):
            return _read_json_body(self)

        def do_GET(self):
            if not self._auth_ok():
                self._send_json({"ok": False, "error": "unauthorized"}, 401)
                return
            if self.path == "/swarm/state":
                nodes = state.get_nodes_snapshot()
                ing = {svc: port for svc, (port, _p) in state.ingresses.items()}
                self._send_json({"ok": True, "manager": state.node_name, "nodes": nodes, "ingresses": ing})
                return
            self._send_json({"ok": False, "error": "not found"}, 404)

        def do_POST(self):
            if not self._auth_ok():
                self._send_json({"ok": False, "error": "unauthorized"}, 401)
                return
            if self.path == "/agent/migrate-receive":
                handle_migrate_receive(self, state.node_name)
                state.refresh_self()
                return
            try:
                body = self._read_json()
            except OverflowError:
                self._send_json({"ok": False, "error": "payload too large"}, 413)
                return
            except (ValueError, RecursionError, json.JSONDecodeError, UnicodeDecodeError) as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
                return

            if self.path in ("/swarm/register", "/swarm/heartbeat"):
                try:
                    state.register_node(body)
                except ValueError as e:
                    self._send_json({"ok": False, "error": str(e)}, 400)
                    return
                self._send_json({"ok": True, "manager": state.node_name})
                return

            # Local agent endpoint when manager schedules on itself
            agent_res = handle_agent_post(self.path, body)
            if agent_res is not None:
                state.refresh_self()
                self._send_json(agent_res)
                return

            if self.path == "/swarm/deploy":
                raw_name = body.get("name")
                raw_image = body.get("image")
                if not isinstance(raw_name, str) or not isinstance(raw_image, str):
                    self._send_json({"ok": False, "error": "invalid service name or image"}, 400)
                    return
                svc_name = raw_name.strip()
                image = raw_image.strip()
                if not _is_safe_name(svc_name) or not _is_safe_arg(image):
                    self._send_json({"ok": False, "error": "invalid service name or image"}, 400)
                    return
                raw_rep = body.get("replicas", 1)
                if raw_rep in (None, ""):
                    replicas = 1
                elif isinstance(raw_rep, bool):
                    replicas = -1
                else:
                    try:
                        replicas = int(raw_rep)
                    except (TypeError, ValueError):
                        replicas = -1
                if not (1 <= replicas <= 64):
                    self._send_json({"ok": False, "error": "invalid replicas (1..64)"}, 400)
                    return
                ports = _safe_str_list(body.get("ports"))
                env = _safe_str_list(body.get("env"))
                volumes = _safe_str_list(body.get("volumes"))
                raw_cmd = body.get("cmd")
                cmd = [] if raw_cmd in (None, []) else _safe_argv_list(raw_cmd)
                if (ports is None or env is None or volumes is None or cmd is None or
                        not all(_is_safe_arg(x) for x in ports + env + volumes)):
                    self._send_json({"ok": False, "error": "invalid port/env/volume/cmd spec"}, 400)
                    return
                target_node = body.get("node")
                if target_node is not None and not isinstance(target_node, str):
                    self._send_json({"ok": False, "error": "invalid node"}, 400)
                    return
                lb_port_raw = body.get("lb_port")
                if isinstance(lb_port_raw, bool):
                    self._send_json({"ok": False, "error": "invalid lb_port"}, 400)
                    return
                lb_port = 0
                if lb_port_raw not in (None, "", 0, "0"):
                    try:
                        lb_port = int(lb_port_raw)
                    except (TypeError, ValueError):
                        lb_port = -1
                    if not (1 <= lb_port <= 65535):
                        self._send_json({"ok": False, "error": "invalid lb_port"}, 400)
                        return

                ready_nodes = [n for n in state.get_nodes_snapshot() if n["ready"]]
                if target_node:
                    ready_nodes = [n for n in ready_nodes if n["name"] == target_node]
                if not ready_nodes:
                    self._send_json({"ok": False, "error": "No Ready nodes available"}, 400)
                    return

                # Score nodes: fewest running containers first, then most free RAM!
                ready_nodes.sort(key=lambda n: (
                    sum(1 for c in (n.get("containers") or []) if c.get("alive")),
                    -n.get("mem_avail_mb", 0),
                ))

                # Track per-host-IP port bump so replicas on the same physical phone never collide!
                host_port_bump: dict[str, int] = {}
                results = []
                for idx in range(replicas):
                    nd = ready_nodes[idx % len(ready_nodes)]
                    nname = nd["name"]
                    nhost = urllib.parse.urlparse(nd["advertise_url"]).hostname or nname
                    r_on_host = host_port_bump.get(nhost, 0)
                    host_port_bump[nhost] = r_on_host + 1

                    cname = svc_name if replicas == 1 else f"{svc_name}-{idx + 1}"
                    adj_ports = []
                    for pm in ports:
                        try:
                            bind_ip, hp, gp = _parse_port_spec(pm)
                            eff_bind = bind_ip or "0.0.0.0"
                            adj_ports.append(f"{eff_bind}:{hp + r_on_host}:{gp}")
                        except ValueError:
                            adj_ports.append(pm)

                    payload = {
                        "name": cname,
                        "image": image,
                        "ports": adj_ports,
                        "env": env,
                        "volumes": volumes,
                        "labels": [f"vswarm.service={svc_name}", f"vswarm.node={nname}"],
                        "cmd": cmd,
                    }
                    if nname == state.node_name:
                        res = handle_agent_post("/agent/run", payload)
                    else:
                        try:
                            res = http_api(nd["advertise_url"], "/agent/run", state.token, payload, timeout=300)
                        except Exception as e:
                            res = {"ok": False, "output": f"RPC error to {nname}: {e}"}
                    results.append({
                        "replica": cname,
                        "node": nname,
                        "ports": adj_ports,
                        "ok": res.get("ok", False),
                        "output": res.get("output", ""),
                    })

                # Refresh remote node metrics immediately after deploy
                for nd in ready_nodes:
                    if nd["name"] != state.node_name:
                        try:
                            st_r = http_api(nd["advertise_url"], "/agent/metrics", state.token, timeout=5)
                            if st_r.get("ok"):
                                state.register_node(st_r["node"])
                        except Exception:
                            pass
                state.refresh_self()

                lb_info = None
                if lb_port:
                    lp = int(lb_port)
                    if svc_name in state.ingresses:
                        try:
                            state.ingresses[svc_name][1].stop()
                        except Exception:
                            pass
                    proxy = SwarmIngressProxy(state, svc_name, args.host, lp)
                    proxy.start()
                    state.ingresses[svc_name] = (lp, proxy)
                    lb_info = f"http://{lan_ip}:{lp}"

                self._send_json({"ok": all(r["ok"] for r in results), "results": results, "ingress": lb_info})
                return

            if self.path == "/swarm/proxy":
                raw_svc = body.get("service")
                if not isinstance(raw_svc, str):
                    self._send_json({"ok": False, "error": "invalid service name"}, 400)
                    return
                svc_name = raw_svc.strip()
                if not _is_safe_name(svc_name):
                    self._send_json({"ok": False, "error": "invalid service name"}, 400)
                    return
                raw_lp = body.get("port")
                if isinstance(raw_lp, bool):
                    self._send_json({"ok": False, "error": "invalid port"}, 400)
                    return
                try:
                    lp = int(raw_lp)
                except (TypeError, ValueError):
                    self._send_json({"ok": False, "error": "invalid port"}, 400)
                    return
                if not (1 <= lp <= 65535):
                    self._send_json({"ok": False, "error": "invalid port"}, 400)
                    return
                if svc_name in state.ingresses:
                    try:
                        state.ingresses[svc_name][1].stop()
                    except Exception:
                        pass
                proxy = SwarmIngressProxy(state, svc_name, args.host, lp)
                proxy.start()
                state.ingresses[svc_name] = (lp, proxy)
                self._send_json({"ok": True, "url": f"http://{lan_ip}:{lp}"})
                return

            if self.path == "/swarm/migrate":
                cname = str(body.get("name") or "").strip()
                dst_node_name = str(body.get("target_node") or "").strip()
                dest_name = str(body.get("dest_name") or cname).strip()
                if not _is_safe_name(cname) or not _is_safe_name(dst_node_name) or not _is_safe_name(dest_name):
                    self._send_json({"ok": False, "output": "invalid container or node name"}, 400)
                    return
                src_nd = state.find_container_node(cname)
                if not src_nd:
                    self._send_json({"ok": False, "output": f"Container '{cname}' not found in cluster"}, 404)
                    return
                nodes_snap = state.get_nodes_snapshot()
                dst_nd = next((n for n in nodes_snap if n["name"] == dst_node_name and n["ready"]), None)
                if not dst_nd:
                    self._send_json({"ok": False, "output": f"Target node '{dst_node_name}' not found or not Ready"}, 404)
                    return
                if src_nd["name"] == dst_nd["name"] and dest_name == cname:
                    self._send_json({
                        "ok": False,
                        "output": f"refusing self-migrate of '{cname}' onto the same node '{dst_nd['name']}' with the same name",
                    }, 400)
                    return
                push_payload = {
                    "name": cname,
                    "dest_name": dest_name,
                    "target_url": dst_nd["advertise_url"],
                    "token": state.token,
                    "sandbox": bool(body.get("sandbox", False)),
                    "no_net": bool(body.get("no_net", False)),
                    "leave_running": bool(body.get("leave_running", False)),
                    "ports": body.get("ports") or [],
                }
                if src_nd["name"] == state.node_name:
                    res = handle_agent_post("/agent/migrate-push", push_payload)
                else:
                    try:
                        res = http_api(src_nd["advertise_url"], "/agent/migrate-push", state.token, push_payload, timeout=200)
                    except Exception as e:
                        res = {"ok": False, "rc": 1, "output": str(e)}
                res["source_node"] = src_nd["name"]
                res["target_node"] = dst_nd["name"]
                for nd in (src_nd, dst_nd):
                    if nd["name"] != state.node_name:
                        try:
                            st_r = http_api(nd["advertise_url"], "/agent/metrics", state.token, timeout=5)
                            if st_r.get("ok"):
                                state.register_node(st_r["node"])
                        except Exception:
                            pass
                state.refresh_self()
                self._send_json(res, 200 if res.get("ok") else 500)
                return

            if self.path in ("/swarm/stop", "/swarm/rm", "/swarm/logs", "/swarm/exec"):
                cname = str(body.get("name") or "").strip()
                if not _is_safe_name(cname):
                    self._send_json({"ok": False, "output": "invalid container name"}, 400)
                    return
                nd = state.find_container_node(cname)
                if not nd:
                    self._send_json({"ok": False, "output": f"Container '{cname}' not found in cluster"}, 404)
                    return
                agent_path = self.path.replace("/swarm/", "/agent/")
                if nd["name"] == state.node_name:
                    res = handle_agent_post(agent_path, body)
                else:
                    res = http_api(nd["advertise_url"], agent_path, state.token, body, timeout=60)
                res["node"] = nd["name"]
                state.refresh_self()
                self._send_json(res)
                return

            self._send_json({"ok": False, "error": "not found"}, 404)

    srv = ThreadingHTTPServer((args.host, args.port), ManagerHandler)
    cfg = {
        "role": "manager",
        "name": args.name,
        "host": args.host,
        "port": args.port,
        "advertise_url": adv_url,
        "local_url": f"http://127.0.0.1:{args.port}",
        "token": token,
        "pid": os.getpid(),
        "started_at": time.time(),
    }
    _write_secret_json(MANAGER_CFG, cfg)
    print(f"[vswarm] Manager '{args.name}' listening on {args.host}:{args.port} (LAN: {adv_url})")
    print("[vswarm] Join other Android phones on the same Wi-Fi with:")
    print(f"    vrun swarm join {lan_ip}:{args.port} --token {token} --name phone-2")
    sys.stdout.flush()

    def _shutdown(_sig, _frm):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        srv.serve_forever()
    finally:
        for _svc, (_lp, p) in list(state.ingresses.items()):
            try:
                p.stop()
            except Exception:
                pass
        srv.server_close()
        if MANAGER_CFG.exists():
            try:
                c = json.loads(MANAGER_CFG.read_text())
                if c.get("pid") == os.getpid():
                    MANAGER_CFG.unlink(missing_ok=True)
            except Exception:
                pass


# ---------------- Swarm Worker Agent ----------------

def start_worker_daemon(args):
    SWARM_DIR.mkdir(parents=True, exist_ok=True)
    mgr_url = args.manager if args.manager.startswith("http") else f"http://{args.manager}"
    lan_ip = args.advertise_ip or detect_lan_ip()
    if "127.0.0.1" in mgr_url or "localhost" in mgr_url:
        lan_ip = args.advertise_ip or "127.0.0.1"
    adv_url = f"http://{lan_ip}:{args.port}"
    token = args.token
    node_name = args.name or f"worker-{secrets.token_hex(2)}"

    def build_node_payload():
        return {
            "name": node_name,
            "role": "worker",
            "advertise_url": adv_url,
            **local_node_metrics(node_name, "worker"),
        }

    class WorkerHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj, code=200):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _auth_ok(self):
            return hmac.compare_digest(self.headers.get("X-Swarm-Token", ""), token)

        def _read_json(self):
            return _read_json_body(self)

        def do_GET(self):
            if not self._auth_ok():
                self._send_json({"ok": False, "error": "unauthorized"}, 401)
                return
            if self.path == "/agent/metrics":
                self._send_json({"ok": True, "node": build_node_payload()})
                return
            self._send_json({"ok": False, "error": "not found"}, 404)

        def do_POST(self):
            if not self._auth_ok():
                self._send_json({"ok": False, "error": "unauthorized"}, 401)
                return
            if self.path == "/agent/migrate-receive":
                handle_migrate_receive(self, node_name)
                return
            try:
                body = self._read_json()
            except OverflowError:
                self._send_json({"ok": False, "error": "payload too large"}, 413)
                return
            except (ValueError, RecursionError, json.JSONDecodeError, UnicodeDecodeError) as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
                return
            res = handle_agent_post(self.path, body)
            if res is not None:
                self._send_json(res)
                return
            self._send_json({"ok": False, "error": "not found"}, 404)

    srv = ThreadingHTTPServer((args.host, args.port), WorkerHandler)
    stop_ev = threading.Event()

    # Register immediately with manager
    try:
        reg = http_api(mgr_url, "/swarm/register", token, build_node_payload(), timeout=10)
        if not reg.get("ok"):
            raise RuntimeError(str(reg))
    except Exception as e:
        srv.server_close()
        print(f"[vswarm] Failed to join manager at {mgr_url}: {e}", file=sys.stderr)
        sys.exit(1)

    def hb_loop():
        while not stop_ev.wait(3.0):
            try:
                http_api(mgr_url, "/swarm/heartbeat", token, build_node_payload(), timeout=5)
            except Exception:
                pass

    threading.Thread(target=hb_loop, daemon=True).start()

    wcfg_file = SWARM_DIR / f"worker-{node_name}.json"
    wcfg = {
        "role": "worker",
        "name": node_name,
        "manager_url": mgr_url,
        "advertise_url": adv_url,
        "port": args.port,
        "pid": os.getpid(),
    }
    _write_secret_json(wcfg_file, wcfg)
    print(f"[vswarm] Worker '{node_name}' joined manager {mgr_url} (agent at {adv_url})")
    sys.stdout.flush()

    def _shutdown(_sig, _frm):
        stop_ev.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        srv.serve_forever()
    finally:
        stop_ev.set()
        srv.server_close()
        wcfg_file.unlink(missing_ok=True)


# ---------------- CLI Client Helpers ----------------

def load_manager_client(args):
    if getattr(args, "manager", None) and getattr(args, "token", None):
        url = args.manager if args.manager.startswith("http") else f"http://{args.manager}"
        return url, args.token
    if not MANAGER_CFG.exists():
        print("[vswarm] No active local Swarm manager. Run: vrun swarm init", file=sys.stderr)
        sys.exit(1)
    cfg = json.loads(MANAGER_CFG.read_text())
    if not pid_alive(cfg.get("pid", 0)):
        print("[vswarm] Swarm manager is not running. Run: vrun swarm init", file=sys.stderr)
        sys.exit(1)
    return cfg["local_url"], cfg["token"]


def cmd_nodes(args):
    url, token = load_manager_client(args)
    st = http_api(url, "/swarm/state", token)
    print(f"{'NODE':14s} {'ROLE':8s} {'STATUS':7s} {'ADDRESS':24s} {'DEVICE':16s} {'RAM FREE/TOTAL':18s} {'CONTAINERS'}")
    for n in st.get("nodes") or []:
        up_cnt = sum(1 for c in (n.get("containers") or []) if c.get("alive"))
        tot_cnt = len(n.get("containers") or [])
        ram = f"{n.get('mem_avail_mb',0)/1024:.1f}/{n.get('mem_total_mb',0)/1024:.1f} GB"
        print(f"{n['name']:14s} {n['role']:8s} {n['status']:7s} {n['advertise_url']:24s} {n.get('model','-'):16s} {ram:18s} {up_cnt}/{tot_cnt} Up")
    if st.get("ingresses"):
        print("\nActive Ingress Load Balancers:")
        for svc, port in st["ingresses"].items():
            print(f"  - {svc} -> port :{port}")


def cmd_swarm_ps(args):
    url, token = load_manager_client(args)
    st = http_api(url, "/swarm/state", token)
    print(f"{'NODE':14s} {'CONTAINER':18s} {'IMAGE':24s} {'STATUS':14s} {'PORTS':16s} {'NODE URL'}")
    found = False
    for n in st.get("nodes") or []:
        host = urllib.parse.urlparse(n["advertise_url"]).hostname or "127.0.0.1"
        for c in n.get("containers") or []:
            if not args.all and not c.get("alive"):
                continue
            found = True
            ports = ",".join(c.get("ports") or []) or "-"
            if c.get("ports"):
                try:
                    bip, hp, _gp = _parse_port_spec(c["ports"][0])
                    show_host = host if (not bip or bip == "0.0.0.0") else bip
                    url_str = f"http://{show_host}:{hp}"
                except ValueError:
                    url_str = "-"
            else:
                url_str = "-"
            print(f"{n['name']:14s} {c['name']:18s} {c['image']:24s} {c['status']:14s} {ports:16s} {url_str}")
    if not found:
        print("(no running containers across cluster)")


def cmd_deploy(args):
    url, token = load_manager_client(args)
    payload = {
        "name": args.name,
        "image": args.image,
        "replicas": args.replicas,
        "ports": args.publish or [],
        "env": args.env or [],
        "volumes": args.volume or [],
        "node": args.node,
        "lb_port": args.lb_port,
        "cmd": args.cmd or [],
    }
    res = http_api(url, "/swarm/deploy", token, payload, timeout=300)
    for r in res.get("results") or []:
        mark = "OK" if r["ok"] else "FAIL"
        pstr = ",".join(r.get("ports") or []) or "-"
        print(f"[vswarm deploy] [{mark}] {r['replica']} -> node '{r['node']}' (ports: {pstr})")
        if not r["ok"] and r.get("output"):
            print("   ", r["output"].strip())
    if res.get("ingress"):
        print(f"[vswarm ingress] Load Balancer LIVE at {res['ingress']} -> service '{args.name}'!")
    if not res.get("ok"):
        sys.exit(1)


def cmd_proxy(args):
    url, token = load_manager_client(args)
    res = http_api(url, "/swarm/proxy", token, {"service": args.service, "port": args.port})
    print(f"[vswarm ingress] Load Balancer LIVE at {res['url']} -> service '{args.service}'")


def cmd_remote_action(args, action):
    url, token = load_manager_client(args)
    payload = {"name": args.name}
    if action == "exec":
        payload["cmd"] = args.cmd if args.cmd else ["/bin/sh", "-c", "id && hostname"]
    res = http_api(url, f"/swarm/{action}", token, payload, timeout=60)
    if action in ("logs", "exec"):
        sys.stdout.write(res.get("output", ""))
    else:
        print(f"[vswarm {action}] ({res.get('node', '?')}) {res.get('output', '').strip()}")
    if not res.get("ok", True):
        sys.exit(1)


def cmd_swarm_migrate(args):
    url, token = load_manager_client(args)
    payload = {
        "name": args.name,
        "target_node": args.target_node,
        "dest_name": args.dest_name or args.name,
        "sandbox": args.sandbox,
        "no_net": args.no_net,
        "leave_running": args.leave_running,
        "ports": args.publish or [],
    }
    try:
        res = http_api(url, "/swarm/migrate", token, payload, timeout=200)
    except RuntimeError as e:
        print(f"[vswarm migrate] {e}", file=sys.stderr)
        sys.exit(1)
    print(f"[vswarm migrate] ({res.get('source_node', '?')} -> {res.get('target_node', '?')}) {res.get('output', '').strip()}")
    if not res.get("ok"):
        sys.exit(1)


def cmd_leave(args):
    stopped = 0
    if MANAGER_CFG.exists():
        cfg = json.loads(MANAGER_CFG.read_text())
        pid = cfg.get("pid", 0)
        if pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                stopped += 1
                print(f"[vswarm] Stopped local manager '{cfg.get('name')}' (pid={pid})")
            except OSError:
                pass
        MANAGER_CFG.unlink(missing_ok=True)
    if SWARM_DIR.exists():
        for wf in SWARM_DIR.glob("worker-*.json"):
            try:
                cfg = json.loads(wf.read_text())
                pid = cfg.get("pid", 0)
                if pid_alive(pid):
                    os.kill(pid, signal.SIGTERM)
                    stopped += 1
                    print(f"[vswarm] Stopped local worker '{cfg.get('name')}' (pid={pid})")
            except Exception:
                pass
            wf.unlink(missing_ok=True)
    if stopped == 0:
        print("[vswarm] No active local swarm daemons found.")


def main():
    p = argparse.ArgumentParser(prog="vrun swarm", description="Multi-Node Phone Swarm Orchestrator")
    sub = p.add_subparsers(dest="cmd_action", required=True)

    sp_init = sub.add_parser("init", help="Initialize Swarm Manager on this phone")
    sp_init.add_argument("--name", default="phone-1", help="Manager node name (default: phone-1)")
    sp_init.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 for local-only; pass 0.0.0.0 for LAN access)")
    sp_init.add_argument("--port", type=int, default=2377, help="Manager port (default: 2377)")
    sp_init.add_argument("--advertise-ip", help="Override advertised LAN IP")
    sp_init.add_argument("--token", help="Custom cluster join token")
    sp_init.add_argument("-d", "--detach", action="store_true", help="Run manager in background")

    sp_join = sub.add_parser("join", help="Join this phone as a Worker node to a Manager")
    sp_join.add_argument("manager", help="Manager address (IP:PORT)")
    sp_join.add_argument("--token", required=True, help="Cluster join token")
    sp_join.add_argument("--name", default="", help="Worker node name (e.g. phone-2)")
    sp_join.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 for local-only; pass 0.0.0.0 for LAN access)")
    sp_join.add_argument("--port", type=int, default=2378, help="Worker agent port (default: 2378)")
    sp_join.add_argument("--advertise-ip", help="Override advertised LAN IP")
    sp_join.add_argument("-d", "--detach", action="store_true", help="Run worker in background")

    sp_nodes = sub.add_parser("nodes", help="List all phones/nodes in the Swarm")
    sp_nodes.add_argument("--manager", help="Remote manager IP:PORT")
    sp_nodes.add_argument("--token", help="Cluster token")

    sp_ps = sub.add_parser("ps", help="List containers across all Swarm nodes")
    sp_ps.add_argument("-a", "--all", action="store_true", help="Include exited containers")
    sp_ps.add_argument("--manager", help="Remote manager IP:PORT")
    sp_ps.add_argument("--token", help="Cluster token")

    sp_dep = sub.add_parser("deploy", help="Schedule & deploy replicated service across cluster")
    sp_dep.add_argument("--name", required=True, help="Service name prefix")
    sp_dep.add_argument("--replicas", type=int, default=1, help="Number of replicas across nodes")
    sp_dep.add_argument("-p", "--publish", action="append", help="HOST:CONTAINER port")
    sp_dep.add_argument("-e", "--env", action="append")
    sp_dep.add_argument("-v", "--volume", action="append")
    sp_dep.add_argument("--node", help="Pin deployment to a specific node name")
    sp_dep.add_argument("--lb-port", type=int, help="Auto-start Round-Robin Ingress Load Balancer on this port")
    sp_dep.add_argument("image", help="OCI image (e.g. nginx:alpine)")
    sp_dep.add_argument("cmd", nargs=argparse.REMAINDER)

    sp_prx = sub.add_parser("proxy", help="Expose a service via Round-Robin Ingress Load Balancer")
    sp_prx.add_argument("service", help="Service name prefix")
    sp_prx.add_argument("--port", type=int, required=True, help="Ingress HTTP port")

    for act in ("stop", "rm", "logs"):
        sp_a = sub.add_parser(act, help=f"Run '{act}' on a container anywhere in the cluster")
        sp_a.add_argument("name")

    sp_ex = sub.add_parser("exec", help="Execute command in a container anywhere in the cluster")
    sp_ex.add_argument("name")
    sp_ex.add_argument("cmd", nargs=argparse.REMAINDER)

    sp_mig = sub.add_parser("migrate", help="Live-migrate a running container (Mini-CRIU v4) to another Swarm node")
    sp_mig.add_argument("name", help="Running container name")
    sp_mig.add_argument("target_node", help="Destination Swarm node name")
    sp_mig.add_argument("--as", dest="dest_name", help="Container name on destination node")
    sp_mig.add_argument("-p", "--publish", action="append", help="Override port mapping on destination")
    sp_mig.add_argument("--sandbox", action="store_true")
    sp_mig.add_argument("--no-net", action="store_true")
    sp_mig.add_argument("--leave-running", action="store_true")
    sp_mig.add_argument("--manager", help="Remote manager IP:PORT")
    sp_mig.add_argument("--token", help="Cluster token")

    sub.add_parser("leave", help="Stop local Swarm manager/worker daemons")

    args = p.parse_args()

    if args.cmd_action == "init":
        if args.detach:
            SWARM_DIR.mkdir(parents=True, exist_ok=True)
            logf = open(SWARM_DIR / "manager.log", "wb")
            child_argv = [sys.executable, str(Path(__file__).resolve()), "init",
                          "--name", args.name, "--host", args.host, "--port", str(args.port)]
            if args.advertise_ip:
                child_argv += ["--advertise-ip", args.advertise_ip]
            if args.token:
                child_argv += ["--token", args.token]
            subprocess.Popen(child_argv, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
            logf.close()
            for _ in range(30):
                if MANAGER_CFG.exists():
                    cfg = json.loads(MANAGER_CFG.read_text())
                    if pid_alive(cfg.get("pid", 0)):
                        lan_ip = urllib.parse.urlparse(cfg["advertise_url"]).hostname
                        print(f"[vswarm] Manager '{cfg['name']}' UP in background (pid={cfg['pid']}, {cfg['advertise_url']})")
                        print("[vswarm] Join command for other phones:")
                        print(f"    vrun swarm join {lan_ip}:{cfg['port']} --token {cfg['token']} --name phone-2 -d")
                        return
                time.sleep(0.1)
            print(f"[vswarm] Manager failed to start; check {SWARM_DIR / 'manager.log'}", file=sys.stderr)
            sys.exit(1)
        start_manager_daemon(args)

    elif args.cmd_action == "join":
        if args.detach:
            SWARM_DIR.mkdir(parents=True, exist_ok=True)
            wname = args.name or f"worker-{secrets.token_hex(2)}"
            logf = open(SWARM_DIR / f"worker-{wname}.log", "wb")
            child_argv = [sys.executable, str(Path(__file__).resolve()), "join",
                          args.manager, "--token", args.token, "--name", wname,
                          "--host", args.host, "--port", str(args.port)]
            if args.advertise_ip:
                child_argv += ["--advertise-ip", args.advertise_ip]
            subprocess.Popen(child_argv, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
            logf.close()
            wcfg = SWARM_DIR / f"worker-{wname}.json"
            for _ in range(30):
                if wcfg.exists():
                    print(f"[vswarm] Worker '{wname}' joined {args.manager} in background (port={args.port})")
                    return
                time.sleep(0.1)
            print(f"[vswarm] Worker failed to join; check {SWARM_DIR / f'worker-{wname}.log'}", file=sys.stderr)
            sys.exit(1)
        start_worker_daemon(args)

    elif args.cmd_action == "nodes":
        cmd_nodes(args)
    elif args.cmd_action == "ps":
        cmd_swarm_ps(args)
    elif args.cmd_action == "deploy":
        cmd_deploy(args)
    elif args.cmd_action == "proxy":
        cmd_proxy(args)
    elif args.cmd_action in ("stop", "rm", "logs", "exec"):
        cmd_remote_action(args, args.cmd_action)
    elif args.cmd_action == "migrate":
        cmd_swarm_migrate(args)
    elif args.cmd_action == "leave":
        cmd_leave(args)


if __name__ == "__main__":
    main()
