#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
vrun_ui.py - Zero-dependency Real-Time Web Control Panel for vroot/vrun!
Works 100% offline (no external CDN), mobile & desktop responsive.
"""
import argparse
import errno
import hmac
import http.cookies
import http.server
import ipaddress
import json
import os
import platform
import re
import shlex
import socket
import socketserver
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VRUN_PY = BASE_DIR / "vrun.py"
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
from vrun import STORE_DIR  # noqa: E402
IMAGES_DIR = STORE_DIR / "images"
CONTAINERS_DIR = STORE_DIR / "containers"
SNAPSHOTS_DIR = STORE_DIR / "snapshots"
SWARM_MGR_CFG = STORE_DIR / "swarm" / "manager.json"
DEFAULT_STACK = BASE_DIR / "stack.json"
UI_TOKEN = ""
_CLIENT_DISCONNECT_ERRNOS = frozenset({
    errno.EPIPE,
    errno.ECONNRESET,
    errno.ECONNABORTED,
    errno.ESHUTDOWN,
})


def _is_client_disconnect(exc: BaseException) -> bool:
    if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
        return True
    if isinstance(exc, OSError) and exc.errno in _CLIENT_DISCONNECT_ERRNOS:
        return True
    return False


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    if not h:
        return False
    if h.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_ui_bind(host: str, token: str):
    """Fail closed (V9): refuse non-loopback bind unless an explicit auth token is configured."""
    if not is_loopback_host(host) and not (token or "").strip():
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}' without authentication token. "
            "Pass --token <SECRET> or set VRUN_UI_TOKEN."
        )


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def proc_group_stats(pgid: int):
    """Return (proc_count, rss_mb) for container root PID and all descendant/worker processes."""
    root_pid = int(pgid or 0)
    if not root_pid or not pid_alive(root_pid):
        return 0, 0.0
    procs = {}
    children: dict[int, list[int]] = {}
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                stat_txt = Path(f"/proc/{entry}/stat").read_text()
                rp = stat_txt.rfind(")")
                if rp < 0:
                    continue
                after = stat_txt[rp + 2:].split()
                if len(after) < 3:
                    continue
                ppid = int(after[1])
                pgrp = int(after[2])
                rss_kb = 0
                status_txt = Path(f"/proc/{entry}/status").read_text()
                for ln in status_txt.splitlines():
                    if ln.startswith("VmRSS:"):
                        rss_kb = int(ln.split()[1])
                        break
                procs[pid] = (ppid, pgrp, rss_kb)
                children.setdefault(ppid, []).append(pid)
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        pass

    if root_pid not in procs:
        return 1, 0.0
    root_pgrp = procs[root_pid][1]
    seen = {root_pid}
    queue = [root_pid]
    if root_pgrp == root_pid:
        for pid, (_pp, pgrp, _rss) in procs.items():
            if pgrp == root_pgrp and pid not in seen:
                seen.add(pid)
                queue.append(pid)
    while queue:
        cur = queue.pop()
        for ch in children.get(cur, ()):
            if ch not in seen:
                seen.add(ch)
                queue.append(ch)
    total_rss_kb = sum(procs[p][2] for p in seen if p in procs)
    return len(seen), round(total_rss_kb / 1024.0, 1)


def _is_safe_name(name: str) -> bool:
    if not isinstance(name, str) or not name or len(name) > 128:
        return False
    if name.startswith("-") or "/" in name or "\\" in name or ".." in name or "\x00" in name:
        return False
    return all(32 < ord(c) < 127 for c in name)


def _is_safe_ref(ref: str) -> bool:
    if not isinstance(ref, str) or not ref or len(ref) > 256:
        return False
    if ref.startswith("-") or "\x00" in ref:
        return False
    return all(32 < ord(c) < 127 for c in ref)


def _is_safe_port_spec(spec: str) -> bool:
    if not isinstance(spec, str) or not spec or len(spec) > 64:
        return False
    m = re.fullmatch(r"(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(\d{1,5}):(\d{1,5})", spec)
    if not m:
        return False
    return (1 <= int(m.group(2)) <= 65535) and (1 <= int(m.group(3)) <= 65535)


def _is_safe_volume_spec(spec: str) -> bool:
    if not isinstance(spec, str) or len(spec) < 3 or len(spec) > 512:
        return False
    if spec.startswith("-") or ":" not in spec or "\x00" in spec:
        return False
    return all(32 <= ord(c) < 127 for c in spec)


def _is_safe_note(note: str) -> bool:
    if not isinstance(note, str) or len(note) > 256:
        return False
    if note.startswith("-") or "\x00" in note:
        return False
    return all(32 <= ord(c) < 127 for c in note)


def _resolve_safe_build_context(raw_ctx: str) -> Path | None:
    if raw_ctx is not None and not isinstance(raw_ctx, str):
        return None
    raw = (raw_ctx or "").strip()
    base = BASE_DIR.resolve()
    if not raw:
        cand = base / "demo-app"
    else:
        if "\x00" in raw or raw.startswith("-"):
            return None
        expanded = Path(os.path.expanduser(raw))
        cand = expanded if expanded.is_absolute() else (base / expanded)
    try:
        resolved = cand.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(base) or ".git" in resolved.parts:
        return None
    return resolved


def host_info():
    mem_total = mem_avail = 0
    try:
        for ln in Path("/proc/meminfo").read_text().splitlines():
            if ln.startswith("MemTotal:"):
                mem_total = int(ln.split()[1])
            elif ln.startswith("MemAvailable:"):
                mem_avail = int(ln.split()[1])
    except OSError:
        pass
    mem_used = max(0, mem_total - mem_avail)
    model = ""
    try:
        model = subprocess.check_output(["getprop", "ro.product.model"], text=True, timeout=1).strip()
    except Exception:
        model = platform.machine()
    android_ver = ""
    try:
        android_ver = subprocess.check_output(["getprop", "ro.build.version.release"], text=True, timeout=1).strip()
    except Exception:
        pass
    return {
        "model": model or "Android",
        "android": android_ver,
        "kernel": os.uname().release,
        "arch": platform.machine(),
        "uid": os.getuid(),
        "mem_total_gb": round(mem_total / (1024 * 1024), 2),
        "mem_used_gb": round(mem_used / (1024 * 1024), 2),
        "mem_pct": round((mem_used / mem_total) * 100, 1) if mem_total else 0,
        "has_stack": DEFAULT_STACK.exists(),
    }


def list_containers():
    CONTAINERS_DIR.mkdir(parents=True, exist_ok=True)
    out = []
    for d in sorted(CONTAINERS_DIR.iterdir()):
        sf = d / "state.json"
        if not sf.exists():
            continue
        try:
            st = json.loads(sf.read_text())
        except Exception:
            continue
        pid = st.get("pid", 0)
        alive = pid_alive(pid)
        pcount, rss_mb = proc_group_stats(pid) if alive else (0, 0.0)
        out.append({
            "name": st.get("name", d.name),
            "image": st.get("image", "-"),
            "status": f"Up ({st['health']})" if (alive and st.get("health")) else ("Up" if alive else "Exited"),
            "alive": alive,
            "pid": pid,
            "ip": st.get("ip", "-"),
            "ports": st.get("ports") or [],
            "volumes": st.get("volumes") or [],
            "cmd": " ".join(st.get("cmd") or []),
            "procs": pcount,
            "rss_mb": rss_mb,
        })
    return out


def list_snapshots():
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    out = []
    for d in sorted(SNAPSHOTS_DIR.iterdir()):
        mf = d / "snap.json"
        if not mf.exists():
            continue
        try:
            m = json.loads(mf.read_text())
        except Exception:
            continue
        out.append({
            "id": m.get("id", d.name),
            "container": m.get("container", "-"),
            "image": m.get("image", "-"),
            "size_kb": round(m.get("size_bytes", 0) / 1024.0, 1),
            "volumes": len(m.get("volumes") or []),
            "created_at": m.get("created_at", 0),
            "note": m.get("note", ""),
        })
    return sorted(out, key=lambda x: x["created_at"], reverse=True)


def get_swarm_state():
    if not SWARM_MGR_CFG.exists():
        return {"active": False, "nodes": [], "ingresses": {}}
    try:
        cfg = json.loads(SWARM_MGR_CFG.read_text())
        if not pid_alive(cfg.get("pid", 0)):
            return {"active": False, "nodes": [], "ingresses": {}}
        req = urllib.request.Request(
            cfg["local_url"].rstrip("/") + "/swarm/state",
            headers={"X-Swarm-Token": cfg["token"]},
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        lan_host = urllib.parse.urlparse(cfg["advertise_url"]).hostname or "127.0.0.1"
        return {
            "active": True,
            "manager": cfg.get("name"),
            "lan_host": lan_host,
            "join_cmd": f"vrun swarm join {lan_host}:{cfg['port']} --token {cfg['token']} --name phone-2 -d",
            "nodes": st.get("nodes") or [],
            "ingresses": st.get("ingresses") or {},
        }
    except Exception:
        return {"active": False, "nodes": [], "ingresses": {}}


def list_images():
    IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    out = []
    for d in sorted(IMAGES_DIR.iterdir()):
        mf = d / "meta.json"
        if not mf.exists():
            continue
        try:
            m = json.loads(mf.read_text())
        except Exception:
            continue
        cfg = m.get("config", {})
        out.append({
            "ref": m.get("ref", d.name),
            "built_locally": bool(m.get("built_locally")),
            "entrypoint": cfg.get("Entrypoint") or [],
            "cmd": cfg.get("Cmd") or [],
        })
    return out


def run_vrun(argv, timeout=120):
    proc = subprocess.run(
        [sys.executable, str(VRUN_PY)] + argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>vroot Control Panel</title>
<style>
:root{--bg:#0b0f17;--card:#131a26;--card2:#192233;--border:#263248;--txt:#e6edf3;--muted:#8b9bb4;--blue:#58a6ff;--green:#3fb950;--red:#f85149;--yellow:#d29922;--purple:#a371f7}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--txt);padding:16px;max-width:1100px;margin:0 auto}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:10px}
.logo{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,#2563eb,#9333ea);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;box-shadow:0 4px 16px rgba(88,166,255,.3)}
h1{margin:0;font-size:1.25rem}
.sub{font-size:.8rem;color:var(--muted)}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.pill{background:var(--card);border:1px solid var(--border);padding:4px 10px;border-radius:999px;font-size:.75rem;color:var(--muted)}
.pill b{color:var(--txt)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:18px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px}
.stat .k{font-size:.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.stat .v{font-size:1.35rem;font-weight:700;margin-top:4px}
.bar{height:6px;background:#222c3e;border-radius:4px;overflow:hidden;margin-top:8px}
.bar>div{height:100%;background:linear-gradient(90deg,var(--blue),var(--purple))}
.section{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px;margin-bottom:16px}
.sec-head{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:12px}
h2{margin:0;font-size:1rem}
.btn{background:var(--card2);color:var(--txt);border:1px solid var(--border);border-radius:8px;padding:6px 11px;font-size:.8rem;cursor:pointer;font-weight:600;transition:.15s}
.btn:hover:not(:disabled){border-color:var(--blue)}
.btn:disabled{opacity:.45;cursor:not-allowed;border-color:var(--border)}
.btn.primary{background:#1f6feb;border-color:#388bfd;color:#fff}
.btn.green{background:#238636;border-color:#2ea043;color:#fff}
.btn.red{background:#b62324;border-color:#f85149;color:#fff}
.btn.sm{padding:4px 8px;font-size:.74rem}
.clist{display:flex;flex-direction:column;gap:10px}
.citem{background:var(--card2);border:1px solid var(--border);border-radius:11px;padding:12px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between}
.cinfo{min-width:0;flex:1 1 220px;max-width:100%}
.cname{font-weight:700;font-size:.98rem;display:flex;flex-wrap:wrap;align-items:center;gap:8px;overflow-wrap:anywhere;word-break:break-word;min-width:0}
.cname .sub,.meta span,.meta a{overflow-wrap:anywhere;word-break:break-word;min-width:0}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block;flex-shrink:0}
.dot.up{background:var(--green);box-shadow:0 0 8px var(--green)}
.dot.exited{background:#6e7681}
.meta{font-size:.78rem;color:var(--muted);margin-top:4px;display:flex;flex-wrap:wrap;gap:10px}
.meta a{color:var(--blue);text-decoration:none}
.meta a:hover{text-decoration:underline}
.actions{display:flex;flex-wrap:wrap;gap:6px}
.row{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px}
.field{display:flex;flex-direction:column;gap:4px;flex:1;min-width:140px}
.field label{font-size:.74rem;color:var(--muted);font-weight:600}
input,textarea,select{background:#0b0f17;color:var(--txt);border:1px solid var(--border);border-radius:8px;padding:7px 10px;font-size:.84rem;font-family:inherit}
input{flex:1;min-width:140px}
textarea{width:100%;font-family:ui-monospace,monospace;min-height:110px}
pre{background:#070a10;border:1px solid var(--border);border-radius:10px;padding:12px;overflow:auto;max-height:300px;font-size:.78rem;line-height:1.45;margin:8px 0 0;white-space:pre-wrap;word-break:break-word}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.7);display:none;align-items:center;justify-content:center;padding:16px;z-index:50}
.modal-bg.open{display:flex}
.modal{background:var(--card);border:1px solid var(--border);border-radius:14px;max-width:720px;width:100%;padding:16px;max-height:88vh;overflow:auto}
.toast{position:fixed;bottom:16px;right:16px;background:#1f6feb;color:#fff;padding:9px 14px;border-radius:10px;font-size:.84rem;display:none;z-index:99;box-shadow:0 8px 24px rgba(0,0,0,.5)}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">V</div>
    <div>
      <h1>vroot Control Panel</h1>
      <div class="sub">Native Non-Root ARM64 Virtual Kernel &amp; OCI Engine</div>
    </div>
  </div>
  <div class="pills" id="hostPills"></div>
</header>

<div class="grid">
  <div class="stat"><div class="k">Containers Running</div><div class="v" id="stUp">-</div></div>
  <div class="stat"><div class="k">Container RAM (RSS)</div><div class="v" id="stCRam">-</div></div>
  <div class="stat">
    <div class="k">Host RAM</div>
    <div class="v" id="stRam">-</div>
    <div class="bar"><div id="stRamBar" style="width:0%"></div></div>
  </div>
  <div class="stat"><div class="k">Local Images</div><div class="v" id="stImg">-</div></div>
</div>

<div class="section">
  <div class="sec-head">
    <h2>Containers</h2>
    <div class="actions">
      <button class="btn green" onclick="stackAction('up')">Stack Up (3-Tier)</button>
      <button class="btn red" onclick="stackAction('down')">Stack Down</button>
      <button class="btn primary" onclick="openDeploy()">+ Run Container</button>
    </div>
  </div>
  <div class="clist" id="containerList"><div class="sub">Loading...</div></div>
</div>

<div class="section">
  <div class="sec-head">
    <h2>Phone Swarm Cluster</h2>
    <div class="actions">
      <button class="btn green" id="btnInitSwarm" onclick="swarmInit()">Init Swarm</button>
      <button class="btn red" id="btnStopSwarm" style="display:none" onclick="swarmStop()">Stop Swarm</button>
      <button class="btn primary" onclick="openSwarmDeploy()">+ Swarm Deploy</button>
    </div>
  </div>
  <div id="swarmPanel"><div class="sub">Swarm belum aktif. Klik "Init Swarm" atau jalankan <code>vrun swarm init -d</code>.</div></div>
</div>

<div class="section">
  <div class="sec-head">
    <h2>Instant Snapshots &amp; Time-Travel</h2>
  </div>
  <div class="clist" id="snapshotList"><div class="sub">Belum ada snapshot. Klik "Snap" pada container mana saja!</div></div>
</div>

<div class="section">
  <div class="sec-head">
    <h2>Images &amp; Dockerfile Builder</h2>
    <div class="actions">
      <button class="btn primary" onclick="openBuild()">Build Dockerfile</button>
    </div>
  </div>
  <div class="row">
    <input id="pullRef" placeholder="Pull dari Docker Hub (contoh: alpine:latest, caddy:alpine, node:alpine)">
    <button class="btn primary" onclick="pullImage()">Pull Image</button>
  </div>
  <div class="clist" id="imageList"></div>
</div>

<!-- Logs / Exec Modal -->
<div class="modal-bg" id="modalBg" onclick="if(event.target===this)closeModal()">
  <div class="modal">
    <div class="sec-head">
      <h2 id="modalTitle">Modal</h2>
      <button class="btn sm" onclick="closeModal()">Close</button>
    </div>
    <div id="modalBody"></div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const $ = id => document.getElementById(id);
const escHtml = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const escJs = s => escHtml(String(s ?? '').replace(/\\/g,'\\\\').replace(/'/g,"\\'").replace(/"/g,'\\"').replace(/</g,'\\x3c').replace(/>/g,'\\x3e').replace(/\r/g,'').replace(/\n/g,' '));
const el = (tag, attrs, ...children) => {
  const n = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') n.className = String(v);
      else if (k === 'text') n.textContent = String(v);
      else if (k === 'style') n.setAttribute('style', String(v));
      else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'disabled') n.disabled = Boolean(v);
      else n.setAttribute(k, v === true ? '' : String(v));
    }
  }
  for (const ch of children.flat()) {
    if (ch === null || ch === undefined || ch === false) continue;
    n.appendChild(typeof ch === 'string' || typeof ch === 'number' ? document.createTextNode(String(ch)) : ch);
  }
  return n;
};
const mkBtn = (cls, text, onClick, attrs) => el('button', {class: cls, type: 'button', ...(attrs || {}), onClick}, text);
function toast(msg){ const t=$('toast'); t.textContent=msg; t.style.display='block'; clearTimeout(t._tm); t._tm=setTimeout(()=>t.style.display='none',3000); }
async function api(path, body){
  const opts = body ? {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)} : {};
  const r = await fetch(path, opts);
  return r.json();
}
function closeModal(){ $('modalBg').classList.remove('open'); }
function openModal(title, ...nodes){
  $('modalTitle').textContent = title;
  const mb = $('modalBody');
  mb.replaceChildren();
  for (const nd of nodes.flat()) {
    if (nd === null || nd === undefined || nd === false) continue;
    mb.appendChild(typeof nd === 'string' ? document.createTextNode(nd) : nd);
  }
  $('modalBg').classList.add('open');
}

async function refresh(){
  try{
    const d = await api('/api/state');
    const h = d.host;
    $('hostPills').replaceChildren(
      el('span', {class:'pill'}, 'Device: ', el('b', null, String(h.model||'')), ` (Android ${String(h.android||'')})`),
      el('span', {class:'pill'}, 'Kernel: ', el('b', null, String(h.kernel||'').split('-')[0])),
      el('span', {class:'pill'}, 'UID: ', el('b', null, `${String(h.uid||'')} (non-root)`))
    );
    const up = d.containers.filter(c=>c.alive || c.status.startsWith('Up'));
    const cram = up.reduce((s,c)=>s+c.rss_mb,0);
    $('stUp').textContent = `${up.length} / ${d.containers.length}`;
    $('stCRam').textContent = `${cram.toFixed(1)} MB`;
    $('stRam').textContent = `${h.mem_used_gb} / ${h.mem_total_gb} GB`;
    $('stRamBar').style.width = `${h.mem_pct}%`;
    $('stImg').textContent = d.images.length;

    if(!d.containers.length){
      $('containerList').replaceChildren(
        el('div', {class:'sub'}, 'Belum ada container. Klik "Stack Up (3-Tier)" atau "+ Run Container"!')
      );
    } else {
      const uiHost = window.location.hostname || '127.0.0.1';
      const cNodes = d.containers.map(c=>{
        const isUp = c.alive || c.status.startsWith('Up');
        const portNodes = [];
        const ports = c.ports || [];
        ports.forEach((p, idx)=>{
          if(idx > 0) portNodes.push(', ');
          const pts = String(p).split(':');
          const hp = pts.length === 3 ? pts[1] : pts[0];
          const bip = pts.length === 3 ? (pts[0] === '0.0.0.0' ? uiHost : pts[0]) : '127.0.0.1';
          const safeHref = `http://${encodeURIComponent(String(bip))}:${encodeURIComponent(String(hp))}`;
          portNodes.push(el('a', {href: safeHref, target: '_blank', rel: 'noopener noreferrer'}, String(p)));
        });
        if(!portNodes.length) portNodes.push('-');
        const execBtn = isUp
          ? mkBtn('btn sm primary', 'Exec', () => openExec(c.name))
          : mkBtn('btn sm primary', 'Exec', null, {disabled: true, title: 'Container Exited — Start terlebih dahulu'});
        return el('div', {class:'citem'},
          el('div', {class:'cinfo'},
            el('div', {class:'cname'},
              el('span', {class: `dot ${isUp?'up':'exited'}`}),
              String(c.name||''),
              ' ',
              el('span', {class:'sub'}, `(${String(c.image||'')})`)
            ),
            el('div', {class:'meta'},
              el('span', null, 'Status: ', el('b', null, String(c.status||''))),
              el('span', null, 'IP: ', el('b', null, String(c.ip||''))),
              el('span', null, 'Ports: ', ...portNodes),
              isUp ? el('span', null, 'RAM: ', el('b', null, `${c.rss_mb} MB`), ` (${c.procs} proc)`) : null
            )
          ),
          el('div', {class:'actions'},
            isUp
              ? mkBtn('btn sm red', 'Stop', () => cAction('stop', c.name))
              : mkBtn('btn sm green', 'Start', () => cAction('start', c.name)),
            mkBtn('btn sm', 'Logs', () => viewLogs(c.name)),
            execBtn,
            mkBtn('btn sm', 'Snap', () => openSnap(c.name)),
            mkBtn('btn sm', 'Clone', () => openClone(c.name)),
            mkBtn('btn sm', 'Commit', () => openCommit(c.name)),
            mkBtn('btn sm', 'Rm', () => cAction('rm', c.name))
          )
        );
      });
      $('containerList').replaceChildren(...cNodes);
    }

    const sw = d.swarm || {active:false};
    if($('btnInitSwarm')) $('btnInitSwarm').style.display = sw.active ? 'none' : '';
    if($('btnStopSwarm')) $('btnStopSwarm').style.display = sw.active ? '' : 'none';
    if(!sw.active){
      $('swarmPanel').replaceChildren(
        el('div', {class:'sub'}, 'Swarm belum aktif. Klik "Init Swarm" atau jalankan ', el('code', null, 'vrun swarm init -d'), ' untuk gabungkan beberapa HP Android!')
      );
    } else {
      const uiHost = window.location.hostname || '127.0.0.1';
      const nodesList = (sw.nodes||[]).map(n=>{
        const upc = (n.containers||[]).filter(c=>c.alive).length;
        return el('div', {class:'citem'},
          el('div', {class:'cinfo'},
            el('div', {class:'cname'},
              el('span', {class: `dot ${n.ready?'up':'exited'}`}),
              String(n.name||''), ' ',
              el('span', {class:'pill'}, String(n.role||'').toUpperCase()), ' ',
              el('span', {class:'sub'}, `(${String(n.model||'')})`)
            ),
            el('div', {class:'meta'},
              el('span', null, 'Status: ', el('b', null, String(n.status||''))),
              el('span', null, 'Addr: ', el('b', null, String(n.advertise_url||''))),
              el('span', null, 'RAM Free: ', el('b', null, `${(n.mem_avail_mb/1024).toFixed(1)} / ${(n.mem_total_mb/1024).toFixed(1)} GB`)),
              el('span', null, 'Running: ', el('b', null, String(upc)))
            )
          )
        );
      });
      const ingEntries = Object.entries(sw.ingresses||{});
      const swParts = [el('div', {class:'clist'}, ...nodesList)];
      if(ingEntries.length){
        const ingChildren = ['Ingress LB: '];
        ingEntries.forEach(([k, p], idx)=>{
          if(idx > 0) ingChildren.push(' · ');
          const ingHost = (sw.lan_host && sw.lan_host !== '127.0.0.1' && uiHost !== '127.0.0.1') ? sw.lan_host : uiHost;
          const safeIngUrl = `http://${encodeURIComponent(String(ingHost))}:${encodeURIComponent(String(p))}`;
          ingChildren.push(el('a', {href: safeIngUrl, target: '_blank', rel: 'noopener noreferrer'}, el('b', null, String(k)), ` (:${p})`));
          if(sw.lan_host && sw.lan_host !== '127.0.0.1' && ingHost === '127.0.0.1'){
            ingChildren.push(' ', el('span', {class:'sub'}, `(LAN: ${sw.lan_host}:${p})`));
          }
        });
        swParts.push(el('div', {class:'meta', style:'margin-top:8px'}, ...ingChildren));
      }
      swParts.push(el('pre', {style:'margin-top:8px;font-size:.74rem'}, `Join HP lain di Wi-Fi sama:\n${String(sw.join_cmd||'')}`));
      $('swarmPanel').replaceChildren(...swParts);
    }

    const snaps = d.snapshots || [];
    if(!snaps.length){
      $('snapshotList').replaceChildren(
        el('div', {class:'sub'}, 'Belum ada snapshot. Klik "Snap" pada container mana saja untuk save state instan!')
      );
    } else {
      const sNodes = snaps.map(s=>{
        const dt = s.created_at ? new Date(s.created_at*1000).toLocaleString() : '-';
        return el('div', {class:'citem'},
          el('div', {class:'cinfo'},
            el('div', {class:'cname'}, String(s.id||''), ' ', el('span', {class:'sub'}, `(${String(s.container||'')} · ${String(s.image||'')})`)),
            el('div', {class:'meta'},
              el('span', null, 'Size: ', el('b', null, `${s.size_kb} KB`)),
              el('span', null, 'Vols: ', el('b', null, String(s.volumes))),
              el('span', null, `Created: ${dt}`),
              s.note ? el('span', null, 'Note: ', el('b', null, String(s.note))) : null
            )
          ),
          el('div', {class:'actions'},
            mkBtn('btn sm green', 'Restore', () => restoreSnap(s.container, s.id)),
            mkBtn('btn sm red', 'Delete', () => rmSnap(s.id))
          )
        );
      });
      $('snapshotList').replaceChildren(...sNodes);
    }

    if(d.images.length){
      const iNodes = d.images.map(im=>
        el('div', {class:'citem'},
          el('div', {class:'cinfo'},
            el('div', {class:'cname'},
              String(im.ref||''),
              im.built_locally ? ' ' : null,
              im.built_locally ? el('span', {class:'pill', style:'color:var(--green)'}, 'LOCAL BUILD') : null
            ),
            el('div', {class:'meta'}, el('span', null, `Cmd: ${(im.entrypoint.concat(im.cmd)).join(' ') || '-'}`))
          ),
          el('div', {class:'actions'},
            mkBtn('btn sm primary', 'Run', () => openDeploy(im.ref)),
            mkBtn('btn sm red', 'Rmi', () => rmImage(im.ref))
          )
        )
      );
      $('imageList').replaceChildren(...iNodes);
    } else {
      $('imageList').replaceChildren(el('div', {class:'sub'}, 'Belum ada image.'));
    }
  }catch(e){}
}

async function cAction(act, name){
  toast(`${act} ${name}...`);
  const r = await api('/api/container/' + act, {name});
  toast(r.ok ? `${act} ${name} OK` : (r.output || 'Error'));
  refresh();
}
async function stackAction(act){
  toast(`Stack ${act}...`);
  const r = await api('/api/stack', {action: act});
  toast(r.ok ? `Stack ${act} selesai!` : 'Stack error');
  refresh();
}
async function viewLogs(name){
  const r = await api('/api/logs?name=' + encodeURIComponent(name));
  openModal(
    `Logs: ${String(name||'')}`,
    mkBtn('btn sm', 'Refresh', () => viewLogs(name)),
    el('pre', null, r.logs || '(kosong)')
  );
}
function openExec(name){
  const def = name==='db' ? 'psql -U postgres -d vrootdb -c "SELECT version();"' : 'id && uname -a && ls -la /';
  openModal(
    `Exec in ${String(name||'')}`,
    el('div', {class:'row'},
      el('input', {id:'exCmd', value: def}),
      mkBtn('btn primary', 'Run', () => runExec(name))
    ),
    el('pre', {id:'exOut'}, `Siap menjalankan perintah di dalam ${String(name||'')}...`)
  );
}
async function runExec(name){
  $('exOut').textContent = 'Running...';
  const r = await api('/api/exec', {name, cmd: $('exCmd').value});
  $('exOut').textContent = r.output || '(no output)';
}
async function pullImage(){
  const ref = $('pullRef').value.trim();
  if(!ref) return;
  toast(`Pulling ${ref}...`);
  const r = await api('/api/pull', {image: ref});
  openModal(`Pull: ${ref}`, el('pre', null, r.output || ''));
  refresh();
}
function openDeploy(img='nginx:alpine'){
  openModal('Run Container',
    el('div', {class:'row'},
      el('input', {id:'dImg', value: img, placeholder:'Image (e.g. nginx:alpine)'}),
      el('input', {id:'dName', placeholder:'Name (optional)'})
    ),
    el('div', {class:'row'},
      el('input', {id:'dPort', placeholder:'Port -p (e.g. 8081:80)'}),
      el('input', {id:'dVol', placeholder:'Volume -v (e.g. ~/web:/usr/share/nginx/html)'})
    ),
    el('div', {class:'row'}, el('input', {id:'dCmd', placeholder:'Custom command (optional)'})),
    mkBtn('btn green', 'Launch Container', doDeploy),
    el('pre', {id:'dOut', style:'display:none'})
  );
}
async function doDeploy(){
  $('dOut').style.display='block'; $('dOut').textContent='Launching...';
  const r = await api('/api/run', {image:$('dImg').value, name:$('dName').value, port:$('dPort').value, volume:$('dVol').value, cmd:$('dCmd').value});
  $('dOut').textContent = r.output || 'Done';
  refresh();
}
function openBuild(){
  const df = el('textarea', {id:'bDf'}, 'FROM alpine:3.21\nRUN apk add --no-cache figlet\nCMD ["figlet", "VROOT BUILD!"]');
  openModal('Build Dockerfile',
    el('div', {class:'row'},
      el('input', {id:'bTag', value:'my-custom:v1', placeholder:'Tag (e.g. myapp:v1)'}),
      el('input', {id:'bCtx', value:'./demo-app', placeholder:'Context dir'})
    ),
    df,
    el('div', {class:'row', style:'margin-top:8px'}, mkBtn('btn green', 'Build Image', doBuild)),
    el('pre', {id:'bOut', style:'display:none'})
  );
}
async function doBuild(){
  $('bOut').style.display='block'; $('bOut').textContent='Building inside vroot...';
  const r = await api('/api/build', {tag:$('bTag').value, context:$('bCtx').value, dockerfile:$('bDf').value});
  $('bOut').textContent = r.output || 'Done';
  refresh();
}
function openSnap(name){
  openModal(`Snapshot: ${String(name||'')}`,
    el('div', {class:'row'},
      el('input', {id:'sName', placeholder:'Snapshot name (opsional, auto timestamp)'}),
      el('input', {id:'sNote', placeholder:'Catatan (opsional)'})
    ),
    mkBtn('btn green', 'Create Instant Snapshot', () => doSnap(name)),
    el('pre', {id:'sOut', style:'display:none'})
  );
}
async function doSnap(name){
  $('sOut').style.display='block'; $('sOut').textContent='Snapshotting...';
  const r = await api('/api/snapshot/create', {container:name, name:$('sName').value.trim(), note:$('sNote').value.trim()});
  $('sOut').textContent = r.output || 'Done';
  toast(r.ok ? 'Snapshot created!' : 'Snapshot error');
  refresh();
}
async function restoreSnap(container, snap){
  toast(`Restoring ${container} <- ${snap}...`);
  const r = await api('/api/snapshot/restore', {container, snap});
  toast(r.ok ? `Restored ${container}!` : (r.output || 'Error'));
  refresh();
}
async function rmSnap(snap){
  const r = await api('/api/snapshot/rm', {snap});
  toast(r.ok ? `Deleted ${snap}` : 'Error');
  refresh();
}
function openClone(src){
  openModal(`Clone Container: ${String(src||'')}`,
    el('div', {class:'row'},
      el('input', {id:'clDst', value:`${String(src||'')}-clone`, placeholder:'Nama container baru'}),
      el('input', {id:'clPort', placeholder:'Port baru -p (opsional, e.g. 8082:80)'})
    ),
    mkBtn('btn green', 'Clone & Start Now', () => doClone(src)),
    el('pre', {id:'clOut', style:'display:none'})
  );
}
async function doClone(src){
  $('clOut').style.display='block'; $('clOut').textContent='Cloning...';
  const r = await api('/api/clone', {source:src, target:$('clDst').value.trim(), port:$('clPort').value.trim(), start:true});
  $('clOut').textContent = r.output || 'Done';
  toast(r.ok ? 'Cloned & started!' : 'Clone error');
  refresh();
}
function openCommit(name){
  openModal(`Commit Container -> Image: ${String(name||'')}`,
    el('div', {class:'row'}, el('input', {id:'cmTag', value:`${String(name||'')}-img:v1`, placeholder:'Image tag baru (e.g. myapp:v2)'})),
    mkBtn('btn green', 'Commit to OCI Image', () => doCommit(name)),
    el('pre', {id:'cmOut', style:'display:none'})
  );
}
async function doCommit(name){
  $('cmOut').style.display='block'; $('cmOut').textContent='Committing image...';
  const r = await api('/api/commit', {container:name, image:$('cmTag').value.trim()});
  $('cmOut').textContent = r.output || 'Done';
  toast(r.ok ? 'Image committed!' : 'Commit error');
  refresh();
}
async function swarmInit(){
  toast('Starting Swarm Manager...');
  const r = await api('/api/swarm/init', {});
  toast(r.ok ? 'Swarm Manager UP!' : (r.output || 'Swarm init error'));
  refresh();
}
async function swarmStop(){
  toast('Stopping Swarm Cluster...');
  const r = await api('/api/swarm/stop', {});
  toast(r.ok ? 'Swarm Cluster stopped' : (r.output || 'Swarm stop error'));
  refresh();
}
async function rmImage(ref){
  toast(`Removing image ${ref}...`);
  const r = await api('/api/image/rm', {image: ref});
  toast(r.ok ? `Removed ${ref}` : (r.output || 'Rmi error'));
  refresh();
}
function openSwarmDeploy(){
  openModal('Swarm Replicated Deploy',
    el('div', {class:'row'},
      el('div', {class:'field'}, el('label', {for:'swName'}, 'Nama Service'), el('input', {id:'swName', value:'web', placeholder:'Service name'})),
      el('div', {class:'field'}, el('label', {for:'swImg'}, 'Image OCI'), el('input', {id:'swImg', value:'nginx:alpine', placeholder:'Image'}))
    ),
    el('div', {class:'row'},
      el('div', {class:'field'}, el('label', {for:'swRep'}, 'Replicas'), el('input', {id:'swRep', value:'2', placeholder:'Replicas'})),
      el('div', {class:'field'}, el('label', {for:'swPort'}, 'Port Mapping (-p)'), el('input', {id:'swPort', value:'8090:80', placeholder:'Port -p (e.g. 8090:80)'})),
      el('div', {class:'field'}, el('label', {for:'swLb'}, 'Ingress LB Port (opsional)'), el('input', {id:'swLb', value:'8088', placeholder:'Ingress LB port (optional)'}))
    ),
    mkBtn('btn green', 'Deploy Across Cluster', doSwarmDeploy),
    el('pre', {id:'swOut', style:'display:none'})
  );
}
async function doSwarmDeploy(){
  $('swOut').style.display='block'; $('swOut').textContent='Scheduling across nodes...';
  const r = await api('/api/swarm/deploy', {name:$('swName').value.trim(), image:$('swImg').value.trim(), replicas:$('swRep').value.trim(), port:$('swPort').value.trim(), lb_port:$('swLb').value.trim()});
  $('swOut').textContent = r.output || 'Done';
  toast(r.ok ? 'Swarm deployed!' : 'Swarm deploy error');
  refresh();
}
refresh();
setInterval(refresh, 2500);
</script>
</body>
</html>
"""


_STR_BODY_FIELDS = (
    "name", "action", "image", "port", "volume", "cmd", "tag",
    "context", "dockerfile", "container", "snap", "note", "source", "target",
)


def _parse_host_port(raw: str) -> tuple[str, int | None] | None:
    """Parse an HTTP Host authority (host[:port] or [ipv6][:port]) strictly."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or any(c.isspace() or c in "@/\\?#\x00" for c in s):
        return None
    port: int | None = None
    if s.startswith("["):
        end = s.find("]")
        if end <= 1:
            return None
        host = s[1:end]
        rest = s[end + 1 :]
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            return None
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
    else:
        if s.count(":") > 1:
            return None
        if ":" in s:
            host, pstr = s.split(":", 1)
            if not host or not pstr.isdigit():
                return None
            port = int(pstr)
        else:
            host = s
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            host = host.lower().rstrip(".")
            if not host:
                return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return host, port


def _parse_origin_authority(raw_url: str) -> tuple[str, int] | None:
    """Extract normalized (host, port) from an HTTP(S) Origin or Referer URL."""
    if not isinstance(raw_url, str):
        return None
    s = raw_url.strip()
    if not s or s.lower() == "null" or any(c in "\r\n\x00" for c in s):
        return None
    try:
        u = urllib.parse.urlparse(s)
    except ValueError:
        return None
    if u.scheme.lower() not in ("http", "https") or not u.netloc or u.username or u.password:
        return None
    parsed = _parse_host_port(u.netloc)
    if parsed is None:
        return None
    host, port = parsed
    if port is None:
        port = 80 if u.scheme.lower() == "http" else 443
    return host, port


class UIHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _safe_write(self, data: bytes):
        try:
            self.wfile.write(data)
        except OSError as e:
            if not _is_client_disconnect(e):
                raise

    def send_json(self, obj, code=200):
        data = json.dumps(obj).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
        except OSError as e:
            if not _is_client_disconnect(e):
                raise

    def _reject_forbidden(self, msg: str):
        self.send_json({"ok": False, "error": msg, "output": msg}, 403)

    def _check_request_origin(self, mutating: bool = False) -> bool:
        """Verify Host (anti-DNS-rebinding), Sec-Fetch-Site, Origin, and Referer."""
        host_vals = self.headers.get_all("Host") or []
        if len(host_vals) != 1:
            self._reject_forbidden("forbidden: missing or duplicate Host header")
            return False
        parsed_host = _parse_host_port(host_vals[0])
        if parsed_host is None:
            self._reject_forbidden("forbidden: invalid Host header")
            return False
        req_host, req_port = parsed_host

        srv_addr = self.server.server_address
        bound_host_raw = str(srv_addr[0]) if isinstance(srv_addr, tuple) and len(srv_addr) >= 1 else ""
        bound_port = int(srv_addr[1]) if isinstance(srv_addr, tuple) and len(srv_addr) >= 2 else 0
        if req_port is not None and bound_port > 0 and req_port != bound_port:
            self._reject_forbidden("forbidden: Host port mismatch")
            return False
        try:
            bound_host_norm = str(ipaddress.ip_address(bound_host_raw.strip("[]")))
        except ValueError:
            bound_host_norm = bound_host_raw.strip().lower().rstrip(".")

        if is_loopback_host(bound_host_norm):
            if not is_loopback_host(req_host):
                self._reject_forbidden("forbidden: non-loopback Host header")
                return False
        elif bound_host_norm in ("0.0.0.0", "::", ""):
            is_ip = False
            try:
                ipaddress.ip_address(req_host)
                is_ip = True
            except ValueError:
                pass
            local_hn = socket.gethostname().lower().rstrip(".")
            if not is_loopback_host(req_host) and not is_ip and req_host != local_hn:
                self._reject_forbidden("forbidden: untrusted Host header")
                return False
        else:
            if req_host != bound_host_norm and not is_loopback_host(req_host):
                self._reject_forbidden("forbidden: Host header mismatch")
                return False

        sfs_vals = [v.strip().lower() for v in (self.headers.get_all("Sec-Fetch-Site") or []) if v.strip()]
        for sfs in sfs_vals:
            if sfs == "cross-site":
                self._reject_forbidden("forbidden: cross-site request blocked")
                return False
            if mutating and sfs not in ("same-origin", "none"):
                self._reject_forbidden("forbidden: cross-origin Sec-Fetch-Site blocked")
                return False

        eff_port = req_port if req_port is not None else bound_port
        expected_auth = (req_host, eff_port)
        origins = [v for v in (self.headers.get_all("Origin") or []) if v.strip()]
        for orig in origins:
            orig_auth = _parse_origin_authority(orig)
            if orig_auth is None or orig_auth != expected_auth:
                self._reject_forbidden("forbidden: Origin mismatch")
                return False

        referers = [v for v in (self.headers.get_all("Referer") or []) if v.strip()]
        for ref in referers:
            ref_auth = _parse_origin_authority(ref)
            if ref_auth is None or ref_auth != expected_auth:
                self._reject_forbidden("forbidden: Referer mismatch")
                return False

        return True

    def _parse_content_length(self) -> int:
        n = int(self.headers.get("Content-Length", "0"))
        if n < 0:
            raise ValueError("negative Content-Length")
        if n > 1024 * 1024:
            raise OverflowError("payload too large")
        return n

    def _has_json_content_type(self) -> bool:
        raw_ct = self.headers.get("Content-Type", "")
        media = raw_ct.split(";", 1)[0].strip().lower()
        return media == "application/json"

    def read_json(self, content_len: int | None = None):
        if content_len is None:
            content_len = self._parse_content_length()
        if content_len == 0:
            return {}
        data = json.loads(self.rfile.read(content_len).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _check_auth(self, query_token: str = "") -> bool:
        if not UI_TOKEN:
            return True
        candidates = []
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            candidates.append(auth[7:].strip())
        hdr_tok = self.headers.get("X-Vrun-Token", "").strip()
        if hdr_tok:
            candidates.append(hdr_tok)
        raw_cookie = self.headers.get("Cookie", "")
        if raw_cookie:
            c = http.cookies.SimpleCookie()
            try:
                c.load(raw_cookie)
                if "vrun_token" in c:
                    candidates.append(c["vrun_token"].value)
            except Exception:
                pass
        if query_token:
            candidates.append(query_token)
        for cand in candidates:
            if cand and hmac.compare_digest(cand, UI_TOKEN):
                return True
        return False

    def _reject_unauthorized(self):
        self.send_json({"ok": False, "error": "unauthorized"}, 401)

    def do_GET(self):
        if not self._check_request_origin(mutating=False):
            return
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        qtok = (q.get("token") or [""])[0]
        if not self._check_auth(qtok if u.path == "/" else ""):
            self._reject_unauthorized()
            return
        if u.path == "/":
            data = HTML_PAGE.encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                if UI_TOKEN and qtok and hmac.compare_digest(qtok, UI_TOKEN):
                    self.send_header("Set-Cookie", f"vrun_token={UI_TOKEN}; Path=/; HttpOnly; SameSite=Strict")
                self.end_headers()
                self.wfile.write(data)
            except OSError as e:
                if not _is_client_disconnect(e):
                    raise
        elif u.path == "/api/state":
            self.send_json({
                "host": host_info(),
                "containers": list_containers(),
                "images": list_images(),
                "snapshots": list_snapshots(),
                "swarm": get_swarm_state(),
            })
        elif u.path == "/api/logs":
            name = (q.get("name") or [""])[0]
            if not _is_safe_name(name):
                self.send_json({"ok": False, "error": "invalid container name"}, 400)
                return
            lf = CONTAINERS_DIR / name / "container.log"
            logs = lf.read_text(errors="replace")[-16000:] if lf.exists() else ""
            self.send_json({"ok": True, "logs": logs})
        else:
            try:
                self.send_response(404)
                self.end_headers()
            except OSError as e:
                if not _is_client_disconnect(e):
                    raise

    def _preflight_mutating(self) -> int | None:
        if not self._check_request_origin(mutating=True):
            return None
        if not self._check_auth():
            self._reject_unauthorized()
            return None
        try:
            content_len = self._parse_content_length()
        except OverflowError:
            self.send_json({"ok": False, "output": "payload too large"}, 413)
            return None
        except ValueError as e:
            self.send_json({"ok": False, "output": f"invalid JSON body: {e}"}, 400)
            return None
        if not self._has_json_content_type():
            self.send_json({"ok": False, "error": "Content-Type must be application/json", "output": "Content-Type must be application/json"}, 415)
            return None
        return content_len

    def do_PUT(self):
        if self._preflight_mutating() is None:
            return
        self.send_json({"ok": False, "error": "method not allowed"}, 405)

    def do_DELETE(self):
        if self._preflight_mutating() is None:
            return
        self.send_json({"ok": False, "error": "method not allowed"}, 405)

    def do_POST(self):
        content_len = self._preflight_mutating()
        if content_len is None:
            return
        try:
            body = self.read_json(content_len)
        except OverflowError:
            self.send_json({"ok": False, "output": "payload too large"}, 413)
            return
        except (ValueError, RecursionError, json.JSONDecodeError, UnicodeDecodeError) as e:
            self.send_json({"ok": False, "output": f"invalid JSON body: {e}"}, 400)
            return
        for k in _STR_BODY_FIELDS:
            if body.get(k) is not None and not isinstance(body.get(k), str):
                self.send_json({"ok": False, "output": f"invalid field type: {k}"}, 400)
                return
        if self.path in ("/api/container/stop", "/api/container/start", "/api/container/rm"):
            name = (body.get("name") or "").strip()
            if not _is_safe_name(name):
                self.send_json({"ok": False, "output": "invalid container name"}, 400)
                return
            if self.path == "/api/container/stop":
                rc, out = run_vrun(["stop", name])
            elif self.path == "/api/container/start":
                rc, out = run_vrun(["start", name])
            else:
                rc, out = run_vrun(["rm", "-f", name])
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/stack":
            act = (body.get("action") or "up").strip()
            if act == "up":
                rc, out = run_vrun(["stack", "up", str(DEFAULT_STACK)])
            elif act == "down":
                rc, out = run_vrun(["stack", "down", str(DEFAULT_STACK)])
            else:
                self.send_json({"ok": False, "output": "invalid stack action"}, 400)
                return
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/exec":
            name = (body.get("name") or "").strip()
            if not _is_safe_name(name):
                self.send_json({"ok": False, "output": "invalid container name"}, 400)
                return
            sf = CONTAINERS_DIR / name / "state.json"
            if not sf.exists():
                self.send_json({"ok": False, "output": f"Container '{name}' tidak ditemukan."}, 404)
                return
            try:
                st = json.loads(sf.read_text())
            except Exception:
                st = {}
            if not pid_alive(st.get("pid", 0)):
                self.send_json({
                    "ok": False,
                    "output": f"Container '{name}' berstatus Exited; tidak dapat menjalankan Exec. Start container terlebih dahulu.",
                }, 409)
                return
            cmd_str = body.get("cmd", "id")
            if not isinstance(cmd_str, str) or "\x00" in cmd_str:
                self.send_json({"ok": False, "output": "invalid command"}, 400)
                return
            rc, out = run_vrun(["exec", name, "/bin/sh", "-c", cmd_str], timeout=30)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/pull":
            image = (body.get("image") or "").strip()
            if not _is_safe_ref(image):
                self.send_json({"ok": False, "output": "invalid image reference"}, 400)
                return
            rc, out = run_vrun(["pull", image], timeout=300)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/run":
            image = (body.get("image") or "").strip()
            if not _is_safe_ref(image):
                self.send_json({"ok": False, "output": "invalid image reference"}, 400)
                return
            name = (body.get("name") or "").strip()
            if name and not _is_safe_name(name):
                self.send_json({"ok": False, "output": "invalid container name"}, 400)
                return
            port = (body.get("port") or "").strip()
            if port and not _is_safe_port_spec(port):
                self.send_json({"ok": False, "output": "invalid port mapping"}, 400)
                return
            volume = (body.get("volume") or "").strip()
            if volume and not _is_safe_volume_spec(volume):
                self.send_json({"ok": False, "output": "invalid volume mapping"}, 400)
                return
            raw_cmd = body.get("cmd") or ""
            if not isinstance(raw_cmd, str) or "\x00" in raw_cmd:
                self.send_json({"ok": False, "output": "invalid command"}, 400)
                return
            cmd_parts = []
            if raw_cmd.strip():
                try:
                    cmd_parts = shlex.split(raw_cmd)
                except ValueError:
                    self.send_json({"ok": False, "output": "invalid command quoting"}, 400)
                    return
            argv = ["run", "-d"]
            if name:
                argv += ["--name", name]
            if port:
                argv += ["-p", port]
            if volume:
                argv += ["-v", volume]
            argv += ["--", image]
            if cmd_parts:
                argv += cmd_parts
            rc, out = run_vrun(argv, timeout=180)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/build":
            tag = (body.get("tag") or "").strip()
            if not _is_safe_ref(tag):
                self.send_json({"ok": False, "output": "invalid image tag"}, 400)
                return
            ctx = _resolve_safe_build_context(body.get("context") or "")
            if ctx is None or not ctx.is_relative_to(BASE_DIR.resolve()):
                self.send_json({"ok": False, "output": "build context must stay inside workspace"}, 400)
                return
            ctx.mkdir(parents=True, exist_ok=True)
            df = ctx / "Dockerfile"
            dockerfile = body.get("dockerfile")
            if isinstance(dockerfile, str) and dockerfile:
                df.write_text(dockerfile, encoding="utf-8")
            rc, out = run_vrun(["build", "-t", tag, str(ctx)], timeout=300)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/snapshot/create":
            container = (body.get("container") or "").strip()
            if not _is_safe_name(container):
                self.send_json({"ok": False, "output": "invalid container name"}, 400)
                return
            snap_name = (body.get("name") or "").strip()
            if snap_name and not _is_safe_name(snap_name):
                self.send_json({"ok": False, "output": "invalid snapshot name"}, 400)
                return
            note = (body.get("note") or "").strip()
            if note and not _is_safe_note(note):
                self.send_json({"ok": False, "output": "invalid snapshot note"}, 400)
                return
            argv = ["snapshot", "create", container]
            if snap_name:
                argv.append(snap_name)
            if note:
                argv += ["-m", note]
            rc, out = run_vrun(argv)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/snapshot/restore":
            container = (body.get("container") or "").strip()
            snap = (body.get("snap") or "").strip()
            if not _is_safe_name(container) or not _is_safe_name(snap):
                self.send_json({"ok": False, "output": "invalid container or snapshot name"}, 400)
                return
            rc, out = run_vrun(["snapshot", "restore", container, snap])
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/snapshot/rm":
            snap = (body.get("snap") or "").strip()
            if not _is_safe_name(snap):
                self.send_json({"ok": False, "output": "invalid snapshot name"}, 400)
                return
            rc, out = run_vrun(["snapshot", "rm", snap])
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/clone":
            source = (body.get("source") or "").strip()
            target = (body.get("target") or "").strip()
            if not _is_safe_name(source) or not _is_safe_name(target):
                self.send_json({"ok": False, "output": "invalid container name"}, 400)
                return
            port = (body.get("port") or "").strip()
            if port and not _is_safe_port_spec(port):
                self.send_json({"ok": False, "output": "invalid port mapping"}, 400)
                return
            argv = ["clone", source, target]
            if port:
                argv += ["-p", port]
            if body.get("start"):
                argv.append("--start")
            rc, out = run_vrun(argv)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/commit":
            container = (body.get("container") or "").strip()
            image = (body.get("image") or "").strip()
            if not _is_safe_name(container) or not _is_safe_ref(image):
                self.send_json({"ok": False, "output": "invalid container or image reference"}, 400)
                return
            rc, out = run_vrun(["commit", container, image], timeout=180)
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/image/rm":
            ref = (body.get("image") or "").strip()
            if not _is_safe_ref(ref):
                self.send_json({"ok": False, "output": "invalid image reference"}, 400)
                return
            rc, out = run_vrun(["rmi", ref])
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/swarm/init":
            rc, out = run_vrun(["swarm", "init", "-d"])
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/swarm/stop":
            rc, out = run_vrun(["swarm", "leave"])
            self.send_json({"ok": rc == 0, "output": out})
        elif self.path == "/api/swarm/deploy":
            name = (body.get("name") or "").strip()
            image = (body.get("image") or "").strip()
            if not _is_safe_name(name) or not _is_safe_ref(image):
                self.send_json({"ok": False, "output": "invalid service name or image"}, 400)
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
            if not (1 <= replicas <= 16):
                self.send_json({"ok": False, "output": "invalid replicas"}, 400)
                return
            port = (body.get("port") or "").strip()
            if port and not _is_safe_port_spec(port):
                self.send_json({"ok": False, "output": "invalid port mapping"}, 400)
                return
            lb_port_raw = body.get("lb_port")
            lb_port = 0
            if isinstance(lb_port_raw, bool):
                self.send_json({"ok": False, "output": "invalid lb_port"}, 400)
                return
            if lb_port_raw not in (None, "", 0, "0"):
                try:
                    lb_port = int(lb_port_raw)
                except (TypeError, ValueError):
                    lb_port = -1
                if not (1 <= lb_port <= 65535):
                    self.send_json({"ok": False, "output": "invalid lb_port"}, 400)
                    return
            argv = ["swarm", "deploy", "--name", name, "--replicas", str(replicas)]
            if port:
                argv += ["-p", port]
            if lb_port:
                argv += ["--lb-port", str(lb_port)]
            argv += ["--", image]
            rc, out = run_vrun(argv, timeout=300)
            self.send_json({"ok": rc == 0, "output": out})
        else:
            self.send_json({"ok": False, "error": "not found"}, 404)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if exc is not None and _is_client_disconnect(exc):
            return
        super().handle_error(request, client_address)


def main():
    global UI_TOKEN
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9000)
    p.add_argument("--token", default="", help="Bearer auth token (or set VRUN_UI_TOKEN; required when --host is non-loopback)")
    args = p.parse_args()
    token = (args.token or os.environ.get("VRUN_UI_TOKEN", "")).strip()
    try:
        validate_ui_bind(args.host, token)
    except ValueError as e:
        print(f"[vrun ui] ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    UI_TOKEN = token
    srv = ThreadingHTTPServer((args.host, args.port), UIHandler)
    auth_note = " (token auth enabled)" if UI_TOKEN else " (loopback only)"
    print(f"[vrun ui] Control Panel live at http://{args.host}:{args.port}{auth_note} (Ctrl+C to stop)")
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[vrun ui] Stopped.")


if __name__ == "__main__":
    main()
