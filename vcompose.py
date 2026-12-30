#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""
vcompose.py - Zero-dependency Docker Compose (docker-compose.yml) Engine for vroot/vrun!
Supports:
- Standard YAML parser (maps, lists, inline arrays/dicts, quoted strings, ${VAR:-default})
- services, image, build, container_name, hostname, ports, volumes, environment, env_file, labels, command, entrypoint
- depends_on (short list & long form with condition: service_healthy / service_started)
- healthcheck (CMD & CMD-SHELL, interval, timeout, retries, start_period) with live status in state.json
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

BASE_DIR = Path(__file__).resolve().parent
VRUN_PY = BASE_DIR / "vrun.py"
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
from vrun import (  # noqa: E402
    DEFAULT_AUTO_IDLE_FREEZE_SEC,
    STORE_DIR,
    _path_within,
    alloc_vnet_ip,
    count_wakeable_tcp_ports,
    is_safe_name,
    parse_idle_freeze_toggle,
    parse_idle_timeout,
    resolve_idle_freeze_policy,
)
CONTAINERS_DIR = STORE_DIR / "containers"


# --- Zero-Dependency YAML Parser (tailored for docker-compose.yml) ---
def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
    return line.rstrip()


def _parse_scalar(val: str):
    val = val.strip()
    if not val or val in ("null", "~"):
        return None
    if val in ("true", "True", "yes"):
        return True
    if val in ("false", "False", "no"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        # Split on commas outside quotes
        items, cur, in_s, in_d = [], "", False, False
        for ch in inner:
            if ch == "'" and not in_d:
                in_s = not in_s
                cur += ch
            elif ch == '"' and not in_s:
                in_d = not in_d
                cur += ch
            elif ch == "," and not in_s and not in_d:
                items.append(_parse_scalar(cur))
                cur = ""
            else:
                cur += ch
        if cur.strip():
            items.append(_parse_scalar(cur))
        return items
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        d = {}
        for part in inner.split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                d[str(_parse_scalar(k))] = _parse_scalar(v)
        return d
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def parse_yaml(text: str):
    lines = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int):
        if idx >= len(lines):
            return None, idx
        if lines[idx][1].startswith("- ") or lines[idx][1] == "-":
            arr = []
            list_indent = lines[idx][0]
            while idx < len(lines) and lines[idx][0] == list_indent and (
                lines[idx][1].startswith("- ") or lines[idx][1] == "-"
            ):
                rest = lines[idx][1][1:].strip()
                idx += 1
                if not rest:
                    val, idx = parse_block(idx, list_indent + 1)
                    arr.append(val)
                elif (": " in rest or rest.endswith(":")) and not rest.startswith(('"', "'", "[")):
                    k, v = rest.split(":", 1)
                    item = {str(_parse_scalar(k)): _parse_scalar(v) if v.strip() else None}
                    if idx < len(lines) and lines[idx][0] > list_indent:
                        sub, idx = parse_block(idx, list_indent + 1)
                        if isinstance(sub, dict):
                            item.update(sub)
                    arr.append(item)
                else:
                    arr.append(_parse_scalar(rest))
            return arr, idx

        obj = {}
        map_indent = lines[idx][0]
        while idx < len(lines) and lines[idx][0] == map_indent:
            content = lines[idx][1]
            if content.startswith("- "):
                break
            if ":" not in content:
                idx += 1
                continue
            k, v = content.split(":", 1)
            key = str(_parse_scalar(k))
            v = v.strip()
            idx += 1
            if v:
                obj[key] = _parse_scalar(v)
            else:
                if idx < len(lines) and lines[idx][0] > map_indent:
                    val, idx = parse_block(idx, map_indent + 1)
                    obj[key] = val
                elif idx < len(lines) and lines[idx][0] == map_indent and lines[idx][1].startswith("- "):
                    val, idx = parse_block(idx, map_indent)
                    obj[key] = val
                else:
                    obj[key] = None
        return obj, idx

    res, _ = parse_block(0, 0)
    return res or {}


def parse_duration(val, default=2.0) -> float:
    if val is None:
        return default
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m)?", s)
    if not m:
        return default
    num = float(m.group(1))
    unit = m.group(2) or "s"
    if unit == "ms":
        return num / 1000.0
    if unit == "m":
        return num * 60.0
    return num


def load_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw in path.read_text(encoding="utf-8").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        k = k.strip()
        v = v.strip()
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
            v = v[1:-1]
        env[k] = v
    return env


def expand_vars(val: str, env_map: dict) -> str:
    def repl(m):
        expr = m.group(1)
        if ":-" in expr:
            k, default = expr.split(":-", 1)
            return env_map.get(k) or os.environ.get(k) or default
        return env_map.get(expr, os.environ.get(expr, ""))
    return re.sub(r"\$\{([^}]+)\}", repl, val)


def topo_sort_services(services: dict):
    order = []
    visited: dict[str, int] = {}

    def visit(name):
        if visited.get(name) == 2:
            return
        if visited.get(name) == 1:
            raise RuntimeError(f"Circular depends_on involving '{name}'")
        visited[name] = 1
        deps = services[name].get("depends_on") or []
        dep_names = list(deps.keys()) if isinstance(deps, dict) else list(deps)
        for d in dep_names:
            if d in services:
                visit(d)
        visited[name] = 2
        order.append(name)

    for sname in services:
        visit(sname)
    return order


def update_container_health(cname: str, status: str):
    sf = CONTAINERS_DIR / cname / "state.json"
    if sf.exists():
        st = json.loads(sf.read_text())
        st["health"] = status
        sf.write_text(json.dumps(st, indent=2))


def run_healthcheck(cname: str, hc: dict) -> bool:
    test = hc.get("test")
    if not test:
        return True
    if isinstance(test, str):
        exec_args = ["/bin/sh", "-c", test]
    elif isinstance(test, list):
        if not test or test[0] == "NONE":
            return True
        if test[0] == "CMD-SHELL":
            exec_args = ["/bin/sh", "-c", " ".join(str(x) for x in test[1:])]
        elif test[0] == "CMD":
            exec_args = [str(x) for x in test[1:]]
        else:
            exec_args = [str(x) for x in test]
    else:
        return True

    timeout = parse_duration(hc.get("timeout"), 5.0)
    try:
        res = subprocess.run(
            [sys.executable, str(VRUN_PY), "exec", cname] + exec_args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        return res.returncode == 0
    except Exception:
        return False


def wait_for_healthy(cname: str, hc: dict) -> bool:
    start_period = parse_duration(hc.get("start_period"), 0.0)
    interval = min(parse_duration(hc.get("interval"), 2.0), 3.0)
    retries = int(hc.get("retries") or 10)
    update_container_health(cname, "starting")
    if start_period > 0:
        time.sleep(min(start_period, 3.0))
    for attempt in range(1, retries + 1):
        if run_healthcheck(cname, hc):
            update_container_health(cname, "healthy")
            return True
        time.sleep(interval)
    update_container_health(cname, "unhealthy")
    return False


def expand_vars_tree(obj, env_map: dict):
    """H6.4: Expand ${VAR} per scalar string AFTER YAML parsing (prevents YAML injection!)."""
    if isinstance(obj, str):
        return expand_vars(obj, env_map)
    if isinstance(obj, list):
        return [expand_vars_tree(x, env_map) for x in obj]
    if isinstance(obj, dict):
        return {k: expand_vars_tree(v, env_map) for k, v in obj.items()}
    return obj


def _extract_raw_labels(scfg: dict[str, Any]) -> dict[str, Any]:
    raw_labels = scfg.get("labels")
    out: dict[str, Any] = {}
    if raw_labels is None:
        return out
    if isinstance(raw_labels, dict):
        for k, v in raw_labels.items():
            out[str(k)] = v
        return out
    if isinstance(raw_labels, list):
        for item in raw_labels:
            s = str(item)
            if "=" in s:
                k, v = s.split("=", 1)
                out[k] = v
            else:
                out[s] = ""
        return out
    raise ValueError("vcompose: service 'labels' must be a mapping or list")


def resolve_service_idle_freeze(
    sname: str,
    scfg: dict[str, Any],
    *,
    cli_idle_freeze: Optional[int] = None,
    cli_no_idle_freeze: bool = False,
    android_ppk: Optional[bool] = None,
) -> Optional[int]:
    """Resolve effective --idle-freeze seconds for a compose service with strict validation."""
    if not isinstance(scfg, dict):
        raise ValueError(f"vcompose: service '{sname}' config must be a mapping")

    labels_map = _extract_raw_labels(scfg)

    # Validate label forms first so malformed labels never silently slip past overrides.
    lbl_enable: Optional[bool] = None
    if "vroot.idle_freeze" in labels_map:
        lbl_enable, _ = parse_idle_freeze_toggle(
            labels_map["vroot.idle_freeze"],
            field=f"{sname}.labels['vroot.idle_freeze']",
            allow_timeout_int=False,
        )
    lbl_timeout: Optional[int] = None
    if "vroot.idle_timeout" in labels_map:
        lbl_timeout = parse_idle_timeout(
            labels_map["vroot.idle_timeout"],
            field=f"{sname}.labels['vroot.idle_timeout']",
        )

    # Parse per-service idle_freeze / x-vroot-idle-freeze.
    svc_enable: Optional[bool] = None
    svc_toggle_timeout: Optional[int] = None
    seen_toggle = False
    for key in ("idle_freeze", "x-vroot-idle-freeze"):
        if key in scfg and scfg[key] is not None:
            en, to = parse_idle_freeze_toggle(scfg[key], field=f"{sname}.{key}", allow_timeout_int=True)
            if seen_toggle and (en != svc_enable or to != svc_toggle_timeout):
                raise ValueError(f"vcompose: conflicting idle_freeze and x-vroot-idle-freeze in '{sname}'")
            svc_enable, svc_toggle_timeout = en, to
            seen_toggle = True

    # Parse per-service idle_timeout / x-vroot-idle-timeout.
    svc_timeout: Optional[int] = None
    seen_timeout = False
    for key in ("idle_timeout", "x-vroot-idle-timeout"):
        if key in scfg and scfg[key] is not None:
            tval = parse_idle_timeout(scfg[key], field=f"{sname}.{key}")
            if seen_timeout and tval != svc_timeout:
                raise ValueError(f"vcompose: conflicting idle_timeout and x-vroot-idle-timeout in '{sname}'")
            svc_timeout = tval
            seen_timeout = True

    if svc_toggle_timeout is not None and svc_timeout is not None and svc_toggle_timeout != svc_timeout:
        raise ValueError(f"vcompose: conflicting timeout values in '{sname}' ({svc_toggle_timeout} vs {svc_timeout})")

    explicit_enable = svc_enable if seen_toggle else lbl_enable
    explicit_timeout = svc_toggle_timeout if svc_toggle_timeout is not None else (svc_timeout if seen_timeout else lbl_timeout)

    if cli_no_idle_freeze:
        return None

    tcp_count = count_wakeable_tcp_ports(scfg.get("ports") or [])
    return resolve_idle_freeze_policy(
        has_tcp_ports=tcp_count > 0,
        tcp_port_count=tcp_count,
        has_gpu=bool(scfg.get("gpu")),
        explicit_enable=explicit_enable,
        explicit_timeout=explicit_timeout,
        default_policy="on" if cli_idle_freeze is not None else "auto",
        default_timeout=cli_idle_freeze if cli_idle_freeze is not None else DEFAULT_AUTO_IDLE_FREEZE_SEC,
        android_ppk=android_ppk,
    )


def compose_up(
    compose_file: Path,
    debug: bool = False,
    idle_freeze: Optional[int] = None,
    no_idle_freeze: bool = False,
):
    base_dir = compose_file.parent.resolve()
    dot_env = load_env_file(base_dir / ".env")
    doc = expand_vars_tree(parse_yaml(compose_file.read_text(encoding="utf-8")), dot_env)
    services = doc.get("services") or {}
    if not services:
        print("vrun compose: no services defined", file=sys.stderr)
        sys.exit(1)

    order = topo_sort_services(services)
    print(f"[vrun compose] Launching {len(order)} services in order: {' -> '.join(order)}")

    # Pre-compute container names, VNET IPs, extra hosts & validate idle-freeze policy up front!
    svc_to_cname = {}
    svc_ips = {}
    svc_idle_freeze: dict[str, Optional[int]] = {}
    extra_hosts = []
    for sname in order:
        scfg = services[sname] or {}
        cname = str(scfg.get("container_name") or sname)
        if not is_safe_name(cname):
            print(f"vrun compose: invalid container name {cname!r}", file=sys.stderr)
            sys.exit(1)
        try:
            svc_idle_freeze[sname] = resolve_service_idle_freeze(
                sname,
                scfg,
                cli_idle_freeze=idle_freeze,
                cli_no_idle_freeze=no_idle_freeze,
            )
        except ValueError as e:
            print(f"vrun compose: {e}", file=sys.stderr)
            sys.exit(2)
        svc_to_cname[sname] = cname
        ip = str(scfg.get("ip") or alloc_vnet_ip(cname))
        svc_ips[sname] = ip
        names = [sname]
        if cname != sname:
            names.append(cname)
        extra_hosts.append(f"{ip} {' '.join(names)}")

    for sname in order:
        scfg = services[sname] or {}
        cname = svc_to_cname[sname]

        # Wait for depends_on conditions!
        deps = scfg.get("depends_on") or {}
        if isinstance(deps, dict):
            for dep_svc, dcfg in deps.items():
                cond = (dcfg or {}).get("condition", "service_started") if isinstance(dcfg, dict) else "service_started"
                dep_cname = svc_to_cname.get(dep_svc, dep_svc)
                if cond == "service_healthy":
                    dep_hc = (services.get(dep_svc) or {}).get("healthcheck")
                    if dep_hc:
                        print(f"[vrun compose] Waiting for '{dep_cname}' to become healthy...")
                        sys.stdout.flush()
                        ok = wait_for_healthy(str(dep_cname), dep_hc)
                        if not ok:
                            print(f"[vrun compose] ERROR: dependency '{dep_cname}' failed healthcheck!", file=sys.stderr)
                            sys.exit(1)
                        print(f"[vrun compose] '{dep_cname}' is healthy!")

        # Handle build if specified
        image = scfg.get("image")
        if scfg.get("build"):
            bcfg = scfg["build"]
            bctx = str(base_dir / bcfg) if isinstance(bcfg, str) else str(base_dir / bcfg.get("context", "."))
            tag = image or f"{sname}:latest"
            subprocess.run([sys.executable, str(VRUN_PY), "build", "-t", tag, bctx], check=True)
            image = tag

        # Stop previous running instance of same container
        sf = CONTAINERS_DIR / cname / "state.json"
        if sf.exists():
            subprocess.run([sys.executable, str(VRUN_PY), "stop", cname],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Build merged environment (env_file + environment)
        env_merged = {}
        efiles = scfg.get("env_file") or []
        if isinstance(efiles, str):
            efiles = [efiles]
        for ef in efiles:
            env_merged.update(load_env_file((base_dir / str(ef)).resolve()))
        env_cfg = scfg.get("environment") or {}
        if isinstance(env_cfg, dict):
            for k, v in env_cfg.items():
                env_merged[str(k)] = "" if v is None else str(v)
        elif isinstance(env_cfg, list):
            for item in env_cfg:
                s = str(item)
                if "=" in s:
                    k, v = s.split("=", 1)
                    env_merged[k] = v

        argv = [sys.executable, str(VRUN_PY), "run", "-d", "--name", cname, "--ip", svc_ips[sname]]
        for eh in extra_hosts:
            argv += ["--add-host", eh]
        if debug:
            argv.append("--debug")
        if scfg.get("working_dir"):
            argv += ["--workdir", str(scfg["working_dir"])]
        if "entrypoint" in scfg:
            ep = scfg["entrypoint"]
            if ep is None or ep == "" or ep == []:
                argv += ["--entrypoint", ""]
            elif isinstance(ep, list):
                argv += ["--entrypoint", str(ep[0])]
            else:
                argv += ["--entrypoint", str(ep)]
        for p in scfg.get("ports") or []:
            argv += ["-p", str(p)]
        for v in scfg.get("volumes") or []:
            vs = str(v)
            if ":" in vs:
                parts = vs.split(":")
                hp = parts[0]
                gp = parts[1]
                mode_opt = parts[2].strip().lower() if len(parts) >= 3 else ""
                if hp.startswith(".") or hp.startswith("~") or hp.startswith("/"):
                    hp_res = str((base_dir / os.path.expanduser(hp)).resolve())
                else:
                    if not is_safe_name(hp):
                        print(f"vrun compose: invalid named volume {hp!r}", file=sys.stderr)
                        sys.exit(1)
                    vol_root = STORE_DIR / "volumes"
                    vol_root.mkdir(parents=True, exist_ok=True)
                    vol_dir = vol_root / hp
                    if not _path_within(vol_root, vol_dir):
                        print(f"vrun compose: volume escapes store root: {hp!r}", file=sys.stderr)
                        sys.exit(1)
                    vol_dir.mkdir(parents=True, exist_ok=True)
                    hp_res = str(vol_dir)
                # Preserve :ro read-only bind mount flag even when combined with options like :ro,z.
                mode_opts = {m.strip() for m in mode_opt.split(",") if m.strip()}
                spec_out = f"{hp_res}:{gp}:ro" if "ro" in mode_opts else f"{hp_res}:{gp}"
                argv += ["-v", spec_out]
        for k, v in env_merged.items():
            argv += ["-e", f"{k}={v}"]
        labels = scfg.get("labels") or {}
        if isinstance(labels, dict):
            for k, v in labels.items():
                argv += ["-l", f"{k}={v}"]
        elif isinstance(labels, list):
            for item in labels:
                argv += ["-l", str(item)]
        freeze_sec = svc_idle_freeze.get(sname)
        if freeze_sec is not None:
            argv += ["--idle-freeze", str(freeze_sec)]
            print(f"[vrun compose] Auto/explicit --idle-freeze {freeze_sec}s enabled for '{cname}'")

        argv.append(str(image))
        cmd = scfg.get("command")
        if isinstance(cmd, list):
            argv += [str(x) for x in cmd]
        elif isinstance(cmd, str) and cmd.strip():
            argv += shlex.split(cmd)

        subprocess.run(argv, check=True)

        # Save service alias into state.json so Micro-DNS resolves both service name and container_name!
        if sf.exists():
            st = json.loads(sf.read_text())
            aliases = list(set((st.get("aliases") or []) + [sname, cname]))
            st["aliases"] = aliases
            sf.write_text(json.dumps(st, indent=2))

        # Run initial healthcheck if defined and not already waited on
        if scfg.get("healthcheck"):
            update_container_health(cname, "starting")

    # Run a final healthcheck sweep for any service with healthcheck that wasn't already marked healthy
    for sname in order:
        scfg = services[sname] or {}
        cname = svc_to_cname[sname]
        hc = scfg.get("healthcheck")
        if hc:
            sf = CONTAINERS_DIR / cname / "state.json"
            if sf.exists() and json.loads(sf.read_text()).get("health") != "healthy":
                wait_for_healthy(cname, hc)

    print(f"[vrun compose] Compose stack UP ({len(order)} services)!")


def compose_down(compose_file: Path):
    base_dir = compose_file.parent.resolve()
    dot_env = load_env_file(base_dir / ".env")
    doc = expand_vars_tree(parse_yaml(compose_file.read_text(encoding="utf-8")), dot_env)
    services = doc.get("services") or {}
    for sname, scfg in reversed(list(services.items())):
        cname = str((scfg or {}).get("container_name") or sname)
        if not is_safe_name(cname):
            print(f"vrun compose: invalid container name {cname!r}", file=sys.stderr)
            sys.exit(1)
        if (CONTAINERS_DIR / cname / "state.json").exists():
            subprocess.run([sys.executable, str(VRUN_PY), "stop", cname])
    print("[vrun compose] Compose stack DOWN.")


def main():
    ap = argparse.ArgumentParser(prog="vrun compose")
    ap.add_argument("-f", "--file", default="docker-compose.yml")
    ap.add_argument("action", choices=["up", "down", "ps"])
    ap.add_argument("-d", "--detach", action="store_true")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument(
        "--idle-freeze",
        nargs="?",
        const=str(DEFAULT_AUTO_IDLE_FREEZE_SEC),
        default=None,
        help="Enable idle-freeze for wakeable TCP services (optional timeout seconds, default 30)",
    )
    ap.add_argument(
        "--no-idle-freeze",
        action="store_true",
        help="Disable automatic and configured idle-freeze for all services",
    )
    args = ap.parse_args()
    if args.idle_freeze is not None and args.no_idle_freeze:
        print("vrun compose: --idle-freeze and --no-idle-freeze are mutually exclusive", file=sys.stderr)
        sys.exit(2)
    idle_freeze_val: Optional[int] = None
    if args.idle_freeze is not None:
        try:
            idle_freeze_val = parse_idle_timeout(args.idle_freeze, "--idle-freeze")
        except ValueError as e:
            print(f"vrun compose: {e}", file=sys.stderr)
            sys.exit(2)
    cf = Path(args.file).expanduser()
    if args.action == "ps":
        subprocess.run([sys.executable, str(VRUN_PY), "ps"])
        return
    if not cf.exists():
        print(f"vrun compose: file not found: {cf}", file=sys.stderr)
        sys.exit(1)
    if args.action == "up":
        compose_up(cf, debug=args.debug, idle_freeze=idle_freeze_val, no_idle_freeze=args.no_idle_freeze)
    elif args.action == "down":
        compose_down(cf)


if __name__ == "__main__":
    main()
