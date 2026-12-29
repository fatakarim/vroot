#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
"""Analyzer for vgpud opt-in Wire / Flight Recorder NDJSON traces."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _as_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    return default


def _percentile(sorted_vals: list[int], q: float) -> int:
    if not sorted_vals:
        return 0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = int(round((len(sorted_vals) - 1) * q))
    if idx < 0:
        idx = 0
    elif idx >= len(sorted_vals):
        idx = len(sorted_vals) - 1
    return sorted_vals[idx]


def load_trace(path: Path) -> dict[str, Any]:
    """Load an NDJSON Flight Recorder trace, tolerating truncated trailing lines."""
    meta: dict[str, Any] = {}
    summary: dict[str, Any] = {}
    rpcs: list[dict[str, Any]] = []
    malformed_lines = 0

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue
            if not isinstance(obj, dict):
                malformed_lines += 1
                continue
            rtype = obj.get("type")
            if rtype == "meta":
                meta = obj
            elif rtype == "summary":
                summary = obj
            elif rtype == "rpc":
                rpcs.append(obj)
            else:
                malformed_lines += 1

    return {
        "path": str(path),
        "meta": meta,
        "summary": summary,
        "rpcs": rpcs,
        "malformed_lines": malformed_lines,
    }


def summarize_trace(parsed: dict[str, Any]) -> dict[str, Any]:
    """Compute per-opcode latency percentiles and Path 3 stage breakdowns."""
    rpcs: list[dict[str, Any]] = parsed.get("rpcs", [])
    meta: dict[str, Any] = parsed.get("meta", {})
    summary: dict[str, Any] = parsed.get("summary", {})

    total_dur_us = 0
    total_req_bytes = 0
    total_resp_bytes = 0
    error_count = 0

    slab_alloc_us = 0
    sync_us = 0
    vk_exec_us = 0
    fence_wait_us = 0
    alloc_fresh = 0
    alloc_reused = 0
    alloc_bytes = 0
    alloc_by_path: dict[str, int] = {
        "path1_dmabuf": 0,
        "path2_hostptr": 0,
        "path3_staged": 0,
        "path4_devlocal": 0,
    }
    sync_ops = 0
    sync_bytes = 0
    cmd_cnt = 0

    by_op: dict[str, dict[str, Any]] = {}

    for rec in rpcs:
        op = str(rec.get("op") or rec.get("op_hex") or "UNKNOWN")
        dur = max(0, _as_int(rec.get("dur_us")))
        req_b = max(0, _as_int(rec.get("req_b")))
        resp_b = max(0, _as_int(rec.get("resp_b")))
        status = _as_int(rec.get("status"))

        total_dur_us += dur
        total_req_bytes += req_b
        total_resp_bytes += resp_b
        if status < 0:
            error_count += 1

        slab_u = max(0, _as_int(rec.get("slab_alloc_us")))
        sync_u = max(0, _as_int(rec.get("sync_us")))
        vk_u = max(0, _as_int(rec.get("vk_exec_us")))
        fw_u = max(0, _as_int(rec.get("fence_wait_us")))
        slab_alloc_us += slab_u
        sync_us += sync_u
        vk_exec_us += vk_u
        fence_wait_us += fw_u

        if op == "ALLOCATE_MEMORY":
            ab = max(0, _as_int(rec.get("alloc_b")))
            alloc_bytes += ab
            if status == 0:
                if _as_int(rec.get("alloc_reused")) != 0:
                    alloc_reused += 1
                else:
                    alloc_fresh += 1
                ap = _as_int(rec.get("alloc_path"))
                if ap == 1:
                    alloc_by_path["path1_dmabuf"] += 1
                elif ap == 2:
                    alloc_by_path["path2_hostptr"] += 1
                elif ap == 3:
                    alloc_by_path["path3_staged"] += 1
                elif ap == 4:
                    alloc_by_path["path4_devlocal"] += 1

        sync_ops += max(0, _as_int(rec.get("sync_ops")))
        sync_bytes += max(0, _as_int(rec.get("sync_b")))
        cmd_cnt += max(0, _as_int(rec.get("cmd_cnt")))

        bucket = by_op.get(op)
        if bucket is None:
            bucket = {
                "op": op,
                "calls": 0,
                "total_us": 0,
                "req_bytes": 0,
                "resp_bytes": 0,
                "errors": 0,
                "durs": [],
            }
            by_op[op] = bucket
        bucket["calls"] += 1
        bucket["total_us"] += dur
        bucket["req_bytes"] += req_b
        bucket["resp_bytes"] += resp_b
        if status < 0:
            bucket["errors"] += 1
        durs: list[int] = bucket["durs"]
        durs.append(dur)

    opcodes: list[dict[str, Any]] = []
    for bucket in by_op.values():
        durs_sorted = sorted(bucket["durs"])
        tot_op = _as_int(bucket["total_us"])
        pct = (100.0 * tot_op / total_dur_us) if total_dur_us > 0 else 0.0
        opcodes.append({
            "op": bucket["op"],
            "calls": bucket["calls"],
            "total_us": tot_op,
            "pct_total": round(pct, 2),
            "p50_us": _percentile(durs_sorted, 0.50),
            "p95_us": _percentile(durs_sorted, 0.95),
            "max_us": durs_sorted[-1] if durs_sorted else 0,
            "req_bytes": bucket["req_bytes"],
            "resp_bytes": bucket["resp_bytes"],
            "errors": bucket["errors"],
        })
    opcodes.sort(key=lambda item: (-_as_int(item["total_us"]), str(item["op"])))

    accounted_us = slab_alloc_us + sync_us + vk_exec_us + fence_wait_us
    wire_other_us = max(0, total_dur_us - accounted_us)
    denom = max(total_dur_us, accounted_us)
    stage_pairs = [
        ("slab_alloc", slab_alloc_us),
        ("sync_memcpy", sync_us),
        ("vk_exec", vk_exec_us),
        ("fence_wait", fence_wait_us),
        ("wire_ipc_other", wire_other_us),
    ]
    top_name, top_us = max(stage_pairs, key=lambda kv: kv[1])
    top_pct = (100.0 * top_us / denom) if denom > 0 else 0.0

    def _pct(val: int) -> float:
        return round((100.0 * val / denom) if denom > 0 else 0.0, 2)

    sync_mb_s = (sync_bytes / (sync_us * 1.048576)) if sync_us > 0 and sync_bytes > 0 else 0.0

    return {
        "path": parsed.get("path", ""),
        "meta": meta,
        "summary": summary,
        "malformed_lines": _as_int(parsed.get("malformed_lines")),
        "rpc_count": len(rpcs),
        "error_count": error_count,
        "total_dur_us": total_dur_us,
        "total_req_bytes": total_req_bytes,
        "total_resp_bytes": total_resp_bytes,
        "opcodes": opcodes,
        "stages": {
            "slab_alloc_us": slab_alloc_us,
            "slab_alloc_pct": _pct(slab_alloc_us),
            "sync_us": sync_us,
            "sync_pct": _pct(sync_us),
            "vk_exec_us": vk_exec_us,
            "vk_exec_pct": _pct(vk_exec_us),
            "fence_wait_us": fence_wait_us,
            "fence_wait_pct": _pct(fence_wait_us),
            "wire_other_us": wire_other_us,
            "wire_other_pct": _pct(wire_other_us),
            "alloc_fresh": alloc_fresh,
            "alloc_reused": alloc_reused,
            "alloc_bytes": alloc_bytes,
            "alloc_by_path": alloc_by_path,
            "sync_ops": sync_ops,
            "sync_bytes": sync_bytes,
            "sync_mb_s": round(sync_mb_s, 2),
            "cmd_cnt": cmd_cnt,
            "top_bottleneck": {
                "stage": top_name,
                "us": top_us,
                "pct": round(top_pct, 2),
            },
        },
    }


def format_report(report: dict[str, Any]) -> str:
    """Format a summarized Flight Recorder report for terminal display."""
    meta = report.get("meta", {})
    summary = report.get("summary", {})
    st = report.get("stages", {})
    lines: list[str] = []
    gpu = str(meta.get("gpu", "Unknown"))
    vk = str(meta.get("vulkan", "?"))
    zc = _as_int(meta.get("dmabuf_zero_copy"))
    lines.append(f"=== vgpud Flight Recorder Summary ({gpu}, Vulkan {vk}, dmabuf_zero_copy={zc}) ===")
    lines.append(
        f"RPCs: {report['rpc_count']} (errors={report['error_count']}, "
        f"dropped={_as_int(summary.get('dropped'))}, malformed={report['malformed_lines']})"
    )
    lines.append(
        f"Total RPC time: {report['total_dur_us']} us ({report['total_dur_us'] / 1000.0:.2f} ms) | "
        f"Wire RX={report['total_req_bytes']} B TX={report['total_resp_bytes']} B | "
        f"Commands={st['cmd_cnt']}"
    )
    lines.append(
        "Stages: "
        f"slab_alloc={st['slab_alloc_us']} us ({st['slab_alloc_pct']}%), "
        f"sync={st['sync_us']} us ({st['sync_pct']}%, {st['sync_ops']} ops, {st['sync_bytes']} B @ {st['sync_mb_s']} MiB/s), "
        f"vk_exec={st['vk_exec_us']} us ({st['vk_exec_pct']}%), "
        f"fence_wait={st['fence_wait_us']} us ({st['fence_wait_pct']}%), "
        f"wire_other={st['wire_other_us']} us ({st['wire_other_pct']}%)"
    )
    ap = st["alloc_by_path"]
    lines.append(
        f"Allocs: fresh={st['alloc_fresh']} reused={st['alloc_reused']} "
        f"alloc_bytes={st['alloc_bytes']} B "
        f"(p1_dmabuf={ap['path1_dmabuf']}, p2_hostptr={ap['path2_hostptr']}, "
        f"p3_staged={ap['path3_staged']}, p4_devlocal={ap['path4_devlocal']})"
    )
    top = st["top_bottleneck"]
    lines.append(f"Top bottleneck: {top['stage']} ({top['us']} us, {top['pct']}%)")
    lines.append("")
    lines.append(f"{'Opcode':<26} {'Calls':>6} {'Total(us)':>10} {'Pct':>6} {'p50':>8} {'p95':>8} {'Max':>8} {'ReqB':>9} {'RespB':>9} {'Err':>4}")
    for row in report.get("opcodes", []):
        lines.append(
            f"{row['op']:<26} {row['calls']:>6} {row['total_us']:>10} {row['pct_total']:>5.1f}% "
            f"{row['p50_us']:>8} {row['p95_us']:>8} {row['max_us']:>8} "
            f"{row['req_bytes']:>9} {row['resp_bytes']:>9} {row['errors']:>4}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze vgpud Wire / Flight Recorder NDJSON trace")
    parser.add_argument("trace_path", type=Path, help="Path to NDJSON trace file produced by vgpud --trace")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    args = parser.parse_args(argv)
    if not args.trace_path.is_file():
        print(f"error: trace file not found: {args.trace_path}", file=sys.stderr)
        return 2
    report = summarize_trace(load_trace(args.trace_path))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
