#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for vrun_ui.py, vswarm.py, and vrun rmi fixes on fix/ui-swarm-polish.
import errno
import http.client
import http.server
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402
import vrun_ui  # noqa: E402
import vswarm  # noqa: E402


class SwarmIngressAndBindTests(unittest.TestCase):
    def test_swarm_init_and_join_default_bind_all_interfaces(self):
        r_init = subprocess.run(
            [sys.executable, str(REPO_ROOT / "vswarm.py"), "init", "--help"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_init.returncode, 0, r_init.stderr)
        self.assertIn("0.0.0.0", r_init.stdout)

        r_join = subprocess.run(
            [sys.executable, str(REPO_ROOT / "vswarm.py"), "join", "--help"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_join.returncode, 0, r_join.stderr)
        self.assertIn("0.0.0.0", r_join.stdout)

    def test_parse_port_spec_both_formats(self):
        self.assertEqual(vswarm._parse_port_spec("8090:80"), (None, 8090, "80"))
        self.assertEqual(vswarm._parse_port_spec("0.0.0.0:8091:80"), ("0.0.0.0", 8091, "80"))
        self.assertEqual(vswarm._parse_port_spec("127.0.0.1:8092:80"), ("127.0.0.1", 8092, "80"))
        with self.assertRaises(ValueError):
            vswarm._parse_port_spec("8088")

    def test_ingress_lb_avoids_502_for_loopback_and_wildcard_local_backends(self):
        class OkHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                body = f"ok:{self.server.server_address[1]}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        be1 = http.server.HTTPServer(("127.0.0.1", 0), OkHandler)
        be2 = http.server.HTTPServer(("127.0.0.1", 0), OkHandler)
        p1 = be1.server_address[1]
        p2 = be2.server_address[1]
        threading.Thread(target=be1.serve_forever, daemon=True).start()
        threading.Thread(target=be2.serve_forever, daemon=True).start()

        # Use unroutable LAN IP 192.0.2.50 in advertise_url to prove local SwarmIngressProxy
        # connects to 127.0.0.1 (matching --map-port bind) instead of failing with 502 on LAN IP!
        mgr = vswarm.SwarmManagerState("phone-1", "tok-test", "http://192.0.2.50:2377")
        fake_nodes = [
            {
                "name": "phone-1",
                "role": "manager",
                "ready": True,
                "advertise_url": "http://192.0.2.50:2377",
                "containers": [
                    {
                        "name": "web-1",
                        "alive": True,
                        "ports": [f"{p1}:80"],
                        "labels": {"vswarm.service": "web", "vswarm.node": "phone-1"},
                    },
                    {
                        "name": "web-2",
                        "alive": True,
                        "ports": [f"0.0.0.0:{p2}:80"],
                        "labels": {"vswarm.service": "web", "vswarm.node": "phone-1"},
                    },
                ],
            },
            {
                "name": "phone-2",
                "role": "worker",
                "ready": True,
                "advertise_url": "http://192.0.2.55:2378",
                "containers": [
                    {
                        "name": "web-3",
                        "alive": True,
                        "ports": ["0.0.0.0:8099:80"],
                        "labels": {"vswarm.service": "web", "vswarm.node": "phone-2"},
                    },
                ],
            },
        ]
        mgr.get_nodes_snapshot = lambda: fake_nodes

        proxy = vswarm.SwarmIngressProxy(mgr, "web", "127.0.0.1", 0)
        bks = proxy.get_backends()
        self.assertEqual(
            bks,
            [
                ("phone-1", "web-1", "127.0.0.1", p1),
                ("phone-1", "web-2", "127.0.0.1", p2),
                ("phone-2", "web-3", "192.0.2.55", 8099),
            ],
        )

        # Now start Ingress LB only with the two live local replicas and verify 200 OK (never 502)
        mgr.get_nodes_snapshot = lambda: [fake_nodes[0]]
        proxy.start()
        try:
            lb_port = proxy._server.server_address[1]
            seen_bodies = set()
            for _ in range(4):
                conn = http.client.HTTPConnection("127.0.0.1", lb_port, timeout=5)
                conn.request("GET", "/")
                resp = conn.getresponse()
                body = resp.read().decode()
                self.assertEqual(resp.status, 200, f"Unexpected status {resp.status}: {body}")
                seen_bodies.add(body)
                conn.close()
            self.assertEqual(seen_bodies, {f"ok:{p1}", f"ok:{p2}"})
        finally:
            proxy.stop()
            be1.shutdown()
            be1.server_close()
            be2.shutdown()
            be2.server_close()


class VrunUiPolishTests(unittest.TestCase):
    def test_proc_group_stats_counts_setsid_multiworker_children(self):
        # Parent spawns a child that creates a new session (setsid -> pgrp != parent pgid),
        # matching multi-worker daemons like PostgreSQL!
        proc = subprocess.Popen(
            [
                sys.executable, "-c",
                "import os, signal, subprocess, sys, time; "
                "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'], start_new_session=True); "
                "print('READY', flush=True); "
                "time.sleep(10)",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True,
        )
        try:
            line = proc.stdout.readline()
            self.assertIn("READY", line)
            # Wait briefly for setsid child to settle
            deadline = time.monotonic() + 3.0
            cnt, rss = 0, 0.0
            while time.monotonic() < deadline:
                cnt, rss = vrun_ui.proc_group_stats(proc.pid)
                if cnt >= 2:
                    break
                time.sleep(0.05)
            self.assertGreaterEqual(cnt, 2, f"Expected >= 2 worker processes across setsid, got {cnt}")
            self.assertGreater(rss, 0.0)
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_exec_on_exited_rejected_and_ui_features_present(self):
        td = Path(tempfile.mkdtemp(prefix="vroot_ui_polish_"))
        cdir = td / "containers"
        idir = td / "images"
        sdir = td / "snapshots"
        (cdir / "stopped-db").mkdir(parents=True, exist_ok=True)
        (cdir / "stopped-db" / "state.json").write_text(
            json.dumps({"name": "stopped-db", "image": "postgres:16-alpine", "pid": 0}),
            encoding="utf-8",
        )
        prev_tok = vrun_ui.UI_TOKEN
        vrun_ui.UI_TOKEN = ""
        srv = vrun_ui.ThreadingHTTPServer(("127.0.0.1", 0), vrun_ui.UIHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(vrun_ui, "CONTAINERS_DIR", cdir), \
                 mock.patch.object(vrun_ui, "IMAGES_DIR", idir), \
                 mock.patch.object(vrun_ui, "SNAPSHOTS_DIR", sdir), \
                 mock.patch.object(vrun_ui, "run_vrun") as mock_run:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                payload = json.dumps({"name": "stopped-db", "cmd": "id"})
                conn.request("POST", "/api/exec", body=payload, headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(payload)),
                })
                resp = conn.getresponse()
                body = json.loads(resp.read().decode())
                conn.close()
                self.assertEqual(resp.status, 409)
                self.assertFalse(body["ok"])
                self.assertIn("Exited", body["output"])
                mock_run.assert_not_called()

                # Stop Swarm endpoint -> vrun swarm leave
                mock_run.return_value = (0, "Stopped")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", "/api/swarm/stop", body="{}", headers={
                    "Content-Type": "application/json", "Content-Length": "2",
                })
                resp = conn.getresponse()
                sbody = json.loads(resp.read().decode())
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertTrue(sbody["ok"])
                mock_run.assert_any_call(["swarm", "leave"])

                # Verify HTML mobile CSS, Stop Swarm, Rmi, Exec disable, & 5 Swarm deploy labels
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/")
                html = conn.getresponse().read().decode("utf-8")
                conn.close()
                self.assertIn("overflow-wrap:anywhere", html)
                self.assertIn("id=\"btnStopSwarm\"", html)
                self.assertIn("swarmStop()", html)
                self.assertIn("rmImage(", html)
                self.assertIn("Container Exited", html)
                for lbl in ("Nama Service", "Image OCI", "Replicas", "Port Mapping (-p)", "Ingress LB Port"):
                    self.assertIn(lbl, html)

            # Client disconnect OSErrors (EPIPE/ECONNRESET/ECONNABORTED/ESHUTDOWN) stay silent,
            # while system OSErrors (e.g. EMFILE/ENOSPC) still surface cleanly!
            err_buf = io.StringIO()
            with mock.patch.object(sys, "stderr", err_buf):
                try:
                    raise BrokenPipeError(errno.EPIPE, "Broken pipe")
                except BrokenPipeError:
                    srv.handle_error(None, ("127.0.0.1", 12345))
                try:
                    raise OSError(errno.ECONNABORTED, "Connection aborted")
                except OSError:
                    srv.handle_error(None, ("127.0.0.1", 12345))
            self.assertEqual(err_buf.getvalue(), "")

            err_sys = io.StringIO()
            with mock.patch.object(sys, "stderr", err_sys):
                try:
                    raise OSError(errno.EMFILE, "Too many open files")
                except OSError:
                    srv.handle_error(None, ("127.0.0.1", 12345))
            self.assertIn("Too many open files", err_sys.getvalue())
        finally:
            srv.shutdown()
            srv.server_close()
            vrun_ui.UI_TOKEN = prev_tok
            shutil.rmtree(td, ignore_errors=True)

    def test_vrun_rmi_removes_unused_and_blocks_in_use_image(self):
        td = Path(tempfile.mkdtemp(prefix="vroot_rmi_test_"))
        try:
            key = vrun.image_key("library/dummy", "sha256:" + "a" * 64)
            idir = td / "images" / key
            (idir / "rootfs").mkdir(parents=True, exist_ok=True)
            ref = "library/dummy@sha256:" + ("a" * 64)
            (idir / "meta.json").write_text(json.dumps({"ref": ref, "config": {}}), encoding="utf-8")

            cdir = td / "containers" / "c1"
            cdir.mkdir(parents=True, exist_ok=True)
            sleep_p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
            try:
                (cdir / "state.json").write_text(
                    json.dumps({"name": "c1", "image": ref, "pid": sleep_p.pid}),
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env["VROOT_STORE_DIR"] = str(td)
                # Running container using image -> rmi MUST refuse cleanly
                r_busy = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "vrun.py"), "rmi", ref],
                    env=env, capture_output=True, text=True, timeout=10,
                )
                self.assertNotEqual(r_busy.returncode, 0)
                self.assertIn("referenced by container", r_busy.stderr)
                self.assertTrue(idir.exists())
            finally:
                sleep_p.terminate()
                sleep_p.wait(timeout=3)

            # Exited container still referencing image -> rmi MUST also refuse unless -f!
            r_exited = subprocess.run(
                [sys.executable, str(REPO_ROOT / "vrun.py"), "rmi", ref],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(r_exited.returncode, 0)
            self.assertIn("Exited", r_exited.stderr)
            self.assertTrue(idir.exists())

            # Remove stopped container reference, then rmi succeeds cleanly
            shutil.rmtree(cdir)
            r_ok = subprocess.run(
                [sys.executable, str(REPO_ROOT / "vrun.py"), "rmi", ref],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("Removed image", r_ok.stdout)
            self.assertFalse(idir.exists())
        finally:
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
