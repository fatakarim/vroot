#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for v4.1.0 security hardening:
# - V9: vrun_ui.py fail-closed non-loopback auth guard + constant-time token enforcement
# - Default -p HOST:GUEST loopback binding (parse_publish_spec)
# - vwake --health-path HTTP readiness check
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402
import vrun_ui  # noqa: E402


class PublishSpecTests(unittest.TestCase):
    def test_default_publish_binds_loopback(self):
        self.assertEqual(vrun.parse_publish_spec("8080:80"), ("127.0.0.1", "8080", "80"))

    def test_explicit_bind_ip_preserved(self):
        self.assertEqual(vrun.parse_publish_spec("0.0.0.0:8080:80"), ("0.0.0.0", "8080", "80"))
        self.assertEqual(vrun.parse_publish_spec("127.0.0.1:9000:90"), ("127.0.0.1", "9000", "90"))

    def test_invalid_spec_returns_none(self):
        self.assertIsNone(vrun.parse_publish_spec("8080"))


class VrunUiAuthGuardTests(unittest.TestCase):
    def test_is_loopback_host(self):
        self.assertTrue(vrun_ui.is_loopback_host("127.0.0.1"))
        self.assertTrue(vrun_ui.is_loopback_host("127.0.0.42"))
        self.assertTrue(vrun_ui.is_loopback_host("::1"))
        self.assertTrue(vrun_ui.is_loopback_host("localhost"))
        self.assertFalse(vrun_ui.is_loopback_host("0.0.0.0"))
        self.assertFalse(vrun_ui.is_loopback_host("::"))
        self.assertFalse(vrun_ui.is_loopback_host("192.168.1.10"))
        self.assertFalse(vrun_ui.is_loopback_host(""))

    def test_fail_closed_non_loopback_without_token_refuses_startup(self):
        with self.assertRaises(ValueError):
            vrun_ui.validate_ui_bind("0.0.0.0", "")
        with self.assertRaises(ValueError):
            vrun_ui.validate_ui_bind("192.168.1.50", "   ")
        # CLI invocation MUST exit non-zero and refuse to bind!
        env = os.environ.copy()
        env.pop("VRUN_UI_TOKEN", None)
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "vrun_ui.py"), "--host", "0.0.0.0", "--port", "0"],
            capture_output=True, text=True, env=env, timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Refusing to bind non-loopback host", proc.stderr)

    def test_loopback_without_token_and_non_loopback_with_token_allowed(self):
        vrun_ui.validate_ui_bind("127.0.0.1", "")
        vrun_ui.validate_ui_bind("::1", "")
        vrun_ui.validate_ui_bind("0.0.0.0", "secret-token-123")

    def test_token_enforcement_rejects_unauth_and_accepts_bearer(self):
        prev_tok = vrun_ui.UI_TOKEN
        vrun_ui.UI_TOKEN = "unit-secret-xyz"
        srv = vrun_ui.ThreadingHTTPServer(("127.0.0.1", 0), vrun_ui.UIHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # 1. Unauthenticated GET /api/state -> 401
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode())
            self.assertEqual(resp.status, 401)
            self.assertFalse(body["ok"])
            conn.close()

            # 2. Wrong Bearer token -> 401
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/api/run", body="{}", headers={
                "Authorization": "Bearer wrong-token",
                "Content-Length": "2",
            })
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
            conn.close()

            # 3. Valid Bearer token -> 200
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/state", headers={"Authorization": "Bearer unit-secret-xyz"})
            resp = conn.getresponse()
            body = json.loads(resp.read().decode())
            self.assertEqual(resp.status, 200)
            self.assertIn("host", body)
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
            vrun_ui.UI_TOKEN = prev_tok


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


VWAKE_BIN = REPO_ROOT / "vwake"


@unittest.skipUnless(VWAKE_BIN.exists(), "requires compiled vwake binary")
class VwakeHealthPathTests(unittest.TestCase):
    def test_health_path_waits_past_503_until_200(self):
        lport = _free_port()
        bport = _free_port()
        while bport == lport:
            bport = _free_port()
        # Tiny backend that returns 503 on first 3 /health probes, then 200 OK!
        backend_code = (
            "import http.server, sys\n"
            "n = [0]\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        if self.path == '/health':\n"
            "            n[0] += 1\n"
            "            code = 503 if n[0] < 4 else 200\n"
            "            body = b'loading' if code == 503 else b'ok'\n"
            "        else:\n"
            "            code, body = (200, b'READY_PAYLOAD') if n[0] >= 4 else (503, b'TOO_EARLY')\n"
            "        self.send_response(code)\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            f"http.server.HTTPServer(('127.0.0.1', {bport}), H).serve_forever()\n"
        )
        proc = subprocess.Popen(
            [
                str(VWAKE_BIN), "--host", "127.0.0.1", "--port", str(lport),
                "--backend-port", str(bport), "--idle", "0", "--ready-timeout", "10",
                "--health-path", "/health", "--name", "hp-test", "--",
                sys.executable, "-c", backend_code,
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            # Give vwake a moment to bind its listening socket without triggering an empty wake connect
            time.sleep(0.15)
            conn = http.client.HTTPConnection("127.0.0.1", lport, timeout=10)
            conn.request("GET", "/v1/completions")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(body, b"READY_PAYLOAD")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


class StopTimeoutTests(unittest.TestCase):
    def test_stop_timeout_allows_slow_graceful_exit_without_sigkill(self):
        import signal
        import tempfile
        import shutil
        from unittest import mock
        td = Path(tempfile.mkdtemp(prefix="vrun_stop_test_"))
        gpid = None
        try:
            cname = "stop-timeout-unit"
            cdir = td / cname
            cdir.mkdir()
            pidf = cdir / "child.pid"
            donef = cdir / "graceful.ok"
            # Double-fork into a detached session (matching `vrun run -d` _preexec setsid + PPID=1)
            # so os.killpg() targets only the container group and exiting does not leave a zombie.
            spawner = subprocess.Popen([
                sys.executable, "-c",
                "import os, signal, time, sys\n"
                "pid = os.fork()\n"
                "if pid > 0:\n"
                "    os._exit(0)\n"
                "os.setsid()\n"
                "with open(sys.argv[1], 'w') as f:\n"
                "    f.write(str(os.getpid()))\n"
                "def on_term(s, f):\n"
                "    time.sleep(3.5)\n"
                "    open(sys.argv[2], 'w').write('OK')\n"
                "    os._exit(0)\n"
                "signal.signal(signal.SIGTERM, on_term)\n"
                "time.sleep(30)\n",
                str(pidf), str(donef),
            ])
            spawner.wait(timeout=5)
            for _ in range(30):
                if pidf.exists() and pidf.read_text().strip():
                    break
                time.sleep(0.05)
            gpid = int(pidf.read_text().strip())
            (cdir / "state.json").write_text(json.dumps({"name": cname, "pid": gpid}))
            with mock.patch.object(vrun, "CONTAINERS_DIR", td):
                ok = vrun._stop_one_container(cname, timeout=6)
            self.assertTrue(ok)
            self.assertTrue(donef.exists(), "process got SIGKILL instead of waiting past 3.0s for graceful exit")
            self.assertEqual(donef.read_text(), "OK")
        finally:
            if gpid:
                try:
                    os.kill(gpid, signal.SIGKILL)
                except OSError:
                    pass
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
