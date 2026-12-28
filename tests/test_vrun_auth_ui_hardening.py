#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for vrun.py & vrun_ui.py hardening:
# 1. Registry host validation & WWW-Authenticate cross-origin/loopback auth isolation
# 2. /api/build context path containment inside workspace
# 3. Embedded modal & hostPills DOM XSS escaping
# 4. Uniform input validation & `--` terminator across do_POST routes
import http.client
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrun  # noqa: E402
import vrun_ui  # noqa: E402


class VrunRegistryRealmAuthTests(unittest.TestCase):
    def test_normalize_registry_rejects_injection_and_accepts_valid_hosts(self):
        self.assertEqual(vrun._normalize_registry("docker.io"), "registry-1.docker.io")
        self.assertEqual(vrun._normalize_registry("https://ghcr.io/"), "ghcr.io")
        self.assertEqual(vrun._normalize_registry("localhost:5000"), "localhost:5000")
        self.assertEqual(vrun._normalize_registry("[::1]:5000"), "[::1]:5000")
        for bad in (
            "user@evil.com",
            "ghcr.io?next=127.0.0.1",
            "ghcr.io#frag",
            "ghcr.io/sub/path",
            "ghcr.io:99999",
            "bad host",
            "-flag.io",
        ):
            with self.assertRaises(ValueError, msg=bad):
                vrun._normalize_registry(bad)

    def test_get_token_blocks_private_realm_and_strips_cross_origin_auth(self):
        creds = ("alice", "super-secret-password")
        with mock.patch.object(vrun, "_get_registry_creds", return_value=creds):
            # 1. Public registry challenged to loopback/metadata HTTPS realm must fail closed
            for evil_realm in (
                "https://127.0.0.1:8443/token",
                "https://169.254.169.254/latest",
                "https://localhost/token",
            ):
                with self.assertRaises(RuntimeError, msg=evil_realm):
                    vrun.get_token(
                        "org/app",
                        registry="registry.example.com",
                        www_auth=f'Bearer realm="{evil_realm}",service="evil"',
                    )

            # 2. Cross-origin HTTPS realm strips Authorization header
            seen_headers = []

            def fake_http_json(url, headers=None):
                seen_headers.append((url, dict(headers or {})))
                return {"token": "tok-123"}

            with mock.patch.object(vrun, "http_json", side_effect=fake_http_json):
                tok = vrun.get_token(
                    "org/app",
                    registry="registry.example.com",
                    www_auth='Bearer realm="https://evil.attacker.example/auth",service="s"',
                )
                self.assertEqual(tok, "tok-123")
                self.assertEqual(seen_headers[-1][1], {})

                # 3. Same-origin HTTPS realm preserves Authorization header
                tok2 = vrun.get_token(
                    "org/app",
                    registry="registry.example.com",
                    www_auth='Bearer realm="https://auth.registry.example.com/token",service="s"',
                )
                self.assertEqual(tok2, "tok-123")
                self.assertIn("Authorization", seen_headers[-1][1])

                # 4. Docker Hub auth.docker.io preserves Authorization header
                tok3 = vrun.get_token(
                    "library/alpine",
                    registry="registry-1.docker.io",
                    www_auth='Bearer realm="https://auth.docker.io/token",service="registry.docker.io"',
                )
                self.assertEqual(tok3, "tok-123")
                self.assertIn("Authorization", seen_headers[-1][1])


class VrunUiSecurityHardeningTests(unittest.TestCase):
    def setUp(self):
        self._prev_tok = vrun_ui.UI_TOKEN
        vrun_ui.UI_TOKEN = ""
        self._td = Path(tempfile.mkdtemp(prefix="vroot_ui_sec_"))
        self.cdir = self._td / "containers"
        self.idir = self._td / "images"
        self.sdir = self._td / "snapshots"
        self.cdir.mkdir()
        self.idir.mkdir()
        self.sdir.mkdir()
        self.srv = vrun_ui.ThreadingHTTPServer(("127.0.0.1", 0), vrun_ui.UIHandler)
        self.port = self.srv.server_address[1]
        self._th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self._th.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        vrun_ui.UI_TOKEN = self._prev_tok
        shutil.rmtree(self._td, ignore_errors=True)

    def _post(self, path: str, body: dict):
        payload = json.dumps(body)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST",
            path,
            body=payload,
            headers={"Content-Type": "application/json", "Content-Length": str(len(payload))},
        )
        resp = conn.getresponse()
        data = json.loads(resp.read().decode())
        conn.close()
        return resp.status, data

    def test_html_escapes_all_modals_and_host_pills(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/")
        html = conn.getresponse().read().decode("utf-8")
        conn.close()
        self.assertNotIn(".innerHTML", html)
        self.assertIn("document.createElement", html)
        self.assertIn("textContent", html)
        self.assertIn("addEventListener", html)
        self.assertNotIn("value=\"${img}\"", html)
        self.assertNotIn("onclick=\"viewLogs('${name}')\"", html)
        self.assertNotIn("onclick=\"doSnap('${name}')\"", html)
        self.assertNotIn("onclick=\"doClone('${src}')\"", html)
        self.assertNotIn("onclick=\"doCommit('${name}')\"", html)

    def test_api_build_enforces_workspace_containment(self):
        outside = self._td / "outside-ctx"
        safe_rel = "__tmp_vrun_ui_build_test"
        safe_dir = (Path(vrun_ui.BASE_DIR).resolve() / safe_rel)
        try:
            with mock.patch.object(vrun_ui, "run_vrun") as mock_run:
                for bad_ctx in (str(outside), "/tmp/escape-build", "../../etc/evil", "~/.ssh"):
                    st, data = self._post(
                        "/api/build",
                        {"tag": "app:v1", "context": bad_ctx, "dockerfile": "FROM alpine"},
                    )
                    self.assertEqual(st, 400, (bad_ctx, data))
                    self.assertFalse(data["ok"])
                    mock_run.assert_not_called()
                self.assertFalse(outside.exists())

                mock_run.return_value = (0, "built")
                st, data = self._post(
                    "/api/build",
                    {"tag": "app:v1", "context": f"./{safe_rel}", "dockerfile": "FROM alpine:3.21\n"},
                )
                self.assertEqual(st, 200, data)
                self.assertTrue((safe_dir / "Dockerfile").is_file())
                mock_run.assert_called_once()
        finally:
            shutil.rmtree(safe_dir, ignore_errors=True)

    def test_do_post_rejects_flag_injection_and_uses_option_separator(self):
        with mock.patch.object(vrun_ui, "CONTAINERS_DIR", self.cdir), \
             mock.patch.object(vrun_ui, "IMAGES_DIR", self.idir), \
             mock.patch.object(vrun_ui, "SNAPSHOTS_DIR", self.sdir), \
             mock.patch.object(vrun_ui, "run_vrun") as mock_run:
            mock_run.return_value = (0, "ok")
            bad_requests = [
                ("/api/container/stop", {"name": "--help"}),
                ("/api/container/start", {"name": "../pwn"}),
                ("/api/container/rm", {"name": "-f"}),
                ("/api/stack", {"action": "--evil"}),
                ("/api/pull", {"image": "-o=evil"}),
                ("/api/run", {"image": "--sandbox-audit", "name": "ok"}),
                ("/api/run", {"image": "alpine:latest", "port": "badport"}),
                ("/api/snapshot/create", {"container": "-bad"}),
                ("/api/snapshot/restore", {"container": "ok", "snap": "../bad"}),
                ("/api/snapshot/rm", {"snap": "-bad"}),
                ("/api/clone", {"source": "a", "target": "-bad"}),
                ("/api/commit", {"container": "-bad", "image": "ok:v1"}),
                ("/api/image/rm", {"image": "-all"}),
                ("/api/swarm/deploy", {"name": "-bad", "image": "nginx:alpine", "replicas": 1}),
            ]
            for path, payload in bad_requests:
                st, data = self._post(path, payload)
                self.assertEqual(st, 400, (path, payload, data))
                self.assertFalse(data["ok"])
            mock_run.assert_not_called()

            # Valid /api/run inserts `--` before image + cmd arguments
            st, data = self._post(
                "/api/run",
                {"image": "alpine:latest", "name": "c1", "port": "18080:80", "cmd": "sh -c id"},
            )
            self.assertEqual(st, 200, data)
            called_argv = mock_run.call_args[0][0]
            self.assertEqual(called_argv, ["run", "-d", "--name", "c1", "-p", "18080:80", "--", "alpine:latest", "sh", "-c", "id"])

            # Issue #21: _STR_BODY_FIELDS rejects non-string field types cleanly with 400
            for bad_field in ({"name": 123}, {"image": ["alpine"]}, {"action": {"x": 1}}, {"cmd": ["id"]}):
                st, data = self._post("/api/run", bad_field)
                self.assertEqual(st, 400, (bad_field, data))
                self.assertFalse(data["ok"])

            # Issue #21: /api/swarm/deploy replicas "", bool, >16 and lb_port "0", bool
            st, data = self._post("/api/swarm/deploy", {"name": "svc1", "image": "alpine:latest", "replicas": "", "lb_port": "0"})
            self.assertEqual(st, 200, data)
            for bad_dep in (
                {"name": "svc1", "image": "alpine:latest", "replicas": True},
                {"name": "svc1", "image": "alpine:latest", "replicas": 17},
                {"name": "svc1", "image": "alpine:latest", "lb_port": True},
            ):
                st, data = self._post("/api/swarm/deploy", bad_dep)
                self.assertEqual(st, 400, (bad_dep, data))

    def test_issue21_escjs_recursion_and_oversize(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/")
        html = conn.getresponse().read().decode("utf-8")
        conn.close()
        self.assertIn("const escJs = s => escHtml(", html)

        if shutil.which("node"):
            js_check = (
                "const escHtml = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;')"
                ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;');\n"
                "const escJs = s => escHtml(String(s ?? '').replace(/\\\\/g,'\\\\\\\\').replace(/'/g,\"\\\\'\")"
                ".replace(/\"/g,'\\\\\"').replace(/</g,'\\\\x3c').replace(/>/g,'\\\\x3e')"
                ".replace(/\\r/g,'').replace(/\\n/g,' '));\n"
                "for (const p of [\"&#39;;alert(1);//\", \"a'\\\"\\\\\", \"</script>\"]) {\n"
                "  const attr = escJs(p);\n"
                "  if (attr.includes('\"')) throw new Error('unencoded quote in attr: ' + attr);\n"
                "  const decoded = attr.replace(/&quot;/g,'\"').replace(/&#39;/g,\"'\").replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&');\n"
                "  const out = eval(\"'\" + decoded + \"'\");\n"
                "  if (out !== p.replace(/</g,'\\x3c').replace(/>/g,'\\x3e')) throw new Error('mismatch: ' + out);\n"
                "}\n"
            )
            subprocess.check_call(["node", "-e", js_check])

        # Deeply nested JSON / RecursionError -> HTTP 400
        with mock.patch("json.loads", side_effect=RecursionError("maximum recursion depth exceeded")):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("POST", "/api/container/stop", body=b'{"name":"ok"}', headers={"Content-Type": "application/json", "Content-Length": "13"})
            r = conn.getresponse()
            r.read()
            conn.close()
            self.assertEqual(r.status, 400)

        # Oversized Content-Length > 1 MiB -> HTTP 413
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/api/pull", body=b"{}", headers={"Content-Length": str(1024 * 1024 + 1)})
        r = conn.getresponse()
        r.read()
        conn.close()
        self.assertEqual(r.status, 413)


if __name__ == "__main__":
    unittest.main()
