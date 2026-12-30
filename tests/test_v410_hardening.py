#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
#
# Regression tests for v4.1.0 security hardening:
# - V9: vrun_ui.py fail-closed non-loopback auth guard + constant-time token enforcement
# - Default -p HOST:GUEST loopback binding (parse_publish_spec)
# - vwake --health-path HTTP readiness check
import gzip
import hashlib
import http.client
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import vrootd  # noqa: E402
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


class ControlPlaneHardeningTests(unittest.TestCase):
    def test_vrun_ui_blocks_cors_simple_requests_cross_origin_and_dns_rebinding(self):
        prev_tok = vrun_ui.UI_TOKEN
        vrun_ui.UI_TOKEN = ""
        srv = vrun_ui.ThreadingHTTPServer(("127.0.0.1", 0), vrun_ui.UIHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(vrun_ui, "run_vrun") as mock_run:
                mock_run.return_value = (0, "ok")

                def raw_req(method: str, path: str, body: bytes | None, hdrs: dict[str, str]):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(method, path, body=body, headers=hdrs)
                    resp = conn.getresponse()
                    raw = resp.read()
                    res_hdrs = {k.lower(): v for k, v in resp.getheaders()}
                    conn.close()
                    return resp.status, raw, res_hdrs

                # 1. CORS simple requests / missing or non-JSON Content-Type on POST/PUT/DELETE -> 415
                payload = b'{"image":"alpine:latest"}'
                for bad_ct in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=abc", None):
                    hdrs = {"Host": f"127.0.0.1:{port}", "Content-Length": str(len(payload))}
                    if bad_ct is not None:
                        hdrs["Content-Type"] = bad_ct
                    for meth in ("POST", "PUT", "DELETE"):
                        st, _raw, _rh = raw_req(meth, "/api/run", payload, hdrs)
                        self.assertEqual(st, 415, (meth, bad_ct))

                # Valid JSON Content-Type on PUT/DELETE -> 405 (no mutation)
                for meth in ("PUT", "DELETE"):
                    st, _raw, _rh = raw_req(
                        meth,
                        "/api/run",
                        b"{}",
                        {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Content-Length": "2"},
                    )
                    self.assertEqual(st, 405, meth)

                # 2. Cross-origin / Sec-Fetch-Site / Referer -> 403
                bad_origin_cases = [
                    ("POST", "/api/swarm/stop", {"Origin": "http://evil.example"}),
                    ("POST", "/api/swarm/stop", {"Origin": "null"}),
                    ("POST", "/api/swarm/stop", {"Origin": "http://127.0.0.1:1"}),
                    ("POST", "/api/swarm/stop", {"Referer": "https://evil.example/csrf.html"}),
                    ("POST", "/api/swarm/stop", {"Sec-Fetch-Site": "cross-site"}),
                    ("POST", "/api/swarm/stop", {"Sec-Fetch-Site": "same-site"}),
                    ("GET", "/api/state", {"Origin": "http://evil.example"}),
                    ("GET", "/api/state", {"Sec-Fetch-Site": "cross-site"}),
                ]
                for meth, path, extra in bad_origin_cases:
                    hdrs = {"Host": f"127.0.0.1:{port}"}
                    if meth == "POST":
                        hdrs.update({"Content-Type": "application/json", "Content-Length": "2"})
                    hdrs.update(extra)
                    st, _raw, _rh = raw_req(meth, path, b"{}" if meth == "POST" else None, hdrs)
                    self.assertEqual(st, 403, (meth, path, extra))

                # 3. DNS rebinding (Host mismatch) -> 403
                for bad_host in (f"evil.example:{port}", "evil.example", f"192.168.1.50:{port}", f"127.0.0.1:{port + 1}"):
                    for meth, path in (("GET", "/"), ("POST", "/api/swarm/stop")):
                        hdrs = {"Host": bad_host}
                        if meth == "POST":
                            hdrs.update({"Content-Type": "application/json", "Content-Length": "2"})
                        st, _raw, _rh = raw_req(meth, path, b"{}" if meth == "POST" else None, hdrs)
                        self.assertEqual(st, 403, (meth, bad_host))

                mock_run.assert_not_called()

                # 4. Same-origin JSON POST & loopback Host variants succeed, with no ACAO header
                st, raw, rh = raw_req(
                    "POST",
                    "/api/swarm/stop",
                    b"{}",
                    {
                        "Host": f"localhost:{port}",
                        "Origin": f"http://localhost:{port}",
                        "Sec-Fetch-Site": "same-origin",
                        "Content-Type": "application/json",
                        "Content-Length": "2",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw.decode())["ok"])
                self.assertNotIn("access-control-allow-origin", rh)
                mock_run.assert_called_once_with(["swarm", "leave"])

                st_v6, _raw_v6, rh_v6 = raw_req(
                    "GET",
                    "/api/state",
                    None,
                    {"Host": f"[::1]:{port}", "Origin": f"http://[::1]:{port}"},
                )
                self.assertEqual(st_v6, 200)
                self.assertNotIn("access-control-allow-origin", rh_v6)
        finally:
            srv.shutdown()
            srv.server_close()
            vrun_ui.UI_TOKEN = prev_tok

    def test_vrootd_containers_create_strict_json_schema(self):
        td = Path(tempfile.mkdtemp(prefix="vs_"))
        cdir = td / "containers"
        sock_path = td / "d.sock"
        if len(sock_path.as_posix().encode("utf-8")) >= 100:
            for base in (Path(tempfile.gettempdir()), *td.parents, Path("/tmp")):
                if base.is_dir() and os.access(base, os.W_OK | os.X_OK):
                    cand = base / f"s{os.getpid()}.s"
                    if len(cand.as_posix().encode("utf-8")) < 100:
                        sock_path = cand
                        break
        sock_path.unlink(missing_ok=True)
        old_u = os.umask(0o077)
        try:
            dsrv = vrootd.ThreadingUnixHTTPServer(str(sock_path), vrootd.DockerAPIHandler)
        finally:
            os.umask(old_u)
        threading.Thread(target=dsrv.serve_forever, daemon=True).start()

        def post_create(query: str, payload: dict) -> tuple[int, dict]:
            body = json.dumps(payload).encode("utf-8")
            cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cs.settimeout(5)
            cs.connect(str(sock_path))
            req = (
                f"POST /containers/create{query} HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            cs.sendall(req)
            resp = b""
            while True:
                chunk = cs.recv(4096)
                if not chunk:
                    break
                resp += chunk
            cs.close()
            head, _, rbody = resp.partition(b"\r\n\r\n")
            status = int(head.splitlines()[0].split()[1])
            return status, json.loads(rbody.decode("utf-8"))

        try:
            with mock.patch.object(vrootd, "CONTAINERS_DIR", cdir):
                invalid_payloads = [
                    {"Image": "alpine:latest", "Cmd": "sh"},
                    {"Image": "alpine:latest", "Cmd": [123]},
                    {"Image": "alpine:latest", "Cmd": ["sh\x00id"]},
                    {"Image": "alpine:latest", "WorkingDir": 123},
                    {"Image": "alpine:latest", "WorkingDir": "/app\x00x"},
                    {"Image": "alpine:latest", "Env": "FOO=bar"},
                    {"Image": "alpine:latest", "HostConfig": "bad"},
                    {"Image": "alpine:latest", "HostConfig": []},
                    {"Image": "alpine:latest", "HostConfig": {"PortBindings": "80/tcp"}},
                    {"Image": "alpine:latest", "HostConfig": {"PortBindings": {"80/tcp": "8080"}}},
                    {"Image": "alpine:latest", "HostConfig": {"PortBindings": {"80/tcp": ["8080"]}}},
                    {"Image": "alpine:latest", "HostConfig": {"PortBindings": {"80/tcp": [{"HostPort": True}]}}},
                    {"Image": "alpine:latest", "HostConfig": {"Binds": "/a:/b"}},
                    {"Image": "alpine:latest", "Labels": {"k": 123}},
                ]
                for idx, bad in enumerate(invalid_payloads):
                    st, res = post_create(f"?name=bad-{idx}", bad)
                    self.assertEqual(st, 400, (bad, res))
                    self.assertFalse((cdir / f"bad-{idx}").exists())

                st, res = post_create(
                    "?name=good-c1",
                    {
                        "Image": "alpine:latest",
                        "Cmd": ["sh", "-c", "id"],
                        "WorkingDir": "/app",
                        "Env": ["A=1"],
                        "HostConfig": {
                            "PortBindings": {"80/tcp": [{"HostPort": "18080"}]},
                            "Binds": ["/tmp/in:/in:ro"],
                        },
                        "Labels": {"env": "prod"},
                    },
                )
                self.assertEqual(st, 201, res)
                saved = json.loads((cdir / "good-c1" / "state.json").read_text())
                self.assertEqual(saved["cmd"], ["sh", "-c", "id"])
                self.assertEqual(saved["workdir"], "/app")
                self.assertEqual(saved["ports"], ["18080:80"])
                self.assertEqual(saved["env"], {"A": "1"})
        finally:
            dsrv.shutdown()
            dsrv.server_close()
            sock_path.unlink(missing_ok=True)
            shutil.rmtree(td, ignore_errors=True)


class OciDigestTraversalHardeningTests(unittest.TestCase):
    def test_validate_oci_digest_strict_format(self):
        good = "sha256:" + ("a" * 64)
        self.assertEqual(vrun._validate_oci_digest(good), good)
        bad_values = [
            good + "\n",
            " " + good,
            good + " ",
            "sha256:" + ("A" * 64),
            "sha256:" + ("a" * 63),
            "sha256:" + ("a" * 65),
            "sha512:" + ("a" * 128),
            "latest",
            "../victim",
            "../../../dir/prefix:" + ("a" * 64),
            good + "\x00",
            "",
            None,
            123,
            {},
            [],
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    vrun._validate_oci_digest(bad)

    def test_download_blob_rejects_traversal_and_symlink_before_fs_touch(self):
        td = Path(tempfile.mkdtemp(prefix="vroot-oci-dl-"))
        blobs = td / "blobs"
        blobs.mkdir()
        victim = td / "victim"
        victim.write_bytes(b"keep-me-intact")
        victim_sha = hashlib.sha256(b"keep-me-intact").hexdigest()
        try:
            with mock.patch.object(vrun, "BLOBS_DIR", blobs), mock.patch.object(
                vrun._SAFE_URL_OPENER, "open"
            ) as mock_open:
                with self.assertRaises(ValueError):
                    vrun.download_blob("library/alpine", f"sha256:{victim_sha}", "", blobs / "../victim")

                tricky = f"../prefix:{victim_sha}"
                with self.assertRaises(ValueError):
                    vrun.download_blob("library/alpine", tricky, "", blobs / tricky.replace(":", "_"))

                with self.assertRaises(ValueError):
                    vrun.download_blob(
                        "library/alpine",
                        f"../../../dir/prefix:{victim_sha}",
                        "",
                        blobs / f"sha256_{victim_sha}",
                    )

                with self.assertRaises(ValueError):
                    vrun.download_blob(
                        "library/alpine",
                        f"sha256:{victim_sha}\n",
                        "",
                        blobs / f"sha256_{victim_sha}",
                    )

                with self.assertRaises(ValueError):
                    vrun.download_blob("library/alpine", f"sha256:{victim_sha}", "", td / "outside")

                sym = blobs / f"sha256_{victim_sha}"
                sym.symlink_to(victim)
                with self.assertRaises(ValueError):
                    vrun.download_blob("library/alpine", f"sha256:{victim_sha}", "", sym)

                self.assertEqual(victim.read_bytes(), b"keep-me-intact")
                mock_open.assert_not_called()
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_pull_image_rejects_config_and_layer_digest_traversal(self):
        td = Path(tempfile.mkdtemp(prefix="vroot-oci-pull-bad-"))
        imgs = td / "images"
        blobs = td / "blobs"
        imgs.mkdir()
        blobs.mkdir()
        victim = td / "outside_victim"
        victim.write_bytes(b"victim-intact")
        victim_sha = hashlib.sha256(b"victim-intact").hexdigest()
        valid_cfg = json.dumps({"config": {}}).encode("utf-8")
        valid_cfg_digest = "sha256:" + hashlib.sha256(valid_cfg).hexdigest()
        bad_manifests = [
            {"config": {"digest": "../outside_victim"}, "layers": []},
            {"config": {"digest": f"../../../dir/prefix:{victim_sha}"}, "layers": []},
            {"config": {"digest": f"sha256:{victim_sha}\n"}, "layers": []},
            {"config": "not-a-dict", "layers": []},
            {
                "config": {"digest": valid_cfg_digest},
                "layers": "not-a-list",
            },
            {
                "config": {"digest": valid_cfg_digest},
                "layers": [{"digest": f"../../../dir/prefix:{victim_sha}", "size": 14}],
            },
        ]
        try:
            with mock.patch.object(vrun, "IMAGES_DIR", imgs), mock.patch.object(
                vrun, "BLOBS_DIR", blobs
            ), mock.patch.object(vrun, "_registry_auth_header", return_value=""), mock.patch.object(
                vrun._SAFE_URL_OPENER, "open"
            ) as mock_open:
                # For the final case, avoid touching network on valid config by checking failure before layers,
                # or verify _SAFE_URL_OPENER isn't called when config fails / fake valid config cache exists.
                cfg_blob = blobs / valid_cfg_digest.replace(":", "_")
                cfg_blob.write_bytes(valid_cfg)
                for mf in bad_manifests:
                    raw = json.dumps(mf).encode("utf-8")
                    with mock.patch.object(vrun, "http_bytes", return_value=raw):
                        with self.assertRaises(ValueError):
                            vrun.pull_image("example.test/app:v1")
                self.assertEqual(victim.read_bytes(), b"victim-intact")
                mock_open.assert_not_called()
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_pull_image_rejects_bad_child_manifest_digest_before_http(self):
        td = Path(tempfile.mkdtemp(prefix="vroot-oci-child-"))
        imgs = td / "images"
        blobs = td / "blobs"
        imgs.mkdir()
        blobs.mkdir()
        bad_digests = [
            "latest",
            "../../evil",
            f"sha256:{'a' * 64}\n",
            123,
        ]
        try:
            with mock.patch.object(vrun, "IMAGES_DIR", imgs), mock.patch.object(
                vrun, "BLOBS_DIR", blobs
            ), mock.patch.object(vrun, "_registry_auth_header", return_value=""):
                for bad in bad_digests:
                    raw_index = json.dumps({
                        "manifests": [
                            {"platform": {"os": "linux", "architecture": "arm64"}, "digest": bad}
                        ]
                    }).encode("utf-8")
                    with mock.patch.object(vrun, "http_bytes", return_value=raw_index) as mock_http:
                        with self.assertRaises(ValueError):
                            vrun.pull_image("example.test/app:v1")
                        self.assertEqual(mock_http.call_count, 1)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_pull_image_valid_sha256_end_to_end_mock(self):
        td = Path(tempfile.mkdtemp(prefix="vroot-oci-ok-"))
        imgs = td / "images"
        blobs = td / "blobs"
        imgs.mkdir()
        blobs.mkdir()

        layer_buf = io.BytesIO()
        with tarfile.open(fileobj=layer_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("etc/hello.txt")
            payload = b"hello-vroot\n"
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        layer_bytes = layer_buf.getvalue()
        layer_digest = "sha256:" + hashlib.sha256(layer_bytes).hexdigest()

        cfg_bytes = json.dumps({"config": {"Cmd": ["/bin/sh"]}}).encode("utf-8")
        cfg_digest = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()

        child_bytes = json.dumps({
            "config": {"digest": cfg_digest, "size": len(cfg_bytes)},
            "layers": [{"digest": layer_digest, "size": len(layer_bytes)}],
        }).encode("utf-8")
        child_digest = "sha256:" + hashlib.sha256(child_bytes).hexdigest()

        index_bytes = json.dumps({
            "manifests": [
                {"platform": {"os": "linux", "architecture": "arm64"}, "digest": child_digest}
            ]
        }).encode("utf-8")

        def fake_http_bytes(url, headers=None, timeout=30):
            if url.endswith("/manifests/v1"):
                return index_bytes
            if url.endswith(f"/manifests/{child_digest}"):
                return child_bytes
            raise AssertionError(f"Unexpected http_bytes URL: {url}")

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self.close()
                return False

        def fake_open(req, timeout=120):
            if req.full_url.endswith(f"/blobs/{cfg_digest}"):
                return _Resp(cfg_bytes)
            if req.full_url.endswith(f"/blobs/{layer_digest}"):
                return _Resp(layer_bytes)
            raise AssertionError(f"Unexpected blob URL: {req.full_url}")

        try:
            with mock.patch.object(vrun, "IMAGES_DIR", imgs), mock.patch.object(
                vrun, "BLOBS_DIR", blobs
            ), mock.patch.object(vrun, "_registry_auth_header", return_value=""), mock.patch.object(
                vrun, "http_bytes", side_effect=fake_http_bytes
            ), mock.patch.object(vrun._SAFE_URL_OPENER, "open", side_effect=fake_open):
                img_dir, meta = vrun.pull_image("example.test/app:v1")

            self.assertTrue((img_dir / "meta.json").is_file())
            self.assertEqual((img_dir / "rootfs" / "etc" / "hello.txt").read_bytes(), b"hello-vroot\n")
            self.assertEqual(meta["config"], {"Cmd": ["/bin/sh"]})
            cfg_blob = blobs / cfg_digest.replace(":", "_")
            layer_blob = blobs / layer_digest.replace(":", "_")
            self.assertTrue(cfg_blob.is_file() and not cfg_blob.is_symlink())
            self.assertTrue(layer_blob.is_file() and not layer_blob.is_symlink())
            self.assertEqual([p.name for p in blobs.iterdir() if ".tmp." in p.name], [])
        finally:
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
