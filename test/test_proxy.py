# SPDX-License-Identifier: MIT
"""Offline tests for proxy/pi-proxy.py: a fake upstream on 127.0.0.1, a fake token command, no network."""
import http.client
import importlib.util
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pi_proxy", ROOT / "proxy" / "pi-proxy.py")
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)

NONCE = "n" * 64
SECRET = "upstream-test-credential"


class Upstream(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        Upstream.seen.append({"path": self.path, "auth": self.headers.get("Authorization"), "host": self.headers.get("Host"), "body": body})
        out = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        tok = d / "print-token"
        tok.write_text(f"#!/bin/sh\necho {SECRET}\n")
        tok.chmod(tok.stat().st_mode | stat.S_IXUSR)
        cls.cfg_file = d / "config.json"
        cls.cfg_file.write_text(json.dumps({"upstream": f"http://127.0.0.1:{cls.up.server_address[1]}/v1", "token_command": [str(tok)]}))
        cls.logs = []
        cfg = proxy.load_config(str(cls.cfg_file), allow_insecure_loopback=True)
        cls.srv = proxy.serve(cfg, NONCE, cls.logs.append)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.up.shutdown()
        cls.tmp.cleanup()

    def req(self, path, auth=f"Bearer {NONCE}", method="POST", body=b'{"model":"m"}'):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        h = {"Content-Type": "application/json"}
        if auth is not None:
            h["Authorization"] = auth
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def test_forwards_with_injected_credential(self):
        Upstream.seen.clear()
        status, data = self.req("/chat/completions")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"ok": True})
        s = Upstream.seen[-1]
        self.assertEqual(s["path"], "/v1/chat/completions")
        self.assertEqual(s["auth"], f"Bearer {SECRET}")
        self.assertEqual(s["body"], b'{"model":"m"}')

    def test_wrong_or_missing_nonce(self):
        self.assertEqual(self.req("/chat/completions", auth="Bearer wrong")[0], 401)
        self.assertEqual(self.req("/chat/completions", auth=None)[0], 401)
        self.assertEqual(self.req("/chat/completions", auth=f"Bearer {SECRET}")[0], 401)

    def test_path_allow_list(self):
        for p in ("/admin", "/../chat/completions", "/chat/completions/../../x", "//evil.example/chat/completions"):
            self.assertEqual(self.req(p)[0], 403, p)

    def test_methods_refused(self):
        self.assertEqual(self.req("/chat/completions", method="PUT")[0], 405)
        self.assertEqual(self.req("/chat/completions", method="DELETE")[0], 405)

    def test_secret_never_logged(self):
        self.req("/chat/completions")
        self.req("/nope")
        self.assertTrue(self.logs)
        self.assertFalse(any(SECRET in line or NONCE in line for line in self.logs))


class ConfigTest(unittest.TestCase):
    def write(self, obj):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(obj, f)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_https_required(self):
        with self.assertRaises(ValueError):
            proxy.load_config(self.write({"upstream": "http://llm.example.com/v1", "token_command": ["x"]}))
        with self.assertRaises(ValueError):  # loopback http only with the test flag
            proxy.load_config(self.write({"upstream": "http://127.0.0.1:9/v1", "token_command": ["x"]}))
        with self.assertRaises(ValueError):  # the test flag never allows a remote http host
            proxy.load_config(self.write({"upstream": "http://llm.example.com/v1", "token_command": ["x"]}), allow_insecure_loopback=True)
        c = proxy.load_config(self.write({"upstream": "https://llm.example.com/v1", "token_command": ["x"]}))
        self.assertEqual(c["upstream"].hostname, "llm.example.com")

    def test_token_command_must_be_argv(self):
        for bad in ("echo x", [], [""], [1]):
            with self.assertRaises(ValueError):
                proxy.load_config(self.write({"upstream": "https://llm.example.com", "token_command": bad}))

    def test_failing_token_command(self):
        t = proxy.Token([sys.executable, "-c", "import sys; sys.exit(3)"], 300)
        with self.assertRaises(RuntimeError):
            t.get()

    def test_token_cache(self):
        d = tempfile.mkdtemp()
        counter = Path(d) / "n"
        script = Path(d) / "t.py"
        script.write_text(f"import pathlib\np=pathlib.Path({str(counter)!r})\nn=int(p.read_text()) if p.exists() else 0\np.write_text(str(n+1))\nprint('tok', n)\n")
        t = proxy.Token([sys.executable, str(script)], 300)
        self.assertEqual(t.get(), "tok 0")
        self.assertEqual(t.get(), "tok 0")
        self.assertEqual(counter.read_text(), "1")


if __name__ == "__main__":
    unittest.main()
