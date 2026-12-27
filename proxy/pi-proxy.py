#!/usr/bin/env -S python3 -I
# SPDX-License-Identifier: MIT
"""Localhost credential-injecting reverse proxy for sandboxed Pi runs: the only network the sandbox has.

Seatbelt can only filter outbound TCP by "localhost" or "*", not by host name, so the sandbox may reach just
this proxy's port. The proxy forwards to one configured upstream base URL, and only for an allow-list of
paths (by default the OpenAI-style inference paths). It injects the upstream credential itself, so the real
API key or token never enters the sandbox: Pi authenticates to the proxy with a per-run nonce read from stdin.

The credential comes from a token command you configure (for example a script that reads your OS keychain or
password manager and prints a token). The command runs outside the sandbox with only PATH and HOME set; the
first line of its stdout is the credential. It is cached for token_ttl_seconds. Nothing secret is logged:
one line per request (method, path, status, bytes, seconds).

Config (JSON, --config):
  {
    "upstream": "https://llm.example.com/v1",           required; https only
    "token_command": ["/path/to/print-token", "arg"],    required; argv list, no shell
    "token_ttl_seconds": 300,                            optional
    "auth_header": "Authorization",                      optional
    "auth_scheme": "Bearer",                             optional; "" sends the bare token
    "allowed_paths": "^/(chat/completions|...)(\\?.*)?$"  optional regex, matched against the request path
  }
"""
from __future__ import annotations

import argparse
import hmac
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_ALLOWED_PATHS = r"^/(chat/completions|completions|models|responses|embeddings)(\?[^#]*)?$"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers",
       "transfer-encoding", "upgrade", "host", "authorization", "content-length", "accept-encoding"}
MAX_BODY = 64 * 1024 * 1024


class Token:
    """Runs the token command on demand and caches its output for ttl seconds."""

    def __init__(self, argv: list[str], ttl: float):
        self.argv, self.ttl, self.value, self.at, self.lock = argv, ttl, None, 0.0, threading.Lock()

    def get(self) -> str:
        with self.lock:
            if self.value and time.time() - self.at < self.ttl:
                return self.value
            r = subprocess.run(self.argv, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "")},
                               capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            tok = (r.stdout.strip().splitlines() or [""])[0].strip()
            if r.returncode != 0 or not tok:
                raise RuntimeError("token command failed: " + (r.stderr.strip().splitlines() or ["(no message)"])[-1][:200])
            self.value, self.at = tok, time.time()
            return tok


def load_config(path: str, allow_insecure_loopback: bool = False) -> dict:
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    up = urllib.parse.urlsplit(str(cfg.get("upstream", "")))
    loopback = up.hostname in ("127.0.0.1", "localhost", "::1")
    if not up.hostname or not (up.scheme == "https" or (allow_insecure_loopback and up.scheme == "http" and loopback)):
        raise ValueError("upstream must be an https URL")
    argv = cfg.get("token_command")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("token_command must be a non-empty list of strings (argv, no shell)")
    return {
        "upstream": up,
        "token_command": argv,
        "token_ttl_seconds": float(cfg.get("token_ttl_seconds", 300)),
        "auth_header": str(cfg.get("auth_header", "Authorization")),
        "auth_scheme": str(cfg.get("auth_scheme", "Bearer")),
        "allowed_paths": re.compile(str(cfg.get("allowed_paths", DEFAULT_ALLOWED_PATHS))),
    }


def make_handler(cfg: dict, nonce: str, token: Token, log):
    up = cfg["upstream"]
    base_path = up.path.rstrip("/")
    allowed = cfg["allowed_paths"]
    hdr, scheme = cfg["auth_header"], cfg["auth_scheme"]
    hop = HOP | {hdr.lower()}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "pi-proxy"

        def log_message(self, *a):  # silence default stderr logging
            pass

        def _deny(self, code, msg):
            body = json.dumps({"error": {"message": f"pi-proxy: {msg}"}}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            log(f"{self.command} {self.path[:80]} -> {code} ({msg})")

        def _body(self):
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                out = b""
                while True:
                    n = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if n == 0:
                        self.rfile.readline()
                        return out
                    out += self.rfile.read(n)
                    self.rfile.readline()
                    if len(out) > MAX_BODY:
                        raise ValueError("request too large")
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("request too large")
            return self.rfile.read(n) if n else b""

        def _forward(self):
            t0 = time.time()
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth.encode(), f"Bearer {nonce}".encode()):
                return self._deny(401, "missing or wrong run credential")
            if not allowed.match(self.path):
                return self._deny(403, "path not allowed")
            try:
                body = self._body()
            except Exception as e:  # noqa: BLE001
                return self._deny(400, f"bad request body ({type(e).__name__})")
            try:
                secret = token.get()
            except Exception as e:  # noqa: BLE001
                return self._deny(502, str(e))
            headers = {k: v for k, v in self.headers.items() if k.lower() not in hop}
            headers.update({hdr: f"{scheme} {secret}" if scheme else secret, "Host": up.netloc,
                            "Content-Length": str(len(body)), "Accept-Encoding": "identity"})
            if up.scheme == "https":
                conn = http.client.HTTPSConnection(up.hostname, up.port or 443, timeout=900, context=ssl.create_default_context())
            else:  # loopback only, for tests (see --allow-insecure-loopback-upstream)
                conn = http.client.HTTPConnection(up.hostname, up.port or 80, timeout=900)
            try:
                conn.request(self.command, base_path + self.path, body=body, headers=headers)
                resp = conn.getresponse()
            except Exception as e:  # noqa: BLE001
                conn.close()
                return self._deny(502, f"upstream unreachable ({type(e).__name__})")
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP and k.lower() != "content-encoding":
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            total = 0
            try:
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                conn.close()
            log(f"{self.command} {self.path[:80]} -> {resp.status} {total}B {time.time() - t0:.1f}s")

        do_POST = do_GET = _forward

        def do_CONNECT(self):
            self._deny(405, "method not supported")

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_CONNECT

    return H


def serve(cfg: dict, nonce: str, log, port: int = 0) -> ThreadingHTTPServer:
    token = Token(cfg["token_command"], cfg["token_ttl_seconds"])
    token.get()  # fail fast before Pi starts
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(cfg, nonce, token, log))
    srv.daemon_threads = True
    return srv


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", required=True)
    ap.add_argument("--ready", required=True, help="file to write the bound port to")
    ap.add_argument("--log", required=True)
    ap.add_argument("--parent", type=int, default=0, help="exit when this pid is gone")
    ap.add_argument("--allow-insecure-loopback-upstream", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    nonce = sys.stdin.readline().strip()
    if len(nonce) < 32:
        sys.exit("pi-proxy: nonce on stdin is missing or too short")
    try:
        cfg = load_config(a.config, a.allow_insecure_loopback_upstream)
    except (OSError, ValueError, re.error) as e:
        sys.exit(f"pi-proxy: bad config: {e}")
    lf = open(a.log, "a", buffering=1)
    lock = threading.Lock()

    def log(msg):
        with lock:
            lf.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + msg + "\n")

    try:
        srv = serve(cfg, nonce, log)
    except Exception as e:  # noqa: BLE001
        log(f"startup: {e}")
        sys.exit(f"pi-proxy: {e}")
    tmp = a.ready + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(srv.server_address[1]))
    os.replace(tmp, a.ready)
    log(f"listening on 127.0.0.1:{srv.server_address[1]} for {cfg['upstream'].hostname}")
    if a.parent:
        def watch():
            while True:
                time.sleep(5)
                try:
                    os.kill(a.parent, 0)
                except OSError:
                    log("parent gone; exiting")
                    os._exit(0)
        threading.Thread(target=watch, daemon=True).start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
