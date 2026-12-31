"""Trusted fixed Nuclei HTTP fixture worker, launched only in its own namespace.

The worker accepts no targets, flags, templates, credentials or external
services. A direct host invocation is denied unless it can verify the isolated
network namespace from the launcher and an empty capability set.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import socket
from socketserver import TCPServer
import sys
import threading

if __package__:
    from .process import bounded_process
else:
    # The launcher mounts only the two trusted Python source files.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from process import bounded_process

WORKER_SCHEMA = "magi-nuclei-fixture-worker/1"
ENGINE_VERSION = "3.11.1"
# Exact official v3.11.1 Linux amd64 release binary (archive SHA verified
# separately during development); custom builds are intentionally unsupported.
ENGINE_SHA256 = "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251"
TEMPLATE_ID = "magi-synthetic-header-marker"
FIXTURE_PATH = "/magi-fixture"
MARKER = "magi-fixed-marker-v1"
FIXTURES = (("positive", 18781, True), ("negative", 18782, False))
TEMPLATE = b"""id: magi-synthetic-header-marker
info:
  name: MAGI synthetic response marker
  author: magi-sec
  severity: info
  description: Fixed synthetic loopback response marker, not a vulnerability or CVE.
http:
  - method: GET
    path:
      - "{{BaseURL}}/magi-fixture"
    redirects: false
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        name: fixture-marker
        part: header
        words:
          - "magi-fixed-marker-v1"
"""
TEMPLATE_SHA256 = hashlib.sha256(TEMPLATE).hexdigest()
VERSION_TIMEOUT = 8
VALIDATE_TIMEOUT = 10
SCAN_TIMEOUT = 25
WORKER_TIMEOUT = 60
PROBE_TIMEOUT = 8
# Binary, template and target files are fixed absolute sandbox paths.
BINARY = "/magi/nuclei"
TEMPLATE_PATH = "/work/fixture.yaml"
TARGET_FILE = "/work/targets.txt"


def verify_isolation(host_namespace: str) -> bool:
    if not re.fullmatch(r"net:\[[0-9]+\]", host_namespace):
        return False
    try:
        current = os.readlink("/proc/self/ns/net")
        if not re.fullmatch(r"net:\[[0-9]+\]", current) or current == host_namespace:
            return False
        if {name for _, name in socket.if_nameindex()} != {"lo"}:
            return False
        status = Path("/proc/self/status").read_text()
        caps = dict(re.findall(r"^(CapEff|CapPrm|CapAmb):\s*([0-9a-fA-F]+)$", status, re.MULTILINE))
        return set(caps) == {"CapEff", "CapPrm", "CapAmb"} and all(int(v, 16) == 0 for v in caps.values())
    except (OSError, ValueError):
        return False


def _argv() -> list[str]:
    return [
        BINARY, "-list", TARGET_FILE, "-templates", TEMPLATE_PATH, "-type", "http",
        "-jsonl", "-silent", "-no-color", "-omit-raw", "-omit-template",
        "-disable-update-check", "-no-interactsh", "-disable-redirects", "-no-httpx",
        "-no-stdin", "-disable-clustering", "-rate-limit", "1", "-bulk-size", "1",
        "-concurrency", "1", "-retries", "0", "-timeout", "4",
    ]


def _version_ok() -> bool:
    with Path(BINARY).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ENGINE_SHA256:
            return False
    result = bounded_process(
        [BINARY, "-version", "-disable-update-check", "-no-color"],
        stdin=b"", env=dict(os.environ), timeout=VERSION_TIMEOUT, merge_stderr=True,
    )
    return (result.error is None and result.returncode == 0
            and re.findall(rb"Nuclei Engine Version: v([0-9.]+)", result.stdout) == [ENGINE_VERSION.encode()])


def _validation_ok() -> bool:
    result = bounded_process(
        [BINARY, "-validate", "-templates", TEMPLATE_PATH, "-type", "http",
         "-disable-update-check", "-no-interactsh", "-no-stdin", "-no-color"],
        stdin=b"", env=dict(os.environ), timeout=VALIDATE_TIMEOUT,
    )
    return result.error is None and result.returncode == 0


class FixtureServer(HTTPServer):
    # handle_request() is called exactly once. The default HTTP/1.0 handler
    # closes the connection; no second admitted HTTP request per fixture.
    allow_reuse_address = False
    timeout = SCAN_TIMEOUT + 1

    def __init__(self, port: int, has_marker: bool):
        self.has_marker = has_marker
        self.accepted = False
        self.served = False
        super().__init__(("127.0.0.1", port), FixtureHandler)

    def server_bind(self):
        # HTTPServer normally performs getfqdn(); no DNS lookup is needed.
        TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(4)
        return connection, address

    def handle_error(self, request, client_address):
        # Never emit response, request details or traceback.
        pass


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        server = self.server
        self.close_connection = True
        if (server.accepted or self.path != FIXTURE_PATH
                or self.headers.get_all("Host") != [f"127.0.0.1:{server.server_port}"]
                or self.headers.get("Transfer-Encoding") is not None
                or self.headers.get_all("Content-Length") not in (None, ["0"])):
            self.send_error(400)
            return
        server.accepted = True
        body = b"synthetic fixture\n"
        self.send_response(200)
        if server.has_marker:
            self.send_header("X-Magi-Fixture", MARKER)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        server.served = True


def _serve_once(server: FixtureServer) -> None:
    try:
        server.handle_request()
    finally:
        server.server_close()


def _scan() -> dict:
    # Validate fixed template before opening any sockets.
    if not _version_ok():
        raise RuntimeError("unsupported engine")
    Path(TEMPLATE_PATH).write_bytes(TEMPLATE)
    if not _validation_ok():
        raise RuntimeError("invalid template")
    Path(TARGET_FILE).write_text(
        "".join(f"http://127.0.0.1:{port}\n" for _, port, _ in FIXTURES), encoding="ascii",
    )
    servers, threads = [], []
    try:
        for _, port, marker in FIXTURES:
            server = FixtureServer(port, marker)
            servers.append(server)
            thread = threading.Thread(target=_serve_once, args=(server,), daemon=True)
            thread.start()
            threads.append(thread)
        result = bounded_process(_argv(), stdin=b"", env=dict(os.environ), timeout=SCAN_TIMEOUT,
                                 max_output=64 * 1024)
        if result.error or result.returncode != 0:
            raise RuntimeError("bounded scanner failed")
        # Each expected request must have completed, including the negative
        # fixture. Socket closure also prevents extra admitted requests.
        for thread in threads:
            thread.join(timeout=1)
        if not all(server.served and server.accepted for server in servers) or any(t.is_alive() for t in threads):
            raise RuntimeError("missing fixture request")
        return {
            "schema_version": WORKER_SCHEMA, "network_isolated": True,
            "engine_version": ENGINE_VERSION, "engine_sha256": ENGINE_SHA256,
            "template_sha256": TEMPLATE_SHA256,
            "served": [{"case_id": ident, "requests": 1} for ident, _, _ in FIXTURES],
            "jsonl": result.stdout.decode("utf-8", errors="strict"),
        }
    finally:
        for server in servers:
            server.server_close()


def main() -> int:
    if (sys.version_info < (3, 11) or len(sys.argv) != 3
            or sys.argv[1] not in ("probe", "scan") or not verify_isolation(sys.argv[2])):
        return 2
    try:
        result = ({"schema_version": WORKER_SCHEMA, "network_isolated": True}
                  if sys.argv[1] == "probe" else _scan())
        print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
