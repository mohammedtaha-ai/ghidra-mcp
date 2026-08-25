import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

sys.path.insert(0, "bridge/src")

from ghidra_mcp.server import BridgeConfig, GhidraClient, GhidraError


class Handler(BaseHTTPRequestHandler):
    received_authorization = None

    def do_GET(self):
        if self.path == "/api/v1/health":
            self.send_json(200, {"ok": True})
        elif self.path == "/api/v1/error":
            self.send_json(200, {"error": "no active program"})
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        type(self).received_authorization = self.headers.get("Authorization")
        size = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(size))
        self.send_json(200, {"operation": self.path.rsplit("/", 1)[-1], "payload": payload})

    def send_json(self, status, document):
        encoded = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_):
        pass


def server():
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def client_for(httpd, token=None):
    url = f"http://127.0.0.1:{httpd.server_port}/api/v1"
    return GhidraClient(BridgeConfig(url, token=token))


def test_health_and_operation():
    httpd = server()
    try:
        client = client_for(httpd)
        assert client.request("GET", "health")["ok"] is True
        result = client.call("rename", address="1000", name="entry")
        assert result["operation"] == "rename"
        assert result["payload"]["name"] == "entry"
    finally:
        httpd.shutdown()


def test_forwards_optional_bearer_token():
    httpd = server()
    try:
        client_for(httpd, token="test-token").call("program_info")
        assert Handler.received_authorization == "Bearer test-token"
    finally:
        httpd.shutdown()


def test_extension_error_envelope_is_raised():
    httpd = server()
    try:
        with pytest.raises(GhidraError, match="no active program"):
            client_for(httpd).request("GET", "error")
    finally:
        httpd.shutdown()


def test_unreachable_server_has_actionable_error():
    client = GhidraClient(BridgeConfig("http://127.0.0.1:1/api/v1", timeout=0.2))
    with pytest.raises(GhidraError, match="Cannot reach Ghidra"):
        client.request("GET", "health")
