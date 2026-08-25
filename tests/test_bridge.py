import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

sys.path.insert(0, "bridge/src")

from ghidra_mcp.server import BridgeConfig, GhidraClient, GhidraError


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/v1/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(size))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"operation": self.path.rsplit("/", 1)[-1], "payload": payload}).encode())

    def log_message(self, *_):
        pass


def server():
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def test_health_and_operation():
    httpd = server()
    try:
        client = GhidraClient(BridgeConfig(f"http://127.0.0.1:{httpd.server_port}/api/v1"))
        assert client.request("GET", "health")["ok"] is True
        result = client.call("rename", address="1000", name="entry")
        assert result["operation"] == "rename"
        assert result["payload"]["name"] == "entry"
    finally:
        httpd.shutdown()


def test_unreachable_server_has_actionable_error():
    client = GhidraClient(BridgeConfig("http://127.0.0.1:1/api/v1", timeout=0.2))
    try:
        client.request("GET", "health")
    except GhidraError as exc:
        assert "Cannot reach Ghidra" in str(exc)
    else:
        raise AssertionError("expected GhidraError")
