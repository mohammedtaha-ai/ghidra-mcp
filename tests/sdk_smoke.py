import sys
sys.path.insert(0, "bridge/src")
from ghidra_mcp.server import BridgeConfig, GhidraClient, build_server

server = build_server(GhidraClient(BridgeConfig(base_url="http://127.0.0.1:1")))
print(type(server).__name__)
