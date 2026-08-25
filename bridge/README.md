# Ghidra MCP Bridge

This package exposes the Ghidra extension's versioned local HTTP API through the official Model Context Protocol Python SDK.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
ghidra-mcp --transport stdio
```

Configure the extension URL with `GHIDRA_URL`, the optional bearer token with `GHIDRA_TOKEN`, and the request timeout with `GHIDRA_TIMEOUT`. Stdio is the default transport for desktop and CLI MCP clients; `--transport streamable-http` is available for clients that connect over HTTP.
