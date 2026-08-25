"""MCP bridge for the Ghidra local extension.

The bridge deliberately contains no Ghidra API calls. It translates typed MCP
requests into the versioned HTTP contract exposed by the Java extension.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from mcp.server import MCPServer


@dataclass(frozen=True)
class BridgeConfig:
    base_url: str = os.getenv("GHIDRA_URL", "http://127.0.0.1:8080/api/v1")
    token: str | None = os.getenv("GHIDRA_TOKEN") or None
    timeout: float = float(os.getenv("GHIDRA_TIMEOUT", "30"))


class GhidraError(RuntimeError):
    """A structured error returned by the Ghidra extension or bridge."""


class GhidraClient:
    def __init__(self, config: BridgeConfig | None = None) -> None:
        self.config = config or BridgeConfig()

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = self.config.base_url.rstrip("/") + "/" + path.lstrip("/")
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise GhidraError(f"Ghidra HTTP {exc.code}: {detail[:1000]}") from exc
        except urllib.error.URLError as exc:
            raise GhidraError(f"Cannot reach Ghidra at {url}: {exc.reason}") from exc
        try:
            document = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise GhidraError("Ghidra returned invalid JSON") from exc
        if isinstance(document, dict) and document.get("error"):
            raise GhidraError(str(document["error"]))
        return document

    def call(self, operation: str, **kwargs: Any) -> Any:
        return self.request("POST", f"operations/{operation}", kwargs)


def build_server(client: GhidraClient | None = None) -> MCPServer:
    ghidra = client or GhidraClient()
    mcp = MCPServer("Ghidra MCP")

    @mcp.tool()
    def ghidra_health() -> dict[str, Any]:
        """Check whether the Ghidra extension is reachable and ready."""
        return ghidra.request("GET", "health")

    @mcp.tool()
    def ghidra_program_info() -> dict[str, Any]:
        """Return metadata for the active program in Ghidra."""
        return ghidra.call("program_info")

    @mcp.tool()
    def ghidra_list_functions(limit: int = 100, offset: int = 0) -> dict[str, Any]:
        """List defined functions, including entry addresses and names."""
        return ghidra.call("list_functions", limit=limit, offset=offset)

    @mcp.tool()
    def ghidra_get_function(address: str) -> dict[str, Any]:
        """Return details for the function containing or starting at an address."""
        return ghidra.call("get_function", address=address)

    @mcp.tool()
    def ghidra_decompile(address: str, timeout_seconds: int = 30) -> dict[str, Any]:
        """Decompile a function into C-like pseudocode."""
        return ghidra.call("decompile", address=address, timeout_seconds=timeout_seconds)

    @mcp.tool()
    def ghidra_disassemble(address: str, lines: int = 40) -> dict[str, Any]:
        """Disassemble instructions beginning at an address."""
        return ghidra.call("disassemble", address=address, lines=lines)

    @mcp.tool()
    def ghidra_list_symbols(limit: int = 100, offset: int = 0) -> dict[str, Any]:
        """List symbols in the active program."""
        return ghidra.call("list_symbols", limit=limit, offset=offset)

    @mcp.tool()
    def ghidra_list_imports(limit: int = 100) -> dict[str, Any]:
        """List imported functions and symbols."""
        return ghidra.call("list_imports", limit=limit)

    @mcp.tool()
    def ghidra_list_exports(limit: int = 100) -> dict[str, Any]:
        """List exported functions and symbols."""
        return ghidra.call("list_exports", limit=limit)

    @mcp.tool()
    def ghidra_search_strings(query: str, limit: int = 100) -> dict[str, Any]:
        """Search defined strings by case-insensitive text."""
        return ghidra.call("search_strings", query=query, limit=limit)

    @mcp.tool()
    def ghidra_get_xrefs_to(address: str, limit: int = 100) -> dict[str, Any]:
        """List references targeting an address."""
        return ghidra.call("xrefs_to", address=address, limit=limit)

    @mcp.tool()
    def ghidra_get_xrefs_from(address: str, limit: int = 100) -> dict[str, Any]:
        """List references originating at an address."""
        return ghidra.call("xrefs_from", address=address, limit=limit)

    @mcp.tool()
    def ghidra_rename(address: str, name: str) -> dict[str, Any]:
        """Rename the function or symbol at an address in an atomic transaction."""
        return ghidra.call("rename", address=address, name=name)

    @mcp.tool()
    def ghidra_set_comment(address: str, comment: str, plate: bool = False) -> dict[str, Any]:
        """Set a repeatable or plate comment at an address."""
        return ghidra.call("set_comment", address=address, comment=comment, plate=plate)

    @mcp.tool()
    def ghidra_search_memory(pattern: str, limit: int = 100) -> dict[str, Any]:
        """Search program memory for a hexadecimal byte pattern with ?? wildcards."""
        return ghidra.call("search_memory", pattern=pattern, limit=limit)

    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Ghidra MCP bridge")
    parser.add_argument("--transport", choices=("stdio", "streamable-http"), default="stdio")
    args = parser.parse_args()
    server = build_server()
    if args.transport == "stdio":
        server.run(transport="stdio")
    else:
        server.run(transport="streamable-http")


if __name__ == "__main__":
    main()
