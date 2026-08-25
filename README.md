# Ghidra MCP Server

A production-oriented bridge that lets MCP-compatible AI clients inspect and annotate an active Ghidra program. The project uses a **Ghidra Java extension** for in-process analysis and a **Python MCP bridge** for protocol interoperability.

> The bridge is designed for local analyst workstations. It binds to loopback by default and never exposes Ghidra APIs directly to an untrusted network.

## Architecture

```text
Claude Desktop / Claude Code / Codex / Cursor / any MCP client
                              |
                   Python MCP bridge (stdio)
                              |
             typed HTTP client + timeout + token
                              |
             GhidraMCP extension, 127.0.0.1:8080
                              |
                 active Ghidra Program / FlatAPI
```

The Java component is the only component that calls Ghidra APIs. Write operations use Ghidra transactions and commit only when the operation completes successfully. The Python component exposes typed MCP tools and normalizes transport errors into actionable messages.

## Repository layout

| Path | Purpose |
| --- | --- |
| `bridge/` | Python package implementing stdio and Streamable HTTP MCP entry points |
| `ghidra-extension/` | Java extension source and packaging metadata |
| `tests/` | Bridge contract and SDK smoke tests |
| `RESEARCH.md` | Comparative research and architecture decision |

## Installation

### Build the Ghidra extension

The extension is built against an **installed Ghidra distribution**, not a source checkout. It was compiled successfully against Ghidra 12.1.3 with Java 21. Set `GHIDRA_INSTALL_DIR` to the directory that contains `support/buildExtension.gradle`, then run the Gradle wrapper or a Gradle version supported by that Ghidra release:

```bash
cd ghidra-extension
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.1.3_PUBLIC
/path/to/gradle/bin/gradle clean buildExtension
```

The generated archive is placed under `ghidra-extension/dist/`. Install it through Ghidra's **Extension Manager**, restart Ghidra if requested, and enable **Ghidra MCP** for the active tool.

The plugin starts a local server on `127.0.0.1:8080`. Set the JVM property `-Dghidra.mcp.port=PORT` if another port is needed. An optional bearer token can be enforced with `-Dghidra.mcp.token=SECRET`; use the same value in `GHIDRA_TOKEN` for the bridge.

### Install the Python bridge

```bash
cd bridge
python -m venv .venv
. .venv/bin/activate
pip install -e .
```

The package requires Python 3.10+ and the official `mcp` SDK. Configure the endpoint and timeout; configure `GHIDRA_TOKEN` only when the extension was started with `ghidra.mcp.token`:

```bash
export GHIDRA_URL=http://127.0.0.1:8080/api/v1
export GHIDRA_TIMEOUT=30
export GHIDRA_TOKEN=SECRET  # optional; must match ghidra.mcp.token
```

## MCP client configuration

### Claude Desktop

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "/absolute/path/to/bridge/.venv/bin/ghidra-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "GHIDRA_URL": "http://127.0.0.1:8080/api/v1"
      }
    }
  }
}
```

### Claude Code, Codex, and Cursor

Register the same executable as a stdio MCP server in the client's MCP settings. The command is `ghidra-mcp`, the argument is `--transport stdio`, and the optional environment variables are `GHIDRA_URL`, `GHIDRA_TOKEN`, and `GHIDRA_TIMEOUT`.

### Streamable HTTP

For a network-capable MCP client, run:

```bash
ghidra-mcp --transport streamable-http
```

The MCP SDK serves the bridge's HTTP transport. Keep the process behind a local firewall or authenticated reverse proxy when it is not confined to localhost.

## Available tools

The first release exposes analysis and annotation primitives: health and program metadata; function listing and lookup; decompilation; disassembly; symbols, imports, and exports; string search; cross-references; renaming; and repeatable or plate comments. Tool descriptions are intentionally explicit so an AI client can choose read and write operations safely.

Arbitrary Ghidra script execution is not enabled in the initial bridge. It should be added only with a separate allowlist and explicit configuration because scripts execute with the user's Ghidra privileges.

## Development and tests

```bash
python -m pytest -q
python tests/sdk_smoke.py
python -m py_compile bridge/src/ghidra_mcp/server.py

cd ghidra-extension
GHIDRA_INSTALL_DIR=/opt/ghidra_12.1.3_PUBLIC gradle clean buildExtension
```

The Java extension must be compiled against the same Ghidra version that will load it. The local HTTP contract is versioned under `/api/v1`; alternative bridges should use that contract rather than importing Java classes.

## Security model

The server binds to loopback, does not accept arbitrary script execution, validates operation names, bounds result and decompiler requests, uses bridge-side request timeouts, and returns structured JSON errors. Set `ghidra.mcp.token` and matching `GHIDRA_TOKEN` to require a bearer token on every operation request. The current implementation deliberately does not support a non-loopback bind option; do not expose the extension directly to the public internet.

## License

This project is licensed under the Apache License 2.0. Ghidra remains under its upstream license and is not redistributed by this repository.
