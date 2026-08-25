# Ghidra HTTP API v1

The extension listens on `127.0.0.1:8080` by default. Every response is JSON and every operation is scoped to the currently active Ghidra program. Clients should treat an HTTP error or an object containing `error` as an unsuccessful operation. The listener is intentionally loopback-only.

## Health

```http
GET /api/v1/health
```

The response contains `ok`, `service`, and `api_version`.

## Operations

```http
POST /api/v1/operations/{operation}
Content-Type: application/json
Authorization: Bearer <token when ghidra.mcp.token is configured>
```

The initial operation names are `program_info`, `list_functions`, `get_function`, `decompile`, `disassemble`, `list_symbols`, `list_imports`, `list_exports`, `search_strings`, `xrefs_to`, `xrefs_from`, `rename`, and `set_comment`. When the plugin is started with `-Dghidra.mcp.token=SECRET`, every operation request must supply `Authorization: Bearer SECRET`; otherwise no token is required.

Addresses are Ghidra address strings such as `00401000`. Pagination uses `limit` and `offset` where supported. `limit` is bounded to 1–1000; decompilation timeout is bounded to 1–300 seconds. `list_imports` returns external symbols and `list_exports` returns external-entry-point symbols. Rename and comment operations execute inside a Ghidra transaction and return `{ "ok": true }` only after the transaction commits.

| Operation | Required fields | Optional fields |
| --- | --- | --- |
| `program_info` | none | none |
| `list_functions` | none | `limit`, `offset` |
| `get_function` | `address` | none |
| `decompile` | `address` | `timeout_seconds` |
| `disassemble` | `address` | `lines` |
| `list_symbols` | none | `limit`, `offset` |
| `list_imports` | none | `limit` |
| `list_exports` | none | `limit` |
| `search_strings` | `query` | `limit` |
| `xrefs_to` / `xrefs_from` | `address` | `limit` |
| `rename` | `address`, `name` | none |
| `set_comment` | `address`, `comment` | `plate` |

Errors use the stable shape `{ "error": "human-readable explanation" }`. Validation errors return HTTP 400, failed bearer-token checks return HTTP 401, unsupported methods return HTTP 405, and unexpected server errors return HTTP 500 without exposing the Java stack trace. The bridge converts network failures, non-JSON responses, and HTTP failures into MCP tool errors.
