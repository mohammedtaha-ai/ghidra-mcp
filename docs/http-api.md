# Ghidra HTTP API v1

The extension listens on `127.0.0.1:8080` by default. Every response is JSON and every operation is scoped to the currently active Ghidra program. Clients should treat an HTTP error or an object containing `error` as an unsuccessful operation.

## Health

```http
GET /api/v1/health
```

The response contains `ok`, `service`, and `api_version`.

## Operations

```http
POST /api/v1/operations/{operation}
Content-Type: application/json
Authorization: Bearer <optional-token>
```

The initial operation names are `program_info`, `list_functions`, `get_function`, `decompile`, `disassemble`, `list_symbols`, `list_imports`, `list_exports`, `search_strings`, `xrefs_to`, `xrefs_from`, `rename`, and `set_comment`.

Addresses are Ghidra address strings such as `00401000`. Pagination uses `limit` and `offset` where supported. Rename and comment operations execute inside a Ghidra transaction and return `{ "ok": true }` only after the transaction commits.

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

Errors use the stable shape `{ "error": "human-readable explanation" }`. The bridge converts network failures, non-JSON responses, and HTTP failures into MCP tool errors without exposing a Java stack trace by default.
