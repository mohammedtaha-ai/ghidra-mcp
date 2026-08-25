# Ghidra MCP Server Research

**Author:** Manus AI  
**Date:** 2026-08-25  
**Scope:** Comparative study of Ghidra extension patterns, MCP server implementations, and the official MCP Python SDK.

## Executive summary

Ghidra is a modular Java-based software reverse-engineering framework with an established extension/plugin model and a Gradle build. Its internal APIs are rich but are intended to run inside a Ghidra process, which makes a two-layer design the safest interoperability boundary: a small Java extension owns all Ghidra API access, while a separate Python process implements the official MCP protocol and translates validated requests into calls to the extension. This preserves compatibility with stdio-based desktop clients while allowing an HTTP-facing bridge for remote or multi-client deployments [1] [2].

The strongest common pattern across the surveyed projects is a local bridge rather than direct MCP implementation inside Ghidra. The projects differ mainly in the transport and embedding strategy: simple HTTP/TCP plugins are easy to install and robust in GUI mode; PyGhidra provides a compelling headless route but couples the bridge to JVM lifecycle and Ghidra installation details; larger projects demonstrate that a focused, typed tool registry is easier to maintain than an unbounded collection of one-off scripts.

## Sources and method

The official Ghidra repository and official MCP Python SDK were cloned at shallow depth for source inspection. The listed community implementations were cloned where available. Repository names that collide locally were placed in unique directories. The study focused on entry points, transport code, plugin boundaries, tool schemas, transaction handling, tests, and installation documentation rather than copying implementation code.

| Repository | Observed pattern | Useful strength | Main risk or limitation |
| --- | --- | --- | --- |
| [LaurieWired/GhidraMCP][3] | Ghidra-side bridge plus Python MCP process | Minimal, understandable end-to-end path | Small surface and limited separation of concerns |
| [suidpit/ghidra-mcp][4] | Lightweight Ghidra integration | Low setup complexity | Narrower operational and tooling coverage |
| [themixednuts/GhidraMCP][5] | Java extension-oriented project | Conventional Ghidra build layout | Requires careful review of current transport behavior |
| [bethington/ghidra-mcp][6] | Large script and tool surface | Broad reverse-engineering coverage | Large surface increases compatibility and maintenance burden |
| [13bm/GhidraMCP][7] | Go MCP bridge with Ghidra integration | Strong typed bridge and testable client separation | Adds a second compiled runtime |
| [imjustprism/ghidra-mcp][8] | Rust bridge, Java server script, typed tool layer | Good process isolation and performance | Higher contributor barrier and more packaging work |
| [Hao17/LiteGhidraMCP][9] | Python modules grouped by domain | Clear domain-oriented API organization | Must preserve Ghidra session semantics across calls |
| [symgraph/GhidrAssistMCP][10] | Ghidra server-start script | Simple startup inside Ghidra | Needs hardening for authentication and concurrent clients |
| [SumTuusDeus/ghidra-mcp][11] | PyGhidra headless Python server | Direct headless access and compact implementation | JVM lifecycle, version, and project-locking concerns |
| [cyberkaida/reverse-engineering-assistant][12] | CLI/bridge plus scripts and extensive tests | Strong operational workflow and test coverage | More opinionated product scope than a minimal MCP bridge |
| [modelcontextprotocol/python-sdk][2] | Official typed MCP server/client SDK | Correct protocol surface and transport support | SDK APIs evolve; pin and test the chosen version |

## Architectural findings

### Ghidra-side boundary

The extension must be the only component that imports and invokes Ghidra Java APIs. It should expose a small local HTTP API with explicit request and response envelopes. Every operation should identify the program and address context where applicable, validate input before starting a transaction, and return structured errors rather than raw stack traces. The extension should use Ghidra transactions for writes and guarantee transaction closure in `finally` blocks.

A local HTTP boundary is preferable to embedding an MCP implementation in the Ghidra JVM. It keeps protocol concerns out of the plugin, works in GUI mode, and makes the bridge replaceable. The default bind address should be loopback only; a configurable port and optional bearer token are required before allowing non-loopback binding.

### MCP-side boundary

The bridge should use the official Python SDK and expose a focused registry of high-value tools. Stdio is the default transport because it is directly supported by Claude Desktop, Claude Code, Codex, and Cursor configuration files. An HTTP/SSE or streamable HTTP mode can be provided as an optional server entry point, but it should not be required for the common local workflow.

Tools should be grouped by capability and use stable names. The initial set should cover session health, program metadata, functions, decompilation, disassembly, symbols, imports/exports, strings, memory search, cross-references, renaming, comments, and data types. Script execution should be explicitly opt-in and constrained by configuration because arbitrary scripts are equivalent to code execution inside the analyst's environment.

### Safety and concurrency

Read operations can be served concurrently only when the Ghidra-side API permits it. Write operations must be serialized per program and must report the transaction outcome. A bridge-level async lock is appropriate for writes, but it must not be treated as a substitute for Ghidra transactions. The API should use request IDs and timeouts so a disconnected MCP client cannot leave an operation waiting forever.

### Headless mode

PyGhidra is useful for headless workflows and can be supported as a separate launcher or future adapter. It should not be the only execution path because GUI users already have an open program and expect the extension to operate on that active session. The first release should make the in-Ghidra extension reliable, then add a headless adapter behind the same bridge contract.

## Architecture decision

The project will implement a **Java Ghidra extension plus Python MCP bridge**:

```text
MCP client (Claude / Codex / Cursor / other)
              |
       stdio MCP bridge (default)
              |
   typed HTTP client + auth + locks
              |
  Ghidra extension on 127.0.0.1:8080
              |
       Ghidra Program / FlatAPI
```

The Java extension will provide the versioned REST-like endpoint `/api/v1`, health information, active-program metadata, and the first high-value analysis/write operations. The Python bridge will convert the HTTP contract into official MCP tool definitions, normalize errors, and expose stdio as the default plus an optional network transport. The HTTP contract will be documented independently so alternative bridges can be written later.

## Initial tool set

| Group | Tools |
| --- | --- |
| Session | `ghidra_health`, `ghidra_program_info` |
| Navigation | `ghidra_list_functions`, `ghidra_get_function`, `ghidra_decompile`, `ghidra_disassemble` |
| Symbols | `ghidra_list_symbols`, `ghidra_list_imports`, `ghidra_list_exports` |
| Search and references | `ghidra_search_strings`, `ghidra_search_memory`, `ghidra_get_xrefs_to`, `ghidra_get_xrefs_from` |
| Annotation | `ghidra_rename`, `ghidra_set_comment`, `ghidra_set_plate_comment` |
| Types and scripts | `ghidra_list_data_types`, `ghidra_run_script` (disabled unless explicitly enabled) |

## Implementation constraints

The extension will target the Ghidra extension layout and use the repository's Gradle conventions rather than inventing a standalone Java build. The Python package will pin its MCP SDK dependency, support Python 3.10+, use standard-library HTTP where practical, and keep the Ghidra URL, token, timeout, and transport settings configurable through environment variables and CLI flags. No network listener will bind outside loopback by default.

The first implementation should favor a coherent, tested 15-tool surface over a nominally larger but undocumented API. New tools can be added without changing the transport contract.

## References

[1]: https://github.com/NationalSecurityAgency/ghidra "NationalSecurityAgency/ghidra"
[2]: https://github.com/modelcontextprotocol/python-sdk "modelcontextprotocol/python-sdk"
[3]: https://github.com/LaurieWired/GhidraMCP "LaurieWired/GhidraMCP"
[4]: https://github.com/suidpit/ghidra-mcp "suidpit/ghidra-mcp"
[5]: https://github.com/themixednuts/GhidraMCP "themixednuts/GhidraMCP"
[6]: https://github.com/bethington/ghidra-mcp "bethington/ghidra-mcp"
[7]: https://github.com/13bm/GhidraMCP "13bm/GhidraMCP"
[8]: https://github.com/imjustprism/ghidra-mcp "imjustprism/ghidra-mcp"
[9]: https://github.com/Hao17/LiteGhidraMCP "Hao17/LiteGhidraMCP"
[10]: https://github.com/symgraph/GhidrAssistMCP "symgraph/GhidrAssistMCP"
[11]: https://github.com/SumTuusDeus/ghidra-mcp "SumTuusDeus/ghidra-mcp"
[12]: https://github.com/cyberkaida/reverse-engineering-assistant "cyberkaida/reverse-engineering-assistant"
