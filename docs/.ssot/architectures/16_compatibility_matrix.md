# 16. Compatibility Matrix

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Runtime Versions
- [Python 3.11 or newer](../../../pyproject.toml)
- The [Windows test matrix](../../remaining-recovery-work.md#full-gui-and-headless-regression) covers IDA 9.0 through 9.5. Other releases select the generic [SDK adapter](../../../src/ida_multi_mcp/ida_sdk.py). See [Tool Federation v1.5](../contracts/tool_contract.md#worker-sdk-selection).

## OS Compatibility
- Path-handling branches implemented for macOS / Windows / Linux
- File lock: Unix `fcntl`, Windows `msvcrt`
- Process scan: `lsof`/`ss`/`netstat+tasklist`

## MCP Clients
- See [client setup](../../installation.md#connect-an-mcp-client) and the [installer](../../../src/ida_multi_mcp/__main__.py) for supported formats.
- Handles per-client config file schema differences (VS Code, Codex TOML, etc.)

## Compatibility Risks
- IDA-Python vs system-Python mismatch
- User-environment variations in config file permissions/encoding
