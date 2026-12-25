# 13. Plugin Bootstrap Architecture

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Loader Role
`plugin/ida_multi_mcp_loader.py` is a bootstrapper placed in the IDA plugins folder.

## Loading Strategy
1. Try a direct import of `ida_multi_mcp.plugin.ida_multi_mcp`
2. On failure, collect various candidate site-packages paths and retry
3. If failures persist, return a `PLUGIN_SKIP` dummy plugin

## Runtime Plugin Role
- Auto-start the server on DB open
- Stop the server and unregister on DB close
- Maintain heartbeat

The [plugin](../../../src/ida_multi_mcp/plugin/ida_multi_mcp.py) runs [initial-load checks](../../../src/ida_multi_mcp/gui_startup.py) before registration. See [Registry v1.7](../contracts/registry_contract.md#registration-identity) for manual Windows opens, managed launches and the conditions that disarm recovery.

## Benefits
- Absorbs installation diversity (pip/pipx/homebrew, etc.)
- Provides diagnostic messages on IDA-Python version mismatch
