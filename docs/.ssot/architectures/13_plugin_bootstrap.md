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

## Updates

At import, [the base package](../../../src/ida_multi_mcp/__init__.py) selects the newer installed runtime for this user and package path. The [installer](../../../src/ida_multi_mcp/updater.py) stages verified files in a separate directory. A successful [live swap](../../../src/ida_multi_mcp/hot_reload.py) replaces worker tool and resource registries while keeping the existing HTTP listener and IDA hooks. See [update procedures](../../updates.md) for restart boundaries and recovery.

## Benefits
- Absorbs installation diversity (pip/pipx/homebrew, etc.)
- Provides diagnostic messages on IDA-Python version mismatch
