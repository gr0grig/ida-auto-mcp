# 02. Component Decomposition

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Top-level Components
- MCP Aggregator Server: `server.py`
- Router: `router.py`
- Registry: `registry.py`
- Health: `health.py`
- Cache: `cache.py`
- CLI/Installer: `__main__.py`
- Plugin Runtime: `plugin/ida_multi_mcp.py`
- IDA Tool Provider: `ida_mcp/*`
- [Headless manager](../../../src/ida_multi_mcp/idalib_manager.py) and [worker](../../../src/ida_multi_mcp/idalib_worker.py)

## Server Internal Decomposition
- Management tools (local): `list_instances`, `refresh_tools`, `get_cached_output`, `decompile_to_file`
- IDA tools (proxy): static schema (`ida_tool_schemas.json`) + dynamic tool-list federation
- MCP override: customization of `tools/list`, `tools/call`

## Plugin Internal Decomposition
- Loader: `plugin/ida_multi_mcp_loader.py`
- Runtime plugin: HTTP server start/stop + registry registration
- Registration adapter: `plugin/registration.py`
- Lifecycle hooks: `IDB_Hooks.closebase`, `UI_Hooks.database_inited`

## Tool Layer
- Base analysis tools: `api_core`, `api_analysis`, `api_memory`, `api_types`, `api_modify`, `api_stack`, `api_python`
- Extended debug tools: `api_debug` (`@ext("dbg")`)
- Resources: `api_resources` (`ida://...`)
