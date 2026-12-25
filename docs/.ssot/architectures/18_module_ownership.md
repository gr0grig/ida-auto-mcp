# 18. Module Ownership and Responsibilities

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Aggregator Layer
- `server.py`: protocol entrypoint, tool schema federation, response shaping
- `router.py`: instance resolution, request forwarding
- `health.py`: liveness and rediscovery
- `registry.py`: authoritative instance state

## Runtime Support Layer
- `cache.py`: large-output pagination state
- `filelock.py`: cross-platform lock primitive
- `instance_id.py`: deterministic id generation

## Integration Layer
- [SDK adapters](../../../src/ida_multi_mcp/ida_sdk.py) and [worker compatibility](../../../src/ida_multi_mcp/ida_mcp/compat.py)
- [GUI startup](../../../src/ida_multi_mcp/gui_startup.py) and [Windows reopen helper](../../../src/ida_multi_mcp/manual_reopen.py)
- [IDA Library manager](../../../src/ida_multi_mcp/idalib_manager.py) and [worker](../../../src/ida_multi_mcp/idalib_worker.py)
- `__main__.py`: CLI UX + installer orchestration
- `plugin/*`: IDA runtime binding and registry bridge

## IDA Capability Layer
- `ida_mcp/*`: actual RE capability surface
- `vendor/zeromcp/*`: MCP protocol base runtime
