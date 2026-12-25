# 08. Concurrency and Synchronization

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Central Server Concurrency
- Registry access is serialized via a file lock
- MCP requests may run in parallel at I/O boundaries

## IDA Internal Concurrency
- Tools that require the main thread use `@idasync` -> `idaapi.execute_sync(..., MFF_WRITE)`
- IDA's single-main-thread execution model
- Long-running calls can block other requests

## Cancellation/Timeout
- Default timeout: 15 seconds (`IDA_MCP_TOOL_TIMEOUT_SEC`)
- Per-call override via `@tool_timeout` (e.g., `decompile` at 90 seconds)
- The [router](../../../src/ida_multi_mcp/router.py) forwards cancellation for the matching request. The [worker](../../../src/ida_multi_mcp/ida_mcp/sync.py) observes the request event and native cancel flag. See [Routing v2.2](../contracts/routing_contract.md#request-cancellation).

## Reentrancy Protection
- `call_stack` inspection detects reentrancy errors on the synchronization path
