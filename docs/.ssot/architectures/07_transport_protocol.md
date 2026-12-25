# 07. Transport and Protocol Architecture

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Transport Layers
- Client <-> Aggregator: MCP stdio
- Aggregator <-> IDA instance: HTTP JSON-RPC (`POST /mcp`)

## Protocol Calls
The [central server](../../../src/ida_multi_mcp/server.py) serves [recovery instructions](../../tools.md#management-tools) at initialization, by resource and in pages.
- `tools/list`: returns the local tool cache
- `tools/call`: invokes a local management tool or a remote IDA tool

Provided by the IDA side (zeromcp):
- `initialize`, `ping`, `tools/*`, `resources/*`, `prompts/*`, `notifications/cancelled`

## Routing
See [Routing v2.2](../contracts/routing_contract.md) and the [router](../../../src/ida_multi_mcp/router.py) for loaded input checks and cancellation.
- Immediate error if `instance_id` is missing
- Strip `arguments.instance_id` before forwarding
- Respect the IDA response envelope as-is; apply structured normalization only when necessary
