# 03. Runtime Sequences

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## A. Initial Startup Sequence
1. The MCP client starts [ida-auto-mcp](../../../src/ida_multi_mcp/__main__.py).
2. `server.run()` performs stale-process cleanup and auto-rediscovery.
3. `_refresh_tools()` prepares management + static tool schemas.
4. The stdio MCP server begins waiting for requests.

## B. IDA Instance Start Sequence
1. The [GUI plugin](../../../src/ida_multi_mcp/plugin/ida_multi_mcp.py) checks for an incomplete initial open before registration. See [Registry v1.7](../contracts/registry_contract.md#registration-identity).
2. `start_server()` starts the in-IDA MCP HTTP server on `127.0.0.1:0`.
3. Reads the actual bound port and registers it with the registry.
4. Starts a 60-second heartbeat thread.

## C. Tool Call Sequence
1. The client issues a `tools/call(name, args)` request.
2. The central server dispatches based on whether the call is management/local or IDA/proxy.
3. For a routed call the [router](../../../src/ida_multi_mcp/router.py) checks the selected registration and loaded identity under [Routing v2.2](../contracts/routing_contract.md#loaded-input-identity).
4. Forward to IDA via JSON-RPC POST `/mcp`.
5. Normalize the result to `content + structuredContent`.
6. If output is large, cache it and return a preview.

## D. Shutdown Sequence
1. DB close or plugin term event fires.
2. Heartbeat stops.
3. Registry unregister.
4. HTTP server stop.
