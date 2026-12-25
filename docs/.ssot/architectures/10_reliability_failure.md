# 10. Reliability and Failure Handling

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Failure handling

| Failure | Response |
| --- | --- |
| Missing or expired instance | Check the current process, path and registration with `list_instances` and `server_health`. [Health checks](../../../src/ida_multi_mcp/health.py) remove dead processes at startup. |
| Missing or mismatched identity | The [router](../../../src/ida_multi_mcp/router.py) blocks ordinary calls. See [Routing v2.2](../contracts/routing_contract.md#loaded-input-identity) for narrow recovery exceptions. |
| Incomplete packed database open | See the [startup procedures](../../troubleshooting.md#database-startup) and [Registry v1.7](../contracts/registry_contract.md#registration-identity). |
| No live tool discovery | The [server](../../../src/ida_multi_mcp/server.py) can serve bundled schemas. See [Tool Federation v1.5](../contracts/tool_contract.md#schema-rules). |
| Timeout or cancellation | Check [operation progress](../../troubleshooting.md#an-operation-appears-stuck) and verify any partial writes before retrying. |
