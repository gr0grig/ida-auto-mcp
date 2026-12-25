# 17. Extensibility and Evolution

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Changing the tool catalogue

1. For a central command, update dispatch and the matching schema in [server.py](../../../src/ida_multi_mcp/server.py). Cover both `tools/list` and `tools/call` in [server tests](../../../tests/test_server_integration.py).
2. For a bundled worker command, update the annotated `@tool` function and its English docstring. Reload the development worker on a disposable database. Use the [schema exporter](../../../scripts/dump_tool_schemas.py) with the explicit test instance ID to regenerate the [catalogue](../../../src/ida_multi_mcp/ida_tool_schemas.json). Run the [schema tests](../../../tests/test_static_tool_schemas.py).
3. For a release-specific SDK difference, follow the [adapter notes](06_tool_discovery_schema_federation.md#worker-compatibility). The public schema stays consistent under [Tool Federation v1.5](../contracts/tool_contract.md#schema-rules).
4. Update the [tool index](../../tool-index.md) and [examples](../../tools.md). Record worker results in the [coverage table](../../tool-test-coverage.csv) after testing the new command.
