# 06. Tool Discovery and Schema Federation

Last updated: 2026-12-25

## Governance Alignment
- Authority order: `docs/.ssot/contracts/*` -> `docs/.ssot/PRD.md` -> `docs/.ssot/decisions/*` -> this document.
- Contract reference: [Tool Federation v1.3](../contracts/tool_contract.md).
- This document explains architecture and does not redefine contract semantics.


## Worker compatibility

The [worker SDK contract](../contracts/tool_contract.md#worker-sdk-selection) follows Tool Federation v1.3. The [compatibility module](../../../src/ida_multi_mcp/ida_mcp/compat.py) binds an adapter at import in each worker. The [adapter definitions](../../../src/ida_multi_mcp/ida_sdk.py) have no import-time IDA dependency. Add a subclass only for a demonstrated SDK difference, register its major and minor pair and keep the shared implementation for equivalent behavior. Use capability checks for optional APIs and alternative ctree representations that can occur within a single release. Keep the public tool name and schema stable across workers.

For a new release, exercise the generic path first. Compare the native SDK result with the stored IDB value and the MCP response after reopening. Cover the specific difference in the [adapter tests](../../../tests/test_compat_fallbacks.py) and the [live suite](../../../tests/test_coverage_gui.py). The offline tests also check that tool modules do not bypass the common declaration and member readers.

## Sources
- Static schema: `src/ida_multi_mcp/ida_tool_schemas.json`, generated from the current IDA tool docstrings and annotations
- Management and orchestration tools: registered by `src/ida_multi_mcp/server.py`
- Dynamic schema: `tools/list` from the connected IDA instance

## Federation Rules
- Inject `instance_id` as a required field into every IDA tool's inputSchema
- Add a single-thread warning to descriptions of `py_eval` and `list_funcs`
- If outputSchema is not an object, wrap with `{result: T}` to force object shape

## Visibility Strategy
- Tools remain visible via the static schema even without IDA
- Bundled tools retain their installed canonical descriptions and schemas even when an older peer responds first. Dynamic discovery adds peer extension tools. See the [schema rules](../contracts/tool_contract.md#schema-rules), implemented by `IdaMultiMcpServer._refresh_tools` in `src/ida_multi_mcp/server.py` and checked by `tests/test_static_tool_schemas.py`.
- Python context semantics are defined in the [Tool Federation v1.3](../contracts/tool_contract.md#python-execution-contexts); the served descriptions come from `src/ida_multi_mcp/ida_mcp/api_python.py` and the generated catalogue.

## Extension Tools
- `api_debug` is extension-gated via `@ext("dbg")`
- Debug tools can be hidden from the default usage flow

