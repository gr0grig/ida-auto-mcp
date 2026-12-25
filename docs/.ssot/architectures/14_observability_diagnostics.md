# 14. Observability and Diagnostics

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Log Channels
- Central server: status logs via stderr/print
- Plugin: IDA console logs

## Observable State
- Instance registration/deregistration/cleanup
- Auto-discovery success/failure
- Tool-discovery failure causes
- Heartbeat errors

## Operational Diagnostic Routine
1. Check `ida-auto-mcp --list`
2. Verify plugin startup logs in the IDA console
3. Compare [registry paths](../../cli.md#paths-and-interpreters) and confirm the worker with `server_health`.
4. Run `refresh_tools` if needed

For a busy worker, use [operation diagnostics](../../troubleshooting.md#an-operation-appears-stuck). See the [worker implementation](../../../src/ida_multi_mcp/ida_mcp/api_core.py).

## Improvement Opportunities
- No structured logs (JSON)
- No metrics (exporter)
- No trace-ID-based request tracing
