# 11. Performance and Scalability

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Bottlenecks
- The dominant bottleneck is IDA's single main thread
- A full `decompile_to_file(all=true)` export scales linearly with the number of functions
- JSON serialization and large-response transfers are expensive

## Mitigations
- Large-output truncation + cache pagination
- For a full export, the [server](../../../src/ida_multi_mcp/server.py) pages through `list_funcs` in batches of 500.
- Stale cleanup reduces unnecessary routing

## Scaling Limits
- Increasing instance count is possible, but each instance is internally single-threaded
- Use one agent per database and separate workers for independent databases.

## Operational Recommendations
- For large binaries, explore via `list_funcs` count/offset first
- Split bulk operations into batches
