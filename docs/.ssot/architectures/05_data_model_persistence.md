# 05. Data Model and Persistence

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Registry File
Default path and overrides follow [Registry v1.7](../contracts/registry_contract.md#path-resolution). See the [registry implementation](../../../src/ida_multi_mcp/registry.py).

Structure:
- `instances`: `{instance_id -> instance_info}`
- `active_instance`: string|null
- `expired`: `{instance_id -> expired_info}`

Key fields of `instance_info`:
- `pid`, `host`, `port`
- `binary_name`, `binary_path`, `idb_path`, `arch`
- `input_fingerprint` for the original loaded input
- `registered_at`, `last_heartbeat`

## Atomicity/Concurrency
- File lock: `instances.json.lock` (`fcntl`/`msvcrt`)
- Save: write `*.tmp` then `os.replace`

## Cache Model
- [In-memory LRU cache](../../../src/ida_multi_mcp/cache.py) for [paged results](../contracts/tool_contract.md#output-rules) under Tool Federation v1.5
- Default max output: 10,000 chars
- Entry lifetime defaults to 1,800 seconds. Set `IDA_MCP_CACHE_TTL` before starting the server to change it.
- Max entries: 200

## Data Invariants
- `instance_id` is unique within the `instances` keys
- `active_instance` is null or identifies a current registration
- Default expired cleanup: 1 hour
