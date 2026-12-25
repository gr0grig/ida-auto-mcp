# 04. Instance Lifecycle Model

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

See the [registry](../../../src/ida_multi_mcp/registry.py), [ID generation](../../../src/ida_multi_mcp/instance_id.py) and [startup health checks](../../../src/ida_multi_mcp/health.py).

## States
- `registered` (active set)
- `expired` (history set)
- `removed` (cleanup target)

## Creation
- Inputs: `pid`, `port`, `idb_path`
- ID generation: 4-digit base36 derived from `sha256(pid:port:idb_path)`
- On collision: extend to 5 digits or append a suffix

## Maintenance
- Heartbeat refresh: `last_heartbeat`
- Health cleanup: based on process liveness

## Expiration
- Reasons: `process_dead`, `stale_heartbeat`, or other specified reason
- Recorded: `expired_at`, `binary_name`, `binary_path`, `reason`

## Rediscovery
- On empty registry, perform OS-level port scanning (`lsof`/`ss`/`netstat`)
- Register if `ping` succeeds and `ida://idb/metadata` lookup succeeds

## Routing Safeguards
- Unknown instance: surface `available_instances`
- Expired instance: suggest replacement candidates
- The [router](../../../src/ida_multi_mcp/router.py) rejects a loaded input mismatch. See [Routing v2.2](../contracts/routing_contract.md#loaded-input-identity).
