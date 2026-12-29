# Architecture

Last updated: 2026-12-28

[Documentation index](README.md) · [Component notes](.ssot/architectures/00_INDEX.md) · [Contracts](.ssot/contracts/INDEX.md)

## Local reuse

[IMPRINT](imprint.md) lives in the worker. A [central response cache](../src/ida_auto_mcp/read_cache.py) checks a [short-lived worker generation](../src/ida_auto_mcp/read_generation.py) after routing and identity checks. Storage, participation and verification are governed by [Reuse v1](.ssot/contracts/reuse.md).

## Request path

```text
MCP client
  └─ stdio → ida-auto-mcp
               ├─ local services (guide, registry, output cache)
               └─ router → loopback HTTP /mcp → selected IDA process
                                                  ├─ GUI plugin
                                                  └─ or IDA Library worker
```

The [central server](../src/ida_auto_mcp/server.py) handles discovery, local commands and orchestration. The [router](../src/ida_auto_mcp/router.py) forwards individual worker requests. A cross-build comparison can involve several routed calls, each with a specific destination. The [tool index](tool-index.md) groups the commands by execution location.

## Workers and registration

| Worker | Creation | Lifetime |
| --- | --- | --- |
| GUI | IDA loads the [plugin](../src/ida_auto_mcp/plugin/ida_auto_mcp.py) when opened interactively or via [gui_open](../src/ida_auto_mcp/tools/database.py). | The plugin registers the open database. A database switch or restart can change the registration. |
| Headless | The [manager](../src/ida_auto_mcp/idalib_manager.py) starts an [IDA Library process](../src/ida_auto_mcp/idalib_worker.py) per database. | Normally tied to its manager. On Windows, an explicitly persistent worker can outlive it. |

The [registry](../src/ida_auto_mcp/registry.py) connects processes through a shared JSON file. The default is `~/.ida-mcp/instances.json`. See [Registry v1.8](.ssot/contracts/registry_contract.md) for path overrides, reconnects and startup guards.

An [instance ID](../src/ida_auto_mcp/instance_id.py) derives from the PID, listener port and database path. It normally has four base36 characters and may grow on collision. Reopening the same file can produce a new ID. Keep the absolute IDB path for reconnection and use the current ID for routing.

Startup [health checks](../src/ida_auto_mcp/health.py) expire dead processes and can rediscover GUI listeners. A delayed heartbeat or unanswered ping alone does not establish process death. [Startup recovery](troubleshooting.md#database-startup) handles an incomplete packed database load before normal work begins.

## Identity and execution

The [identity reader](../src/ida_auto_mcp/identity.py) uses the original input digest recorded in the database. Two copies of the same IDB can share that digest while containing different edits. Check the database path as well as the input identity. [Routing v2.3](.ssot/contracts/routing_contract.md#loaded-input-identity) defines verification, caching and the limited recovery exceptions.

The server can dispatch independent requests concurrently. [Worker synchronization](../src/ida_auto_mcp/ida_mcp/sync.py) schedules IDA operations on the main thread. A long SDK call can delay other requests to that worker. Use one agent per database and separate workers for independent test copies.

The server tracks each forwarded request so cancellation reaches the correct operation. Native cancellation is cooperative. Check for completed writes before retrying. See [Routing v2.3](.ssot/contracts/routing_contract.md#request-cancellation) and [operation diagnostics](troubleshooting.md#an-operation-appears-stuck).

## Discovery and state

- The [installed catalogue](../src/ida_auto_mcp/ida_tool_schemas.json) supplies bundled worker schemas even with no open database. Connected workers can add extensions. Each worker selects its own [SDK adapter](../src/ida_auto_mcp/ida_sdk.py). See [Tool Federation v1.6](.ssot/contracts/tool_contract.md#worker-sdk-selection).
- The server reads the [recovery guide](../src/ida_auto_mcp/recovery-guide.md) at startup. Clients can request [the same text in pages](tools.md#get_instructionsoffset0-size3500).
- The [output cache](../src/ida_auto_mcp/cache.py) belongs to the central process. [Python contexts](../src/ida_auto_mcp/ida_mcp/api_python.py) belong to an open database in its worker. Reconnecting a client can preserve those contexts. Closing the database invalidates them. See [Tool Federation v1.6](.ssot/contracts/tool_contract.md#python-execution-contexts).
- Changes persist through [database saves](tools.md#idb_saveinstance_id-path). For a separate backup or verification of saved annotations, follow the [session checklist](recovery-workflows.md#session-checklist).

## Structure reference recovery (1.164)

The [data guard](../src/ida_auto_mcp/ida_mcp/data_guard.py) snapshots outgoing data references to mapped addresses before a structure fragments. During guarded reconstruction it merges offset references from temporary scalar member heads into the restored structure head. It preserves reference kinds and user flags, waits for pending analysis, checks the record and reads both directions of each reference. Conflicting references or changed bytes cause an integrity failure. Successful examples report `verified_drefs`. This applies to records rebuilt during the current operation. It cannot infer references lost in an earlier session.

The [headless regression](../tests/test_log_scenarios_live.py) exercises eleven 16-byte records with two references per record on IDA 9.2 and 9.5, including temporary offsets +4 and +12, repeated analysis, a saved snapshot and reopening.
