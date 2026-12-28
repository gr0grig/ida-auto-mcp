# Registry Contract

Last updated: 2026-12-28
Version: v1.10

## Authority
This contract defines the instance registry file path, schema, and recovery behavior.

## Concurrent reads

[Registry](../../../src/ida_auto_mcp/registry.py) writers publish complete snapshots with atomic replacement. Readers may read a published snapshot without waiting for the writer lock. Corrupt input must be rechecked under lock before quarantine. Permission failures must not trigger quarantine.

[Instance listing](../../../src/ida_auto_mcp/health.py) checks process liveness outside the write lock. It skips writes when neither dead registrations nor old history need removal. It expires dead entries together, comparing the original snapshots under lock to keep replacements and concurrent heartbeats. [Windows lock contention](../../../src/ida_auto_mcp/filelock.py) uses staggered, bounded retries. [Regression tests](../../../tests/test_registry_contention.py) exercise registration during cleanup and simultaneous worker starts.

## Path Resolution
- If the `IDA_AUTO_MCP_REGISTRY_PATH` environment variable is set, use that path.
- Otherwise, use `~/.ida-mcp/instances.json`.

## Required Top-level Keys
- `instances`
- `active_instance`
- `expired`

## Lifecycle Invariants
- register -> heartbeat update -> expire/unregister
- On corrupt-JSON detection, quarantine as `*.corrupt-<ts>` and recover with an empty default structure.

Ports must be integers from 1 through 65535. Registration requires a nonnegative integer PID. The file reader also accepts legacy entries with an absent or null PID. Boolean values are invalid for either field.

## Registration Identity
- GUI registration, managed-worker registration, and rediscovery capture `input_fingerprint` from the loaded IDB.
- On the first open of a packed IDB, a [GUI child](../../../src/ida_auto_mcp/gui_startup.py) started by [gui_open](../../../src/ida_auto_mcp/tools/database.py) may exit without saving before registration only if the input name, path, digest and root node are all missing on two main-thread checks. The request binds the child to its parent, database path, file stamp and startup deadline. A database switch invalidates it. This managed launch protocol excludes manual sessions, existing instances, new binary loads, active debuggers and temporary databases.
- Only a dedicated empty-snapshot exit from this call's child permits up to two GUI retries. Require an unchanged packed file and no leftover sidecars. Keep the original deadline, serialize requests for the same path and report `startup_retries` after recovery. See [GUI lifecycle tests](../../../tests/test_gui_exit.py) and [ownership guards](../../../tests/test_gui_startup.py).
- An interactive Windows GUI that opens an existing local packed database outside `gui_open` may recover once during the initial load. Require a fresh set of working files, an absent root and input identity, and an unchanged file stamp and revision. A prior undo or redo entry, observed edit, UI action, database switch, debugger, startup script, batch load or expired check disarms recovery. See [startup checks](../../../src/ida_auto_mcp/gui_startup.py) and [plugin hooks](../../../src/ida_auto_mcp/plugin/ida_auto_mcp.py).
- The [Windows helper](../../../src/ida_auto_mcp/manual_reopen.py) acknowledges the exact original process before the plugin can request exit without saving. It reopens the unchanged packed file only after the dedicated recovery exit, a 1.2 second wait and a sidecar check. It uses the same executable and desktop. The replacement skips manual recovery for that load. See [manual GUI tests](../../../tests/test_manual_reopen.py).
- The [headless worker](../../../src/ida_auto_mcp/idalib_worker.py) checks the loaded module name and stored fingerprint on IDA’s main thread before enabling save on exit. An incomplete open is closed without saving. If both values are absent for an existing `.idb` or `.i64`, the worker may retry up to three times, each time only when file identity, size and modification time still match. It never retries a nonzero open status or an original binary. Both modes wait 1.2 seconds after closing an empty view and recheck the file stamp before retrying. See the [failure cases](../../../tests/test_idalib_worker_download_url.py) and [live retry test](../../../tests/test_gui_exit.py).
- Before publishing an idalib worker, the [manager](../../../src/ida_auto_mcp/idalib_manager.py) requires a nonempty module name and a valid stored fingerprint from the same identity response. An early HTTP response alone is insufficient. If a worker exits with the specific empty-snapshot status, the manager may start one fresh process within the remaining startup budget after checking the same file stamp. It reports `worker_restarted=true` when it does. Other failures do not trigger this restart. Failure closes the newly spawned worker and leaves no registration. See the [startup tests](../../../tests/test_idalib_manager.py) and [fresh snapshot checks](../../../tests/test_recovery_scale.py).
- The field is persisted as registration metadata. Forwarding and migration requirements are defined by [Routing Contract v2.4](routing_contract.md#loaded-input-identity).

## Explicit reconnection
- [GUI registration](../../../src/ida_auto_mcp/tools/database.py) accepts a PID or port only for a unique local IDA listener. Reuse requires consistent identity and path.
- When a GUI registration lacks a digest, `instance_register` may fill it after rereading the listener's identity for the same PID, port and path. Under the [registry lock](../../../src/ida_auto_mcp/registry.py), host, PID, port, path, instance type and registration time must still match. A known digest or conflicting module name prevents replacement. See [refresh tests](../../../tests/test_original_cases.py).
- [Persistent workers](../../../src/ida_auto_mcp/idalib_manager.py) on Windows carry `persistent=true`, `close_namespace` and `py_eval_enabled`. They survive manager cleanup. Another manager may signal their close event only after verifying the registered module and input fingerprint. Ordinary workers retain ownership checks.
- [Reconnection tests](../../../tests/test_workflow_gui.py) isolate both cases in disposable registries.

## Traceability
- Implementation: `src/ida_auto_mcp/registry.py`
- Plugin bridge: `src/ida_auto_mcp/plugin/registration.py`
- Managed workers: `src/ida_auto_mcp/idalib_manager.py`
- Rediscovery: `src/ida_auto_mcp/health.py`
