# Routing Contract

Last updated: 2026-12-28
Version: v2.8

## Authority
This contract defines the required inputs and error shape for IDA tool routing requests.

## Health probes

For `server_health`, if the first identity read fails, the [router](../../../src/ida_auto_mcp/router.py) checks for an unavailable local process and reports `instance_unavailable` if detected. Otherwise it retries the identity read once when idle. A mismatch still blocks dispatch. The tool request itself is never replayed.

## Busy workers

The [Windows operation marker](../../../src/ida_auto_mcp/identity.py) is scoped to the process, listener port and input digest. The [router](../../../src/ida_auto_mcp/router.py) may refuse a request with `instance_busy` before waiting on a busy SDK. If the HTTP control path is blocked, `operation_status` can return a partial observation. A marker never authorizes forwarding, cancellation or closing. The worker releases its mapping when the call finishes. An unavailable identity triggers a second marker check for work that started during the probe. An old heartbeat with an empty operation queue reports idle.

## Rules
- Every IDA tool call must include `instance_id`.
- If missing or invalid, the response must contain the following fields:
  - `error`
  - `hint`
  - `available_instances` (when applicable)

## Loaded Input Identity
- Before forwarding, compare the registration's `input_fingerprint` and normalized module name with `ida://idb/identity`.
- `input_fingerprint` is an IDB-stored original-input digest: `{algorithm: "sha256" | "md5", digest: <hex>}`. Prefer SHA-256; MD5 is a compatibility fallback, not a collision-resistant security guarantee.
- Ordinary tools reject missing, malformed, unavailable or mismatched identity with an error and a recovery hint. See [Registry v1.9](registry_contract.md#explicit-reconnection) for incomplete registrations. Managed sessions must be reopened.
- Two GUI recovery paths accept a missing digest. Neither overrides a detected identity mismatch. For `operation_status`, the control listener must confirm the registered PID and nonempty IDB path. For `ida_close(save=false)`, the caller must supply the registered PID and absolute IDB path. Saving still requires normal identity verification.
- The [exit handler](../../../src/ida_auto_mcp/ida_mcp/api_core.py) accepts discard only for an existing packed database in the selected process. It waits for successful reply delivery and rechecks the server, current path, debugger state, PID, temporary flag and packed file identity, size and timestamp before setting `DBFL_KILL` for `qexit`. A successful scheduling response does not prove exit. See [queue tests](../../../tests/test_lazy_cache_init.py) and [headless reopen tests](../../../tests/test_original_cases.py).
- Successful identity reads may be cached for five seconds, bound to the endpoint and registration identity. Changes within that interval and changes after verification but before execution remain outside this guard's guarantee.
- Identity describes the input recorded by IDA, not subsequent IDB edits or replacement of the original file on disk. Do not hash the current disk file as a substitute for the loaded input.
- Similarity indexes require an IDB-provided input digest; path plus function count is not an acceptable fallback key.

## Busy sessions and reopening
- If an ordinary identity read times out, the [router](../../../src/ida_auto_mcp/router.py) may use matching control metadata to diagnose an active operation. It reports `instance_busy`, `operation_id`, `elapsed_sec` and `transient=true`. No ordinary request is forwarded on the strength of the control response. A timed-out file lock returns `lock_timeout` and a retry hint.
- [GUI reopen](../../../src/ida_auto_mcp/tools/database.py) requires a GUI instance ID and the exact registered packed path. It checks the kernel version before a normal save and close, waits for the selected PID, then verifies the reopened input. It never escalates to process termination.

## Traceability
- Implementation: `src/ida_auto_mcp/router.py`
- Error envelope shaping: `src/ida_auto_mcp/server.py`
- Digest normalization and IDB reads: `src/ida_auto_mcp/identity.py`
- Identity resource: `src/ida_auto_mcp/ida_mcp/api_resources.py`
- Identity transport: `src/ida_auto_mcp/health.py`
- Similarity index keys: `src/ida_auto_mcp/tools/similarity.py`

## Request Cancellation

Protected type edits use one local monotonic deadline including identity checks. Before transmission the router can confirm no write was sent. After transmission it requests cancellation using the downstream request ID, returns an unknown outcome on deadline and keeps the response socket in the sender thread. Consult the worker's bounded history by operation ID. The worker checks the deadline before starting queued work and before committing the protected batch. A protected edit timeout reports `total` and `applied_count`. After dispatch the latter stays null until the worker confirms the transaction outcome in `operation_status.recent_type_operations`. A confirmed rollback has zero applied rows. Native SDK code can delay the rollback beyond the client deadline.

- Operation status, cancellation and scoped modal inspection use the loaded identity captured for the lifetime of the GUI or IDALib listener. The [IDALib worker](../../../src/ida_auto_mcp/idalib_worker.py) queues ordinary SDK requests on the main thread while the [HTTP transport](../../../src/ida_auto_mcp/ida_mcp/zeromcp/mcp.py) accepts status and cancellation concurrently. This control path never populates the IDB tool cache and makes no synchronous IDA calls during identity verification. Modal inspection schedules a bounded GUI callback. Other tools still require live IDB identity verification.
- A client `notifications/cancelled` notification targets the matching in-flight `tools/call`, including calls queued behind a saturated stdio worker pool.
- The central handler binds that request's cancellation event for the whole call, including local tools that perform several routed operations. A cancelled call must not start subsequent IDA operations.
- Every forwarded operation has a globally unique downstream request ID, separate from the client's request ID. Cancellation is sent to the captured endpoint with that exact downstream ID, never via an active-instance pointer or a shared constant ID.
- Notification delivery is retried until the forwarded response completes, covering the race where IDA has not registered the operation yet. Finished calls release their cancellation tracking.
- The IDA main-thread operation cooperatively observes its request event and its native SDK cancellation flag. A queued cancelled operation does not set the process-global native flag; finishing an operation clears that flag and disables its watchers before a later operation starts.
- Cancellation is reported with JSON-RPC code `-32800`. It does not roll back mutations or files already produced, and it does not forcibly terminate IDA or uninterruptible native code.

Implementation and verification: `src/ida_auto_mcp/server.py`, `src/ida_auto_mcp/router.py`, `src/ida_auto_mcp/vendor/zeromcp/{mcp,jsonrpc}.py`, `src/ida_auto_mcp/ida_mcp/sync.py`, `tests/test_routed_cancellation.py`, and `tests/test_sync_reentrancy.py`.
