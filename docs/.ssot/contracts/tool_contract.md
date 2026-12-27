# Tool Federation Contract

Last updated: 2026-12-27
Version: v1.30

## Authority
This contract defines the central MCP server's tool schema federation and large-response handling rules.

## Schema Rules
- IDA tools expose `instance_id` as a required input.
- For client compatibility, the output schema must be object-compatible.
- The installed static catalogue is authoritative for bundled tools' descriptions and schemas. An older connected peer must not remove current documented parameters. Dynamic discovery may add extension tools absent from that catalogue.

- Startup and ordinary catalogue requests read the bundled schemas locally. An explicit refresh probes peer extensions. [Server](../../../src/ida_auto_mcp/server.py) tests cover initialization under registry contention. The [ordinary CLI](../../../src/ida_auto_mcp/stdio_startup.py) buffers the first initialize and starts a private worker. It allows up to three attempts with a ten-second handshake timeout per worker. [Shared stdio](../../../src/ida_auto_mcp/shared.py) can reconnect before the first initialize response. Only the initialize frame may be repeated. The optional [SDK client](../../../src/ida_auto_mcp/client.py) uses the same boundary for a closed startup connection.
- [Function scan](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) results indicate partial coverage for outstanding cursors, errors or differing repeated inspections. Fresh all-rules scans prime the IDB once, or a bounded neighborhood for requested addresses. Use stabilize=false to skip this step. Inferred type changes may explain a reopened review. An older name review can match a different inferred array width only if reconstructing the previous view at the same storage size reproduces the complete stored digest. Explicit type changes remain significant. A contextual pointer type on a zero literal alone does not establish a [layout dependency](../../../src/ida_auto_mcp/ida_mcp/api_analysis.py). A dereference, index or member access still does.
- [Fresh scans](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) distinguish changes between calls (changed_ctrees) from inconsistent double inspection (unstable_functions and partial). [Name reviews](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) may remain reviewed on an inferred local type change only after verifying the other identity components.
- [Protected type edits](../../../src/ida_auto_mcp/ida_mcp/api_types.py) report edit and function progress. [Execution](../../../src/ida_auto_mcp/ida_mcp/sync.py) checks the budget before caller decompilation and between edits. When interrupted by the deadline, inspect timeout_at, status and rolled_back. An expired deadline does not guarantee immediate return from the native SDK or undo. Record protection includes queued type propagation after an exception. Interrupted changes report data_integrity through the MCP error and retain the last unresolved report by operation ID in operation_status. Protected edits reserve a second per KiB before entering a native decompilation of 4 KiB or more, capped at 120 seconds. Truncated batch responses retain rolled_back_by.
- [Argument removal](../../../src/ida_auto_mcp/ida_mcp/api_coverage.py) supports opt-in interprocedural evidence for the x64 RCX, RDX, R8 and R9 registers. [Input tracing](../../../src/ida_auto_mcp/ida_mcp/callee_inputs.py) follows direct calls and jumps. A memory call through a known import slot may use an explicit fixed prototype. Unresolved transfers, partial writes and exhausted budgets block removal.
- [Callback declarations](../../../src/ida_auto_mcp/ida_mcp/callback_names.py) retain parameter names in supported C function pointer members. The callback_names report counts verified members. A layout or readback mismatch fails the declaration block.
- [Local names](../../../src/ida_auto_mcp/ida_mcp/local_names.py) distinguish explicit storage from inferred hints and default names. Use the argument flag for the role. The optional rename selector with position and expected_type requires an exact current type and rejects parameters and saved names. A vN string never authorizes positional fallback. [Prototype synchronization](../../../src/ida_auto_mcp/ida_mcp/api_types.py) verifies sibling overrides and mixed local renames after reapplying a function type.
- [Protected type batches](../../../src/ida_auto_mcp/ida_mcp/api_types.py) report the failing index when rolled back. Local argument changes report whether the stored prototype agrees. Explicit argument edits synchronize matching ABI locations in one verified write. Renaming or clearing an argument preserves its explicit type and verifies the stored signature and fresh bindings. Pending type propagation runs under the same record protection even when earlier analysis is queued. Review any fallback prototype_edit before applying it. Declaration blocks roll back on parse and layout errors. [Function flags](../../../src/ida_auto_mcp/ida_mcp/api_recovery.py) return a preview status and hint until preview=false.

- [Backup publication](../../../src/ida_auto_mcp/ida_mcp/api_core.py) requires a verified reopen of a separate packed snapshot. Snapshot decompilation requires matching fresh decompilations for every entry by default. Sample mode checks up to eight entries. Metadata mode omits this step. Inspect decompilation.status for skipped or partial sample coverage. [Record protection](../../../src/ida_auto_mcp/ida_mcp/data_guard.py) reports unresolved fragmentation as a partial operation. A previous edit may have persisted.

## Worker SDK selection

- The [worker compatibility module](../../../src/ida_auto_mcp/ida_mcp/compat.py) selects an [SDK adapter](../../../src/ida_auto_mcp/ida_sdk.py) in its own IDA process. The central server never selects a version on behalf of a worker.
- `server_health` returns the kernel string as `ida_version` and the selected implementation as `sdk_adapter`. The identifiers `ida-9.0`, `ida-9.1`, `ida-9.2`, `ida-9.3`, `ida-9.4` and `ida-9.5` match exact major and minor releases, including patch and service pack variants. Other releases select `generic`. This indicates capability checks, without a claim of full support.
- The same tool names and parameter schemas apply to all workers. Version-specific SDK return values are normalized before reaching the tools. A declaration with a populated type and an empty identifier can succeed. Resolving a named header function additionally requires an identifier.
- IDA 9.0 SP0 accepts an undo record in bytes and lacks a readable action label. Its adapter keeps only the last guarded token within the worker and invalidates it on IDB edits. Later versions verify the top label through the SDK. Neither mechanism is a backup.
- See [adapter tests](../../../tests/test_compat_fallbacks.py) and [live worker checks](../../../tests/test_coverage_gui.py).

## Conditional file inputs
[Server-side input resolution](../../../src/ida_auto_mcp/server.py) exposes `input_file` only when `IDA_AUTO_MCP_SCRIPT_DIR` is configured. A file replaces exactly one tool-specific argument. [Batch tests](../../../tests/test_workflow_gui.py) cover direct and guarded operations.

## Per-call execution budgets
- For tools exposing `timeout_sec`, the [synchronization layer](../../../src/ida_auto_mcp/ida_mcp/sync.py) uses the bound argument, including its declared default, for each request. Long-running worker operations accept whole seconds from 1 through 900. Management tools can have separate limits. The client must allow transport and queuing overhead.
- Worker timeouts can interrupt Python or request native cancellation. They do not prove that earlier writes were undone. Check current state before retrying.

## Output Rules
- When a write response from `set_type`, `rename`, `review_batch` or `apply_annotations` exceeds the character budget, the [server](../../../src/ida_auto_mcp/server.py) returns a JSON summary with `truncated` and `cache_id`. On array responses these are on the first row. Both text and structured output describe that summary. Fetch full details from cache offset zero. Very small limits may only fit totals or require a larger minimum envelope.
- Large outputs may be served as preview + cache pagination.
- The text serialization preserves Unicode characters directly. Cache offsets measure characters in that serialization.
- Cache retrieval is performed via `get_cached_output` using offset/size.
- The text before the truncation notice is an exact prefix of the cached JSON. The notice gives the next character offset. Concatenating that prefix with the remaining chunks must reproduce the full serialized result, including Unicode and JSON escapes.
- Clients reading only the structured preview can retrieve the full serialized result from offset zero.

## Python Execution Contexts

- [Checkpoint execution](../../../src/ida_auto_mcp/ida_mcp/api_python.py) binds an identifier to the same code and optional list data within a context. With a list the cursor advances after each successful item. Without data the worker retains a generator and suspends at simple loop boundaries. An interrupted or failed generator cannot resume. Neither mode guarantees interruption inside a single long native operation. Resetting the context discards both forms of checkpoint.
- During Python evaluation the request thread rejects interactive `ask_*` calls on patched IDA modules, captures their message and warning calls and suppresses rename warnings. A GUI timer may dismiss only recognized warnings through the same token checks used by `instance_dialogs`. Direct native dialogs and previously imported aliases can bypass Python wrappers. See [scenario checks](../../../tests/test_original_cases.py) and [dialog checks](../../../tests/test_lazy_cache_init.py).

- The [central server](../../../src/ida_auto_mcp/server.py) may advertise scoped file arguments for `py_eval` only when configured. It converts these to inline code and JSON data before routing. The selected worker retains its normal execution policy.
- Each evaluation receives its own `mcp_data` input and built-in print capture. No global process stream is redirected.
- `py_eval` without `context_id` uses a fresh namespace; existing stateless callers retain their behavior.
- `py_context(action="create")` creates an explicit isolated namespace and returns an opaque `context_id`. Passing that ID to `py_eval` retains user variables, function globals, mutable objects, and imported IDA modules between calls.
- `py_context` supports `list`, `inspect`, `reset`, and `delete`. Inspection returns names/types without executing stored objects' representations. Reset clears one namespace and its execution counters; deleting or resetting one context does not affect another.
- With a valid context, `py_eval(save_as="rows")` stores the native result under that name after successful execution. Its response includes a bounded summary and an empty result string. Printed output and errors use their usual channels.
- Each context can own one analysis snapshot. Capture publishes a replacement only after all selected functions succeed. Comparison retains the baseline. Reset, delete and IDB closure release it.
- Contexts belong to the owning IDA process and open IDB. Closing the database invalidates all its contexts, including closing and reopening the same file. A changed IDB path or stored input digest also invalidates them before reuse.
- Contexts survive MCP client reconnects while their IDA process/IDB remains open. They are in-memory state, never pickle files or automatic replayable snapshots. At most 32 contexts may exist per IDB.
- Execution uses the same restricted builtins and IDA import policy in both modes. Prebound helpers and builtins are refreshed per call. Main-thread serialization applies to context operations as to all IDA calls.
- With a checkpoint, completed units advance the in-memory cursor. A failed unit blocks automatic continuation. Inspect `actions`, `next_index` and side effects before choosing `retry` for a list item, `skip` for a suspended iteration or item, or `restart` to explicitly replay from the beginning. An exhausted generator after a failure outside a loop requires a restart. `skipped` identifies omitted units even after completion.
- Failed or cancelled execution may leave partial Python bindings and IDB mutations. `last_status` reports `new`, `running`, `ok`, `error`, or `cancelled`; it does not imply rollback.

Implementation and verification: `src/ida_auto_mcp/ida_mcp/api_python.py`, `src/ida_auto_mcp/plugin/ida_auto_mcp.py`, `tests/test_python_contexts.py`, `tests/test_py_eval_semantics.py`, and `tests/test_plugin_headless_detection.py`.

## Traceability
- Tool cache/federation: `src/ida_auto_mcp/server.py`
- Served English descriptions: API tool docstrings plus `src/ida_auto_mcp/ida_tool_schemas.json`; verified by `tests/test_static_tool_schemas.py`.
- Cache model: `src/ida_auto_mcp/cache.py`

For function scans, `expected_page_digest` pins a complete function page across continuations. Changes to raw findings trigger fresh verification independently of ctree changes. A different visible selection, including review changes, can invalidate the page digest. `idb_save.timeout_sec` accepts 1 through 86400 for full verification. Other worker budgets retain their documented limits.

For protected `set_type`, a timeout after dispatch can have `pending=true` and `applied=null`. Match the returned operation ID against `operation_status.recent_type_operations` before any retry. The router requests cancellation without replaying writes. Direct C callback members in nested records and selected conditional branches use the same signature and layout checks as top-level members.

Fresh scans and whole summaries carry `history_compared` and optional `history_warning`. The external history is bounded across databases and selections. Older entries may have expired, including on a second pass of a very large database. Pin and compare page digests for complete comparisons across runs. Counts refer to successful page observations, not the number of unique functions.

For independent snapshots in default `all` mode, [verification](../../../src/ida_auto_mcp/tools/database.py) requires two successive idat opens of one disposable file under the original timeout. Both must match the source decompilation set and metadata. No replacement takes place on a second-open error. Sample and metadata modes retain a single successful open. See [publication regressions](../../../tests/test_audit_123.py).

With `strict_legacy=false`, exact legacy component matches with missing global dependency evidence retain their prior visibility and contribute to `legacy_unverified`. Inspect the affected rows with `include_reviewed=true`. With the default `strict_legacy=true`, both [scan and summary](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) reopen them. A whole-summary continuation binds this option. Changed legacy evidence with unverified globals always requires reconfirmation.

In-place saving and explicit [headless close](../../../src/ida_auto_mcp/idalib_manager.py) require readable root metadata. If the stored identity cannot be confirmed, the explicit close request is refused. The [worker](../../../src/ida_auto_mcp/idalib_worker.py) rechecks before packing on shutdown. A missing root blocks packing. A nonzero exit of an owned or persistent worker cannot confirm a successful save. The [Windows event handler](../../../src/ida_auto_mcp/idalib_win_close.py) retains a process handle to check the persistent worker’s exit status.

## Follow-up verification in 1.27

- [Function scans](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) repeat the first fresh inspection without a matching baseline. A failure from either inspection remains visible. Differing results mark the page partial and stay out of history. Explicit `verify_stability=false` skips the first-view repeat. Changes still trigger verification. A positive offset outside a completed selection is an error. This applies to finding offsets for functions, globals, unowned code and audit passes.
- [Type batches](../../../src/ida_auto_mcp/ida_mcp/api_types.py) bind local selectors before editing. A second selection of the same storage ID in a function fails at that row. Normal atomic rollback rules still apply. Global readback includes `stored_type`. [Callback binding](../../../src/ida_auto_mcp/ida_mcp/callback_names.py) checks pointer modifiers and array dimensions against the parsed layout before reporting verified parameter names.
- [Record protection](../../../src/ida_auto_mcp/ida_mcp/data_guard.py) captures existing structure metadata before type replacement. A verified global resize applies only at the selected head with the observed declaration. A failed integrity postcondition also triggers undo for a protected type batch. [Saving](../../../src/ida_auto_mcp/ida_mcp/api_core.py) reports `integrity_warning` when the data audit is incomplete or detects mismatches. The save flag describes persistence. It cannot certify every layout.
- [Snapshot checks](../../../src/ida_auto_mcp/tools/database.py) discard an invalid view before exit when segments, module, stored fingerprint or stable metadata are missing. [Live identity](../../../src/ida_auto_mcp/ida_mcp/api_resources.py) includes the segment count. Owned saving exits require a matching identity with segments.

## Regression guards in 1.28

- [Whole summaries](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) check the entire returned `resume` object, including cursor, totals, errors and exclusions. The [database key](../../../src/ida_auto_mcp/scan_history.py) includes the normalized IDB path, stored input fingerprint, rules version and selection. Restart after a version or path change. A checksum catches accidental mixing of pages. It provides no authentication or guarantee that the database has remained unchanged. New exclusions belong in the top-level `skip_failed` argument.
- [Declarations](../../../src/ida_auto_mcp/ida_mcp/api_types.py) recognize comments after a parameter named `this` and report unresolved qualified dependencies. [Callback readback](../../../src/ida_auto_mcp/ida_mcp/callback_names.py) covers quoted tags, qualified typedefs, grouped pointer fields and additional indirection. The parsed ABI and physical layout remain authoritative. No-argument callbacks require no parameter names.
- [Record integrity](../../../src/ida_auto_mcp/ida_mcp/data_guard.py) observes the loss of an established structure declaration even when the head was created during the same monitored operation. A failed integrity check in `py_eval` reports the damage. Arbitrary Python writes have no automatic rollback.
- [Python loop checkpoints](../../../src/ida_auto_mcp/ida_mcp/api_python.py) use no named global binding. Script arguments and persistent variables named `__mcp_tick__` remain available across calls.

## Regression guards in 1.29

- [Metadata caches](../../../src/ida_auto_mcp/ida_mcp/api_core.py) compare IDA's database change counter before serving a cached view or its health status. A changed counter invalidates strings, functions, function queries and globals even without an IDB notification. Each view is rebuilt on demand.
- [Record integrity](../../../src/ida_auto_mcp/ida_mcp/data_guard.py) reports an unverified replacement of a monitored UDT with another UDT even when the new physical size matches the new declaration. The example includes the previous type and `current_type` when available. A verified global type request must match the final address, type and size. An explicit Python write can remain in the database after `integrity_failed`.
- [Opening evidence](../../../src/ida_auto_mcp/identity.py) recognizes short uncompressed IDA 9.5 IDA2 payloads with the known header layout. [idalib_open](../../../src/ida_auto_mcp/idalib_manager.py) returns `truncated_payload` with zero worker attempts and [idb_verify](../../../src/ida_auto_mcp/tools/database.py) reports zero native opens for this condition. The check is a lower bound. Compressed payloads and other layouts still require native verification.

## Session logging

- The [central server](../../../src/ida_auto_mcp/server.py) exposes `debug_logs` without an IDA worker. [Settings](../../../src/ida_auto_mcp/tools/debug_logs.py) are opt-in and persist per registry. Global mutations require `scope="global"`. A single registration override takes precedence until `inherit`, a new registration, or global disable. Multi-target calls use the least verbose applicable level. Global protocol and management calls use the global level.
- `enable` defaults to `normal` metadata summaries. `errors` filters these to failed requests. `full` records complete JSON-RPC objects at dispatch and return, including error payloads. Scope and level are checked again before each append. Disabling capture may leave an outstanding request without a reply in the file. The initiating enable call occurs before recording starts.
- Each [stdio connection](../../../src/ida_auto_mcp/vendor/zeromcp/mcp.py) receives a random identifier. Shared connections retain their client-visible request IDs. A logging failure must never replay a request or replace its response. The current server reports a write failure as `last_log_error` in the next status response. Logs are local and have no automatic deletion.
- [Transport tests](../../../tests/test_debug_logs.py) cover shared clients, cancellation and filtering. [Worker tests](../../../tests/test_debug_logs_live.py) compare the actual JSON-RPC objects with the recorded requests, error replies and cached output.
