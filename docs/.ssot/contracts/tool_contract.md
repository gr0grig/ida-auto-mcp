# Tool Federation Contract

Last updated: 2026-12-29
Version: v1.217

## Stack addresses in pointer differences

For indexed x64 MOV loads using a displacement into a different global array, preview `repair_pointer_index(addr, sites, base_lea="...", target_array="...")`. Supply the RIP-relative LEA address, the typed array address and up to 32 load sites. Verify the caller's index bounds and scale separately. The plugin checks the base register lifetime, eight-byte loads, array stride and field offsets. It preserves the effective address by subtracting the base delta from each displacement. Set `preview=false` to persist and keep the undo token. Recheck `repair_status` and decompile after reopening with the plugin. Changes to the function bytes or incompatible array type disable the repair.

[repair_pointer_index](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) also accepts x64 LEA sites where Hex-Rays displays the low 32 bits of RSP plus a displacement. The [repair](../../../src/ida_auto_mcp/ida_mcp/ctree_repairs.py) requires a second LEA with the same displacement and stack offset referencing an element of a known local byte array. It retains the original four-byte cast. Submit LEA and SUB sites separately. Inspect the preview and verify the resulting expressions with `repair_status` and fresh pseudocode. Native diagnostics can still refer to the original unused register local. The repair requires the plugin on reopen. [Live tests](../../../tests/test_log_scenarios_live.py) check selection, rejection, preview, application and undo.

## Store width and byte lifetimes

The [store repair](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) supports two additional x64 modes. For a `type_conflict` at a 64-bit MOVNTI instruction rendered as `_mm_stream_si32`, pass `mode="stream64"` and the exact instruction sites. For a byte MOV store fed by overlapping register lifetimes, use `mode="low_byte"` and one site in a leaf function. This mode mirrors the low byte on entry and after definitions. Preview first. Verify both branches, then persist with `preview=false`. Repairs use the IDB and require the plugin on reopen. Check `repair_status` and rerun the scan. [Regression tests](../../../tests/test_log_scenarios_live.py) include a genuine 32-bit store, an overlap with unequal branch values and undo.

## Numeric member addresses

`decomp_scan(kinds="field_type")` reports numeric member addresses such as `&p->0` when an anonymous aggregate is used directly. A named field reached through anonymous parents remains valid. Inspect the reported site with `union_selection`, verify the layout and native access width, and select a named member only if it represents the same bytes. Check fresh pseudocode after the edit. The [live fixture](../../../tests/test_log_scenarios_live.py) covers detection, a named-field control and reinspection after member selection.

## Grouped review requests

`review_batch(groups=...)` accepts 1–100 groups and at most 500 rows in total. Every group specifies an exact function entry, one rule and ordered rows. An optional `note_prefix` of up to 1024 characters supplies shared context. Include the separator in the prefix. Each row still requires a nonblank individual note. The full concatenated text is stored per finding. Each row keeps the site, subject, evidence, individual note and optional related addresses. Indexes are zero-based across the request. The same fresh matching, fingerprinting and atomic save apply as for items. See [live tests](../../../tests/test_log_scenarios_live.py).

## Removing superseded reviews

Use [review_batch](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) with only `forget` and an optional timeout. Pass 1–500 distinct existing review IDs. A duplicate or missing ID rejects the entire list before writing. Success requires a full readback of the remaining review dictionary. The response includes `forgotten` and `remaining`. [Live tests](../../../tests/test_log_scenarios_live.py) check invalid lists, retained decisions and resubmission.

## Separate folded stores

When a local no longer matches `expected_type`, `set_type` rejects the edit and returns `local_id`, `observed_type` and `observed_at`. A preflight mismatch precedes the batch. An apply mismatch can reflect type inference from earlier edits. The observation can become stale after rollback or subsequent edits. Check the current binding before retrying. Short summaries include `type_conflicts` if space permits. See the [propagation and rollback test](../../../tests/test_log_scenarios_live.py).

When Hex-Rays extends a byte array into unused frame space, `set_type` accepts a local edit with `expected_type` and `stack_tail_gap` equal to the exact number of unused trailing bytes. Verify all indexed accesses and lengths passed to callees before declaring a gap. This check can reject direct references but cannot infer dynamic bounds. Preview first. The operation checks the fresh local, the physical frame member and the gap. It rejects overlapping bindings and mismatched sizes. See the [stack array test](../../../tests/test_recovery_gaps.py).

For x86 low-bit AND masks, `register_evidence(conditions=[...])` reports `bounded_mask` when every known incoming edge directly checks an unsigned bound on the same register at the same or greater width. Unmatched edges remain unresolved. `decomp_scan` includes the comparisons and branches in optimized-away warnings, which still require review. See the [join and bypass tests](../../../tests/test_recovery_gaps.py).

Use `separate_stores(mode="register_copy")` at an x64 MOV between distinct 32-bit general registers when a folded copy loses the value saved across a call. Preview checks for a local assignment at the exact site and another reference to the destination register's local. Verify the expression against the machine code and rescan for uninitialized locals. The [repair hook](../../../src/ida_auto_mcp/ida_mcp/ctree_repairs.py) prevents propagation of the zero extension without replacing the instruction. Apply with `preview=false` and keep the plugin installed on reopen. [Live tests](../../../tests/test_log_scenarios_live.py) cover an indirect call, invalid sites, preview, status and undo.

Use `separate_stores(mode="movd_zext")` at a reported x64 MOVD/VMOVD register transfer or MOVMSKPS/VMOVMSKPS mask extraction when Hex-Rays leaves the upper half of the destination live in a LODWORD assignment. The plugin checks for an unsigned 32-bit source assigned to a separate 64-bit local. A mask extraction also requires a matching movemask helper before and after the change. An inline assembly instruction without that lifted assignment (observed on 9.2) is rejected. Preview before applying and keep the plugin installed on reopen.

Preview `separate_stores(addr="function", sites=["first_store"])` for x86/x64 copies that Hex-Rays folded into one double-width assignment. Check the original MOV store, load and second store against both returned assignments. Use `preview=false` to persist the change and retain the undo token. The plugin prevents propagation of the second load during decompilation. `repair_status` checks both assignments on reopen. A change to function bytes or chunk boundaries disables the repair.

[Implementation](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) and [live regression](../../../tests/test_log_scenarios_live.py).

## Folded record stores

[decomp_scan](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) reports a type_conflict review candidate when a struct or union assignment through the address of a field spans beyond the surrounding struct. Compare the native store destinations with the displayed assignment before changing types. A combined assignment can stand for separate writes to parallel arrays. [Live tests](../../../tests/test_log_scenarios_live.py) cover a 16-byte copy, two separate lane assignments and full-width destinations.

## Sequential local type edits

[set_type](../../../src/ida_auto_mcp/ida_mcp/api_types.py) verifies each sequential write against a fresh decompilation. In a local-only request with baseline checks, the next edit to the same function can use this verified tree for selector resolution. A failed edit, function change, argument synchronization or separate stack transaction breaks reuse. The tree never crosses requests. [Regression tests](../../../tests/test_recovery_performance.py) count fresh decompilations and check rollback on stale input.

## Repeated review writes

[review_batch and review_finding](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) validate each finding and rebuild its fingerprints before comparing the complete record. `review_finding(action="audit_ids")` checks stored IDs against saved findings without decompilation or writes. It returns `checked`, `mismatches`, `conflicts` and `next_offset`. The offset and count page only conflicts sorted by ID. `expected_id` is null when the identity cannot be computed. Current evidence still requires a scan. An identical retry counts as accepted without rewriting the database blob. A changed record, a moved review key or a missing migration marker still requires a write. [Live tests](../../../tests/test_log_scenarios_live.py) check retries, changed evidence and migration.

## Two assignments to the same stack slot

[split_stack_local](../../../src/ida_auto_mcp/ida_mcp/api_types.py) accepts an optional `original_at` for the assignment boundary. Use it when Hex-Rays replaces the original lifetime on a single split. Select two distinct full-width assignments to one unedited stack local. Preview first. Both returned IDs may differ from the input. Use the returned original ID to repeat the operation. The tool verifies both definitions, the stack location and the other lifetimes in that slot. Preview and failed writes restore the prior local settings. [Headless tests](../../../tests/test_decomp_scan_gui.py) cover rollback on the second write, retries and reopening.

## Union expressions at indirect calls

[union_selection](../../../src/ida_auto_mcp/ida_mcp/api_types.py) returns sorted, distinct `related_addrs` for union expressions owned by another instruction on the [rendered pseudocode line](../../../src/ida_auto_mcp/ida_mcp/utils.py) or inside the nearest call. Each edit requires the owning address and its current expression ID. Supply `inspect_addrs` for 1–100 additional addresses in the same function. The read-only `sites` array starts with `addr` and preserves order and duplicates. All sites share one fresh tree. The execution budget is 1–900 seconds, default 120. Callback analysis reuses the resolved storage for both prototype and parameter checks within the same call.

## Inferred types within a local batch

For local-only `set_type` requests, `expected_type` must match the initial binding. When an earlier successful edit in the same function causes Hex-Rays to infer the exact requested type, the worker still writes and verifies the explicit local override. This requires an unchanged definition, location and width, and excludes arguments and split variables. A different inferred type or a stale initial request still fails.

For [register type batches](../../../src/ida_auto_mcp/ida_mcp/api_types.py), use distinct current `local_id` values in one function. A reused register without `expected_type` is eligible only with an explicit saved name. Supplied type guards always apply. Fresh verification compares all binding IDs, widths, names, name provenance, argument and split flags, unselected explicit types and the requested types. New overlaps or changed bindings cause rollback. [The live regression](../../../tests/test_recovery_performance.py) checks automatic names, stale type guards, preview and undo.

## Local rename batches

`rename` resolves repeated function addresses once per local batch. Clearing a saved name verifies the exact SDK location among entries at the same definition address. The lookup is rebuilt from the stored settings after each write and discarded before the next request.

## CPUID register definitions

On x86-64, `decomp_scan` recognizes the zero-extended RAX, RBX, RCX and RDX results of CPUID at a matching inline assembly definition. Other registers and unrelated definition sites remain subject to the usual uninitialized-local checks. The inline assembly finding stays visible.

## Batch review matching

Within one request, `review_batch` indexes repeated findings by function, address, rule and the supplied subject or evidence. Duplicate matches remain ambiguous. Reconfirmation uses the complete candidate set. For partial failures, `current_total` counts all candidates at the site. The three-row `current` preview shows ambiguous matches first or, for stale evidence, prioritizes the requested nonempty subject. Suggestions never authorize a write. No match index survives the request. The [review handler](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) resolves each distinct function address and checks each related mapping once per batch. If both `ea` and `addr` appear they must agree. Non-null `subject` and `evidence` must be strings and non-null `related_addrs` must be an array of addresses. Malformed fields abort the entire batch even with `partial=true`. Set `failures_only=true` to receive `saved`, `skipped`, `total` and a `reviews` array containing only skipped rows with their original indexes. Leave it off when you need review IDs. It cannot be combined with `verbose=true`.

## Windows session lifetime

When Windows reuses an IDA PID, a local process created more than one second after registration is treated as a different process. Registry cleanup compares the observed registration under lock. Missing timestamps and unavailable creation times do not prove reuse. This check never terminates a process.

## Authority
This contract defines the central MCP server's tool schema federation and large-response handling rules.

## Local rename conflicts

When a local rename conflicts with a name in the same function, the rejected row reports `conflict_source` (`existing` or `batch`) and `conflict_local_id` (null if the owner is ambiguous). The ID describes ownership during binding. Check the owning row's outcome before retrying. With `suffix_conflicts=true`, suffix selection starts at 2, takes the first free name, and reconsiders names freed during the batch.

## Call operand verification

[local_usage](../../../src/ida_auto_mcp/ida_mcp/api_recovery.py) accepts `include_summary=false` to skip bindings and lifetime counts on later pages. It still refreshes the tree and returns identical occurrences, argument details, block context, totals and offsets for an unchanged function. The default includes both summaries. The same 1–900 second `timeout_sec` (default 120) applies to that request, [split_stack_local](../../../src/ida_auto_mcp/ida_mcp/api_types.py) and the [workflow commands](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) `split_register_local`, `merge_stack_locals`, `auto_rename_locals` and `reconstruct_stack_store`.

`apply_call_types` accepts an explicit `timeout_sec` of 1 through 900 seconds, default 120. `operation_status` identifies the function during inference and reports the number of matches before preview or application. Grouped call operands are checked against every corresponding call expression in a fresh tree per function, including duplicate renderings. Preview restores and verifies the previous operands.

## Type edit diagnostics

For a function entry, send `addr` and the complete prototype in `signature`. Missing or blank signatures, missing entry addresses, and unknown edit kinds return a per-item error with `ok=false` and `applied=false`. A `ty` value alone does not stand in for a function prototype.

## Scan progress and coverage

- `uninitialized_local` retains a remnant with the exact instruction when a full YMM logical result is represented by two 16-byte writes to the same union at byte offsets 0 and 16. Both stores must match the instruction address and destination. Native warnings, missing halves, self-inputs, and assembly-only flags remain reviewable.

- Review calls default to fresh decompilation. For an unchanged database, explicit `use_cache=true` also permits Hex-Rays to reuse a ctree for metadata-only findings such as `ida_problem`. The current findings, references, layouts, and review fingerprints are still checked. Unrequested related functions keep fresh decompilation.

- [Paired diagnostics](../../../src/ida_auto_mcp/ida_mcp/api_pseudocode.py) report the current pass and phase in `operation_status`. A single native decompilation may take longer than a minute. Check the phase and responsiveness before treating a long operation as a hang.
- [Strict scans](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) distinguish priming from inspection and identify both passes. Optional `library_local_names` maps each flagged library function address to the number of visible local naming findings on the entire page. Count the map once across finding slices. The map is part of the page digest. It does not filter findings or establish provenance.
- When [IMPRINT](../../../src/ida_auto_mcp/ida_mcp/api_knowledge.py) rejects a diagnostic page, `skipped` counts all checked entries withheld from publication. Read `errors`, `unstable_functions` and continuation separately.

## Discovery and request compatibility

- [Discovery](../../../src/ida_auto_mcp/server.py) responds to `server/discover` before initialization. Clients can negotiate the advertised 2025-06-18 protocol with `initialize`. The response is private and has zero cache lifetime.
- [Field references](../../../src/ida_auto_mcp/ida_mcp/api_analysis.py) use the member index of the selected structure or union. Missing members still return individual errors. IDA member references can be empty for calls visible only in pseudocode. Check [field_accesses](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) with a scoped list of functions and an explicit `timeout_sec` from 1 to 900.
- [Callback field edits](../../../src/ida_auto_mcp/ida_mcp/api_types.py) preserve parameter names from simple anonymous function pointer declarations by recovering names from the corresponding direct function declaration. The reconstructed pointer must match the parsed type. Preview and readback include the rendered names.
- [Virtual table audits](../../../src/ida_auto_mcp/ida_mcp/api_coverage.py) accept an integer `timeout_sec` from 1 to 900 with a default of 120. Each finding identifies the input table index and any supplied table address. For a method such as `BufferedInputReadByte`, the existing `readByte` slot matches only when the first argument is a pointer to the corresponding `BufferedInput` record. Explicit expected and base names remain independent evidence.
- [Global previews](../../../src/ida_auto_mcp/ida_mcp/api_types.py) report `size_matches` when `expected_size` is supplied. A successful preview with `can_apply=false` describes a blocked edit. A write requires the proposed type size to match the expectation.
- [Python evaluation](../../../src/ida_auto_mcp/ida_mcp/api_python.py) resolves legacy calls to missing `get_ordinal_qty` and `tinfo_t.get_type_alignment` through `get_ordinal_limit` and `get_alignment` respectively. The fallback runs in the script without repeating earlier statements.

## Central runtime updates

- [server_status](../../../src/ida_auto_mcp/central.py) and `server_update(action="check")` are passive. Status reads the registry snapshot and process-local observations keyed to the registration. Local registrations whose process is unavailable appear separately under `stale_workers`. This diagnostic does not remove registrations or contact IDA. Status excludes its own call from `active_requests`.
- `server_update(action="apply")` and automatic admission before an idle ordinary request use only this installation's published `current.json`. Results include `current`, `ahead`, `available` (check), `deferred`, `updated` and `failed`. Only a newer integer version pair may activate. The same failed selection needs explicit retry or a new selection.
- The [loader](../../../src/ida_auto_mcp/central_runtime.py) verifies the package digest, syntax, catalogue and central ABI before switching dispatch. A changed pointer during preparation rejects the candidate. A running dispatch, background similarity build or detached type request defers replacement. Queued work executes under the generation selected at dispatch.
- The [server](../../../src/ida_auto_mcp/server.py) retains its registry, manager, connection identity, cancellation state, read views and cached output handles. Workers keep their own code, open databases and Python contexts. The stable update controller, process manager and [transport](../../../src/ida_auto_mcp/vendor/zeromcp/mcp.py) require a planned reconnect for incompatible changes. Existing initialized clients receive a tool list change notification on their next response.
- [Offline regressions](../../../tests/test_central_update.py) and [shared-client checks](../../../tests/test_central_live.py) exercise failure isolation, deferred execution, notifications, cancellation and headless continuity.

## Type previews and input errors

The [atomic call-site group](../../../src/ida_auto_mcp/ida_mcp/api_types.py) tracks attempts before invoking IDA and reads back each operand after rollback. A rejected write identifies its row. Aborted peers report `blocked_by` and a short error. A failed restoration reports `status="rollback_failed"`, `rollback_verified=false`, addresses in `rollback_errors` and a null `applied` for uncertain operands. Recheck these before retrying. [Live tests](../../../tests/test_log_scenarios_live.py) include a reported write failure after mutation and a false successful deletion.

The [type editor](../../../src/ida_auto_mcp/ida_mcp/api_types.py) uses `name` from `stack_frame` for `kind="stack"`. A preview reports current and requested types and sizes without calling the frame setter. Function signature preview requests reject the batch before writes. An omitted `expected_type` for an existing field returns the current declaration and does not change it.

The [coverage tools](../../../src/ida_auto_mcp/ida_mcp/api_coverage.py) and [workflow tools](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) report the failing row and required input for malformed argument selections, table specifications, structure fields and function entry lists. See [live regressions](../../../tests/test_log_regressions_live.py).

[Python execution](../../../src/ida_auto_mcp/ida_mcp/api_python.py) prebinds `mcp_counts` and `mcp_type_name` in fresh and persistent namespaces. SDK hints preserve the original error and do not retry scripts. The [registry cleanup](../../../src/ida_auto_mcp/health.py) after a live switch from versions before 1.68 uses the same registry file and preserves the host's session manager. See [migration tests](../../../tests/test_central_update.py).

## Local reuse

[Reuse v1](reuse.md) governs IMPRINT packs, guarded application and conditional read reuse. See [the workflow](../../imprint.md).

## Schema Rules
- IDA tools expose `instance_id` as a required input.
- For client compatibility, the output schema must be object-compatible.
- The installed static catalogue is authoritative for bundled tools' descriptions and schemas. An older connected peer must not remove current documented parameters. Dynamic discovery may add extension tools absent from that catalogue.

- Startup and ordinary catalogue requests read the bundled schemas locally. An explicit refresh queries up to four registered endpoints concurrently with a two-second socket timeout and preserves sorted peer priority. [Tests](../../../tests/test_server_integration.py) verify concurrency and the bundled catalogue. The [debug logger](../../../src/ida_auto_mcp/tools/debug_logs.py) counts top-level unstable functions as unsuccessful observations and excludes arbitrary Python results. For `declare_type`, layout bit offsets are field data. A nonempty layout mismatch list or failed block still marks the response as failed. [Server](../../../src/ida_auto_mcp/server.py) tests cover initialization under registry contention. The [ordinary CLI](../../../src/ida_auto_mcp/stdio_startup.py) buffers the first initialize and starts a private worker. It allows up to three attempts with a ten-second handshake timeout per worker. [Shared stdio](../../../src/ida_auto_mcp/shared.py) can reconnect before the first initialize response. Only the initialize frame may be repeated. The optional [SDK client](../../../src/ida_auto_mcp/client.py) uses the same boundary for a closed startup connection.
- [Function scan pagination](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) retains one serialized page up to 16 MiB per worker. Only a positive finding offset may reuse it. Scope, options, reviews and the observed database generation must match. A retained slice preserves the two inspection results, counts, errors and instability from the original page. A different digest is rejected. A cache miss requires fresh inspection under the supplied policy. A new finding offset of zero always runs the scan. During whole-database preparation, function additions trigger an index reconciliation by entry address before publishing a page. Previously inspected entries with inferred type or frame changes are prepared again. If discovery also schedules autoanalysis and type propagation, that generation cannot be trusted. The worker drains the queue, restarts preparation and reports `priming_restarted=true`. An unrelated structural invalidation discards the cursor.
- [Frame repair](../../../src/ida_auto_mcp/ida_mcp/api_stack.py) requires a current MERR_BADFRAME at an exact function entry and a vacant pointer-sized return slot. Preview is the default. Apply requires a guarded undo point. Verify the special member, original frame members and two matching fresh trees after inference. On failure report rollback status and preserve a conflicting return type as a diagnostic.
- Each [full scan](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) builds a fresh expression index per inspection. Calls, assignments, casts and local references retain their original order within each group. Function name checks include named callees. During bounded read-only walks [execution control](../../../src/ida_auto_mcp/ida_mcp/sync.py) checks cancellation and the deadline explicitly at each item. Native cancellation stays active. The [digest](../../../src/ida_auto_mcp/snapshot_sample.py) still includes every tree item, local and warning. A strict repeat independently decompiles, inspects, fingerprints and compares both findings and trees.
- [Function scan](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) results indicate partial coverage for outstanding cursors, errors or differing repeated inspections. Fresh all-rules scans prime the IDB once, or a bounded neighborhood for requested addresses. Use stabilize=false to skip this step. Inferred type changes may explain a reopened review. An older name review can match a different inferred array width only if reconstructing the previous view at the same storage size reproduces the complete stored digest. Explicit type changes remain significant. A contextual pointer type on a zero literal alone does not establish a [layout dependency](../../../src/ida_auto_mcp/ida_mcp/api_analysis.py). A dereference, index or member access still does.
- [Save diagnostics](../../../src/ida_auto_mcp/ida_mcp/api_core.py) count every physical size mismatch. Only matching terminated character units and bounded arrays of contiguous, separately typed elements without interior names or incoming references qualify as explained. Incomplete checks and unresolved mismatches retain integrity_warning. Examples group repeated layouts and prioritize unresolved differences. The [server summary](../../../src/ida_auto_mcp/server.py) preserves counts and warning status. These categories never relax record protection or snapshot verification.
- [Filtered scans](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) can inspect global references without unrelated expression checks. Object resolution is local to one inspection. Stability repeats acquire fresh results, including the complete ctree digest and the first reference address for each global.
- [Fresh scans](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) distinguish changes between calls (changed_ctrees) from inconsistent double inspection (unstable_functions and partial). [Name reviews](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) may remain reviewed on an inferred local type change only after verifying the other identity components.
- [Local type batches](../../../src/ida_auto_mcp/ida_mcp/api_types.py) bind independent same-width locals in one function before writing. A fresh decompilation must confirm each locator and exact user type. Eligible rows share one undo token and report local_batch. Parameters, aliases and frame repairs retain individual handling. expected_type checks the current printed type. Submit local previews separately with preview=true on every row. Success requires a confirmed rollback.
- [Protected type edits](../../../src/ida_auto_mcp/ida_mcp/api_types.py) report edit and function progress. [Execution](../../../src/ida_auto_mcp/ida_mcp/sync.py) checks the budget before caller decompilation and between edits. When interrupted by the deadline, inspect timeout_at, status and rolled_back. An expired deadline does not guarantee immediate return from the native SDK or undo. Record protection includes queued type propagation after an exception. Interrupted changes report data_integrity through the MCP error and retain the last unresolved report by operation ID in operation_status. Protected edits reserve a second per KiB before entering a native decompilation of 4 KiB or more, capped at 120 seconds. Truncated batch responses retain rolled_back_by. The [server summary](../../../src/ida_auto_mcp/server.py) also retains the common undo_token for a successful local batch or rollback markers for a verified preview.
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

## Diagnostics for recovery operations

- [Scan pages](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) warn when findings, functions, global objects or code spans remain. Read the remaining findings first. The next function, global or code page starts at finding offset zero.
- [Call inference](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) coalesces identical candidates at a single instruction. Conflicting evidence stops the group before a write. [Operand verification](../../../src/ida_auto_mcp/ida_mcp/api_types.py) checks every repeated expression and signature. Explicit duplicate edits remain invalid. Preflight reports invalid and skipped edits separately with zero-based blocking indices. All edits in the group still succeed or fail together.
- [Review batches](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) accept 1..100 entries for either items or reconfirmation IDs. [Python](../../../src/ida_auto_mcp/ida_mcp/api_python.py) can catch AssertionError, OverflowError and ImportError.
- [Log classification](../../../src/ida_auto_mcp/tools/debug_logs.py) ignores historical verification errors after a successful retry of idb_save or idb_verify. Full logs retain the previous attempts. Current errors still count.
- [Regression tests](../../../tests/test_log_scenarios.py) exercise duplicate and conflicting call nodes. [Headless tests](../../../tests/test_log_scenarios_live.py) check operand state, exception handling and review limits.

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

## Local naming evidence

[local_evidence](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) compares two fresh observations, including the paired diagnostic fingerprints, warnings, red spans and projection. For stable functions only, `detail="bindings"` returns local IDs, names and types. `detail="assignments"` also includes assignments. Both omit the line map and preserve diagnostic metadata and protected IDs. The default `full` includes all columns. Reduction happens after both full reads match. With `audit_saved_names=true`, both passes also check every named Hex-Rays saved locator against visible locals before filtering. The per-function `saved_names` object contains `checked`, `mismatches` and `conflicts`. Each conflict lists the stored `local_id`, `saved_name`, `current_names` at that location and all `visible_ids` using the saved name. A mismatch alone does not establish a lost edit. Generated locals are selected by default. `include_placeholders=true` adds numbered placeholders, including arguments and saved names. `protected_ids` identifies saved names in this mode. Prefer body references over declaration lines. `decomp_scan` can attach `instruction_context` to findings for scalar comparisons and x87 leaves without changing their status. Calls identify zero-based argument positions. Fields identify byte offsets. Context matches are lexical hints. Unstable observations and failures are separate from accepted rows. See [live comparisons](../../../tests/test_bulk_evidence_live.py).

## Database metadata differences

[metadata_snapshot](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) stores a detached, in-memory inventory per [Python context](../../../src/ida_auto_mcp/ida_mcp/api_python.py). It covers names, stored item types, both ordinary and repeatable comments including undefined bytes, function flags and frame sizes, saved local names, types and comments, and numbered definitions with member layouts. A successful capture replaces the previous baseline. Comparisons rescan the IDB without decompilation. Each change includes section, address or type ordinal, and added, removed or modified status. Use analysis_snapshot for rendered functions.

## Function ownership and referenced globals

[Function scope and global audit](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) read the live SDK chunk index and distinct data-reference targets respectively. Function scope reports unowned addresses and half-open chunk bounds. Global audit includes the patched byte count. Only the detached global index may be reused while a monitored IDB generation, path and worker epoch still match. Arbitrary Python calls invalidate it. Missing monitoring forces fresh enumeration.

## Stack member consistency

[stack_field_audit](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) rereads stack member references. Resolve each owner separately. An unresolved frame or ambiguous stack operand is an error. Arrays use element-relative offsets and nested records include overlapping intervals. Only mismatches are listed by default.

## Numbered type catalog

[type_catalog](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) reads all selected layouts on every request. It hashes declarations even for compact rows. Per-ordinal comparisons report differences within the selected scope, including ordinals that leave it. Requested exact names must exist. A missing TID yields null for xrefs.

## Selective paired batch reads

[analyze_batch](../../../src/ida_auto_mcp/ida_mcp/api_analysis.py) delegates selective requests to [paired reads](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py). Compare fresh pseudocode, ctree, warnings, red spans, overlaps and the selected output before suppressing unchanged functions. Filters affect only presentation. Failure or instability prevents a digest and unchanged credit. Existing default and warnings-only modes retain their return formats.

## Paired pseudocode diagnostics

- [pseudocode_check](../../../src/ida_auto_mcp/ida_mcp/api_pseudocode.py) accepts function entries or names in caller order, or visits IDB function indexes when omitted. Offset indexes the input. Count is 1 through 100. Duplicate entries on one page, invalid addresses and interior addresses are errors. Optional expected_sha256, expected_bits and expected_imagebase guard the input before traversal.
- Each valid entry receives two fresh DECOMP_NO_CACHE reads. After materialization the worker compares the SHA-256 of exact untagged UTF-8 lines joined with LF, the shared [ctree digest](../../../src/ida_auto_mcp/snapshot_sample.py), all Hex-Rays warnings, VOIDOP and ERROR spans, exact-name local ID candidates and independently flagged overlapping locals. It performs no review filtering, warning suppression or cross-call result reuse. This focused check does not prime neighboring functions. Broader analysis can subsequently change inferred types. A call invalidates previously retained function scan slices.
- checked counts stable successes, including functions with warnings. issues is keyed by entry. unstable_functions preserves both observations on disagreement, including a failed pass. Errors, instability, pending analysis or an interrupted read prevent page_clean and page_digest. An interrupted pair resumes at its original index. Cancellation propagates through [the worker](../../../src/ida_auto_mcp/ida_mcp/sync.py). The [router](../../../src/ida_auto_mcp/server.py) marks truncated pages incomplete and points to the full cached result.
- page_digest covers the ordered entries and observations for this page only. include_digests adds per-entry text and tree fingerprints. More pages also set partial. A clean page says nothing about other pages or other recovery rules. [Live verification and token benchmark](../../../tests/test_pseudocode_check_live.py) use disposable inputs.

## Name inventory

- [name_audit](../../../src/ida_auto_mcp/ida_mcp/api_name_audit.py) reads IDA function names, flags or numbered local types without decompilation. Optional expected_sha256 and expected_bits guard the selected input before traversal. Each request recomputes totals. Cancellation or timeout interrupts the walk without returning partial totals as complete.
- Function counts follow the [logged query](../../../tests/test_name_audit_live.py). sub_prefix counts names beginning with sub_. sub_embedded counts other names with an underscore followed by sub_ and a hex digit. unfinished counts the union of sub_ followed by hex at the start or after an underscore and any unknown_libname_ marker. Matches ignore case. Library membership uses FUNC_LIB.
- Type total counts resolved UDTs. Unresolved declarations are separate. Candidate rows include anonymous or generic record names, unresolved declarations and suspect member names. Field offsets are bits. These are review hints and do not clear or accept any decompiler findings.
- limit=0 returns only totals. A positive limit up to 500 adds columns, rows and next_offset over matching entries in IDB order. Restart after edits.

## Compact response tables

- The [shared encoder](../../../src/ida_auto_mcp/compact_output.py) runs after inspection or successful evaluation. Both options default to false. A table replaces records only when smaller in serialized characters. All indexes are zero-based. Each response carries its own decoding metadata.
- With [decomp_scan](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) and `compact=true`, `finding_columns` signals array rows in `findings`. Zip each row with those column names. For a column in `finding_values`, look up its integer cell in that column's string array. Merge any extra trailing object into the decoded row. This preserves sparse fields and explicit nulls. Without columns the ordinary objects apply. Inspection, review identities, page digest, errors, history, instability and continuation policy are independent of presentation. A truncated page only shows complete rows with their dictionaries.
- With `py_eval` and `compact=true`, `result_format` and `stdout_format` apply independently to the corresponding field. Decode `columns` and `values` as above for uniform records. A `json` marker describes original text. Reconstruct it with Python json.dumps using ensure_ascii when json equals ascii, compact separators when tight is true and one final LF when newline is true. Only exact round trips of a single JSON object or array are eligible. Text longer than 4,194,304 characters, unrelated text, stderr and failures stay unchanged. Python fields must save at least 24 characters and about one percent to justify the extra format metadata. Compare the digest before encoding. The option excludes checkpoint and save_as.
- [Decoder and regression cases](../../../tests/test_compact_output.py) and [live client round trips](../../../tests/test_compact_live.py) compare restored content, including strict continuation metadata.

## Compact Python output

- [Worker health](../../../src/ida_auto_mcp/ida_mcp/api_core.py) accepts `identity_only=true` to return the current IDB path, module, stored input fingerprint (nullable), bitness, image base, function count and analysis readiness. The default health reply is unchanged.
- [Python evaluation](../../../src/ida_auto_mcp/ida_mcp/api_python.py) supports `json_result=true` for JSON values with string keys, finite numbers and at most 64 nesting levels. Tuples become arrays. Context objects are detached on the IDA thread. Conversion errors are reported in stderr after execution. Caller-supplied result fields do not determine [log failure status](../../../src/ida_auto_mcp/tools/debug_logs.py).
- `if_digest="new"` requests a digest of result, stdout and stderr. On subsequent evaluations a matching output digest with empty stderr returns `unchanged=true` and the digest instead of those three fields. Changed output includes a new digest. Script errors remain visible. Evaluation runs on every call, including writes. Context IDs and data-integrity diagnostics remain outside the comparison. Neither option combines with checkpoints or save_as.
- The [central server](../../../src/ida_auto_mcp/server.py) caches oversized replies and returns a compact reference for these output modes. Clients must read the cached data from offset zero before using that result as a baseline.
- [Context tests](../../../tests/test_python_contexts.py) and [headless round trips](../../../tests/test_log_scenarios_live.py) check type preservation, errors, side effects, large results and cache recovery.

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

For independent snapshots in default `all` mode, [verification](../../../src/ida_auto_mcp/tools/database.py) requires two successive idat opens of one disposable file under the original timeout. Both must match the source decompilation set and metadata. A failed second comparison, partial identity, changed metadata or file, unrecoverable startup or timeout forbids replacement. On IDA 9.4 and 9.5 only, an [empty startup](../../../tests/test_snapshot_startup_live.py) before comparison invalidates the pair. Both module and digest must be missing twice, with matching segment and function counts, confirmed discard, no sidecars, and unchanged file identity, timestamp, size and SHA-256. At most two such startups can be discarded within the original deadline. Verification must then obtain two consecutive matching full checks on that same file. On success `opens=2` describes the accepted pair. After recovery, `launches`, `discarded_startups` and `verified_launches` expose the complete sequence for that attempt. Sample and metadata modes retain a single successful open. See [publication regressions](../../../tests/test_audit_123.py).

With `strict_legacy=false`, exact legacy component matches with missing global dependency evidence retain their prior visibility and contribute to `legacy_unverified`. Inspect the affected rows with `include_reviewed=true`. With the default `strict_legacy=true`, both [scan and summary](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) reopen them. A whole-summary continuation binds this option. Changed legacy evidence with unverified globals always requires reconfirmation.

In-place saving and explicit [headless close](../../../src/ida_auto_mcp/idalib_manager.py) require readable root metadata. If the stored identity cannot be confirmed, the explicit close request is refused. The [worker](../../../src/ida_auto_mcp/idalib_worker.py) rechecks before packing on shutdown. A missing root blocks packing. A nonzero exit of an owned or persistent worker cannot confirm a successful save. The [Windows event handler](../../../src/ida_auto_mcp/idalib_win_close.py) retains a process handle to check the persistent worker’s exit status.

## Strict snapshot preparation

[Snapshot preparation](../../../src/ida_auto_mcp/snapshot_sample.py) waits for queued analysis and checks the function addresses before and after fingerprinting. A failed first visit can recover after callee inference. Only the subsequent fresh traversal supplies reference digests. In default `all` mode the [worker](../../../src/ida_auto_mcp/ida_mcp/api_core.py) rejects an unavailable source decompiler (`no_decompiler`) or a failed source function (`source_unavailable`, with its address) before staging a copy. Both report `verification.opens=0`. These results never authorize publication. A successful strict copy requires complete, matching decompilations on both opens. No failed comparison selects a different mode.

The [verifier](../../../src/ida_auto_mcp/tools/database.py) uses the source profile's `cfg/hexrays.cfg` override when present and keeps user plugins out of its private profile. The verifier allows a short settling interval after repacking when the deadline permits. An empty root on initial open can trigger up to four total attempts under one deadline, each from an unchanged source file. Additional attempts retain the failure history. A changed digest, a decompilation mismatch or a failed second open of a pair remains terminal. See [retry tests](../../../tests/test_review_10.py) and [live drift detection](../../../tests/test_review_10_live.py).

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

- The [central server](../../../src/ida_auto_mcp/server.py) exposes `debug_logs` without an IDA worker. [Settings](../../../src/ida_auto_mcp/tools/debug_logs.py) are opt-in and persist per registry. Global mutations require `scope="global"`. `instance_id` resolves to the normalized absolute registered `idb_path`. Alternatively pass `idb_path` directly, including for closed databases. A database override survives registration and server restarts. It takes precedence until `inherit` or global disable. `disable` with `scope="global", keep_overrides=true` changes only the default. A plain global disable clears all settings, including overrides for closed databases. Multi-target calls use the least verbose applicable level. Global protocol and management calls use the global level.
- `enable` defaults to `normal` metadata summaries. `errors` filters these to failed requests. `full` records complete JSON-RPC objects at dispatch and return, including error payloads. Scope and level are checked again before each append. Disabling capture may leave an outstanding request without a reply in the file. The initiating enable call occurs before recording starts.
- Since 1.36 the [central router](../../../src/ida_auto_mcp/router.py) marks forwarded calls with `X-IDA-MCP-Logging: central` even when policy excludes them. The [HTTP listener](../../../src/ida_auto_mcp/ida_mcp/zeromcp/mcp.py) leaves those calls to the central server. For unmarked HTTP or SSE tool calls, the [worker observer](../../../src/ida_auto_mcp/tools/debug_logs.py) requires exactly one registration with the listener PID, port and a known database path. It applies the same saved policy to that database. It skips unrelated protocol traffic and unavailable or ambiguous registrations. The [IDALib manager](../../../src/ida_auto_mcp/idalib_manager.py) passes the registry location to its children.
- Worker fallback events have `source="worker"` and a per-listener `worker-<uuid>` session. They contain downstream IDs and envelopes at full level. One listener can receive calls from several clients. Only the central server knows the original client IDs, aggregate scope, management requests and final formatted responses.
- Each [stdio connection](../../../src/ida_auto_mcp/vendor/zeromcp/mcp.py) receives a random identifier. Shared connections retain their client-visible request IDs. A logging failure must never replay a request or replace its response. The current server reports a write failure as `last_log_error` in the next status response. Logs are local and have no automatic deletion.
- The [shared host](../../../src/ida_auto_mcp/shared.py) owns the settings snapshot and records traffic separately for each connection. Independent servers using the same registry detect replaced snapshots. The [writer lock](../../../src/ida_auto_mcp/filelock.py) serializes settings updates across threads and processes. Each change reads the latest file, flushes a temporary file in the same directory and replaces the previous snapshot atomically. The last committed change to the same key wins. Unrelated database updates retain each other.
- Each JSONL file has a separate write lock. An append already in progress may finish. A stop followed by a restart suppresses pending replies from the previous capture period. [Cached responses](../../../src/ida_auto_mcp/cache.py) retain their original database path. Similarity galleries and queued cancellations respect database exclusions.
- [Registry reads](../../../src/ida_auto_mcp/registry.py) for diagnostics never take the routing lock. If the registry is unreadable, global full capture still records the original request and routing failure unless stricter database rules apply. Unknown targets use the least verbose configured level. Global status sets `registry_unavailable` if it cannot resolve live instance IDs. The saved database map remains available. The [live context test](../../../tests/test_review_followup.py) verifies the recorded error and unchanged Python context.
- [Concurrency tests](../../../tests/test_debug_log_guards.py) cover simultaneous clients, server restart, cancellation with matching request IDs, malformed snapshots and failed writes. [Headless tests](../../../tests/test_debug_logs_concurrent.py) compare overlapping IDA calls through shared and separate servers and reopen a saved database.
- [Transport tests](../../../tests/test_debug_logs.py) cover shared clients, cancellation and filtering. [Worker tests](../../../tests/test_debug_logs_live.py) compare the actual JSON-RPC objects with the recorded requests, error replies and cached output.

### Single-function review batches

[review_batch](../../../src/ida_auto_mcp/ida_mcp/api_reviews.py) accepts one of `items`, `reconfirm` or `function_items`. The latter accepts 1–500 findings with a single explicit function entry. Mixed entries are rejected even in partial mode. The same matching and persistence checks apply to all sizes. Reference hashes are shared only within the current inspection. See [headless regression](../../../tests/test_log_scenarios_live.py).

### Related declaration blocks

[declare_type](../../../src/ida_auto_mcp/ida_mcp/api_types.py) accepts `atomic=true` to validate all final layouts in one undo transaction. A failure marks every block unsuccessful. Check `rolled_back` before retrying. Class preservation that requires a separate undo point remains per-block. [Tests](../../../tests/test_log_scenarios_live.py) verify layout failures, parser errors and dependent types.

### Truncated diagnostic replies

[The router](../../../src/ida_auto_mcp/server.py) preserves nonempty error and instability counts in compact diagnostic summaries. Check `errors_total`, `unstable_functions_total`, `imprint_errors_total` and `timed_out` before reading the complete response at offset zero. Unlimited output avoids a redundant size calculation. See [integration tests](../../../tests/test_server_integration.py).

### Windows worker lifetime

A [temporary worker](../../../src/ida_auto_mcp/idalib_win_close.py) observes the lifetime of its launching manager process on Windows. If that process exits unexpectedly, the worker follows its normal verified close path. Persistent workers remain available until explicitly closed. See [process tests](../../../tests/test_log_scenarios_live.py).
