# Recovery changes during 0.99 testing

Last updated: 2026-12-25

[Documentation index](README.md) · [Tool Federation v1.6](.ssot/contracts/tool_contract.md) · [Routing v2.3](.ssot/contracts/routing_contract.md)

These fixes ship in [1.0](https://github.com/gr0grig/ida-auto-mcp/releases/tag/v1.0). The original 0.99 test ZIP predates them. Restart the central MCP server and reload or reopen the selected worker when testing a local checkout. Existing running processes retain their loaded code.

## Scanner rule changes

The 0.99 scanner expanded `warning`, `call_signature` and `type_conflict`. A module with zero open findings on an older build can have new findings. Run a targeted pass for these rules when upgrading a completed module. Keep the prior totals with the exact selection. Avoid repeating a full pass after each edit.

- [Review matching](../src/ida_auto_mcp/ida_mcp/api_reviews.py) reads both IDB store names. The first explicit write consolidates the stores. A legacy decision without component fingerprints needs verification immediately. Matching older evidence that gained a known suffix retains the note and review ID when the match is unique. Check the evidence before reconfirming.
- [Function scans and statistics](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) report `legacy_reopened`, `rules_version` and `unreviewed_by_rule`. The last counter counts open findings with no matching review for each expanded rule. Whole scans accumulate it per scope. The database does not record every old scan result, so the counter cannot establish the date a finding first appeared.
- [Instruction checks](../src/ida_auto_mcp/ida_mcp/recovery_evidence.py) classify a bounded switch as a remnant only when the comparison register, limit and unsigned default edge agree with switch metadata. Missing a Win64 integer argument register write in the call block prompts a check of incoming values. The mismatch remains visible.
- [Pointer analysis](../src/ida_auto_mcp/ida_mcp/ctree_repairs.py) uses signed offsets at the target pointer width. A verified 128-byte cursor advance with contiguous vector transfers is a remnant. Select the specific rule or set `include_remnants=true` to see these cases.

## Edits and long operations

Set `timeout_sec` in each expensive call, for example `review_batch(instance_id=id, items=rows, timeout_sec=600)`. The worker budget is 1–900 whole seconds. A native operation can finish after cancellation. Check `operation_status` and read back completed edits before retrying. Increase the caller's own transport deadline as needed. [Worker execution](../src/ida_auto_mcp/ida_mcp/sync.py) and [HTTP forwarding](../src/ida_auto_mcp/router.py) use the supplied budget.

- [Types](../src/ida_auto_mcp/ida_mcp/api_types.py) keep the record size by default when narrowing a field. `allow_resize` permits resizing the member. Use `keep_size=false` only for an intentional layout change. For compatible prototypes, `preserve_locals=true` retains user arguments in unnamed or `aN` positions. Check `lost_names` before using `allow_rename=true`. Inspect the saved function name and signature. Local batches bind selectors to their starting definition and storage before edits can change generated names.
- [Annotations](../src/ida_auto_mcp/ida_mcp/api_recovery.py) report preview status and a write hint. Pass `preview=false` to `rename_field` or `dry_run=false` to `apply_annotations`. A matching `expected_name` authorizes that name change under the default conflict policy. Other protected fields still require consent.
- [Local renaming](../src/ida_auto_mcp/ida_mcp/api_modify.py) supports up to 20,000 local-only edits. It binds once, writes once and verifies with one fresh decompilation per function. Inspect `local_verified` and `local_failed`. To transfer just stored names between matching copies without decompiling, export `saved_local_names(addr=entry, max_output_chars=0)`. Pass the complete result as `snapshot` on the other worker. Review the preview before setting `preview=false`. The input digest, SDK, address, bytes and frame must agree. Existing name conflicts require `overwrite=true`. This preserves existing types and comments. Storage verification alone cannot prove the rendered pseudocode, so verify separately with `list_locals`.
- [Batch reviews](../src/ida_auto_mcp/ida_mcp/api_reviews.py) return `saved`, `skipped`, `total` and indexed outcomes. Request `verbose=true` for full notes. Leave `partial=false` for atomic validation. With `partial=true`, inspect stale, ambiguous and duplicate rows, including current candidates. The [server](../src/ida_auto_mcp/server.py) caches full oversized write responses. Use the summary's `cache_id` from offset zero.

## Incident test map

Numbers refer to the 30 reported incidents. The [public workflows](../tests/test_099_workflows.py) use synthetic fixtures. The [opt-in cases](../tests/test_099_cases.py) copy packed IDBs from `IDA_MCP_CASES/*/repro/` to a test directory. Those inputs are private and are excluded from the repository. Test names start with the incident numbers except where specified.

| ID | Scenario and assertion |
| --- | --- |
| K1 | [Instance listing](../tests/test_list_instances_schema.py) distinguishes databases with the same input path. |
| K2 | Function readback includes its name and explains unnamed temporaries. |
| K3 | [GUI reopen](../tests/test_recovery_tools_gui.py) refuses a different path, waits for exit and checks a new PID and matching digest. |
| 1 | Narrowing the final four-byte field to a boolean keeps the 392-byte stride. |
| 2 | Two prototype edits preserve a user argument. An explicit replacement requires consent. |
| 3 | Field preview makes no edit. Explicit application succeeds. |
| 4–5 | Annotation preview, matching name consent and stale-name rejection are checked separately. |
| 6, 21, 27 | A single decision at 800 characters and a 22-row batch remain usable. A mixed batch reports stale evidence and a missing function while saving a valid row. [Atomic mode](../tests/test_recovery_tools_gui.py) writes nothing on mismatch. |
| 7 | [Server integration](../tests/test_server_integration.py) reads four compact edits, including a failure, and reconstructs the full result from cache. |
| 8 | A timed Python rename crosses 15 seconds. A one-second deadline and invalid budgets fail explicitly. |
| 9 | A large function supports both review tools with a 600-second budget. |
| 10, 13 | Grouped renames verify both bindings. A stale selector returns current candidates. |
| 11–12 | A cosmetic edit preserves legacy status. Extended warning and call evidence keep the saved notes. |
| 14 | A fresh copy exposes 3,136 previous decisions without a GUI save. |
| 15 | A second client sees the running operation ID and elapsed time. The first operation can be cancelled. |
| 16 | A guarded switch becomes a remnant. Removing a previously applied call override on the test copy reproduces the stale register case. Page and whole counts agree. |
| 17 | A missing snapshot directory produces a specific error and optional creation succeeds. |
| 18 | A function with over 11,000 locals exercises bulk rename and readback. A separate pair of copies exercises saved-name export, preview, identity rejection and import. |
| 19 | Qualified declarations, references and arrays are checked on native fixtures and a packed database. |
| 20 | Two functions retain original local bindings across renumbering. |
| 22 | [Lock failure](../tests/test_server_integration.py) returns structured retry information. |
| 23 | Clock access works. File calls explain the supported in-memory JSON path. |
| 24 | Five cursor advances in four functions have signed offsets and no split recommendation. |
| 25 | Two packed copies reopen with headless idat. An injected failure retains the log and console tail. |
| 26 | [Entry-point tests](../tests/test_package_identity.py) verify the replacement command and [migration instructions](installation.md#migrating-scripts-from-ida-multi-mcp). |

## Verification on Windows, 2026-12-25

- Offline suite with live integrations disabled — 766 passed, 937 skipped. The skips include opt-in IDA and external fixture cases. Live results below come from separate invocations.
- IDA Professional 9.5 headless — the final targeted run passed 45 cases. The GUI-only reopen case was skipped and two expensive cases ran separately. The large review and massive rename both passed headless and in isolated GUI sessions. The GUI test sets the session's `MAX_FUNCSIZE` to 256 KiB for the 209 KiB function. The GUI run also checked the stored names after fresh pseudocode verification.
- IDA Professional 9.5 isolated GUI — verified normal reopen, matching input and changed PID, legacy review visibility before a save, busy-client diagnostics, timed Python rename, partial reviews, snapshot directory creation and local-name transfer. The [desktop observer](../tests/gui_observer.py) checked isolation and dialogs.
- IDA Professional 9.0, 9.1, 9.2, 9.3, 9.4 and 9.5 — tested `saved_local_names` between disposable database copies headless and in isolated GUI sessions. Qualified declarations and references passed on fresh headless fixtures on all six releases. IDA 9.2 did not open the 9.5 packed qualified-type reproduction, so the original packed case was verified on 9.5. The cross-version results concern the named scenarios only.
- [Verification using idat](../src/ida_auto_mcp/tools/database.py) passed for both reported snapshots. The reference case returned 2,766 functions. The old review store contained 3,136 entries on the same initial input in GUI and headless tests.
