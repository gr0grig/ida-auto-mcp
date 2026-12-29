# Recovery changes after 1.0

Last updated: 2026-12-29

[Tools v1.182](.ssot/contracts/tool_contract.md) / [Routing v2.7](.ssot/contracts/routing_contract.md) / [Registry v1.9](.ssot/contracts/registry_contract.md)

These are development builds. Restart the central server and reopen IDA workers to load all changes. Hot reload from 1.0 retains the old sync and ctree_repairs modules. Follow [the batch client guide](cli.md#batch-clients) to reuse a stdio session.

## 1.1 - sessions and persistence

- The [server](../src/ida_auto_mcp/server.py) serves the bundled catalogue before contacting IDA. If a client omits review_batch parameters, inspect a fresh tools/list after restarting that client and server. Explicit refresh_tools probes peer extensions. list_instances removes dead PIDs. A disabled data_file argument is rejected. decompile_to_file requires output_dir and rejects path and other unknown keys before creating files.
- [Python evaluation](../src/ida_auto_mcp/ida_mcp/api_python.py) supports loops inside direct ctree visitor subclasses, dir(), and prebound restricted re, json and time helpers. A registry read can proceed during a concurrent publish. Check py_context and operation_status before retrying interrupted writes.
- [Health](../src/ida_auto_mcp/ida_mcp/api_core.py) reports metadata_caches with cache_dirty and cache_age_sec. IDB notifications invalidate cached names, functions and strings. They rebuild on demand.
- idb_save copies return size_bytes and sha256. Inspect data_integrity.mismatches and examples for declared data whose physical item size differs. This check can take time on a large database. It cannot detect a lost declaration or identify the edit responsible. Some aggregates deliberately span items to preserve references. Review before repairing.
- [idb_verify](../src/ida_auto_mcp/tools/database.py) opens a disposable copy with idat. It can retry one incomplete root on another copy within the same deadline. Inspect attempts and reason. A checksum alone cannot prove a snapshot reopens. For open_database status 4, check ownership, unpacked sidecars and snapshot integrity. Keep the packed original intact.

## 1.2 - types and local names

- [declare_type and set_type](../src/ida_auto_mcp/ida_mcp/api_types.py) handle quoted qualified types, template members, this parameters, existing forward declarations and qualified constructors and destructors. A function declarator never renames the IDB function.
- With preserve_locals, placeholder aN and omitted names inherit meaningful argument names at compatible locations. Explicit replacements need allow_rename. Inspect lost_names, preserved_locals and the zero-based rolled_back_by. A named register local can become the corresponding argument. A global type edit checks the original user name.
- [rename](../src/ida_auto_mcp/ida_mcp/api_modify.py) rejects hidden unnamed variables individually. If a regenerated name differs, compare observed_name with name_after in the final tree. For argument edits, inspect prototype_synced. Review the proposed prototype_edit before passing it as the edits argument to set_type.
- For a reused aggregate, pass boundary="first_store" and new_type to [split_stack_local](../src/ida_auto_mcp/ida_mcp/api_workflow.py). Start with preview=true. Select a field assignment at offset zero and a new aggregate that fits the slot. Both lifetimes must survive readback.

## 1.3 - scans and operation status

- [decomp_scan](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) accepts timeout_sec from 1 to 900. With explicit addrs it defaults to at most 100 inputs, otherwise 10. Check partial and errors. Exhaust next_finding_offset before advancing next_offset and resetting finding_offset. Use next_global_start and next_code_start for the other scopes.
- Compare ctree_digests for decompiled functions, including functions without findings. Use verify_stability=true for selected functions to compare two fresh passes. The second pass supplies the findings. Check unstable_functions. Native type inference can vary with session history. New [reviews](../src/ida_auto_mcp/ida_mcp/api_reviews.py) include the worker rules_version. decompiler_variation can explain a change in inferred local types. Review reopened findings separately from legacy_reopened.
- [Register evidence](../src/ida_auto_mcp/ida_mcp/recovery_evidence.py) distinguishes IMUL destinations from source and address operands. For remove_unused_arguments on x64, opt into trust_callee_types=true only after checking declarations. Review call_evidence. Unknown and variadic calls remain uncertain. A proven vector copy or fill cursor can be a remnant.
- [Windows busy diagnostics](../src/ida_auto_mcp/identity.py) remain available during native calls that block Python. An operation_status result with partial=true is a local observation. Cancellation still requires a responsive control listener.

## 1.4 - stack layouts and rollback

- [merge_stack_locals](../src/ida_auto_mcp/ida_mcp/api_workflow.py) uses the byte offset from the start of the frame even with a nonzero frame pointer delta. Preview reports intersecting members and saved overrides. Applying the merge checks the offset, size and type in the frame and in fresh pseudocode. Inspect reason and rolled_back if either check fails.
- [set_type](../src/ida_auto_mcp/ida_mcp/api_types.py) guards stack local edits with IDA undo. A protected batch uses a single transaction. If an aggregate begins with partial stores, the first definition can move. Use the returned local_id. The tool retries binding only at a unique matching stack location. Check rolled_back before retrying a failed edit. Restoring saved local settings alone would leave the altered frame behind.

## 1.5 - repeatable scans and verified edits

- For whole-database validation with decomp_scan, use kinds="all" and stabilize=true. This primes inferred types in IDB order once, before the first page. It defaults on for fresh whole-database all-rules scans. Explicit true on selected addresses requests the same full warm-up. Resume partial priming at offset zero. Use ordinary targeted scans for everyday edits. A selected scan can reuse a successfully primed neighborhood for a subset while the monitored database revision is unchanged and autoanalysis is idle. After a timeout, retry the same selection to resume its cursor. Changes invalidate the cursor. A failed neighbor prevents reuse of the completed pass. The requested functions still receive fresh inspections with `verify_stability=true`. Priming costs an extra decompilation pass. Comparing ctree_digests still matters when inputs or environments differ.
- Stored name reviews can survive an equivalent inferred array representation if the previous full digest matches exactly. A renamed function still reopens the finding. [Register analysis](../src/ida_auto_mcp/ida_mcp/recovery_evidence.py) can follow direct calls within the proposed batch. Keep trust_callee_types off for unverified declarations.
- [Type edits](../src/ida_auto_mcp/ida_mcp/api_types.py) verify declaration blocks atomically and can reserve frame gaps after a narrower scalar. [Local renames](../src/ida_auto_mcp/ida_mcp/api_modify.py) can move a conflicting unused stack member with clear_stale=true. Inspect frame_rename. An argument rename preserves the stored argument type. A compatible local type edit can carry an explicit local name into a placeholder argument. Check prototype_synced before considering prototype_edit.
- [Stack merge](../src/ida_auto_mcp/ida_mcp/api_workflow.py) previews perform the edit, verify the frame and pseudocode, then undo it. Require verified and rolled_back. [set_func_flags](../src/ida_auto_mcp/ida_mcp/api_recovery.py) now labels a preview explicitly. Pass preview=false to write.

## 1.6 - guard physical records and verify backups

- [Data item protection](../src/ida_auto_mcp/ida_mcp/data_guard.py) watches structures undefined during set_type, declare_type, rename_field, apply_annotations and py_eval. A surviving identical declaration over a new isolated DWORD or QWORD can be restored using the original physical structure ID, including RVA layouts. Conflicting annotations, types or items block automatic repair. Inspect data_integrity and partial. This does not roll back arbitrary Python code, repair a pre-existing split or monitor edits outside these calls.
- [idb_save](../src/ida_auto_mcp/ida_mcp/api_core.py) stages independent snapshots beside the target and checks a disposable copy with the corresponding idat before replacement. The source module, digest and function count must agree. Old backups survive a failed check. Unpacked destination sidecars prevent replacement. Use timeout_sec to budget the entire operation. An in-place save still uses the active IDA session.
- [Verification](../src/ida_auto_mcp/tools/database.py) reads metadata before and after comparison, retrying incomplete or inconsistent roots once within the same deadline. [Initialization error 4](../src/ida_auto_mcp/identity.py) reports observable header, section, sidecar or Windows sharing issues. An undetermined cause requires separate investigation. Successful verification does not guarantee identical decompiler guesses.

## 1.7 - shared stdio clients

[Local shared mode](cli.md#shared-local-host) serves independent stdio clients from one process. It keeps cancellation IDs private to a connection, drains accepted calls on normal input EOF and retries initial connection only. The standalone server retries transient startup failures before serving.

## 1.8 - type propagation and cross-mode scans

The [scan digest](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) treats the GUI spelling of a null pointer and the numeric zero displayed by IDA Library as equivalent. Quoted text, comments and local types remain significant.

[Data item protection](../src/ida_auto_mcp/ida_mcp/data_guard.py) also observes automatic item creation. Start edits after analysis_wait confirms an empty queue. When the request queues type propagation, the worker waits for analysis while monitoring the affected structures. It can restore verified records over analyzer-generated scalar fields and embedded strings. It removes newly queued AU_USED requests only within a confirmed new or restored UDT. It does not discard pre-existing analysis. A changed declaration or user annotation can prevent restoration. Check data_integrity for affected, protected and mismatches. When deliberately replacing a structure with untyped scalars, remove the old declaration as part of the edit. DELIT_SIMPLE can leave that declaration attached to a four-byte item.

## Verification

Run [offline tests](../tests/test_review_10.py), [scan rule tests](../tests/test_recovery_scan_rules.py) and [disposable live tests](../tests/test_review_10_live.py). The [incident tests](../tests/test_review_10_cases.py) additionally require IDA_MCP_CASES pointing to the private fixture root with one matching file per pattern under */repro/. Tests copy each input before opening it. No proprietary database is distributed.

### Follow-up checks on 1.5 through 1.8, 2026-12-26

- The final Python 3.12 offline run passed 802 tests. It skipped 971 environment-dependent tests. [Transport tests](../tests/test_shared.py) include 60 fresh SDK initializations under registry contention, 20 simultaneous bridge processes, independent cancellation for identical request IDs and graceful draining after input EOF.
- IDA Professional 9.5 headless passed 28 private incident tests and six synthetic tests across the runs, including targeted reruns after fixes. Two full passes on one unchanged 3,904-function snapshot initially yielded 29,843 and 29,862 findings. With inference primed they both returned 29,862. The finding evidence and all function digests matched. For the five affected addresses, independent GUI and IDA Library processes agreed on all 157 findings and all five digests. A later snapshot of the 6,754-function input covered the two reported addresses across review and save. Their original unnamed locals had already changed.
- The large-function scan ran for 446.98 seconds with timeout_sec=900 under an opt-in Windows Job CPU quota on the isolated worker. The test uses actual decompilation without injected sleep. Set IDA_TEST_CPU_RATE for the long timing check. The appropriate rate depends on the machine.
- IDA Professional 9.5 GUI passed 24 distinct targeted tests across isolated Windows desktops, including reruns of the fragmentation and stack cases after corrections. No unexpected modal dialogs were observed.
- On both GUI and IDA Library, changing the reported exception helper prototype and letting type propagation finish exercised 42 automatic structure replacements. The regression checks every restored size and declaration, the physical throw-info layout, an explicit scalar split and refusal to absorb a new interior annotation. The 4,232-function save test also reopens the backup three times and compares the two reported function names to the reference session.

### Earlier Windows verification scope, 2026-12-26

| Environment | Coverage |
| --- | --- |
| Python 3.12 without IDA | 786 passed, 962 skipped. The offline selection excludes opt-in integration and fixture suites. Three new stdio processes completed initialize and tools/list with the registry writer lock held. |
| IDA Professional 9.5 headless | All 25 report regression tests passed together on 1.4, comprising 19 checks using disposable copies of private fixtures and six synthetic tests. The stack follow-up also covered merging, splitting and restoring locals in existing regression tests. |
| IDA Professional 9.5 GUI | 13 checks in the first run and 7 in the stack follow-up, including a repeated field-wise split. Both used isolated Windows desktops and disposable IDBs. No unexpected modal dialogs were observed. |
| IDA Professional 9.2 headless | Six synthetic scenarios, including qualified declarations using the older SDK adapter. |
| IDA Professional 9.1, 9.3 and 9.4 headless | Qualified declarations, template members, anonymous signatures and constructors on a synthetic fixture. |
| IDA Professional 9.0 | The extra headless check stopped before opening the fixture. The loader used the shared profile for license selection despite an isolated test profile. The shared license was left unchanged. |

The original damaged snapshots from incidents 12 and 44 had been deleted. Reproductions use a surviving report database and a deliberately truncated disposable copy. The initial flaky stdio disconnect and the exact missing-root event are not reproducible on demand. Tests inject startup and incomplete-read failures in addition to exercising the real transports. Third-party client schema caches are outside these tests.

## 1.9 - queued analysis and argument names

[rename](../src/ida_auto_mcp/ida_mcp/api_modify.py) now participates in [record protection](../src/ida_auto_mcp/ida_mcp/data_guard.py). [Argument synchronization](../src/ida_auto_mcp/ida_mcp/api_types.py) preserves explicit argument types across prototype writes and supports clearing a saved argument name. An explicit type moved to a stored prototype may no longer require a separate Hex-Rays override.

[Report reproductions](../tests/test_review_10_cases.py) start with a mismatched prototype and rename directly. The 42-record check runs with an empty queue, pending work before type propagation and pending work on a structure before creation. Disabled or interrupted propagation cannot report verified success.

## 1.10 - repeatable first scans

[decomp_scan](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) primes selected entries and up to 256 related functions in address order (16 KiB per neighbor, 256 KiB combined) for ordinary fresh all-rules calls. The search considers callers, callees and shared data with up to 32 references. Broad scans prime the IDB once. Resume a timed-out page at its returned offset. Use stabilize=true for full priming of a selected page, stabilize=false to opt out and verify_stability=true to compare two fresh inspections. A neighborhood cannot guarantee independence from every distant guess.

[Name reviews](../src/ida_auto_mcp/ida_mcp/api_reviews.py) accept equivalent inferred integer array views including multidimensional buffers only when the old full entity matches. [Pointer roles](../src/ida_auto_mcp/ida_mcp/ctree_repairs.py) distinguish indexing and tail linking from conflicting register lifetimes. Exact type_conflict requests include these remnants. The layout group hides them by default. Set IDA_MCP_BACKUPS alongside IDA_MCP_CASES for the nine reported sites in six module backups. The dynamic ML backup supplies both original stack callbacks after clearing their later user names on the disposable copy.

## 1.11 - snapshot comparisons and startup recovery

[idb_save](../src/ida_auto_mcp/ida_mcp/api_core.py) accepts verify_decompilation for independent copies. The default all mode compares every function. Allow enough time for two complete passes. An unavailable decompilation blocks publication in this mode. Inspect verification.decompilation for status, compared, unavailable and examples. Choose sample for up to eight evenly spaced functions, or metadata to skip Hex-Rays. [Comparison](../src/ida_auto_mcp/snapshot_sample.py) includes pseudocode, local storage, types, names and warnings. It compares expression and instruction order, addresses and typed expressions alongside printed tokens. It normalizes line wrapping, optional braces, Boolean and null spellings outside strings and comments. A failed comparison leaves the previous backup unchanged.

[idb_verify](../src/ida_auto_mcp/tools/database.py) retains first_attempt on retry, including module, fingerprint, segment and function counts and sample results. [Headless startup](../src/ida_auto_mcp/idalib_manager.py) retries an ambiguous native status 4 once on an unchanged packed file. A second ambiguous rejection triggers an isolated idat probe within the startup budget. A successful probe never substitutes the disposable copy for the requested session. Native failures with evidence of a lock, working files or truncation do not trigger recovery.

## 1.12 - stdio startup

[Shared bridges](../src/ida_auto_mcp/shared.py) wait for a successful initialize reply before forwarding pipelined tool calls. The initial handshake can retry twice after a lost connection. Unexpected read and write failures are logged to stderr without dumping request bodies. A standalone process cannot reopen a client's closed stdout.

For short-lived Python clients with the MCP SDK installed, use the optional [initialized_stdio](../src/ida_auto_mcp/client.py) helper. Only a Connection closed error during initialization starts a fresh process. Errors inside the caller's block propagate without replay.

```python
from mcp import StdioServerParameters
from ida_auto_mcp.client import initialized_stdio

async def list_available_tools():
    params = StdioServerParameters(command="ida-auto-mcp")
    async with initialized_stdio(params, timeout=30) as session:
        return await session.list_tools()
```

[Transport tests](../tests/test_shared.py) exercise a forced process exit before initialize, pipelined input, failure after initialize, 60 SDK connections and 20 concurrent clients. [Database reproductions](../tests/test_review_10_cases.py) cover py_eval and a fresh idalib_open after a forced disconnect. The diagnostic events from the original client processes were not retained.

### Follow-up on 1.9 through 1.12, 2026-12-26

IDA Professional 9.5 checks ran on separate database copies. GUI tests used an isolated Windows desktop. The cold five-address call returned 157 findings with identical evidence and ctree digests in GUI and IDA Library. The full snapshot comparison matched all 3,904 entries in both modes. A separate [negative test](../tests/test_review_10_live.py) changed only the verifier's working copy and detected drift with matching input identity and function count.

The original 4,232-function verification case used the surviving reproduction. The test injected absent module and digest on the first idat run while preserving five segments and both expected names. The retry recovered the identity. Six consecutive idat checks of a surviving copy followed by an IDA Library open succeeded. The native status 4 tests cover deliberately truncated files, persistent workers, a second rejection and a successful independent probe. They cannot establish why the deleted snapshot failed.

Two fresh full passes produced the same 29,862 findings and matching per-function digests. Across the focused runs, 50 incident and live tests passed headless and 26 passed in GUI, counting each test once per mode. The offline suite passed 837 tests with 987 environment-dependent skips. These counts do not represent a full multi-version live regression.

## 1.13 - displayed names and argument bindings

[Local name inspection](../src/ida_auto_mcp/ida_mcp/local_names.py) reports name_source in list_locals and rename candidates. A saved override or explicit prototype gives user, a generated placeholder gives default and a frame or callee hint gives derived. Inspect name_storage and stored_names when storage and rendering disagree. Use argument to distinguish a parameter from a local called a3.

Prefer local_id for [rename](../src/ida_auto_mcp/ida_mcp/api_modify.py). If an earlier v24 no longer resolves, inspect the candidate and surrounding pseudocode. For an unsaved non-argument you can pass e.g. `"old": {"position": 24, "expected_type": "void **"}` using the exact current type. Position is zero-based across the full list and can change between decompilations. Two locals may have the same type.

[Protected edits](../src/ida_auto_mcp/ida_mcp/api_types.py) preserve stored local names without freezing inferred hints. Synchronizing an argument verifies sibling names and types as well as other renames in that batch. [Transfer](../src/ida_auto_mcp/ida_mcp/transfer_metadata.py) skips derived source names. [Regression cases](../tests/test_review_10_cases.py) cover four reported functions, both rename and type edits to the third argument, and a mixed rename followed by reopening a saved copy.

## 1.14 - caller checks, timeouts and direct calls

- [Protected set_type](../src/ida_auto_mcp/ida_mcp/api_types.py) reads all protected names in a function from one fresh decompilation and refreshes it after a restoration. For long batches check operation_status for phase, edit_index, function_index, functions_total and address. The indices are zero-based. Native calls, record checks and undo may delay the reply after timeout_sec expires. Check rolled_back before assuming any previous edit was reverted. On timeout, timeout_at points to the interrupted row. The status field distinguishes attempted, timeout and unattempted rows. A null applied value means the state needs verification.
- [Record guards](../src/ida_auto_mcp/ida_mcp/data_guard.py) also process queued type analysis after an interrupted edit. A timeout in py_eval does not undo arbitrary Python writes. Inspect the database before retrying.
- [remove_unused_arguments](../src/ida_auto_mcp/ida_mcp/api_coverage.py) retains its conservative defaults. Set interprocedural=true in preview to follow direct x64 calls and tail jumps for the requested RCX, RDX, R8 and R9 inputs. Check call_evidence, blockers and uncertain. This mode trusts an explicit, fixed prototype at a verified import slot. A missing prototype there blocks the proof. Other indirect transfers, uncertain return locations and partial writes also block it. Each register trace visits at most 16,384 instruction locations. Review the proposed prototype before setting preview=false.
- [declare_type](../src/ida_auto_mcp/ida_mcp/api_types.py) escapes this in callback declarations and reports quoted_this_lines. IDA 9.5 can retain all callback types and argument locations while omitting the parameter names. The [13-member regression](../tests/test_review_10_cases.py) checks every offset, return type, parameter type and register.

### IDA Professional 9.5 checks on 2026-12-26

The [incident suite](../tests/test_review_10_cases.py) ran on disposable copies in IDA Library. Separate GUI runs on an isolated Windows desktop repeated the cases below. The worker and server used the development checkout.

| Report entry | Observed result |
| --- | --- |
| 24 and 50 | All three argument names survived a change to the third argument and a snapshot reopen. Five stored local names remained protected. The other nine hints were excluded. |
| 28 | The 42 repaired records retained their physical sizes and declared types after a forced Python timeout and subsequent analysis. |
| 51 | The direct call and tail jump both resolved. The preview rejected removal after the explicit import type flag was cleared. |
| 52 | Before the fix the eight-row request timed out at 300 seconds in IDA Library. The updated request completed with the same budget. Both an explicit one-second timeout and cancellation after the first edit restored all eight signatures. |
| 53 | The qualified callback table parsed with all 13 occurrences of this. In 1.14 the readback retained the types and locations and omitted the nested parameter names. See 1.16 for the fix. |

## 1.15 - interrupted edits and budgets

[Record protection](../src/ida_auto_mcp/ida_mcp/data_guard.py) reports mismatches on errors, including the actual and declared sizes. Inspect last_integrity_failure in operation_status if the connection closed. This is historical information for one worker. Check its operation_id. Protecting a new interior annotation may prevent restoration.

[Protected edits](../src/ida_auto_mcp/ida_mcp/sync.py) check the remaining budget before a large native decompilation. The admission estimate is one second per KiB starting at 4 KiB, capped at 120 seconds. An insufficient budget causes a controlled refusal and undo. Native SDK calls cannot be forcibly terminated safely. Even the shortest [batch summary](../src/ida_auto_mcp/server.py) preserves rolled_back_by.

## 1.16 - callback parameter names

[declare_type](../src/ida_auto_mcp/ida_mcp/api_types.py) parses direct C function pointer members a second time as ordinary functions to recover their parameter names. The [binding check](../src/ida_auto_mcp/ida_mcp/callback_names.py) preserves the original pointer and function details, checks the complete record layout and reads the names back. Check callback_names for verified counts. Version 1.23 adds inline nested definitions and conditional branches. [Tests](../tests/test_review_10_cases.py) reopen the 13-member table and check all 39 argument names. [Additional incident tests](../tests/test_report_sources.py) use disposable copies of the original report databases or surviving backups.

## 1.17 — snapshot verification and startup evidence

A separate backup now uses full verification by default. Saving in place does not run a full scan. Verification retains the failing metadata field and phase across a bounded retry. Repeated status 4 errors include observations from both launches and a separate probe when the input is unchanged and the remaining time allows it. A native status alone cannot identify the cause. The tests cover all 3,904 functions in the saved scan case, a change outside the eight-entry sample and injected read failures in both phases.

## 1.18 — scan order and review identity

[Scanning](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) reports changed_ctrees on changes since a previous fresh scan, including possible edits. The worker rechecks these entries immediately. Inspect unstable_functions for disagreement within a call. Version 1.22 removed the 65,536-entry eviction threshold. Relevant IDB events clear the in-memory history with the warm-up state. Compare ctree_digests directly across sessions. A timeout during neighbor discovery no longer publishes a partial scope.

[New name reviews](../src/ida_auto_mcp/ida_mcp/api_reviews.py) retain a second signature for local_name and argument_name. The signature ignores inferred local type spellings while keeping locator, definition, width, order, names, explicit types, effective prototype, layout, calls, warnings, references and bytes. A proven match reports decompiler_variation. Older records still require a matching original digest or the previously supported exact array reconstruction. [Regression cases](../tests/test_review_10_cases.py) include the saved 3,904-function scan and the five findings on SortUnlocked_2.

## 1.19 — ordinary stdio startup

The [CLI supervisor](../src/ida_auto_mcp/stdio_startup.py) launches a private server process for the lifetime of the client. Before a successful initialize reply, a broken pipe, worker exit or handshake timeout can trigger up to two retries. The supervisor forwards later requests only once. It checks the ID of the reply and preserves buffered input. An initialization error is returned to the caller. Check stderr for the PID, exit code and startup attempt.

[Transport tests](../tests/test_stdio_startup.py) exercise abrupt exits before and after the first response, short writes and queued requests. [SDK tests](../tests/test_review_10_cases.py) inject an exit into a private worker before py_eval and idalib_open using an ordinary ClientSession. The historical server logs were unavailable, so these checks reproduce the observed connection loss without claiming a particular original cause.

## 1.20 — consistent reviews across GUI and IDA Library

On the same IDA 9.5 input, the GUI supplied a contextual pointer type for null arguments while IDA Library reported an integer zero. Across 15 functions the GUI reported 494 extra findings even though all ctree digests matched. Of these, 491 were reopened reviews caused by the extra layout, two used a different spelling of a null argument and one treated a null assignment as a callback. [Review snapshots](../src/ida_auto_mcp/ida_mcp/api_analysis.py) now omit a pointee layout contributed solely by a null literal. Casts, real layout accesses, nonzero pointers and explicit types remain significant. A direct access through a zero base still contributes its layout. The separate analysis_snapshot tool retains the full view. [Expression evidence](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) uses 0 for nullptr outside quotes, comments and qualified names. Clearing a function pointer with zero does not establish a callable prototype.

A review saved by an older GUI with that additional layout can reopen once. Check its evidence before reconfirming. Existing reviews are never rewritten automatically. The [live case](../tests/test_review_10_cases.py) checks all 15 addresses, including four with no outstanding rows. [Unit tests](../tests/test_review_10.py) cover direct field, index and pointer accesses.

### IDA 9.5 verification on 2026-12-26

Two full fresh passes in each backend were internally consistent but initially differed between backends. The next comparison matched 95 of 98 pages. After the final evidence and callback fixes, rerunning the three differing pages brought all 98 pages into byte-for-byte agreement for the serialized findings and ctree digests across 3,904 functions and 29,862 findings. The separate 15-function comparison also matched all 785 rows with reviewed findings included. Additional x86 and x64 tests exercised callbacks and return casts.

The [original-case tests](../tests/test_report_sources.py) use disposable inputs. For incident 33 the supplied copy already contained the workaround, so the test removes that forward declaration on the copy before submitting both original declarations. For incident 37 the snapshot already contained the requested names, so the test changes one iterator name to reproduce the protected rename. The deleted failing snapshots from incidents 12 and 44 could not be replayed. Verification used surviving inputs, an altered decompilation outside the sample, truncated files and injected startup faults.

### Follow-up checks in 1.21

The aligned allocation at 0x18001033F is a remnant only when the alignment mask, bias, pointer width and store of the original base all agree. A failed structure check survives cleanup exceptions, client cancellation and short output limits. Inspect `data_integrity.complete`, `guard_errors` and the first mismatch. A minimal failure summary can exceed a tiny character limit. Query `operation_status.last_integrity_failure` after a lost response. Context tests also cover the failed registry read while another caller holds the lock.

### Follow-up checks in 1.22

- Compare function pages with `page_digest`. Pass it back as `expected_page_digest` on continuation or when checking a second instance. A mismatch rejects that page without advancing the baseline. Reset the finding offset and compare the page again. `changed_findings` tracks raw rows before review filtering for each function's default and most recent custom selection. A change triggers a fresh inspection even if the ctree did not change.
- Legacy scalar and pointer name evidence can reconstruct the exact old entity for equal-width views. Reconfirm if global dependencies were not recorded. Hash-only reviews without sufficient evidence stay visible.
- `idb_save` accepts an explicit verification budget up to 86,400 seconds. The default remains 240 seconds. The full 3,904-function snapshot matched the independent idat pass.
- A failed CLI handshake writes the last failure beside the registry with suffix `.startup.json`. This replaces the previous diagnostic and excludes request data. Exhausting retries returns a JSON-RPC error to clients without stderr. A failing IDA Library process reports its PID, IDA version and observed reason for status 4 even in persistent mode.
- IDA 9.5 returned identical findings and ctree digests on 98 pages in one paired run on separate GUI and IDA Library copies, covering 3,904 functions and 29,862 findings. The paired test also compares page digests.

### Follow-up checks in 1.23

A protected `set_type` batch shares one monotonic deadline from routing through identity checks, queueing and execution. If the deadline expires before transmission the response has `applied=false` and `pending=false`. If a native call has not returned, the router requests cancellation for that exact operation and returns `pending=true` with `applied=null`. Do not repeat the write. Match `operation_id` in `operation_status.recent_type_operations`, then check the affected prototypes. The history covers the last eight protected batches in the worker and resets on database close. An unresolved integrity check takes precedence over a successful undo in the status field. IDA must return from a native SDK call before the worker can finish rollback.

The callback name pass now handles fields of nested structures and unions, including anonymous types with a named member. Conditional branches are selected by IDA in a temporary type library. Includes, unknown directives and macro-generated identifiers skip this secondary pass to avoid editing an unrelated declaration. Check `callback_names` and verify unreported names separately.

The [live tests](../tests/test_review_followup.py) inject a delayed return after a real prototype write on a private worker, verify the late undo and compare the stored prototype. They also reopen a callback table with conditional and nested fields. The [incident tests](../tests/test_review_10_cases.py) cover all eight import thunks and the 13-member interface.

### Original scenario checks on IDA 9.5

The GUI saved five reviews at 0x1802EBC50. IDA Library reopened a byte copy with the same five IDs and notes, all still accepted. The two callback locals at 0x1803A47C0 and 0x1803A5200 kept their findings after a review and save while the visible page digest changed. The 42-item RTTI and EH case ran with queued analysis and timeouts. The persistent Python context survived a failed registry read on a copy of ctc.dll.

For the deleted snapshot in incident 44, the test opened a surviving copy five times with idat, injected truncation, then required both idat and a persistent IDA Library worker to identify the truncated section. The control case opened six times and then loaded in IDA Library. This establishes how the diagnostic handles known damage. The cause of the historical failure remains unknown.

### Deadline and output checks in 1.24

Protected prototype edits check cancellation and the deadline around the undo checkpoint, cache refresh, commit and subsequent analysis. If the reply is pending, match its operation ID against `operation_status.recent_type_operations`. Check the rollback and integrity fields independently. A completed undo does not certify that propagation succeeded.

A capped `decomp_scan` reply retains complete rows, totals, the page digest and a cache ID. Read the cached JSON from offset zero if no row fits. Otherwise exhaust the finding cursor on this same page. A capped `recovery_stats` reply points to the complete cached counts. The data guard reports lost declarations and stale structure types even on same-width replacements. See the [incident regressions](../tests/test_audit_123.py).

### Callback and review checks in 1.25

The secondary callback pass follows active object-like calling convention aliases. A macro that may redirect a record or member or a line-dependent condition produces `callback_names_warning`. Check the verified field count. A local rename batch accepts at most one edit for a storage binding. Duplicate selectors fail individually even when they use an alias or local ID. Confirmed argument edits are checked against the stored function prototype.

Fresh function scans retain up to 150,000 recent comparisons in `<registry>.scans.sqlite3`. Keys include the normalized IDB path, stored input fingerprint, rules version and rule selection. Only hashes and function addresses are stored. No changes are made to the IDB by this history. Removing the file while workers are closed resets the baseline. A different path starts a separate history. `history_compared` counts previous observations, including after a worker restart. A history failure is reported separately from scan coverage. Page digests remain the portable check between copies. A legacy name review without a signature and with unverified global dependencies requests reconfirmation, even for an array. Direct callees already covered by the original signature do not trigger this warning.

### Snapshot and startup diagnostics in 1.26

Default [snapshot verification](../src/ida_auto_mcp/tools/database.py) now checks the same private copy in two consecutive idat processes. Both compare every decompilation to the active source. Inspect `verification.opens`, `first_decompilation` and `decompilation`. A second failure blocks publication. Set a sufficient `timeout_sec` for the extra pass. This does not affect an in-place save. After two native status-4 failures the [worker manager](../src/ida_auto_mcp/idalib_manager.py) selects the worker's major and minor version for the separate probe. A mismatched successful probe is inconclusive.

A failed [stdio initialization](../src/ida_auto_mcp/stdio_startup.py) records the last worker stage (bootstrap, import, construct, prepare or transport), exception class if available, exit status, and whether the supervisor terminated it. The last failure is available in `<registry>.startup.json` even with stderr discarded. No request body or exception text is persisted there. Only initialization can be replayed. See [fault injection tests](../tests/test_stdio_startup.py) and [incident cases](../tests/test_audit_123.py).

The deleted chk.i64 and c1.i64 cannot establish a historical cause. The tests use surviving copies, a second-open failure, a known damaged copy and healthy controls. The 60-session SDK test repeats the original py_eval arguments with stderr discarded. The pre-open retry test uses the surviving RCA copy because the reported s2.i64 was unavailable.

On an isolated 9.5 RCA copy a raw idat process returned success with 14,110 functions and five segments but no module name or input SHA-256. After its ordinary saving exit, the next launch returned status 4 with “Database is empty”. This reproduces the failure sequence without establishing why IDA lost the root. A second raw sequence went through 40 opens without the fault. The [verification script](../src/ida_auto_mcp/tools/database.py) now requests discard on missing or unstable metadata. The [six-open test](../tests/test_review_10_cases.py) forces missing metadata on the fifth open, checks the packed hash and retries. The manager reports `empty_database` on explicit native evidence. Use a known good backup in that case. The plugin cannot prevent external scripts from saving an invalid view.

To audit old name decisions, check `legacy_unverified` in both [scan and summary](../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py). Version 1.27 reopens old matches with unconfirmed global dependencies by default. Use `strict_legacy=false` to retain exact matches and count them in `legacy_unverified`. Keep the same mode for every page and resumed summary.

A later [raw idat control](../tests/test_audit_123.py) reproduced the missing root on open 62 and status 4 on open 63. The isolated idat probe confirmed the specific empty database message. In guarded mode a missing root before an explicit headless close leaves the session open. A loss during exit blocks repacking and reports an unconfirmed save, including Windows persistent sessions closed by a different manager. The GUI checks the live root and digest again when dispatching a saving exit. A scheduled exit is still pending until the process has exited.

### Verification on IDA 9.5

The [paired scan](../tests/test_review_followup.py) compared all 98 pages from the isolated GUI and IDA Library. All 3,904 functions and 29,862 findings matched, including evidence and review fields. The [full backup check](../tests/test_review_10_cases.py) compared all 3,904 functions on both consecutive idat launches. The [raw control](../tests/test_audit_123.py) observed the same empty-root failure again on the sixteenth successful launch followed by status 4. The guarded version preserved the packed hash and reopened cleanly. The raw control is deliberately limited to a private fixture copy.

## 1.27 incident verification

See the [tool contract](.ssot/contracts/tool_contract.md#follow-up-verification-in-127) and [protected edit routing](.ssot/contracts/routing_contract.md#request-cancellation).

- **28 and 23.** The [RTTI regression](../tests/test_audit_127.py) replaces a 24-byte declaration with a temporary integer, splits the object and restores the original declaration. The test saves, reopens and checks the physical object. It also covers declaration loss, an equal-width replacement and an explicit global edit. The [global name test](../tests/test_review_10_cases.py) checks the expected integrity error during fixture preparation before applying the intended global type.
- **7, 53 and 24.** The [callback and local tests](../tests/test_audit_127.py) read back parameter names, qualifiers, array dimensions and ABI registers after reopening. They also submit two local selectors for the same argument and verify the stored prototype.
- **6, 11, 18 and 19.** First-time scans can take longer. Follow the returned cursors and preserve the review mode when resuming. Use `verify_stability=true` to force a second inspection on every fresh call. [Paired checks](../tests/test_review_followup.py) compare GUI results and IDA Library on independent copies. A previously omitted dependency cannot be reconstructed from a digest. Review it again to save a current signature.
- **12 and 44.** The [snapshot tests](../tests/test_audit_127.py) exercise missing segments, whitespace-only names and invalid fingerprints. The [shutdown cases](../tests/test_audit_123.py) distinguish a refused close from identity loss during shutdown. External idat scripts must implement their own checks. Recreated snapshots cannot identify the cause of an earlier deleted file's failure.
- **32 and 43.** [The CLI supervisor](../src/ida_auto_mcp/stdio_startup.py) records the sequence of failed initialization attempts even when stderr is discarded. A transient failure starting the reader is retryable before any tool work. [Fault tests](../tests/test_stdio_startup.py) cover successful recovery and exhaustion. Existing tool requests are never replayed.
- **52.** On a pending timeout, match the operation ID before retrying. [Late completion tests](../tests/test_audit_123.py) check the actual stored prototype after undo, including a failed postcondition without an exception. IDA must return from a native call before Python can confirm an undo.

### IDA 9.5 checks for 1.27

On 2026-12-26 the offline suite passed 948 tests and skipped 1,062 environment-dependent cases. Separate incident runs passed 76 distinct headless scenarios and 12 distinct scenarios using an isolated Windows desktop. These totals count cases once per mode across the development runs. The installed 1.0 runtime was left in place.

Two full fresh passes over the same copy each returned 32,414 findings for 3,904 functions under the new review defaults. The [cross-backend test](../tests/test_review_followup.py) compared all 98 pages on separate GUI and IDA Library copies. The [snapshot test](../tests/test_review_10_cases.py) verified every decompilation on both consecutive idat launches. The [SDK startup run](../tests/test_audit_123.py) completed 60 sessions. The bundled tool catalogue matched the live worker.

## 1.28 incident verification

The [regression index](incident-verification-128.md) links the 53 original entries to individual tests. See [Tool Federation v1.28](.ssot/contracts/tool_contract.md#regression-guards-in-128) for the applicable guarantees.

The [new reproductions](../tests/test_audit_128.py) check nine callback declaration variants after a save and reopen, a missing dependency in a callback that also uses `this`, a visitor whose argument shadows the old loop checkpoint, and a 24-byte RTTI declaration cleared within the same call that created it. The scan test modifies a cursor, clears accumulated counts and submits a valid continuation to another copy of the same input. A separate [multi-scope check](../tests/test_recovery_gaps.py) compares resumed and uninterrupted summaries after accounting for the new history available to the second run.

On 2026-12-26 the indexed regression selections passed in batches on Windows with IDA Professional 9.5. The 70 test functions expand to 99 cases, including the offline checks and GUI handoff. The full offline invocation passed 949 tests and skipped 1,067 environment-dependent cases. Separate GUI runs passed 13 distinct cases on an isolated desktop without unexpected dialogs. These sets overlap. The live tool catalogue matched the bundled schemas.

## 1.29 incident verification

See the [tool contract](.ssot/contracts/tool_contract.md#regression-guards-in-129) and [additional checks](incident-verification-128.md#additional-checks-in-129). The [new cases](../tests/test_audit_129.py) cover a stale string after `put_bytes`, equal-width and narrower record replacements, and a damaged copy with a complete header. The damaged copy reproduced a worker exit without an actionable diagnostic. The original missing snapshots for entries 12 and 44 remain unavailable.

On 2026-12-27 all 99 indexed cases passed across the Windows runs. In total the offline suite passed 951 tests with 1,072 environment-dependent skips. Separate IDA Professional 9.5 runs passed 118 distinct headless selections and six isolated GUI cases. These counts include the indexed cases and overlap across modes. The GUI observer reported no unexpected dialogs. All 128 bundled worker schemas matched the live catalogue. The new length check flagged the deliberately shortened file and did not flag any of the 60 uncompressed and 17 compressed fixture or backup files inspected.
