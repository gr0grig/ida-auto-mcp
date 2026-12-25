# Recovery workflows

Last updated: 2026-12-25
Status: Active

The [tool guide](tools.md#recovery-tools) covers basic operation. The examples below omit the required `instance_id` on routed calls. Select the intended GUI database, check its identity and use a single writer. Test uncertain changes on an isolated copy. Keep a saved backup. A successful SDK call alone does not establish that the recovered code is correct.

Before opening a worker, select the intended release and keep its executable and `IDADIR` consistent. For GUI and verification subprocesses the server sets the child directory from the requested executable. For idalib, see [Registry v1.3](.ssot/contracts/registry_contract.md#registration-identity). On a missing input fingerprint, confirm the stored identity before retrying. Renaming a copy cannot supply missing input metadata.

## Coverage by task

| Task | Workflow | Verification and limits |
| --- | --- | --- |
| Open, save and close | `gui_open`, `server_health`, `analysis_wait`, `idb_save`, `idb_verify`, `ida_close` | Check the exact database path. Verification reopens a temporary copy and can compare identity and function count. |
| Recover a missing GUI registration | `instance_register(pid=..., port=...)` | Either selector alone must be unique. Check the returned ID. Conflicting identity or path prevents reuse. |
| Retain a scratch database between clients | `idalib_open(input_path=..., persistent=true)`, `idalib_list`, `idalib_status`, `idalib_close` | Windows only. Use the same registry. Explicitly close the persistent worker. The default worker is tied to its manager. Request `unsafe=true` only if you need Python. |
| Busy instance or modal warning | `operation_status`, `cancel_operation`, `instance_dialogs` | Cancellation is cooperative. Only a current, recognized warning with an explicit dismissal token can be acknowledged. Decompilation, invalid-name and specific invalid-data-reference warnings are recognized. User questions and save prompts are excluded. |
| Apply a change plan | `apply_annotations`, `set_func_flags`, `edit_func`, `segments` | Review each row, including conflict policy, library flag, function chunks and segment permissions. Use `comment` for the instruction and `func_comment` for the function. |
| Resolve names | `rename(suffix_conflicts=true)`, `auto_rename_locals`, `list_locals`, `local_usage` | Review proposed roles and current local IDs. Suggestions skip verified libraries and user names. Use `clear_stale` only for confirmed stale saved names. |
| Share annotations | `transfer_functions` for two live databases, or `name_library` for sequential sessions | Live apply accepts up to 500 reviewed pairs. Match local bindings by storage, definition and use evidence. The offline library transfers function names and explicit prototypes only. |
| Read less code | `select_functions(roots=[...], depth=2, string=...)`, `decompile_to_file`, `analyze_batch` | Literal references add roots. Inspect truncation. Compact output omits details, so verify casts and declarations in full pseudocode. |
| Read structured data | `read_table`, `find_tables`, `data_items`, `xref_query`, `field_accesses` | Check stride, pointer width, references, page cursor and member offsets. Tables can start at a string item. Use `writes_only=true` for assignments. Indirect aliases can escape detection. |
| Assess coverage | `recovery_stats`, `decomp_scan`, `review_finding`, `review_batch` | Reuse current evidence. Include IDA problems, data and executable gaps. Inspect timeouts and per-function errors before accepting a summary. |

## Guarded changes and file input

By default, `apply_annotations` previews at most 100 rows. With `dry_run=false, undo_on_error=true`, IDA must create a unique undo point. The batch stops at the first failed row. Check `rolled_back`, `undo_unavailable` and the current database state. Successful guarded operations can return an `undo_token`. Call `undo_annotations(undo_token=...)` before any intervening edits. The token must still be the top IDA undo label. Exceptions, cancellation, changes outside the IDB and native calls can prevent rollback.

To enable file inputs, set `IDA_AUTO_MCP_SCRIPT_DIR` on the central server. Place UTF-8 files of at most 1 MiB directly in that directory. Use a simple filename. Supply `input_file` in place of the corresponding inline argument.

| Tools | File contents |
| --- | --- |
| `rename`, `apply_annotations`, `set_type`, `review_batch` | A JSON file containing the value of `batch`, `items`, `edits` or `items`, respectively |
| `declare_type`, `apply_header` | A .h file containing declarations or standalone function prototypes |
| `py_eval` | Separate `script_file` (.py) and `data_file` (.json) parameters. Code can use a direct Hex-Rays ctree visitor subclass. Python output is captured per request. |

For a sequential transfer, export pages with `name_library(action="export", library="release_a")`. Close the source, open the destination, then preview each destination page. Review all candidates before sending the same selection with `action="import"` and its token. A changed selection requires a new preview. Ambiguous names and protected user annotations are skipped. Prefer exact bytes. Optional `normalized=true` admits instruction-shape matches that can coincide across unrelated functions. Install dependent types first. SQLite files live under `IDA_AUTO_MCP_LIBRARY_DIR` or `~/.ida-auto-mcp/libraries`.

## Types, calls and local storage

1. Use `declare_type(expected_layouts=...)` for known declarations. On a multiline C failure, inspect `suspect_declarations`. A temporary parser can lack IDB dependencies. Earlier declarations may already have been installed. For a targeted change, prefer `rename_field` or a member type edit. On a recognized `__cppobj` redeclaration choose `preserve_vtables=true` to protect the existing companions. `replace_cppobj=true` explicitly permits replacement. These options are mutually exclusive.
2. Use `build_struct` for sparse fixed records. Supply byte offsets, names, types and optional total size. It verifies a packed layout with explicit gaps. `define_records` checks boundaries, overlapping functions and protected references. It requires the exact reviewed list of false functions to remove. A stored annotation with the wrong item size fails verification. This includes external segments.
3. Use `apply_header` for standalone C prototypes by exact symbol or explicit bindings. `apply_import_prototypes` handles pointer slots and chained thunks. Check every status. Use `set_type` with `preserve_locals=true` and a bounded `caller_limit` on function edits to preserve unambiguous saved local names. Review new and missing bindings.
4. Use `call_arguments(arg_index=0)` to group selector values on each page. For indirect calls through typed fields, preview `apply_call_types(addrs=[...])`. For selector-dependent prototypes, pass a direct `callee` and a `by_value` mapping such as `{"18":"Command18Fn"}`. Inspect the effective argument list. A conflicting saved operand remains protected. To remove an override, use a `set_type` callsite edit with `clear=true`. Hex-Rays can retain outgoing stack accesses even after a call signature changes.
5. Preview `propagate_types` with direction `to_caller` or `to_callee`. Supply the caller entries. Preview shows one pass. Apply can repeat up to ten rounds, stopping at stability. The default guard checks for increased warning or cast counts on edited functions and attempts rollback. This heuristic does not establish semantic equivalence. Name propagation is opt-in. Conflicting evidence stays unresolved.
6. Use `derive_vtable` for a new flat table whose explicit receiver parameters refer to a derived class. `narrow_parameter` checks direct member accesses against a supplied base record and refuses pointer escapes or incompatible fields. A direct virtual call through one table pointer is eligible when the slot offset and signature match after receiver substitution. The fresh ctree must show the expected base method. Adjusted receivers and multiple inheritance need layout review.
7. For `merge_stack_locals`, use the byte offset from `stack_frame`. Review the frame and saved overrides before authorizing `clear_saved`. Splits take an exact current local ID and machine address. Use `split_stack_local` with boundary `assignment`, `constructor` or `argument_home`, or `split_register_local` for a reused register. The SDK may decline a boundary. A successful split requires a distinct binding after fresh decompilation. Inspect the reason on refusal.

## Structure and table evidence

1. Start with `infer_record(name="Header", sources=[{"addr":"0x401000","argument":0},{"addr":"0x402000","local":"local_id_here"}], names={"8":"tag"})`. Each source uses a zero-based argument, a current local ID or name, or `global_addr`. Use the same logical record in all selected functions. Inspect `accesses` for widths, examples, reads, writes and address-taking. Increments count as both a read and a write. Different types at one offset, overlaps and negative offsets need review. Variable indices and arbitrary aliases can be absent. The tool creates a packed type with explicit gaps only after `preview=false`. Apply it separately to verified objects.
2. Use `find_tables` with `stride`, optional `alignment` and `fields` for custom records. Each constraint needs a byte offset and a width of 1, 2, 4 or 8. Select `number` with `min`, `max` or `equals`, a mapped `pointer` or `rva`, an exact `function` entry or a `string` pointer. A string also needs `length_at` and optionally `length_width`. The current check expects printable UTF-8 bytes and a trailing zero unless `terminated=false`.
3. Supply `data_items(start="0x403000", end="0x404000", output_file="records.jsonl")` for a UTF-8 range export from the worker. The end address is exclusive. The worker streams every page, including unnamed items, into a new file under `IDA_AUTO_MCP_EXPORT_DIR` or `~/.ida-auto-mcp/exports`. The page size limits temporary memory. Reference counts per record remain bounded by `refs`. Use only a simple filename and remove disposable exports after use.
4. Use `audit_vtables(tables=[{"name":"Derived_vtbl","base":"Base_vtbl","expected":{"0":"open"}}])`. Add `addr` for an implementation check at a table's first slot. A conflict withholds the suggested name. The audit does not edit types. When preserving a class declaration, inspect `preserved` and `restored` and verify the resulting slots. The recognized companion suffixes are `_vtbl`, `_vftable`, `_vtable` and `_vtbl_t`.
5. Use `cpp_evidence` or `pe_metadata` to identify MSVC roots first. Call `cpp_metadata(items=[{"kind":"pdata","addr":"0x180010000"},{"kind":"locator","addr":"0x180020000"}], materialize=true)` for a proposed plan. Review the real addresses, types, sizes, protected ranges and existing names. Up to 64 roots can identify 2,048 regions totalling at most 1 MiB. The reader merges identical regions. Invalid or overlapping regions stop the batch before writes. Set `preview=false` for the reviewed plan. Without `materialize`, only labels are proposed. A protected data layout can still receive a label. Recheck the result, including `rolled_back` on failure, and keep the matching undo token.

| MSVC root | Meaning and limits |
| --- | --- |
| `x86` | 32-bit FuncInfo with absolute links. The reader checks supported version 1–3 headers. |
| `pdata`, `fh3` | AMD64 runtime entry or direct FH3 FuncInfo. Fixed records include UnwindMap, TryBlockMap, handler arrays and IP-to-state maps. |
| `fh4` | Compressed x64 FuncInfo. Provide the function address in `start`. The reader uses the exact byte ranges consumed by the decoder for the selected function. Compressed maps receive byte arrays. |
| `locator`, `vtable` | Complete Object Locator or first virtual slot. Includes hierarchy, base array, base descriptors, type headers and class names. Existing user names are retained. |

## Compiler and instruction evidence

| Tool | Scope and interpretation |
| --- | --- |
| `pe_metadata` | Page PE exports, imports, relocation headers and AMD64 runtime entries. `coverage` distinguishes a function entry, interior address or missing function. Inspect proposed `$pdata$`, `$unwind$` and recognized C++ FuncInfo labels. Optional `materialize` defines eligible fixed headers. Protected references and names are preserved. |
| `parser_tables` | Supply named little-endian arrays as `{"addr":"0x...","count":256,"width":1}`. Compressed Flex mode reads ec, base, nxt, chk, def and accept with optional meta. It yields one shortest representative per accepting rule. Use `action_addr` and optionally `switch_ea` to inspect constant returns or an assignment followed by a shared return. Explicit `tokens` can corroborate or conflict with this evidence. Review `unresolved` and `conflict`. Bison mode reads translate and optional r1/r2. Arbitrary lexer actions are outside this model. |
| `embedded_images` | Read bounded thin Mach-O images and section symbols in executable segments. Applying labels requires existing function entries. Review function creation separately. Fat or stripped images need separate analysis. |
| `register_evidence` | Check x86/x64 general-purpose register writes, call boundaries, unread incoming arguments, return paths and bounded evidence from direct callers. An empty consumer result cannot exclude indirect users. For reviewed leaves, a `set_type` signature can include `__spoils<ecx>`. Verify the stored signature. |
| `register_evidence(offsets="preview", sites=[...])` | Check reaching image-base loads across blocks, copies and joins. The load must survive all tracked incoming paths. `target_head` describes the actual item. `nearest_named_data` is a separate backward lookup within 256 heads and 64 KiB. Check the pseudocode and direct references. `offsets_without_load` reports existing annotations without adequate proof. Apply only at selected proven sites. |
| `constant_stores` | Show little- or big-endian constant store bytes and source expressions. Optional Capstone decodes individual stores as x86. Instruction fragments spanning stores can remain incomplete. |
| `set_switch` | Check dense or byte-indexed jump tables against IDA's decoder. Provide the indirect jump, start, table, count, width, default and optional register or instruction marks. For byte indices pass `indices` and `targets`. Replacing metadata requires explicit review and matching destinations. Check fresh pseudocode after apply. |
| `apply_switch_enum`, `set_pseudocode_constant`, `apply_constants` | Preview switch labels first. Use `character=true` for a printable ASCII literal. For batch formatting select a named enum or infer it from the other operand. `bitwise=true` filters bit operations. Exact members and displayed labels must agree. Ambiguous expressions and composite masks can require manual work. |

Use `remove_unused_arguments(items=[{"addr":"0x401000","indices":[1]}])` on an explicit x86 or x64 signature. Only select reviewed, zero-based register arguments. Check reads, overwrites and uncertain paths. Calls before an overwrite, unproven partial writes, hidden parameters, variadic signatures or a change to retained argument locations prevent approval. If any selection fails, resolve it before applying the batch. Verify the fresh signature and direct callers after a successful edit.

## Scan and review

Use `recovery_stats(whole=true, examples=3)` for a necessary broader pass. With the default selection and no address filter it covers functions, global data and unowned code in separate stages. A continuation uses the returned `resume` object with the same selection. Counts cover only the newly scanned portion. Inspect `complete`, `coverage` and `errors`. Review candidates in `audit`, `hidden_function` and `data_audit` separately. Use `decomp_scan(kinds="ida_problem")` for IDA's problem list.

The optional x86 audit reports proven register loads, paths without a return-register write, incompatible record views of a register local and unaligned record stores with no assignment at that ctree address. Optimized-away warnings include nearby comparisons and writes when available. A linear instruction window alone cannot establish dominance. Call checks include declared and effective arguments and hidden indices. Review every result against the machine code. A clean page covers only that selection.

Select `function_boundary` to inspect calls and incoming data references to function interiors. On x86 it also reports internal runs of two or more INT3 bytes. A repeated byte inside a decoded immediate alone does not count. Use `alignment_content` to inspect apparent padding and `offset_without_load` to review unsupported image-relative annotations. None of these candidates authorize automatic function splitting or operand changes.

Use `review_drafts(items=...)` for up to 100 live findings. The tool revalidates the evidence without accepting it. Optional `templates` override the guidance by rule or category. The supported categories are `stl`, `crt`, `funclet`, `library` and `other`. Inspect the evidence, replace the suggested text with a specific reason and submit only justified decisions.

Keep individual reasons with `review_batch(items=...)`. To revalidate reopened findings with existing notes, pass `reconfirm=[review_id, ...]` instead. A missing or ambiguous match fails. Recheck the underlying evidence first.

## Regression evidence on 2026-12-25

The general suite passed 859 checks and skipped 591 on each of IDA Pro 9.2 and 9.5. These runs used the GUI and idalib with private registries. These two full runs preceded the last worker startup fix. After that change, a focused selection of 103 tests passed on each release, including fresh snapshots, a forced retry, worker reconnection, cancellation and adapter selection. The final offline run passed 676 checks and skipped 788. Additional configurations, including the opt-in workloads below, have their own results. The counts overlap.

During additional repetition on 9.5, idalib sometimes returned success and exposed segments with no module name or input fingerprint. Closing without saving and reopening restored the identity. The [worker](../src/ida_multi_mcp/idalib_worker.py) retries once for an unchanged packed database with both fields missing. The [manager](../src/ida_multi_mcp/idalib_manager.py) verifies the response again before registration. The [live regression](../tests/test_gui_exit.py) forces an empty first identity and checks the recovered marker and byte-for-byte preservation of the snapshot. [Failure tests](../tests/test_idalib_worker_download_url.py) cover changed files, repeated failures, original binaries and partial identities.

An unsupported lifetime split was checked for refusal and restoration. Successful separation still depends on the decompiler producing two distinct bindings. The parser-table and embedded-image tests use small constructed byte arrays. Real application databases, third-party SDK availability and every historical compiler combination are outside these results.

### Workload checks

The [opt-in workload suite](../tests/test_recovery_scale.py) ran with private registries and self-built MSVC inputs. It uses GUI databases for editable destinations. Headless workers receive separate copies. No case requires opening a user database.

| Scenario | Verified on IDA Pro 9.2 and 9.5 |
| --- | --- |
| Large declarations | Parsed a UTF-8 header larger than 230 KiB with 3,600 structures. Read back the size and member offset of every type. |
| Large function | Set `MAX_FUNCSIZE` to 128 KiB for the session. Scanned a generated 58,000–59,999 byte function for decompilation failure and verified that the scan finished. |
| Bulk constants and reviews | Applied one enum literal per function in groups of 25. Recorded 4,000 reviews in groups of 100. Rechecked omitted counts and the stored review total. |
| Bulk local metadata | Transferred 50 saved names and types per function over 300 matched functions from idalib to GUI. Verified all 15,000 name and type pairs in the reopened destination. This exercises persistence and throughput on identical code. It does not measure fuzzy matching accuracy. |
| GUI lifecycle | Reopened the same IDB ten times. Checked the previous comment on successive visits, decompiled and saved each time. |
| Fresh copies | Saved ten new snapshots with distinct markers in separate directories. Opened each in idalib with Python disabled, checked three scan selections, verified the marker and closed the worker. |
| Mixed releases | On a single router, tested both 9.2 → 9.5 and 9.5 → 9.2. Transferred a structure, enum and argument name and type. Checked preview, apply and idempotent retry, then used `idb_verify` and `gui_open` with a different parent `IDADIR`. Verified the destination values, adapter and process exit. Each version opened its own IDB. |

Set `IDA_TEST_SCALE=1` and `IDA_GUI_OTHER` to the other release's executable in addition to the test environment below. Run `python -m pytest -q tests/test_recovery_scale.py`, then reverse the two GUI paths and update `IDADIR`. Five workload tests run with one release. The sixth tests the mixed configuration.

### SDK and compiler differences

The [SDK selection tests](../tests/test_compat_fallbacks.py) include patch versions, unknown kernels and missing methods using stubs. The [live tests](../tests/test_coverage_gui.py) verify adapter identity, named and abstract signatures, field inference, data evidence, slot protection and MSVC metadata edits. Synthetic FH3 and FH4 records, x86 FuncInfo and RTTI exercise malformed input, label conflicts, undo, retained names and stored extents. The [Windows exception suite](../tests/test_win_unwind_gui.py) also checks FH3 and FH4 plans on compiler-generated x64 code against linker symbols and the native test program.

The [annotation tests](../tests/test_recovery_annotations.py) check both unresolved and already recovered pseudocode. Hex-Rays can split a wide store, render a NaN branch or recognize an x87 rounding operation directly. The scanner should report a missing operation only if it is missing from that ctree. The tests also check XADD zero tests, vector overlap previews and invalid-name handling when the kernel permits angle brackets in decorated symbols.

## Implementation and regression tests

The [coverage tools](../src/ida_multi_mcp/ida_mcp/api_coverage.py), [MSVC plans](../src/ida_multi_mcp/ida_mcp/cpp_metadata.py), [register flow](../src/ida_multi_mcp/ida_mcp/register_flow.py), [workflow tools](../src/ida_multi_mcp/ida_mcp/api_workflow.py), [format readers](../src/ida_multi_mcp/ida_mcp/api_formats.py), [machine evidence](../src/ida_multi_mcp/ida_mcp/recovery_evidence.py) and [central server](../src/ida_multi_mcp/server.py) implement these paths. The [workflow suite](../tests/test_workflow_gui.py) uses [MSVC fixtures](../tests/fixtures/decomp_workflow.c) and isolated registries. It exercises IDA Pro 9.2 and 9.5 on Windows. The [scan tests](../tests/test_recovery_scan_rules.py) cover pagination and false-positive controls. These tests do not repeat the historical [compiler matrix](compiler-test-matrix.md).

Set `IDA_GUI`, `MSVC_X86_BIN`, `IDADIR`, `IDA_HEADLESS=1` and a private `IDA_MULTI_MCP_REGISTRY_PATH`. Set `IDA_TEST_CAPSTONE=1` when IDAPython has Capstone. Run `python -m pytest -q tests/test_workflow_gui.py tests/test_recovery_tools_gui.py tests/test_recovery_scan_rules.py`. Use a fresh temporary directory for each run.
