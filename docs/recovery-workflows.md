# Recovery workflows

Last updated: 2026-12-29
Status: Active

The [tool guide](tools.md#recovery-tools) covers basic operation. The examples below omit the required `instance_id` on routed calls. Use the interactive IDA GUI for the primary database by default. Follow the user's explicit choice of mode, including CLI or headless operation. Select the matching instance, verify its identity and use one agent per database. Test uncertain changes on an isolated copy. Keep a saved backup. A successful SDK call alone does not establish that the recovered code is correct.

## Session checklist

The [guide served by MCP](../src/ida_auto_mcp/recovery-guide.md) assigns backup and hang checks to the agent. The plugin does not schedule periodic saves or monitor a five-minute restart timer.

1. Record the PID, mode and exact absolute `idb_path` from `list_instances` and `server_health`. Wait for [analysis](tools.md#analysis-readiness) before using counts or cross-references.
2. Start a 15-minute timer after the first edit. At each interval with pending changes, use `idb_save(instance_id="ID", path="C:/work/backup_module.dll.i64", verify_decompilation="sample", timeout_sec=240)` for an original at `C:/work/module.dll.i64`. Overwrite that same sibling file. Confirm `ok=true` and `mode="copy"` before marking the backup current. Report and retry a failed backup. Only at the end of recovery, repeat the backup on the same path with `verify_decompilation="all"` and an explicit timeout long enough for both full comparisons, even if the last sampled backup is current.
3. Recheck affected functions and callers. Save in place with `idb_save(instance_id="ID")` and check `ok` and `path`. Use `idb_verify` on a packed copy when saved-state verification matters.
4. For normal GUI exit, [ida_close](tools.md#ida_closeinstance_id-expected_path) saves in place. Pass the original `idb_path` as `expected_path` and wait for the returned PID to exit. For a managed headless worker, use `idalib_close`. Remove disposable files only after the process has released them.
5. For a suspected hang, follow [the responsiveness checks](troubleshooting.md#an-operation-appears-stuck). Preserve the launch mode and exact database copy across a restart. Confirm the new registration before resuming.

## Opening and reconnecting

Before opening a worker, select the intended release and keep its executable and `IDADIR` consistent. For GUI and verification subprocesses the server sets the child directory from the requested executable. For idalib, see [Registry v1.9](.ssot/contracts/registry_contract.md#registration-identity). On a missing input fingerprint, confirm the stored identity before retrying. Renaming a copy cannot supply missing input metadata.

On Windows, opening a local packed IDB manually can trigger one automatic GUI restart if IDA fails to load the root node. The [startup checks](.ssot/contracts/registry_contract.md#registration-identity) run before MCP registration. A restart changes the PID and instance ID. Select the new registration for the same path. The helper uses `python.exe` from the IDAPython base installation. If it cannot start, the GUI stays open. Manually entered edits disarm this recovery, even when reverted.

If `gui_open` returns `registration_missing_identity`, the GUI process registered its database path with both the input name and the fingerprint missing. The [router](../src/ida_auto_mcp/tools/database.py) returns the PID and path and leaves that process alone. Check `instance_register` against the same PID. Verify the packed file with `idb_verify` on a disposable copy before saving from an uncertain session. Do not force a second open of a live IDB. The [identity test](../tests/test_original_cases.py) checks this response and recovery after a successful metadata refresh.

## Coverage by task

| Task | Workflow | Verification and limits |
| --- | --- | --- |
| Open, save and close | `gui_open`, `server_health`, `analysis_wait`, `idb_save`, `idb_verify`, `ida_close` | Check the exact database path. Verification reopens a temporary copy and can compare identity, function count and an explicit sample of saved names, comments, prototypes and local bindings. |
| Recover a missing GUI registration | `instance_register(pid=..., port=...)` | Either selector alone must be unique. Check the returned ID. Conflicting identity or path prevents reuse. |
| Retain a scratch database between clients | `idalib_open(input_path=..., persistent=true)`, `idalib_list`, `idalib_status`, `idalib_close` | Windows only. Use the same registry. Explicitly close the persistent worker. The default worker is tied to its manager. Request `unsafe=true` only if you need Python. |
| Busy instance or modal warning | `operation_status`, `cancel_operation`, `instance_dialogs` | Cancellation is cooperative. Only a current, recognized warning with an explicit dismissal token can be acknowledged. Decompilation, invalid-name and specific invalid-data-reference warnings are recognized. User questions and save prompts are excluded. |
| Apply a change plan | `apply_annotations`, `set_func_flags`, `edit_func`, `segments` | Review each row, including conflict policy, library flag, function chunks and segment permissions. Use `comment` for the instruction and `func_comment` for the function. |
| Resolve names | `rename(suffix_conflicts=true)`, `auto_rename_locals`, `list_locals`, `local_usage` | Review proposed roles and current local IDs. For large batches use `compact_locals=true` to omit routine successes. Check `local_failed`, `local_verified`, `local_omitted` and retained zero-based local indexes. Pass `expected_local_id` on each name-based local rename. If the binding changed, refresh `list_locals` and check its role again. The index heuristic requires a loop comparison and a matching integer step. Suggestions skip verified libraries and user names. Use `clear_stale` only for confirmed stale saved names. |
| Share annotations | `transfer_functions` for two live databases, or `name_library` for sequential sessions | Live apply accepts up to 500 reviewed pairs. Match local bindings by storage, definition and use evidence. The offline library transfers names and explicit prototypes by default. Enable `metadata=true` to include types and variable metadata. |
| Read less code | `select_functions(roots=[...], depth=2, string=...)`, `decompile_to_file`, `analyze_batch` | Literal references add roots. Inspect truncation. Compact output omits details, so verify casts and declarations in full pseudocode. |
| Read structured data | `read_table`, `find_tables`, `data_items`, `xref_query`, `field_accesses` | Check stride, pointer width, references, page cursor and member offsets. Tables can start at a string item. Use `writes_only=true` for assignments. Indirect aliases can escape detection. |
| Assess coverage | `recovery_stats`, `decomp_scan`, `review_finding`, `review_batch` | Reuse current evidence. Include IDA problems, data and executable gaps. Inspect timeouts and per-function errors before accepting a summary. |

## Guarded changes and file input

By default, `apply_annotations` previews at most 100 rows. With `dry_run=false, undo_on_error=true`, IDA must create a unique undo point. The batch stops at the first failed row. Check `rolled_back`, `undo_unavailable` and the current database state. Successful guarded operations can return an `undo_token`. Call `undo_annotations(undo_token=...)` before any intervening edits. The token must still be the top IDA undo label. Exceptions, cancellation, changes outside the IDB and native calls can prevent rollback.

To enable file inputs, set `IDA_AUTO_MCP_SCRIPT_DIR` on the central server. Place UTF-8 files of at most 1 MiB directly in that directory. Use a simple filename. Supply `input_file` in place of the corresponding inline argument.

| Tools | File contents |
| --- | --- |
| `saved_local_names` | A JSON snapshot exported from an identical copy |
| `rename`, `apply_annotations`, `set_type`, `review_batch` | A JSON file containing the value of `batch`, `items`, `edits` or `items`, respectively |
| `declare_type`, `apply_header` | Use `.h` for either tool. `apply_header` also accepts `.c` files containing preprocessed C definitions |
| `py_eval` | Separate `script_file` (.py) and `data_file` (.json) parameters. Code can use a direct Hex-Rays ctree visitor subclass. Python output is captured per request. |

For a sequential transfer, export pages with `name_library(action="export", library="release_a")`. Close the source, open the destination, then preview each destination page. Keep the entire destination selection fixed across requests. A second matching target on any page blocks the ambiguous name. Review all candidates before sending the same selection with `action="import"` and its token. A changed selection requires a new preview. Ambiguous names and protected user annotations are skipped. Prefer exact bytes. Optional `normalized=true` admits instruction-shape matches that can coincide across unrelated functions. For different builds, use `fuzzy=true` during preview and import to consider unique cross-build candidates when exact lookup fails. Check the function body and callers before accepting a match. If IDA marked a verified PDB declaration as inferred, export with `include_inferred=true` and prototypes enabled. This also admits guesses, so review every declaration. To include dependent declarations, add `metadata=true` at each stage. On export use `types=["Record","State"]` to include additional named records or enums. Inspect per-field conflicts and verify the resulting local bindings and global names and types. SQLite files live under `IDA_AUTO_MCP_LIBRARY_DIR` or `~/.ida-auto-mcp/libraries`.

## Types, calls and local storage

If a narrower local byte array fails physical frame verification, `set_type` reports the observed frame type and size. For an isolated slot it can suggest an exact `stack_tail_gap` and the original local `expected_type`. The difference in widths alone does not establish that the tail is unused. Verify all calls and indexed accesses, then use `preview=true` before applying.

When `set_type` rejects a `stack_tail_gap` because of a frame reference, inspect the reported half-open gap and operand. The frame offset precedes any runtime indexing. For example, `neighbor-0x4` with an index register can refer to the neighboring buffer. Check the index source and bounds in the instructions. The diagnostic never authorizes shrinking a referenced slot.

In `py_eval`, use `mcp_cc(details)` to read a function's calling convention on IDA 9.0–9.5. The helper uses the selected SDK adapter and removes memory model bits on older versions. It works in isolated calls and persistent Python contexts.

```python
tif = ida_typeinf.tinfo_t()
details = ida_typeinf.func_type_data_t()
if ida_nalt.get_tinfo(tif, ea) and tif.is_func() and tif.get_func_details(details):
    print(mcp_cc(details))
```

1. Use `declare_type(expected_layouts=...)` for known declarations. On parser failure, inspect `suspect_declarations` and any `typedef_hints`. Check the suggested explicit tag against the IDB before retrying. A temporary parser can lack IDB dependencies. Earlier declarations may already have been installed. For a targeted change, prefer `rename_field` or a member type edit. On a recognized `__cppobj` redeclaration choose `preserve_vtables=true` to protect the existing companions. `replace_cppobj=true` explicitly permits replacement. These options are mutually exclusive.
2. Use `build_struct` for sparse fixed records. Supply byte offsets, names, types and optional total size. It verifies a packed layout with explicit gaps. `define_records` checks boundaries, overlapping functions and protected references. It requires the exact reviewed list of false functions to remove. A stored annotation with the wrong item size fails verification. This includes external segments.
3. Use `apply_header` for standalone prototypes or preprocessed C function definitions by exact symbol or explicit bindings. Review line-level failures. `apply_import_prototypes` handles pointer slots and chained thunks. Check every status. Use `set_type` with `preserve_locals=true` and a bounded `caller_limit` on function edits to preserve unambiguous saved local names. For function edits, `preserve_locals=true` also checks the target's saved Hex-Rays `lvvec` entries after applying the signature and after refreshing names. `saved_locals` reports the number verified and whether restoration was needed. Existing local type refinements survive edits to other parameters when the declared type, flags and location of the refined argument stay unchanged and the saved override matches its effective type. Conflicting argument overrides abort the transaction. Review new and missing bindings.
4. Use `call_arguments(arg_index=0)` for page groups or add `whole=true, offset=0` for all pages. Review unresolved sites separately. For indirect calls through typed fields, preview `apply_call_types(addrs=[...])`. For selector-dependent prototypes, pass a direct `callee` and a `by_value` mapping such as `{"18":"Command18Fn"}`. Inspect the effective argument list. A conflicting saved operand remains protected. To remove an override, use a `set_type` callsite edit with `clear=true`. Hex-Rays can retain outgoing stack accesses even after a call signature changes.
5. With `names=true`, unambiguous argument names can propagate even when types already match. Preview `propagate_types` with direction `to_caller`, `to_callee` or `both`. Supply caller entries or explicitly choose `whole=true`. Preview shows one pass. Apply accepts up to ten requested rounds. For deeper graphs, `until_stable=true` uses a graph-size limit and fails if proposals keep changing. Keep the guard enabled for rollback. A callback may refine a generic void pointer while concrete caller parameters remain protected. The default guard checks for increased warning or cast counts on edited functions and attempts rollback. This heuristic does not establish semantic equivalence. Name propagation is opt-in. By default conflicts stay unresolved. The optional `majority=true` requires a strict majority of distinct use sites. The guard also checks raw dereferences. Typed callback operands can inform the caller.
6. Use `derive_vtable` for a new flat or nested method table whose explicit receiver parameters refer to a derived class. `narrow_parameter` checks direct member accesses against a supplied base record and refuses pointer escapes or incompatible fields. A direct virtual call through one table pointer is eligible when the slot offset and signature match after receiver substitution. The fresh ctree must show the expected base method. For a secondary table, pass the byte `receiver_offset` within the derived type. The original slot receiver must match the embedded record. For `narrow_parameter`, pass `parent_type` and `receiver_offset` only if the physical pointer already addresses the subobject. Check the returned `__shifted` type.
7. For `merge_stack_locals`, use the byte offset from `stack_frame`. Review the frame and saved overrides before authorizing `clear_saved`. Splits take an exact current local ID and machine address. Use `split_stack_local` with boundary `assignment`, `constructor`, `argument_home` or `first_store` (with `new_type` for field-wise initialization or an exact aggregate copy over the start of the slot), or `split_register_local` for a reused register. The SDK may decline a boundary. A successful split requires a distinct binding after fresh decompilation. For `first_store`, check both returned IDs. Hex-Rays can move the definition of an unedited original local to an earlier instruction. The tool rejects changes to its type or width, new overlap, and mixed original and new bindings after a cast copy. For an ambiguous split, consider a union and verify the selected member at each use.

## Extended recovery

- Inspect `local_usage(addr="0x401000")` for all bindings and page the uses until `next_offset` is null. Check assignments, address-taking, parameter names and field paths. Re-read local IDs after signature changes. A register split requires separate definitions with provable uses. A shared successor needs an unambiguous incoming value.
- Use `table_convention` on a verified table of callbacks. Review the selected fields, sizes and original convention. For a derived call through a pointer array, preview `resolve_virtual_call(site="0x401020", table="DerivedTable")`. Check the embedded base table, receiver and slot signature before applying.
- Use `join_string_items(start=..., end=...)` on a bounded range to preview split, printable UTF-8 strings. Keep the reference requirement unless the data was independently verified. Review names and types first. Check `find_tables(check_functions=true)` for function starts inside validated records and review code references before any deletion.

- For `apply_annotations`, place `preserve_locals=true` and `caller_limit` (0–500) on each relevant signature row. Check preserved bindings after apply. Identical names, comments and equivalent signatures need no rewrite.
- For `field_accesses`, specify one `argument` or `global_addr` and `depth=1` through `8` to follow unambiguous copies into direct calls. Check the returned paths, errors and truncation. Multiple assignments, pointer arithmetic and opaque callees can break the chain.
- For `apply_call_types`, supply reviewed `sites` and a `convention` or `repair_stack=true`. The latter requires a typed Win64 stack local and a wider read in a stack argument after the first four positions. The group must pass fresh decompilation. When outgoing stores confuse the argument count, `force_abi=true` pins a verified fixed Win64 prototype before argument recovery at explicitly selected sites. Inspect both short and long calls. Use `replace_override=true` only after reviewing existing site overrides.
- Preview `register_evidence(spoils="preview")` on typed x86 or x64 functions with fully decoded direct call trees. Inspect the proposed volatile general-purpose registers. Use `spoils="apply"` only after confirming the calling convention. Existing spoil annotations and unresolved transfers can prevent a proposal. Inspect direct and identifiable pointer-slot consumers before changing a return type. For missing return writes, `caller_limit` allows 1–512 direct sites. Check `caller_search` for truncation.
- For a truncated x64 stack address, preview `repair_pointer_index` at the LEA. Check the anchor instruction, local ID and offset. A direct byte-array reference can anchor offset zero if its stack slot and displacement match and all eligible base references agree on the local. Verify the repaired expression and any remaining Hex-Rays warnings independently after reopening. The repair requires the plugin.
- If `decomp_scan` reports an unsigned array divisor encoding a negative element size, check the native x64 SUB and confirm that the signed byte offset is divisible by the element size. Preview `repair_pointer_index(addr="function", sites=["sub_address"])`. Only apply with `preview=false` after confirming the source register and scale. The plugin restores the signed index during decompilation without changing instructions. Retain the undo token and check `repair_status` after reopening. An active repair confirms the tree edit. Inspect `site_warnings` for any Hex-Rays warnings still attached to a saved site. Each entry gives the address, warning ID and text. Use `pseudocode_check` to check the entire function.
- Preview `separate_stores(addr="function", sites=["first_store"])` for x86/x64 copies that Hex-Rays folded into one double-width assignment. Check the original MOV store, load and second store against both returned assignments. Use `preview=false` to persist the change and retain the undo token. The plugin prevents propagation of the second load during decompilation. `repair_status` checks both assignments on reopen. A change to function bytes or chunk boundaries disables the repair.
- Preview `reconstruct_stack_store(addr=...)` on an x86 or x64 function with typed stack storage. An immediate MOV spanning complete integer fields may appear as several little-endian assignments. Inspect the site and following statement in the same basic block. Pass `sites=[...], preview=false` to persist a checked instruction comment and its pseudocode mirror. The note records evidence only. It leaves the ctree, original bytes and scan finding intact. A different existing instruction comment blocks the edit. To restore verified field assignments instead, use `insert=true` on exact sites. Verify the fresh ctree and reopen the saved IDB.
- For adjacent literal stores, `constant_stores(combine=true)` reports contiguous runs. Pass `arguments` with integer values by parameter name to evaluate simple generated sequences. With Capstone available, `decode=true` disassembles the bytes without executing them.
- [Python checkpoints](tools.md#python-execution) retain either an item cursor or a suspended loop in the current IDB context.

### Persistent decompiler edits

The [Hex-Rays callbacks](../src/ida_auto_mcp/ida_mcp/ctree_repairs.py) store checked instructions for reconstructing assignments, separating lifetimes, resolving virtual calls and enforcing call types inside the IDB. The plugin must be loaded on reopen. These operations leave executable bytes unchanged. Pass 1–100 nonblank function addresses to [`repair_status`](../src/ida_auto_mcp/ida_mcp/api_scenarios.py) to check active and inactive edits against fresh trees. If the stored record is malformed or a storage bank fails its checksum, the command reports `Cannot load repairs` and leaves the saved data intact. Inline records remain readable. Larger sets use alternating verified storage banks with a 1 MiB encoded limit per function. A changed function byte digest disables the stored reconstruction. Check fresh pseudocode after changes to types or control flow. Keep the undo token for `undo_annotations` in the active session and a separate backup for later recovery. See [headless reopen cases](../tests/test_original_cases.py).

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
| `pe_metadata` | Page PE exports, imports, relocation headers and AMD64 runtime entries. `coverage` distinguishes a function entry, interior address or missing function. Inspect proposed `$pdata$`, `$unwind$` and recognized C++ FuncInfo labels. Optional `materialize` defines eligible fixed headers, linked export address, name and ordinal arrays and relocation words. Linked tables must fit in the directory. Protected references and names are preserved. |
| `parser_tables` | Supply named little-endian arrays as `{"addr":"0x...","count":256,"width":1}`. Compressed Flex mode reads ec, base, nxt, chk, def and accept with optional meta. It yields one shortest representative per accepting rule. Use `action_addr` and optionally `switch_ea` to inspect constant returns or an assignment followed by a shared return. Explicit `tokens` can corroborate or conflict with this evidence. Review `unresolved` and `conflict`. Set `columns` for a dense Flex table. Bison mode reads translate, optional r1/r2, rline and paired prhs/rhs with signed -1 terminators. Arbitrary lexer actions are outside this model. |
| `embedded_images` | Read bounded thin Mach-O images and section symbols in executable segments. By default labels require existing entries. Preview `create_functions=true` for matching x86/x64 symbols in unclaimed bytes with a contiguous body of up to 4096 bytes with only forward local branches and returns on every path. Overlapping instructions, calls, gaps and protected data block creation. Fat or stripped images need separate analysis. |
| `register_evidence` | Check x86/x64 general-purpose register writes, call boundaries, unread incoming arguments, return paths and bounded evidence from direct and static pointer-slot callers, including a register loaded from a slot. Check `caller_search.status` for incomplete paths. An empty consumer result cannot exclude indirect users. Spoil analysis rejects writable or unresolved indirect targets. For reviewed leaves, a `set_type` signature can include `__spoils<ecx>`. Verify the stored signature. |
| `register_evidence(addrs=..., conditions=[...])` | At a guarded x64 CMOVB, `bounded_subtraction` reports a verified unsigned comparison against UINT64_MAX after a bounded subtraction. Check the guard, register assignments and final comparison. Ambiguous paths remain unknown. The warning remains available for review. |
| `register_evidence(offsets="preview", sites=[...])` | Check reaching image-base loads across blocks, copies and joins. The load must survive all tracked incoming paths. `target_head` describes the actual item. `nearest_named_data` is a separate backward lookup within 256 heads and 64 KiB. Check the pseudocode and direct references. `offsets_without_load` reports existing annotations without adequate proof. Apply only at selected proven sites. |
| `constant_stores` | Show little- or big-endian constant store bytes and source expressions. Optional Capstone decodes individual stores as x86. Use `combine=true` to combine adjacent stores on one path. Check `unresolved` and `partial_runs` for unknown bytes (`??`) and per-store masks. |
| `set_switch` | Check dense or byte-indexed jump tables against IDA's decoder. Provide the indirect jump, start, table, count, width, default and optional register or instruction marks. For byte indices pass `indices` and `targets`. Replacing metadata requires explicit review and matching destinations. Both preview and apply return `blocked=true` before any write when comparison fails. For mismatched destinations inspect `removed_count`, `added_count` and the first 16 addresses per side in `removed_targets` and `added_targets`. Check fresh pseudocode after apply. |
| `apply_switch_enum`, `set_pseudocode_constant`, `apply_constants` | Preview switch labels first. Both `preview_switch_enum` and `apply_switch_enum` accept `compact=true` to return `columns` and `rows` with the value, verified target, previous label, proposed label and residual bits. An explicit default has null value and residual bits. Use `character=true` for a printable ASCII literal. For batch formatting select a named enum or infer it from the other operand. `bitwise=true` filters bit operations. Exact members and displayed labels must agree. Ambiguous expressions and composite masks can require manual work. |

Use `remove_unused_arguments(items=[{"addr":"0x401000","indices":[1]}])` on an explicit x86 or x64 signature. Only select reviewed, zero-based register arguments. Check reads, overwrites and uncertain paths. Calls before an overwrite, unproven partial writes, hidden parameters, variadic signatures or a change to retained argument locations prevent approval. If any selection fails, resolve it before applying the batch. Verify the fresh signature and direct callers after a successful edit.

## Scan and review

Use `recovery_stats(whole=true, examples=3)` for a necessary broader pass. With the default selection and no address filter it covers functions, global data, unowned code, `audit`, `data_audit`, `hidden_function` and `raw_code_pointer` in seven separate stages. Set `extended=false` to request only the first three. A continuation uses the returned `resume` object with the same selection. Counts, examples, errors and coverage are cumulative. Keep the selection and example cap unchanged. Set `max_pages` to yield after a fixed page budget. Global names covered by the standalone data stage are excluded from overlapping scopes. After a repeat timeout, pass the previous error rows in `skip_failed` to advance past specific functions. Skipped functions remain in the error report and prevent a clean result. Inspect `complete`, `coverage` and `errors`. Inspect candidates by rule before editing. Use `decomp_scan(kinds="ida_problem")` for IDA's problem list.

The optional x86 audit reports proven register loads, paths without a return-register write, conflicting local type evidence and aggregate stores with no assignment at that ctree address. Optimized-away warnings inspect incoming control flow for a matching comparison and writes to its inputs. To inspect specific test sites pass `conditions` to `register_evidence`. Unresolved paths prevent an all-path proof. Call checks include declared and effective arguments and hidden indices. Review every result against the machine code. A clean page covers only that selection.

Use `calling_convention` to compare declared and effective call types, and `table_argument` for short strings passed as possible tables. `raw_code_pointer` scans native-width aligned data pointers to instruction heads inside functions without recorded data references. Page with `global_start`. Select `function_boundary` to inspect calls and incoming data references to function interiors. On x86 it also reports internal runs of two or more INT3 bytes. A repeated byte inside a decoded immediate alone does not count. Use `alignment_content` to inspect apparent padding and `offset_without_load` to review unsupported image-relative annotations. None of these candidates authorize automatic function splitting or operand changes.

Use `review_drafts(items=...)` for up to 100 live findings. The tool revalidates the evidence without accepting it. Optional `templates` override the guidance by rule or category. The supported categories are `stl`, `crt`, `funclet`, `library` and `other`. Inspect the evidence, replace the suggested text with a specific reason and submit only justified decisions.

For multiple findings with the same function and rule, send `review_batch(groups=[{"function":"0x401000","rule":"local_name","rows":[["0x401018","lvar 3","v3: int","Verified loop count against the library source."]]}], failures_only=true)`. Put the exact function entry in each group and copy each site's address, subject (empty string if absent) and evidence from the current scan. Supply a separate reason per row. Append an optional fifth element containing the related address list. The request accepts up to 100 groups and 500 rows in total. Errors refer to the zero-based row index across all groups. Atomic validation covers all groups together. Use a single input mode per call.

Keep individual reasons with `review_batch(items=...)`. When copying a global finding, keep `global_ea` alongside `ea`. The target object and evidence site may differ. A supplied `global_ea` must match the current finding or that row is stale. See `src/ida_auto_mcp/ida_mcp/api_reviews.py`. To revalidate reopened findings with existing notes, pass `reconfirm=[review_id, ...]` instead. If saved address links are malformed, inspect the original evidence and supply a verified `related_addrs` list explicitly. Compact responses still check all links. A missing or ambiguous match fails the atomic batch. If reconfirmation reports changed evidence for a single candidate in the same scope, inspect the new expression with `decomp_scan` before recording a fresh review. Even a variable rename can change an evidence-based review ID. Verify the replacement before forgetting the previous ID. Set `partial=true` to record valid findings and inspect indexed stale, ambiguous and duplicate rows. Use `verbose=true` for full notes. Recheck the underlying evidence first. Use `review_finding(action="audit_ids")` for a compact check of saved IDs without fetching notes or decompiling functions. If `changed_components` contains `review_id`, the stored ID conflicts with its saved finding. Inspect `review_finding(action="list")` before explicitly forgetting a broken record and reviewing the current evidence. Reconfirmation and replacement refuse that conflict even in partial mode.

Pass `timeout_sec` explicitly for large operations. Example values are 120 for normal batches, 600 for large functions and 900 for the largest local renames. This applies to `py_eval`, `review_finding`, `review_batch`, `decomp_scan`, `recovery_stats`, `rename`, `apply_annotations`, `set_type`, `list_locals`, `declare_type` and `decompile`. Set the client's transport timeout higher. A timeout does not imply rollback. Check `operation_status` and read back changes before retrying. Use fresh ctrees for verification. A call to `ida_hexrays.decompile` in Python may return cached names unless `DECOMP_NO_CACHE` is set.

## Regression evidence on 2026-12-25

See the [six-release audit matrix](remaining-recovery-work.md) for the current results. The [original scenario matrix](original-scenarios.md) records the earlier checks.

### Historical baseline at `8340fe4`

Tests used isolated registries and disposable synthetic inputs. Each IDA version ran the general suite, the [workload suite](../tests/test_recovery_scale.py) and the [compiler matrix](compiler-test-matrix.md) as disjoint selections. The three Unix process-health checks ran separately in Ubuntu WSL. Three interactive tests were intentionally excluded on each version. They require GUI launch and reuse, GUI save and exit, or GUI listener registration. Headless checks cover the refusal paths and snapshot verification with the non-interactive `idat` executable.

| Disjoint Windows test groups | IDA 9.2 | IDA 9.5 |
| --- | ---: | ---: |
| General tests including four additional worker restart cases | 868 | 868 |
| Generated compiler fixtures and compiler capability checks | 604 | 604 |
| Opt-in workloads | 6 | 6 |
| Distinct Windows passes after targeted reruns | **1,478** | **1,478** |

The 1,484 collected cases include 1,478 Windows passes per configuration and three Unix passes, leaving three interactive cases untested. The initial general run passed 864 tests on each release. Four new manager cases passed in follow-up runs. On 9.5 the initial compiler run passed 586 of 604. All 18 affected cases passed after fixes to segmented callbacks, coroutine type lookup and IDB startup. The final focused run passed 142 checks per release, including fresh copies, mixed versions and startup refusal. Focused runs overlap the table.

At this baseline, the [catalogue](../src/ida_auto_mcp/ida_tool_schemas.json) matched all 122 IDA-side schemas on both releases. With 20 central commands, the server listed 142 tools. The [headless regression](../tests/test_recovery_extended_gui.py) includes direct calls for less frequently used tools and successful readback of cached output. The test client exercised all 142 names on both releases. It recorded non-error responses for 139. The remaining three, `gui_open`, `ida_close` and `instance_register`, were checked only for refusal in this headless run. A successful response verifies the exercised path only.

During additional repetition on 9.5, idalib sometimes returned success and exposed segments with no module name or input fingerprint. Closing without saving and reopening restored the identity. The [worker](../src/ida_auto_mcp/idalib_worker.py) allows up to four total attempts for an unchanged packed database with both fields missing. The [manager](../src/ida_auto_mcp/idalib_manager.py) can replace an exhausted worker once when it reports that exact failure on an unchanged file. It verifies the response before registration. In a separate IDA 9.5 run all 40 fresh copies retained their bytes, and one needed a third open to obtain its identity. The [live regression](../tests/test_gui_exit.py) forces two consecutive empty identities and checks the recovered marker and byte-for-byte preservation of the snapshot. [Failure tests](../tests/test_idalib_worker_download_url.py) cover changed files, repeated failures, original binaries and partial identities.

The regression suite verifies distinct bindings for an argument home, a constructor boundary and a saved register mapping. It also checks refusal and restoration for an unsupported split. Successful separation still depends on the decompiler producing two distinct bindings. The parser-table and embedded-image tests use small constructed byte arrays. Real application databases, third-party SDK availability and every historical compiler combination are outside these results.

### Workload checks

The [opt-in workload suite](../tests/test_recovery_scale.py) ran with private registries and self-built MSVC inputs. All source and destination databases use separate headless workers. No case requires opening a user database.

| Scenario | Verified on IDA Pro 9.2 and 9.5 |
| --- | --- |
| Large declarations | Parsed a UTF-8 header larger than 230 KiB with 3,600 structures. Read back the size and member offset of every type. |
| Large function | Set `MAX_FUNCSIZE` to 128 KiB for the session. Scanned a generated 58,000–59,999 byte function for decompilation failure and verified that the scan finished. |
| Bulk constants and reviews | Applied one enum literal per function in groups of 25. Recorded 4,000 reviews in groups of 100. Rechecked omitted counts and the stored review total. |
| Bulk local metadata | Transferred 50 saved names and types per function over 300 matched functions between idalib workers. Verified all 15,000 name and type pairs in the reopened destination. This exercises persistence and throughput on identical code. It does not measure fuzzy matching accuracy. |
| Worker lifecycle | Reopened the same IDB ten times. Checked the previous comment on successive visits, decompiled and saved each time. |
| Fresh copies | Saved ten new snapshots with distinct markers in separate directories. Opened each in idalib with Python disabled, checked three scan selections, verified the marker and closed the worker. |
| Mixed releases | On a single router, tested both 9.2 → 9.5 and 9.5 → 9.2. Transferred a structure, enum and argument name and type. Checked preview, apply and idempotent retry, then reopened the destination in its own IDA Library version. Verified the destination values and adapter. Each version opened its own IDB. |

Set `IDA_TEST_SCALE=1` and `IDADIR_OTHER` to the other installation directory in addition to the test environment below. Run `python -m pytest -q tests/test_recovery_scale.py`, then swap `IDADIR` and `IDADIR_OTHER`. Five workload tests run with one release. The sixth tests the mixed configuration.

### SDK and compiler differences

The [SDK selection tests](../tests/test_compat_fallbacks.py) include patch versions, unknown kernels and missing methods using stubs. The [live tests](../tests/test_coverage_gui.py) verify adapter identity, named and abstract signatures, field inference, data evidence, slot protection and MSVC metadata edits. Synthetic FH3 and FH4 records, x86 FuncInfo and RTTI exercise malformed input, label conflicts, undo, retained names and stored extents. The [Windows exception suite](../tests/test_win_unwind_gui.py) also checks FH3 and FH4 plans on compiler-generated x64 code against linker symbols and the native test program.

The [annotation tests](../tests/test_recovery_annotations.py) check both unresolved and already recovered pseudocode. Hex-Rays can split a wide store, render a NaN branch or recognize an x87 rounding operation directly. The scanner should report a missing operation only if it is missing from that ctree. The tests also check XADD zero tests, vector overlap previews and invalid-name handling when the kernel permits angle brackets in decorated symbols.

## Implementation and regression tests

Run `python -m pytest -q tests/test_new_tools_headless.py` with the environment below for each release. The [11 headless cases](../tests/test_new_tools_headless.py) use disposable x86 and x64 inputs and check the selected SDK adapter, MCP discovery and calls through the central server. The matrix covers IDA Pro 9.0, 9.1, 9.2, 9.3, 9.4 and 9.5 on Windows.

| Tools | Checks |
| --- | --- |
| `search_structs`, `table_convention` | Find structures and unions, filter callback fields by calling convention, preserve the layout and undo the edit. |
| `join_string_items`, `cpp_metadata` | Check UTF-8 across item boundaries, preserve existing names and comments, reject incompatible metadata and recheck saved types after reopening. |
| `reconstruct_stack_store`, `resolve_virtual_call`, `repair_status` | Reject partial batches and mismatched signatures. Verify the resulting pseudocode, undo, persistence, changes to function bytes, address limits and damaged records. |
| `audit_vtables`, `review_drafts` | Check conflicting slot evidence, stale findings, duplicate requests and UTF-8 templates without saving a review. |

The [coverage tools](../src/ida_auto_mcp/ida_mcp/api_coverage.py), [MSVC plans](../src/ida_auto_mcp/ida_mcp/cpp_metadata.py), [register flow](../src/ida_auto_mcp/ida_mcp/register_flow.py), [workflow tools](../src/ida_auto_mcp/ida_mcp/api_workflow.py), [format readers](../src/ida_auto_mcp/ida_mcp/api_formats.py), [machine evidence](../src/ida_auto_mcp/ida_mcp/recovery_evidence.py) and [central server](../src/ida_auto_mcp/server.py) implement these paths. The [workflow suite](../tests/test_workflow_gui.py) uses [MSVC fixtures](../tests/fixtures/decomp_workflow.c) and isolated registries. It exercises IDA Pro 9.2 and 9.5 on Windows. The [scan tests](../tests/test_recovery_scan_rules.py) cover pagination and false-positive controls. The [extended checks](../tests/test_recovery_extended_gui.py) cover typed transfers, stack stores, management and SDK readback. The [compiler matrix](compiler-test-matrix.md) is a separate group.

Leave `IDA_GUI` unset. Set `MSVC_X86_BIN`, `IDADIR`, `IDA_HEADLESS=1` and a private `IDA_AUTO_MCP_REGISTRY_PATH`. Set `IDA_TEST_CAPSTONE=1` when IDAPython has Capstone. Run `python -m pytest -q tests/test_original_cases.py tests/test_recovery_extended_gui.py tests/test_workflow_gui.py tests/test_recovery_tools_gui.py tests/test_recovery_scan_rules.py`. Use a fresh temporary directory for each run.


## GUI dialog checks

Use disposable databases on a separate Windows desktop. Verify the desktop inside each process and leave the user's desktop active. Stop GUI testing if isolation fails. Install pywin32 and psutil in the test interpreter. Configure the compiler paths as for the headless suite. Select one installed release at a time. On a machine with a separate license for each installation, the [license launcher](../scripts/with_ida_license.ps1) checks the backup, runs the test block synchronously and restores the primary file. Keep its block open until every child exits.

```powershell
Remove-Item Env:IDA_HEADLESS -ErrorAction SilentlyContinue
.\scripts\with_ida_license.ps1 -Version 9.2 -Run {
    $env:IDA_GUI = Join-Path $env:IDADIR 'ida.exe'
    python scripts/ida_gui_tests.py -q tests/test_dialog_regressions.py tests/test_gui_exit.py tests/test_manual_reopen.py
    if ($LASTEXITCODE) { throw "GUI checks failed" }
}
```

Omit the test paths to run the full suite. Enable large workloads with `IDA_TEST_SCALE=1`. Point `IDA_GUI_OTHER` at a different release for the mixed-version transfer. GUI tests use a private registry and plugin profile. The [launcher](../scripts/ida_gui_tests.py) creates a desktop without switching to it. The [pytest fixture](../tests/conftest.py) checks the desktop before launching IDA and the [Qt observer](../tests/gui_observer.py) verifies it inside the child. Failure to establish isolation stops the GUI check.

The [database fixture](../tests/test_gui_exit.py) uses automatic startup for input loading and processor-specific tips on compiler fixtures. It resets batch mode and verifies `is_idaq() == 1` and `cvar.batch == 0` before yielding the client. Lifecycle tests also reopen packed IDBs without automatic startup answers. The observer records a Qt Show event even if the dialog closes before the next MCP call. Ordinary “Please wait...” progress windows are recorded separately. Any other modal window or dialog fails the test. The observer starts when the test plugin loads. A failure before plugin loading is diagnosed from registration, the child exit status and the startup log.

The [invalid-input tests](../tests/test_dialog_regressions.py) cover missing data-reference origins, invalid binary patterns through the parser and search helper, invalid C declarations, rejected names, warnings, questions and imported aliases held across Python requests. The [Python guards](../src/ida_auto_mcp/ida_mcp/api_python.py) run on the request thread. The tests also exercise valid calls and verify that the session remains responsive.

### Review storage and repeated calls

Each review operation reads the database again. A worker can reuse one decoded review journal up to 16 MiB when the current bytes match exactly and migration is complete. Larger journals and pending migrations use the normal decoder. This optimization does not reuse decompilation results or skip evidence checks. Listing stored notes still differs from verifying findings with `decomp_scan`.

### Splitting an inline union object

For a stack slot reused by a constructor-like call such as `build(&slot.selected)`, preview `split_stack_local` with `boundary="constructor"` and the exact aggregate `new_type`. The selected member must start at byte zero and span the entire slot. A smaller member or a different type cannot establish a full-slot lifetime. Verify both local IDs after applying and use the new ID for renaming. Refresh union expression IDs after a selection changes the pseudocode.

For `review_batch`, name signatures are prepared for every entry with a local or argument name review, including entries referenced earlier in the batch. Other rules still check the same fingerprints. The current review format excludes rendered pseudocode, so only legacy checks and `analysis_snapshot` pack the text for comparison.

When a single function has 101–500 findings, submit them together with `function_items` or `groups`. Each new request revalidates the function. For sites with exactly the same rule, subject and evidence, send the shared values once.

```python
group = dict(function=entry, rule=rule, match=[subject, evidence],
             rows=[[ea, note] for ea, note in checked_sites])
result = review_batch(groups=[group], failures_only=True, timeout_sec=600)
```

Use an empty string for an absent subject. Each row needs its own nonempty note and may append a list of related addresses. A group can supply a literal `note_prefix`. The match is exact, including an empty subject. Use `partial=True` only when saving the matching subset is intended. Review skipped indexes against fresh findings.

### Local types across functions

For a single `set_type` call spanning several functions, supply each current `local_id` and preferably `expected_type` from `list_locals`. The fast path requires at least two edits in one function and eligible same-width slots throughout. It binds once per function, writes in input order and verifies each function from fresh pseudocode. Successful `local_batch` rows share one undo token. Failure rolls back the group. Check `rolled_back` before retrying. Other selections use ordinary per-edit diagnostics. Use `preview=true` on all local edits to request rollback after verification.

When a `review_batch` reply is truncated, `skipped_indices` groups skipped rows by reason (`stale`, `ambiguous`, `duplicate`). These zero-based positions refer to the original expanded batch even with `failures_only`. If the index lists exceed the budget, `skipped_ranges` uses inclusive `[first, last]` pairs. Fragmented batches can fall back to `skipped_counts` by reason. Very small limits preserve the essential write totals and cache handle even if these exceed the limit. Read `cache_id` for full evidence before retrying.

For retries where only the outcome matters, use `review_batch(..., partial=true, summary_only=true)`. This sends `saved`, `skipped`, `total` and `skipped_indices`. It omits the reviews array, IDs and candidate evidence even in the cached response. Use a fresh scan for current evidence. Keep `partial` off for atomic writes. Select only one of `summary_only`, `failures_only` and `verbose`.

`register_evidence(spoils="preview")` accepts a direct near call to the current function entry. It checks the entire body, including instructions and callees after the recursive call. An unresolved callee or mutual recursion still prevents application. Inspect the written registers and compare caller diagnostics before and after applying.

### Flexible global structures (2026-12-29)

Before changing a global, inspect `set_type` with `preview=true`. A flexible array
can extend past the declared header. A fixed replacement with the same total byte
count can still detach the physical structure or discard an automatic name.
When blocked, compare `original_layout.header_size`, `physical` and `physical_tid`.
A raw `py_eval` modification may persist even on `integrity_failed`. Inspect
`data_integrity.examples` for changes to the declaration, physical layout,
name or outgoing references before saving. See
`src/ida_auto_mcp/ida_mcp/api_types.py` and `data_guard.py`.

### Saved local names (2026-12-29)

Use `local_evidence(addrs=[...], detail="bindings", audit_saved_names=true)`
after a prototype change or when a saved name appears on another variable.
Compare `saved_names.conflicts` with the assignments before renaming.
For arguments also inspect `prototype_names.status` and `prototype_names.conflicts`.
A saved local override can disagree with the declared parameter even if the
local itself matches. Only `status="checked"` confirms a mapped prototype.
An incoming register and its stack copy may have separate lifetimes.
The audit covers all saved names even with a `names` filter. Check
`unstable_functions` and `errors` before using the results.
See [local evidence](../src/ida_auto_mcp/ida_mcp/api_bulk.py).

### Reviewing local names after a rescan

Use `decomp_scan(include_local_ids=true)` for `local_name` and `argument_name`.
Pass the returned findings with notes to `review_batch` in `items` or `function_items`.
All supplied selectors must still match. With `partial=true`, a stale row's
`current` suggestions include local IDs when the request supplied one.
At the same site, a matching storage ID takes precedence over an outdated
local index in the suggestions. Check the evidence before resubmitting.
`summary_only=true` omits suggestions.

### Split stack records

`decomp_scan(kinds="raw_fields")` can flag a stack buffer that appears as
several locals. The call must pass its address or array followed by a constant
count (3..65536) and compare its return value with that count for equality
or inequality. The initial local must be smaller than the count. At least
two distinct interior offsets must have stack references at higher instruction
addresses. A single interior offset also qualifies when two adjacent arrays
span the exact count and a second checked call at a higher instruction address
uses the second array within its bounds. This is a review candidate. Check the actual units, control flow,
field widths and stack bounds before applying a structure. The evidence shows
up to twelve offsets. Rescan the function after applying the type.
