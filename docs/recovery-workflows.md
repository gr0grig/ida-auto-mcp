# Recovery workflows

Last updated: 2026-12-25
Status: Active

The [tool guide](tools.md#recovery-tools) covers basic operation. The examples below omit the required `instance_id` on routed calls. Select the intended GUI database, check its identity and use a single writer. Test uncertain changes on an isolated copy. Keep a saved backup. A successful SDK call alone does not establish that the recovered code is correct.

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

1. Use `declare_type(expected_layouts=...)` for known declarations. On a multiline C failure, inspect `suspect_declarations`. A temporary parser can lack IDB dependencies. Earlier declarations may already have been installed. Redeclaring a recognized `__cppobj` with an existing companion vtable requires explicit `replace_cppobj=true`. Prefer `rename_field` or a member type edit.
2. Use `build_struct` for sparse fixed records. Supply byte offsets, names, types and optional total size. It verifies a packed layout with explicit gaps. `define_records` checks boundaries, overlapping functions and protected references. It requires the exact reviewed list of false functions to remove. A stored annotation with the wrong item size fails verification. This includes external segments.
3. Use `apply_header` for standalone C prototypes by exact symbol or explicit bindings. `apply_import_prototypes` handles pointer slots and chained thunks. Check every status. Use `set_type` with `preserve_locals=true` and a bounded `caller_limit` on function edits to preserve unambiguous saved local names. Review new and missing bindings.
4. Use `call_arguments(arg_index=0)` to group selector values on each page. For indirect calls through typed fields, preview `apply_call_types(addrs=[...])`. For selector-dependent prototypes, pass a direct `callee` and a `by_value` mapping such as `{"18":"Command18Fn"}`. Inspect the effective argument list. A conflicting saved operand remains protected. To remove an override, use a `set_type` callsite edit with `clear=true`. Hex-Rays can retain outgoing stack accesses even after a call signature changes.
5. Preview `propagate_types` with direction `to_caller` or `to_callee`. Supply the caller entries. Preview shows one pass. Apply can repeat up to ten rounds, stopping at stability. The default guard checks for increased warning or cast counts on edited functions and attempts rollback. This heuristic does not establish semantic equivalence. Name propagation is opt-in. Conflicting evidence stays unresolved.
6. Use `derive_vtable` for a new flat table whose explicit receiver parameters refer to a derived class. `narrow_parameter` checks direct member accesses against a supplied base record and refuses pointer escapes or incompatible fields. A direct virtual call through one table pointer is eligible when the slot offset and signature match after receiver substitution. The fresh ctree must show the expected base method. Adjusted receivers and multiple inheritance need layout review.
7. For `merge_stack_locals`, use the byte offset from `stack_frame`. Review the frame and saved overrides before authorizing `clear_saved`. Splits take an exact current local ID and machine address. Use `split_stack_local` with boundary `assignment`, `constructor` or `argument_home`, or `split_register_local` for a reused register. The SDK may decline a boundary. A successful split requires a distinct binding after fresh decompilation. Inspect the reason on refusal.

## Compiler and instruction evidence

| Tool | Scope and interpretation |
| --- | --- |
| `pe_metadata` | Page PE exports, imports, relocation headers and AMD64 runtime entries. `coverage` distinguishes a function entry, interior address or missing function. Inspect proposed `$pdata$`, `$unwind$` and recognized C++ FuncInfo labels. Optional `materialize` defines eligible fixed headers. Protected references and names are preserved. |
| `parser_tables` | Supply named little-endian arrays as `{"addr":"0x...","count":256,"width":1}`. Compressed Flex mode reads ec, base, nxt, chk, def and accept with optional meta. It yields one shortest representative per accepting rule. Supply the rule-to-token mapping explicitly. Bison mode reads translate and optional r1/r2. Arbitrary lexer actions are outside this model. |
| `embedded_images` | Read bounded thin Mach-O images and section symbols in executable segments. Applying labels requires existing function entries. Review function creation separately. Fat or stripped images need separate analysis. |
| `register_evidence` | Check x86/x64 general-purpose register writes, call boundaries, unread incoming arguments, return paths and bounded evidence from direct callers. An empty consumer result cannot exclude indirect users. For reviewed leaves, a `set_type` signature can include `__spoils<ecx>`. Verify the stored signature. |
| `register_evidence(offsets="preview", sites=[...])` | Check explicit same-block image-base loads before assigning address offsets. Apply only at reviewed sites. The scan omits uncertain provenance across joins and calls. Stack operands marked as offsets need separate review. |
| `constant_stores` | Show little- or big-endian constant store bytes and source expressions. Optional Capstone decodes individual stores as x86. Instruction fragments spanning stores can remain incomplete. |
| `set_switch` | Check dense or byte-indexed jump tables against IDA's decoder. Provide the indirect jump, start, table, count, width, default and optional register or instruction marks. For byte indices pass `indices` and `targets`. Replacing metadata requires explicit review and matching destinations. Check fresh pseudocode after apply. |
| `apply_switch_enum`, `set_pseudocode_constant`, `apply_constants` | Preview switch labels first. Use `character=true` for a printable ASCII literal. For batch formatting select a named enum or infer it from the other operand. `bitwise=true` filters bit operations. Exact members and displayed labels must agree. Ambiguous expressions and composite masks can require manual work. |

## Scan and review

Use `recovery_stats(whole=true, examples=3)` for a necessary broader pass. With the default selection and no address filter it covers functions, global data and unowned code in separate stages. A continuation uses the returned `resume` object with the same selection. Counts cover only the newly scanned portion. Inspect `complete`, `coverage` and `errors`. Review candidates in `audit`, `hidden_function` and `data_audit` separately. Use `decomp_scan(kinds="ida_problem")` for IDA's problem list.

The optional x86 audit reports proven register loads, paths without a return-register write, incompatible record views of a register local and unaligned record stores with no assignment at that ctree address. Optimized-away warnings include nearby comparisons and writes when available. A linear instruction window alone cannot establish dominance. Call checks include declared and effective arguments and hidden indices. Review every result against the machine code. A clean page covers only that selection.

Keep individual reasons with `review_batch(items=...)`. To revalidate reopened findings with existing notes, pass `reconfirm=[review_id, ...]` instead. A missing or ambiguous match fails. Recheck the underlying evidence first.

## Regression evidence on 2026-12-25

The general IDA 9.2 run passed 825 checks and skipped 586 optional cases. The separate IDA 9.5 selection passed 62 checks, including callback and C++ recovery, review handling, transfer, GUI lifecycle and headless workflows. Later focused runs checked external-segment array materialization and undo, process exit before worker reconnection, and both compatible and incompatible virtual slots on both versions. The final shared selection passed 76 checks on each version, including every workflow fixture, the offline scanner rules, static schemas and server integration. These are overlapping runs. The counts must not be added.

An unsupported lifetime split was checked for refusal and restoration. Successful separation still depends on the decompiler producing two distinct bindings. The parser-table and embedded-image tests use small constructed byte arrays. Real application databases, third-party SDK availability and every historical compiler combination are outside these results.

## Implementation and regression tests

The [workflow tools](../src/ida_multi_mcp/ida_mcp/api_workflow.py), [format readers](../src/ida_multi_mcp/ida_mcp/api_formats.py), [machine evidence](../src/ida_multi_mcp/ida_mcp/recovery_evidence.py) and [central server](../src/ida_multi_mcp/server.py) implement these paths. The [workflow suite](../tests/test_workflow_gui.py) uses [MSVC fixtures](../tests/fixtures/decomp_workflow.c) and isolated registries. It exercises IDA Pro 9.2 and 9.5 on Windows. The [scan tests](../tests/test_recovery_scan_rules.py) cover pagination and false-positive controls. These tests do not repeat the historical [compiler matrix](compiler-test-matrix.md).

Set `IDA_GUI`, `MSVC_X86_BIN`, `IDADIR`, `IDA_HEADLESS=1` and a private `IDA_MULTI_MCP_REGISTRY_PATH`. Set `IDA_TEST_CAPSTONE=1` when IDAPython has Capstone. Run `python -m pytest -q tests/test_workflow_gui.py tests/test_recovery_tools_gui.py tests/test_recovery_scan_rules.py`. Use a fresh temporary directory for each run.
