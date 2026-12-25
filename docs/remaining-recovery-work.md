# Recovery audit and regression matrix

Last updated: 2026-12-25

The [original recovery scenarios](original-scenarios.md) and this follow-up use the 2026-12-25 08:00 edition of `НЕ_ХВАТАЕТ_В_MCP.md`. Parenthesized numbers refer to lines in that document. The original audit of `9286839` reproduced eight gaps outside the repository suite and identified fifteen additional checks. This page records the resulting tests and the supported boundaries. No project-specific headers or dictionaries are required.

## Full GUI and headless regression

The 2026-12-25 Windows regression collected 1,596 cases per release and mode. The table records that run. Later [startup tests](#packed-database-startup-on-94-and-95) have separate results. Counts below use the latest result for each case, including targeted reruns after fixes. They include shared Python tests. The [tool coverage table](tool-test-coverage.csv) lists one example pytest case per mode for each of the 126 IDA worker tools available at the time. The later [plugin updater](updates.md) has [separate tests](../tests/test_plugin_update_live.py). Coverage requires an observed structured reply without a transport or tool error, except for the two explicit refusals described below. A successful example does not exercise every argument combination.

| IDA | Headless passed / skipped | GUI passed / skipped | Headless tools | GUI tools | Unexpected GUI dialogs on final runs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 9.0 | 1,590 / 6 | 1,587 / 9 | 124 + 2 refusals | 126 | 0 |
| 9.1 | 1,590 / 6 | 1,587 / 9 | 124 + 2 refusals | 126 | 0 |
| 9.2 | 1,590 / 6 | 1,587 / 9 | 124 + 2 refusals | 126 | 0 |
| 9.3 | 1,590 / 6 | 1,587 / 9 | 124 + 2 refusals | 126 | 0 |
| 9.4 | 1,590 / 6 | 1,587 / 9 | 124 + 2 refusals | 126 | 0 |
| 9.5 | 1,590 / 6 | 1,587 / 9 | 124 + 2 refusals | 126 | 0 |

Headless workers rejected `ida_close` and `instance_dialogs` as expected. GUI tests exercised both commands. The three GUI-only cases cover registration, opening and verification, and saving and closing. Six cases require a managed headless session. Three Unix process checks skipped in both Windows modes passed separately under Ubuntu WSL. The [earlier focused matrix](#earlier-focused-verification) lists the 30 directional headless transfer checks.

### What the GUI run checked

The [GUI harness](recovery-workflows.md#gui-dialog-checks) used disposable databases on isolated Windows desktops. Tests checked the desktop name in each worker. On each release the observer attached to 1,487 GUI process launches in the final results. It recorded Qt dialog and modal window show events, including short-lived windows. It logged ordinary progress windows separately. Detection starts at plugin load. Automatic input loading can suppress processor tips before the test starts. The actual calls ran with interactive prompts enabled.

- A preliminary run reproduced prompts for an invalid data reference, a malformed byte pattern and two invalid declaration calls. [Invalid-input tests](../tests/test_dialog_regressions.py) now check rejection, valid calls and persistent Python aliases. They also cover invalid names, warnings and questions.
- IDA 9.4 displayed eight startup warnings on synthetic x64 PE samples missing unwind information. The assembly fixtures now generate unwind records. The observer still treats these warnings as failures.
- Some packed databases on 9.4 and 9.5 initially registered without an input name or fingerprint under parallel load. Affected cases passed on fresh launches. The [packed database follow-up](#packed-database-startup-on-94-and-95) below describes the reproduction and fix.
- On 9.5, native bitfield accesses can encode bit offsets directly. [Packed record tests](../tests/test_decomp_scan_gui.py) verify the offset and width of unnamed bitfields on x86 and x64 at two optimization levels. The SDK adapter retains the byte-offset fallback for older versions.
- The [cancellation case](../tests/test_original_cases.py) checks for an unresponsive main thread during a busy loop, cancels the exact operation, runs another Python call and checks responsiveness again. A completed main-thread call now refreshes the status even if the GUI timer has yet to fire.

## Packed database startup on 9.4 and 9.5

On both installations, independent processes sometimes returned a successful open with 13 functions and three segments but no `Root Node`, input name or stored digest. IDA logged the missing or invalid name before the MCP registration callback. A separate IDA Library probe reproduced this without starting MCP. Affected GUI sessions still lacked the root after eight seconds. Reopening immediately could fail repeatedly. Failures occurred in short bursts, 64 seconds apart in consecutive 9.5 observations. These observations establish the SDK failure mode. Its internal cause remains unknown.

[Registry v1.7](.ssot/contracts/registry_contract.md#registration-identity) describes the retry policy. There is no clock-based prediction. Only a confirmed empty open triggers recovery. The [GUI test](../tests/test_gui_exit.py) also forces two consecutive misses in a disposable profile and checks the final PID, input digest, saved comment and unchanged packed file. [Guard tests](../tests/test_gui_startup.py) cover mismatched paths, changed files, unrelated launches and expired requests.

| Release | Isolated GUI opens | GUI recovered on retry | Headless opens | Headless recovered on retry |
| --- | ---: | ---: | ---: | ---: |
| 9.4 | 44/44 | 3 | 42/42 | 3 |
| 9.5 | 44/44 | 3 | 42/42 | 3 |

Each row counts logical opens of independent copies. The retry columns are subsets with observed missing roots, without fault injection. The checks compared the loaded digest with the original DLL and verified that the packed files stayed byte-identical after closing without saving. The GUI observer reported no unexpected dialogs.

### Manual Windows GUI opens

A separate run launched `ida.exe` directly with a disposable packed file and no `gui_open` request. In the final series, all 33 opens on 9.4 and all 33 on 9.5 succeeded. Two 9.4 processes and three 9.5 processes encountered an empty root and recovered with one restart each. All replacements ran on their original isolated desktops. The input digest matched the original DLL and each packed database was byte-identical after closing without saving. No unexpected dialogs were observed.

[Manual recovery tests](../tests/test_manual_reopen.py) force a persistent missing-root result to verify the one-restart limit. They check that an early comment, a later comment, a rename, a byte patch and a comment reverted before the check all keep the original PID. The edits are made through IDAPython during loading. [Additional guards](../tests/test_gui_startup.py) cover unavailable helpers, late changes and leftover working files.

## Earlier focused verification

Run the [headless workflow](recovery-workflows.md#implementation-and-regression-tests) with a fresh private registry per run. Set `IDA_HEADLESS=1`, set `IDADIR` to the release under test, unset `IDA_GUI` and set `IDA_TEST_CAPSTONE=1`. Every database is disposable. [Snapshot verification](../src/ida_multi_mcp/tools/database.py) uses a separate headless `idat` process on a temporary copy.

| Worker | Recovery and compatibility | Scan and session | Additional guards | Large header and function | Mixed transfers out | Live schemas matching catalogue |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ida-9.0 | 248 passed | 76 passed | 3 passed | 1 passed | 5/5 | 126/126 |
| ida-9.1 | 248 passed | 76 passed | 3 passed | 1 passed | 5/5 | 126/126 |
| ida-9.2 | 248 passed | 76 passed | 3 passed | 1 passed | 5/5 | 126/126 |
| ida-9.3 | 248 passed | 76 passed | 3 passed | 1 passed | 5/5 | 126/126 |
| ida-9.4 | 248 passed | 76 passed | 3 passed | 1 passed | 5/5 | 126/126 |
| ida-9.5 | 248 passed | 76 passed | 3 passed | 1 passed | 5/5 | 126/126 |

Each release runs 328 checks plus five directions of the same transfer test. The first two columns also include pure Python tests. Three GUI-only checks per release were skipped for registration, launch and save/exit. Actual native windows were never opened or dismissed in this run. The separate default offline invocation passed 687 tests and skipped 874 environment-dependent tests. These totals overlap. The [historical compiler matrix](compiler-test-matrix.md) and remaining workload fixtures are outside this run.

- Recovery and compatibility includes [audit reproductions](../tests/test_recovery_gaps.py), [original cases](../tests/test_original_cases.py), [workflow](../tests/test_workflow_gui.py), [recovery tools](../tests/test_recovery_tools_gui.py), [extended recovery](../tests/test_recovery_extended_gui.py), [coverage](../tests/test_coverage_gui.py), [scanner rules](../tests/test_recovery_scan_rules.py), [routed cancellation](../tests/test_routed_cancellation.py), [reentrancy](../tests/test_sync_reentrancy.py), [cache and simulated dialogs](../tests/test_lazy_cache_init.py), [binary identity](../tests/test_binary_identity.py), [compatibility](../tests/test_compat_fallbacks.py) and [Python semantics](../tests/test_py_eval_semantics.py).
- Scan and session includes [live scanner checks](../tests/test_decomp_scan_gui.py) and [close and reopen](../tests/test_gui_exit.py). [Additional guards](../tests/test_recovery_guards.py) cover stale undo tokens, skipped addresses and duplicate names. The [offline schema tests](../tests/test_static_tool_schemas.py) include a compact text control.
- Set `IDA_TEST_SCALE=1` for [test_large_header_and_function and test_mixed_versions](../tests/test_recovery_scale.py). Set `IDADIR_OTHER` to each different target installation. The first case loads 3,600 declarations and scans a 58,000-byte function. The second previews and applies a transfer of an enum, record and local name/type, repeats it for idempotence, then verifies the destination after reopening.
- The [SDK adapters](../src/ida_multi_mcp/ida_sdk.py) and [worker initialization](../src/ida_multi_mcp/ida_mcp/compat.py) changed in `77a51db`, `f911781`, `8168e83` and `86f3391`. The latter two handle early C++ variadic callbacks, the IDA 9.0 Python type constructor, folded array endpoints and effective alignment during cross-version transfer. Results include targeted reruns after fixes through `79547cb`. New workers must load the updated plugin. The [schema catalogue](../src/ida_multi_mcp/ida_tool_schemas.json) covers IDA-side tools. Central tools have separate schemas.

## Eight reproduced gaps

- [x] **Keep ambiguous matches blocked across pages** (22, 37, 143). The full selection determines ambiguity. Two identical destinations remain blocked in preview and import with both target orders and page sizes 1 and 2. [Implementation](../src/ida_multi_mcp/ida_mcp/api_workflow.py) in `f911781`. Covered by `test_22_duplicate_across_pages`.
- [x] **Retain distinct paths to a field write** (35). The same setter reached from two branches retains both paths and values 14 and 25. An argument supplied at runtime has `value_known=false`. Errors and traversal limits mark incomplete results. [Implementation](../src/ida_multi_mcp/ida_mcp/recovery_extended.py) in `f911781`. Covered by `test_dataflow_and_export[writers_35]`.
- [x] **Propagate a name when the type already matches** (108). `names=true` propagates a unique argument name independently of type edits. A second pass is stable and explicit names survive. [Implementation](../src/ida_multi_mcp/ida_mcp/api_workflow.py) in `f911781`. Covered by `test_108_name_only_propagation`.
- [x] **Report referenced automatic string names in the global scan** (93, 152, 180). The global pass includes `asc_` strings referenced from code. User names and unreferenced strings stay out. Whole summaries give the standalone data stage precedence. [Implementation](../src/ida_multi_mcp/ida_mcp/api_decomp_scan.py) in `f911781`. Covered by `test_152_generated_string_name`, `test_generated_names_do_not_count_twice`.
- [x] **Recognize a separately computed image displacement** (92, 137, 149, 188). Both a single indexed operand and a scaled `lea` followed by an add to a proven image base identify the target. An ordinary unproven displacement is excluded. [Implementation](../src/ida_multi_mcp/ida_mcp/register_flow.py) in `f911781`. Covered by `test_149_index_before_image_base`.
- [x] **Find aligned functions in executable data without a padding marker** (91, 115, 148). Aligned stack-load leaves in untyped executable byte storage can be reviewed without a padding marker. Controls include typed data and a start inside an immediate. [Implementation](../src/ida_multi_mcp/ida_mcp/api_coverage.py) in `f911781`. Covered by `test_148_unreferenced_entry_without_padding`.
- [x] **Keep processing compact declarations after a user-defined type** (32). Inline and exported views remove eligible mixed declarations and casts. Initialized statements, calls, comments and quoted text survive. [Implementation](../src/ida_multi_mcp/ida_mcp/compact_view.py) in `f911781`. Covered by `test_dataflow_and_export[compact_32]`, `test_compact_mixed_types_protect_source`.
- [x] **Extract prototypes from C definitions** (184). Inline text or a scoped `.c` file via the [central server](../src/ida_multi_mcp/server.py) in `79547cb` yields both prototypes and argument names from two definitions. An unsupported declaration between them has its own diagnostic. The test applies and rereads the signatures. [Implementation](../src/ida_multi_mcp/ida_mcp/api_workflow.py) in `f911781`. Covered by `test_184_prototypes_from_bodies`.

## Follow-up checks

- [x] **Whole-database accounting** (16, 180). A resumed seven-stage summary equals an uninterrupted summary. Per-stage function, data-item and executable-span counters, examples, errors and page totals survive resume. [Implementation](../src/ida_multi_mcp/ida_mcp/api_decomp_scan.py) in `f911781`. Covered by `test_16_cumulative_summary`.
- [x] **Grouping across call-site pages** (18). `whole=true` merges selector groups across single-site pages, including two sites for 7 and one for 12. Enum labels and unresolved references remain visible. [Implementation](../src/ida_multi_mcp/ida_mcp/api_recovery.py) in `f911781`. Covered by `test_18_call_groups`.
- [x] **Modal prompts** (20, 71, 172). The worker suppresses known requests through Python aliases and the native IDAPython wrapper. Simulated Qt callbacks reject stale tokens, extra buttons and overwrite prompts. Actual GUI interaction is excluded from this headless run. [Implementation](../src/ida_multi_mcp/ida_mcp/api_python.py) in `f911781`. Covered by `test_20_prebound_dialogs`, `test_only_dismiss_current_known_warning`.
- [x] **Local naming** (33). An index suggestion requires a loop comparison and a matching constant step. The reference counter and accumulator remain unnamed by this rule. [Implementation](../src/ida_multi_mcp/ida_mcp/api_workflow.py) in `f911781`. Covered by `test_33_induction_only`.
- [x] **Optimized-away conditions** (105). A bounded predecessor walk checks for the same register comparison on every path. A changed input and a path bypassing the comparison receive separate outcomes. [Implementation](../src/ida_multi_mcp/ida_mcp/control_evidence.py) in `8d13a4f`. Covered by `test_105_condition_paths`.
- [x] **PE layout** (106). Verified export addresses, names, ordinal arrays and relocation words can be materialized and undone. Protected names, invalid indices and overlong blocks are covered. [Implementation](../src/ida_multi_mcp/ida_mcp/api_formats.py) in `8d13a4f`. Covered by `test_106_pe_arrays`, `test_pe_metadata`.
- [x] **Resumable Python** (111). Checkpoints advance after completed units. A partial write suspends automatic replay. Explicit skip resumes the next unit. Restart is a separate action. The iterator lives only in the current IDB context. [Implementation](../src/ida_multi_mcp/ida_mcp/api_python.py) in `f911781`. Covered by `test_111_interrupted_writes`, `test_resume_ctree`, `test_script_deadline`.
- [x] **Flex and Bison** (124). Flex handles compressed and full tables, conditional tokens, shared returns, explicit IDs and conflicts. Bison reads production symbols, source lines and lengths. Invalid or ambiguous rules remain unresolved. [Implementation](../src/ida_multi_mcp/ida_mcp/api_formats.py) in `8d13a4f`. Covered by `test_124_dense_and_productions`, `test_lexer`.
- [x] **Return values and register preservation** (130, 142). Register-indirect consumers are matched to verified pointer-slot loads. An overwritten register remains unresolved. Spoil analysis requires a resolved target in a read-only slot and rejects incomplete trees. [Implementation](../src/ida_multi_mcp/ida_mcp/return_registers.py) in `8d13a4f`. Covered by `test_130_register_indirect`, `test_undefined_rax`, `test_spoils_tree`.
- [x] **Embedded Mach-O functions** (134). Creation accepts compatible, contiguous forward branches with bounded returns. Incompatible CPUs, user data, loops and jumps into another instruction are rejected. [Implementation](../src/ida_multi_mcp/ida_mcp/api_formats.py) in `8d13a4f`. Covered by `test_embedded`.
- [x] **Progress after repeated timeouts** (135, 163). The default cursor still retries. Explicit `skip_failed` rows let later functions run. A skipped address and reason survive resume and prevent completion. The native timeout is injected in a deterministic scanner test. [Implementation](../src/ida_multi_mcp/ida_mcp/api_decomp_scan.py) in `f911781`. Covered by `test_resume_at_first_unfinished_function`, `test_summary_preserves_skipped_address`.
- [x] **Generated instruction sequences** (155). Split stores expose known bits and unknown bytes. A supplied argument resolves the partial sequence. Mutually exclusive writes stay in separate runs. [Implementation](../src/ida_multi_mcp/ida_mcp/recovery_extended.py) in `8d13a4f`. Covered by `test_155_split_stores`, `test_generated_bytes`.
- [x] **Snapshot fidelity** (164, 170, 199). Two saved snapshots have equal function counts. The older copy fails comparison on all four selected fields. The edited copy passes after reopening with `idat`. [Implementation](../src/ida_multi_mcp/snapshot_sample.py) in `8d13a4f`. Covered by `test_164_snapshot_sample`.
- [x] **Actual VARIANT declarations** (145, 169). The `VARIANT` typedef resolves to `struct tagVARIANT` with a nested union. Diagnostics, size, member offsets and the enclosing record are checked before and after reopening. [Implementation](../src/ida_multi_mcp/ida_mcp/api_types.py) in `8d13a4f`. Covered by `test_145_variant_nested_reopen`.
- [x] **Persistent Hex-Rays repairs** (168, 171, 175, 179, 191–194, 198). Eleven edits across a branch cross the old 1,000-byte limit. All survive reopening. Removing one table type disables only its site. Changing code disables the set until the bytes match again. Fresh readback also covers stack stores, split registers and call ABI overrides. [Implementation](../src/ida_multi_mcp/ida_mcp/ctree_repairs.py) in `d89e18e`. Covered by `test_198_many_repairs`, `test_merged_rdx`, `test_unaligned_store`, `test_narrow_stack`.

## Limits

Review candidates still require a human decision. Branch analysis and caller searches are bounded. Unresolved offsets, ambiguous actions, unknown bytes and stale repairs do not establish correctness. The diagnostic command `repair_status` needs the plugin after reopening. Python jobs retain live state until the context or database closes. [Recovery workflows](recovery-workflows.md) describe the supported inputs and verification steps.
