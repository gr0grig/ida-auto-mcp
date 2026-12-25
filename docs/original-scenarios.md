# Original recovery scenarios

Last updated: 2026-12-25

The 26 audit entries below refer to line numbers in the 2026-12-25 08:00 wishlist. The second table maps the 19 requests in the original two sections, including the ones already implemented before this pass. Some requirements overlap. The [scenario suite](../tests/test_original_cases.py) uses isolated databases, [source fixtures](../tests/fixtures/scenarios.c), generated assembly and a locally built PDB. It reproduces the reported failure patterns without opening the original application databases.

## Verification

The [follow-up audit](remaining-recovery-work.md) covers 23 additional requirements and the IDA 9.0–9.5 headless run. The original measurements below remain historical.

Run the [headless selections](recovery-workflows.md#implementation-and-regression-tests) separately for each IDA installation. Keep `IDA_GUI` unset. Set `IDA_TEST_CAPSTONE=1` for instruction decoding. The live tests use a private registry per run. Use the other installation for `IDADIR_OTHER` in the [workload suite](recovery-workflows.md#workload-checks).

Results on 2026-12-25 across revisions through `a18cae8`. The rows below overlap. Counts are separate runs or selections.

| Check | IDA 9.2 | IDA 9.5 |
| --- | ---: | ---: |
| [Original cases](../tests/test_original_cases.py), including parameterized layouts and both exit modes | 41 passed | 41 passed |
| Follow-up with the same 41 cases, callback propagation, both MSVC C++ targets and [initialization checks](../tests/test_analysis_gating.py) | 68 passed | 68 passed |
| Original request tables, related management and dialog checks | 40 passed, 1 interactive skipped | 40 passed, 1 interactive skipped |
| [Workloads](../tests/test_recovery_scale.py), including mixed versions | 6 passed | 6 passed |
| Live schemas compared with the [catalogue](../src/ida_multi_mcp/ida_tool_schemas.json) | 125 identical | 125 identical |

The broader regression run collected 916 tests per configuration before the last test splits. On each release 909 passed, six were skipped and one isolated resource test failed because its import environment did not include the listener. After fixing the [test environment](../tests/test_binary_identity.py), the complete identity module, live listener refresh and three split script and function-boundary tests passed together on both releases (30 per configuration). The separate offline run passed 683 tests. The three Unix process-health tests passed in WSL. This verification included MSVC x86 and x64 C++ artifacts. The full historical compiler matrix was outside this rerun.

The client recorded all 145 advertised tool names on each version, including 20 central tools. It recorded successful MCP responses for 142 names. The remaining three rejected headless requests as expected. The positive checks for `gui_open` and `instance_register` used an IDALib process with simulated launch or enumeration. For `ida_close` a simulated UI queue dispatched the real save or discard and exit code. The tests compared packed bytes and reopened the file. Dialog tests used simulated controls and live Python bindings. The three interactive tests for window launch, GUI listener registration and GUI save/exit remained excluded. No real window was opened.

## Follow-up audit

| Source lines | Required outcome | Verification |
| --- | --- | --- |
| 71 | Main-thread response independent of operation progress | 9.2 + 9.5 · `test_busy_and_cancel` · IDALib dispatcher |
| 113 | Every local and all uses | 9.2 + 9.5 · `test_locals` · count every ctree reference and bind argument to a named parameter |
| 131 | Correct 177 callback field conventions | 9.2 + 9.5 · `test_table` · all 177 x64 fields and removal of the cast at slot 176 |
| 134 | Create eight missing entries from two embedded Mach-O images | 9.2 + 9.5 · `test_embedded` · opt-in entries, including bounded forward branches in the follow-up audit, matching x86 CPU only |
| 139/172 | Explicitly discard without saving a damaged session | 9.2 + 9.5 · `test_missing_identity_refresh`, `test_discard`, `test_busy_and_cancel` · live identity reads, real qexit and byte comparison, simulated GUI queue and listener discovery |
| 159 | Join split string items | 9.2 + 9.5 · `test_strings` · UTF-8 and unreferenced controls |
| 194 | Restore a lost unaligned store in actual pseudocode | 9.2 + 9.5 · `test_unaligned_store` · lost qword, two real ctree assignments, undo, reopen and byte invalidation |
| 45–50 | Guide users to existing tools | 9.2 + 9.5 · `test_guide` |
| 20 | Suppress modal prompts during evaluation | 9.2 + 9.5 · `test_silent_prompts` · Python calls, no interactive window |
| 35 | Follow pointer chains and writes | 9.2 + 9.5 · `test_alias_writes` · nested array, global and two hops |
| 37/143 | Transfer across different builds with the source closed | 9.2 + 9.5 · `test_over_fifty`, `test_closed_build_transfer` · 60 signatures and real PDB symbols transferred to an altered release build |
| 108 | Stabilize types through a large call graph | 9.2 + 9.5 · `test_graph` · two directions, 13 layers, over 100 functions |
| 110 | Find spurious functions inside record tables | 9.2 + 9.5 · `test_record_functions` · 363 uncalled entries, one excluded |
| 111 | Resume a long Python traversal | 9.2 + 9.5 · `test_resume_ctree` and `test_script_deadline` · both batch and time limits across 60 distinct functions |
| 124 | Extract lexer rules and parser symbols | 9.2 + 9.5 · `test_lexer` · 164 Flex rules, 164 inferred tokens, 2 complete enums |
| 128 | Narrow base receivers through casts | 9.2 + 9.5 · `test_narrow_cast` · cast receiver, highest slot, derived-only negative |
| 130 | Report missing return writes and caller reads | 9.2 + 9.5 · `test_undefined_rax` · Win64 direct caller and pointer-slot read |
| 142 | Determine preserved registers across calls | 9.2 + 9.5 · `test_spoils_tree` · x64 transitive writes and prototype readback |
| 153 | Format composite enum masks | 9.2 + 9.5 · `test_field_masks` · ordinary, composite and inverted member masks |
| 155 | Reconstruct generated instruction sequences | 9.2 + 9.5 · `test_generated_bytes` · parameterized emission and Capstone readback |
| 165 | Preserve caller names or undo an unsafe change | 9.2 + 9.5 · `test_preserve_return_change` · bool to int, named slot and failed batch rollback |
| 168/171 | Resolve different arities and narrow Win64 stack arguments | 9.2 + 9.5 · `test_different_arity`, `test_narrow_stack` · outgoing stores retained, 8 versus 3 arguments and two narrow Win64 slots after reopen |
| 175/198 | Separate automatically merged register lifetimes | 9.2 + 9.5 · `test_merged_rdx` · automatic merge, scanner, typed branch and join, reopen, two layouts |
| 179 | Recover dispatch through an array of table pointers | 9.2 + 9.5 · `test_virtual_array` · derived slot through `*self->current`, operand override alone left a raw call |
| 185 | Select local types by position or register | 9.2 + 9.5 · `test_selectors` |
| 191/192 | Split argument homes and constructor lifetimes | 9.2 + 9.5 · `test_stack_lifetimes` · Win64 home and by-reference constructor, typed readback after reopen |


## Cross-check against the original two request tables

The rows above track the follow-up audit. The original issue list also included items already implemented before this pass. These are the individual regression entry points. Tests run on self-built inputs. The client never connects to a user's open IDB.

| Source line | Operation | Regression |
| --- | --- | --- |
| 14 | Apply names, types, comment, prototype, library bit and global edits together | [test_annotations_and_flags](../tests/test_recovery_tools_gui.py) |
| 15 | Set, query and remove FUNC_LIB | [test_library_flag_roundtrip](../tests/test_recovery_tools_gui.py) |
| 16 | Count outstanding issues across the database | [test_stats_and_reconfirm](../tests/test_workflow_gui.py), [test_audit_and_stats](../tests/test_recovery_tools_gui.py) |
| 17 | Move, resize, add/remove tails, delete | [test_move_resize_and_tails and test_layout_tools](../tests/test_recovery_tools_gui.py) |
| 18 | Group repeated constant arguments at all call sites | [test_group_constants](../tests/test_original_cases.py) |
| 19 | Open/close a GUI database | [test_open_and_reuse and test_discard](../tests/test_original_cases.py) substitute IDALib for GUI launch and simulate queue dispatch. Real path, version, PID, identity, save/discard, exit and reopen. [test_management_headless](../tests/test_recovery_extended_gui.py) checks refusal. |
| 20 | List and dismiss only recognized dialogs | [test_only_dismiss_current_known_warning](../tests/test_lazy_cache_init.py) uses simulated controls. [test_silent_prompts](../tests/test_original_cases.py) tests actual Python bindings. |
| 21 | Segment class, name, permissions | [test_segment_metadata](../tests/test_original_cases.py) |
| 22 | Exchange names without concurrent IDBs | [test_sequential_library](../tests/test_workflow_gui.py), [test_library_metadata](../tests/test_recovery_extended_gui.py) |
| 28 | Script and JSON files, UTF-8 | [test_script_and_json_files](../tests/test_recovery_tools_gui.py) |
| 29 | Suppress rename warnings and collisions | [test_silent_rename_collision](../tests/test_recovery_tools_gui.py) |
| 30 | Load rename batch, suffix occupied names | [test_rename_file](../tests/test_original_cases.py) |
| 31 | Select by literal and by call depth | [test_select_string_and_depth](../tests/test_original_cases.py) |
| 32 | Inspect compact C file contents | [test_compact_file](../tests/test_original_cases.py) |
| 33 | Suggest and apply local names by role | [test_fields_and_propagation](../tests/test_workflow_gui.py), [test_local_copy](../tests/test_original_cases.py) |
| 34 | Read multiple records, resolve pointer targets | [test_layout_tools](../tests/test_recovery_tools_gui.py) |
| 35 | Trace a nested field write through two calls | [test_alias_writes](../tests/test_original_cases.py) |
| 36 | Review and rescan groups of findings | [test_batch_review](../tests/test_recovery_tools_gui.py), [test_bulk_reviews_and_literals](../tests/test_recovery_scale.py) |
| 37 | Offline transfer over 50 pairs | [test_over_fifty and test_closed_build_transfer](../tests/test_original_cases.py) |

The unaligned-store fixture uses subsequent writes to force the optimizer to drop the unaligned qword initializer. The register fixture uses two branches sharing a successor, with no user-created mapping. The call tests use live outgoing stack data next to a short call and two 32-bit locals read as 64-bit arguments. These reproduce failure patterns, not specific third-party binaries. Interactive tests require a separate GUI session and are excluded from headless runs.
