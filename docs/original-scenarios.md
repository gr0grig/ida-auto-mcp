# Original recovery scenarios

Last updated: 2026-12-25

The source line numbers refer to the 2026-12-25 08:00 wishlist. A scenario needs its own assertion and two headless results. Interactive behavior must be distinguished from testing callbacks with a simulated window. The [test suite](../tests/test_original_cases.py) uses isolated databases only.

| Source lines | Required outcome | Verification |
| --- | --- | --- |
| 71 | Main-thread response independent of operation progress | 9.2 + 9.5 · `test_busy_and_cancel` · IDALib dispatcher |
| 113 | Every local and all uses | 9.2 + 9.5 · `test_locals` · count every ctree reference and bind argument to a named parameter |
| 131 | Correct 177 callback field conventions | 9.2 + 9.5 · `test_table` · all 177 x64 fields and removal of the cast at slot 176 |
| 134 | Create eight missing entries from two embedded Mach-O images | 9.2 + 9.5 · `test_embedded` · opt-in straight-line entries, matching x86 CPU only |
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
| 179 | Recover dispatch through an array of table pointers | 9.2 + 9.5 · `test_virtual_array` · derived slot through *self->current, operand override alone left a raw call |
| 185 | Select local types by position or register | 9.2 + 9.5 · `test_selectors` |
| 191/192 | Split argument homes and constructor lifetimes | 9.2 + 9.5 · `test_stack_lifetimes` · Win64 home and by-reference constructor, typed readback after reopen |


## Cross-check against the original two request tables

The rows above track the follow-up audit. The original issue list also included items already implemented before this pass. These are the individual regression entry points. Tests run on self-built inputs. The client never connects to a user's open IDB.

| Source line | Operation | Regression |
| --- | --- | --- |
| 14 | Apply names, types, comment, prototype, library bit and global edits together | [test_annotations_and_flags](../tests/test_recovery_tools_gui.py) |
| 15 | Set, query and remove FUNC_LIB | [test_annotations_and_flags](../tests/test_recovery_tools_gui.py) |
| 16 | Count outstanding issues across the database | [test_stats_and_reconfirm](../tests/test_workflow_gui.py), [test_audit_and_stats](../tests/test_recovery_tools_gui.py) |
| 17 | Move, resize, add/remove tails, delete | [test_script_and_boundaries and test_layout_tools](../tests/test_recovery_tools_gui.py) |
| 18 | Group repeated constant arguments at all call sites | [test_group_constants](../tests/test_original_cases.py) |
| 19 | Open/close a GUI database | [test_management_headless](../tests/test_recovery_extended_gui.py) checks refusal, [test_discard](../tests/test_original_cases.py) checks the exit primitive. GUI launch, reuse and save-on-close remain interactive-only. |
| 20 | List and dismiss only recognized dialogs | [test_only_dismiss_current_known_warning](../tests/test_lazy_cache_init.py) uses simulated controls. [test_silent_prompts](../tests/test_original_cases.py) tests actual Python bindings. |
| 21 | Segment class, name, permissions | [test_segment_metadata](../tests/test_original_cases.py) |
| 22 | Exchange names without concurrent IDBs | [test_sequential_library](../tests/test_workflow_gui.py), [test_library_metadata](../tests/test_recovery_extended_gui.py) |
| 28 | Script and JSON files, UTF-8 | [test_script_and_boundaries](../tests/test_recovery_tools_gui.py) |
| 29 | Suppress rename warnings and collisions | [test_script_and_boundaries](../tests/test_recovery_tools_gui.py) |
| 30 | Load rename batch, suffix occupied names | [test_rename_file](../tests/test_original_cases.py) |
| 31 | Select by literal and by call depth | [test_select_string_and_depth](../tests/test_original_cases.py) |
| 32 | Inspect compact C file contents | [test_compact_file](../tests/test_original_cases.py) |
| 33 | Suggest and apply local names by role | [test_fields_and_propagation](../tests/test_workflow_gui.py), [test_local_copy](../tests/test_original_cases.py) |
| 34 | Read multiple records, resolve pointer targets | [test_layout_tools](../tests/test_recovery_tools_gui.py) |
| 35 | Trace a nested field write through two calls | [test_alias_writes](../tests/test_original_cases.py) |
| 36 | Review and rescan groups of findings | [test_batch_review](../tests/test_recovery_tools_gui.py), [test_bulk_reviews_and_literals](../tests/test_recovery_scale.py) |
| 37 | Offline transfer over 50 pairs | [test_over_fifty and test_closed_build_transfer](../tests/test_original_cases.py) |

The unaligned-store fixture uses subsequent writes to force the optimizer to drop the unaligned qword initializer. The register fixture uses two branches sharing a successor, with no user-created mapping. The call tests use live outgoing stack data next to a short call and two 32-bit locals read as 64-bit arguments. These reproduce failure patterns, not specific third-party binaries. Interactive tests require a separate GUI session and are excluded from headless runs.
